/**
 * hppx — Superior HTTP Parameter Pollution protection middleware
 *
 * - Protects against parameter and prototype pollution
 * - Supports nested whitelists via dot-notation and leaf matching
 * - Merge strategies: keepFirst | keepLast | combine
 * - Multiple middleware compatibility: arrays are "put aside" once and selectively restored
 * - Exposes req.queryPolluted / req.bodyPolluted / req.paramsPolluted
 * - TypeScript-first API
 */

// Augment the Express Request interface with hppx-specific properties so that
// consumers importing this package automatically get typed access to the
// polluted-tree fields. The `declare module` block lives here (rather than in
// a separate `.d.ts` file) so that tsup emits it into both `dist/index.d.ts`
// and `dist/index.d.cts`, which are kept in symbol-parity by
// `scripts/check-dts-parity.mjs`.
//
// The `import type` below is required for TypeScript 6.0+ DTS rollup, which no
// longer resolves augmentation targets through transitive `@types` packages.
// It pulls the augmentation module into scope without affecting the JS output.
import type {} from "express-serve-static-core";

declare module "express-serve-static-core" {
  interface Request {
    queryPolluted?: Record<string, unknown>;
    bodyPolluted?: Record<string, unknown>;
    paramsPolluted?: Record<string, unknown>;
  }
}

export type RequestSource = "query" | "body" | "params";
export type MergeStrategy = "keepFirst" | "keepLast" | "combine";

export interface SanitizeOptions {
  whitelist?: string[] | string;
  mergeStrategy?: MergeStrategy;
  maxDepth?: number;
  maxKeys?: number;
  maxArrayLength?: number;
  maxKeyLength?: number;
  trimValues?: boolean;
  preserveNull?: boolean;
}

export interface HppxOptions extends SanitizeOptions {
  sources?: RequestSource[];
  /** When to process req.body */
  checkBodyContentType?: "urlencoded" | "any" | "none";
  excludePaths?: string[];
  strict?: boolean;
  onPollutionDetected?: (
    req: Record<string, unknown>,
    info: { source: RequestSource; pollutedKeys: string[] },
  ) => void;
  logger?: (err: Error | unknown) => void;
  /** Enable logging when pollution is detected (default: true) */
  logPollution?: boolean;
}

export interface SanitizedResult<T> {
  cleaned: T;
  pollutedTree: Record<string, unknown>;
  pollutedKeys: string[];
}

const DEFAULT_SOURCES: RequestSource[] = ["query", "body", "params"];
const DEFAULT_STRATEGY: MergeStrategy = "keepLast";

/**
 * Keys that are never written, at any depth. Every guard reads this private
 * set, so no other code in the process can weaken them; the exported
 * `DANGEROUS_KEYS` is a copy for inspection (see `readOnlySetOf`).
 */
const BLOCKED_KEYS: ReadonlySet<string> = new Set(["__proto__", "prototype", "constructor"]);

/**
 * A frozen, plain `Set` copy of `keys` whose `add`, `delete` and `clear` are
 * own methods that throw. It stays a plain `Set` (same prototype), so
 * `instanceof`, iteration and deep equality with another `Set` behave as before.
 * JavaScript cannot freeze a `Set`'s contents: `Set.prototype.add`, `delete`
 * or `clear` called on the copy directly still change it. That never affects
 * hppx, whose guards read `BLOCKED_KEYS`; the copy is for inspection only.
 */
function readOnlySetOf(keys: Iterable<string>): ReadonlySet<string> {
  const set = new Set(keys);
  const reject = (): never => {
    throw new TypeError("DANGEROUS_KEYS is read-only");
  };
  for (const method of ["add", "delete", "clear"]) {
    Object.defineProperty(set, method, { value: reject });
  }
  return Object.freeze(set);
}

const DANGEROUS_KEYS: ReadonlySet<string> = readOnlySetOf(BLOCKED_KEYS);

/**
 * Returns the descriptor of a data property; `mutable` sets both `writable` and
 * `configurable`. `Object.defineProperty` also reads the fields a descriptor
 * inherits: a `get` or `set` that prototype pollution elsewhere in the process put
 * on `Object.prototype` would make every definition throw. Only then is the
 * descriptor cut off from its prototype, because defining with one that has no
 * prototype takes about twice as long.
 */
function dataDescriptor(value: unknown, mutable: boolean, enumerable: boolean): PropertyDescriptor {
  const descriptor = { value, writable: mutable, configurable: mutable, enumerable };
  return "get" in descriptor || "set" in descriptor
    ? Object.setPrototypeOf(descriptor, null)
    : descriptor;
}

/**
 * Writes `value` as an own, enumerable, writable data property, as `JSON.parse`
 * and object spread do. Every write into an object hppx builds goes through
 * here. Plain assignment to a name the object only inherits consults the
 * prototype chain: it throws when that property is read-only (the "override
 * mistake", for example `?toString=1` once `Object.freeze(Object.prototype)`
 * has run) and calls an inherited setter instead of creating the property, so
 * such names are defined explicitly. For any other name assignment is
 * equivalent and several times faster than `Object.defineProperty`.
 */
function defineOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  if (key in target && !Object.prototype.hasOwnProperty.call(target, key)) {
    Object.defineProperty(target, key, dataDescriptor(value, true, true));
  } else {
    target[key] = value;
  }
}

// Pre-compiled, ReDoS-safe character class that rejects keys containing any of:
//   - ASCII C0 controls (U+0000..U+001F) and DEL (U+007F)
//   - C1 controls (U+0080..U+009F)
//   - Unicode bidirectional control characters: U+200E/U+200F (LRM/RLM),
//     U+202A..U+202E (LRE/RLE/PDF/LRO/RLO), U+2066..U+2069 (LRI/RLI/FSI/PDI)
//   - U+061C (Arabic letter mark), which completes Unicode's `Bidi_Control` set
//   - U+2028/U+2029 (line and paragraph separator): some tools read them as line breaks
//   - U+FEFF (BOM / zero-width no-break space) — typically accidental in keys
//     and used to bypass naive key-based logic.
// Rejecting these prevents bypass of downstream key-based logic, log injection,
// and DB/log corruption when output is not properly quoted. The character
// class contains no quantifiers, so it cannot trigger ReDoS.
/* eslint-disable no-control-regex -- intentional: this regex must include control characters in order to reject them */
const FORBIDDEN_KEY_CHARS =
  /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u2028-\u202E\u2066-\u2069\uFEFF]/;
/* eslint-enable no-control-regex */

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sanitizeKey(key: string, maxKeyLength?: number): string | null {
  /* istanbul ignore next */ if (typeof key !== "string") return null;
  if (BLOCKED_KEYS.has(key)) return null;
  // Reject keys containing a control character, a bidirectional control character,
  // a line or paragraph separator, or a BOM.
  if (FORBIDDEN_KEY_CHARS.test(key)) return null;
  // Prevent excessively long keys that could cause DoS
  /* istanbul ignore next -- defensive: callers always pass maxKeyLength explicitly */
  const maxLen = maxKeyLength ?? 200;
  if (key.length > maxLen) return null;
  // Prevent keys that are only dots or brackets (malformed) - but allow single dot as it's valid
  if (key.length > 1 && /^[.\[\]]+$/.test(key)) return null;
  return key;
}

// Cache for parsed path segments to improve performance.
// Uses a clear-on-full eviction policy: when the cache reaches capacity, it is
// cleared in its entirety so future entries can still be cached. This prevents
// a one-shot poisoning attack where an attacker pumps unique keys into a single
// request to permanently disable the cache for legitimate traffic.
const PATH_SEGMENT_CACHE_LIMIT = 500;
const pathSegmentCache = new Map<string, string[]>();

/**
 * Parse a (possibly composite) key into an array of path segments.
 *
 * Accepted forms (and how they're parsed):
 *   - Dotted:           "a.b.c"        -> ["a", "b", "c"]
 *   - Bracket:          "a[b][c]"      -> ["a", "b", "c"]
 *   - Mixed:            "a.b[c].d"     -> ["a", "b", "c", "d"]
 *   - Numeric brackets: "a[0][1]"      -> ["a", "0", "1"]   (indexes become string segments)
 *   - Trailing/empty:   "a..b" / "a[]" -> ["a", "b"] / ["a"] (empty segments dropped)
 *
 * **The parser is intentionally lenient.** Malformed inputs like `a]]b[[c`
 * collapse to `["a", "b", "c"]` rather than being rejected. Justification:
 *
 *   1. Every key reaching this function has already passed `sanitizeKey`,
 *      which rejects truly hostile inputs — dangerous keys (`__proto__`,
 *      `prototype`, `constructor`), the characters of `FORBIDDEN_KEY_CHARS`,
 *      dot/bracket-only patterns, and overly long strings. The remaining
 *      surface is benign syntactic noise.
 *
 *   2. Lenient parsing is acceptable defense-in-depth: even if an attacker
 *      crafts unusual bracket placement, every parsed segment is checked
 *      against the blocked keys (`BLOCKED_KEYS`) when it is written (by `setInExpanded` for
 *      intermediate segments and `assignExpanded` for the leaf, the same
 *      guard `setIn` applies to the paths it writes); segments are not re-run
 *      through `sanitizeKey`. A key with a `$`-prefixed segment is dropped
 *      before expansion (`hasOperatorSegment`), so expansion cannot create a
 *      MongoDB-style operator key. Different spellings that parse to the same path
 *      (`a` / `a[]` / `a.` / `[a]`, `a.b` / `a[b]`) are combined as duplicates
 *      by `expandObjectPaths`, and so is a structural conflict: one spelling
 *      assigns a value to a path (`a`) and another nests keys under it (`a.b`).
 *
 *   3. Strict grammar enforcement here would be a behavioral change that
 *      could break legitimate users with unusual key shapes, while
 *      providing little additional security beyond what `sanitizeKey`
 *      already enforces.
 *
 * The regexes are character-class only (no quantifiers), so this function is
 * ReDoS-safe.
 */
function parsePathSegments(key: string): string[] {
  // Check cache first
  const cached = pathSegmentCache.get(key);
  if (cached) return cached;

  // Convert bracket notation to dots, then split
  // a[b][c] -> a.b.c
  const dotted = key.replace(/\]/g, "").replace(/\[/g, ".");
  const result = dotted.split(".").filter((s) => s.length > 0);

  // Clear-on-full eviction: prevents permanent cache disablement after a flood
  // of unique keys, while keeping the implementation O(1) on insert.
  if (pathSegmentCache.size >= PATH_SEGMENT_CACHE_LIMIT) {
    pathSegmentCache.clear();
  }
  pathSegmentCache.set(key, result);

  return result;
}

/**
 * @internal — test-only helper that resets the module-level path segment cache.
 * Public callers must not depend on this; it exists solely so tests can verify
 * cache eviction behavior without exposing the internal Map.
 */
export function __resetPathSegmentCache(): void {
  pathSegmentCache.clear();
}

/**
 * Appends `value` to `out`, flattened one level: the elements of an array are
 * pushed one at a time (a loop, never a spread, so a huge array cannot overflow
 * the call stack), any other value is pushed as-is.
 */
function pushFlat(out: unknown[], value: unknown): void {
  if (Array.isArray(value)) {
    for (const el of value) out.push(el);
  } else {
    out.push(value);
  }
}

/**
 * Returns the object that keys nested under an expanded value are written into,
 * or `undefined` when they have to start a new one:
 *   - a plain object: the object itself. A plain object that is directly the
 *     value of a key in an expansion result was created by hppx (the caller's
 *     occur only inside arrays), so writing into it is safe;
 *   - an array hppx combined whose LAST element is an object hppx created: that
 *     element. Keys that follow each other therefore stay in one object
 *     (`a=1&a.b=2&a.c=3` gives `["1", { b: "2", c: "3" }]`);
 *   - anything else (a scalar, the caller's array, a combined array that ends in
 *     a value, also when that value is an object of the caller's): `undefined`.
 */
function openObject(value: unknown, owned: WeakSet<object>): Record<string, unknown> | undefined {
  if (isPlainObject(value)) return value;
  if (!Array.isArray(value) || !owned.has(value)) return undefined;
  const last: unknown = value[value.length - 1];
  return isPlainObject(last) && owned.has(last) ? last : undefined;
}

/**
 * Merges every own key of `source` into `target`; both are plain objects built
 * by key expansion, and `source` is discarded afterwards. Every value ends up
 * where it would if both objects had been sent flat, one after the other:
 *   - nested keys on the incoming side (an object, or the object that leads a
 *     combined array) go into the open object of the existing value
 *     (`openObject`), one level down; what follows them in that combined array
 *     is appended after it;
 *   - every other key goes through `assignExpanded`, so each write stays guarded
 *     and duplicates are combined.
 *
 * Iterative on purpose (explicit work stack, no recursion): the overlap of two
 * expanded trees can be far deeper than `maxDepth`, because a single dotted key
 * adds one level per segment, and `maxDepth` is only enforced afterwards by
 * `safeDeepClone`. A recursive merge would overflow the call stack first.
 */
function mergePlainInto(
  target: Record<string, unknown>,
  source: Record<string, unknown>,
  owned: WeakSet<object>,
): void {
  const stack: [Record<string, unknown>, Record<string, unknown>][] = [[target, source]];
  while (stack.length > 0) {
    const [t, s] = stack.pop()!;
    for (const k of Object.keys(s)) {
      const incoming = s[k];
      const existing = Object.prototype.hasOwnProperty.call(t, k) ? t[k] : undefined;
      const receiver = openObject(existing, owned);
      const combined = Array.isArray(incoming) && owned.has(incoming) ? incoming : undefined;
      const leading: unknown = combined ? combined[0] : incoming;
      // A combined array can also start with an object of the caller's (an
      // element of an array it sent): that is a value, never merged into.
      if (!receiver || !isPlainObject(leading) || (combined && !owned.has(leading))) {
        assignExpanded(t, k, incoming, owned);
        continue;
      }
      stack.push([receiver, leading]);
      if (!combined) continue;
      if (Array.isArray(existing)) {
        for (let i = 1; i < combined.length; i++) existing.push(combined[i]);
      } else {
        // `source` is discarded after the merge, so its array can be reused.
        combined[0] = receiver;
        owned.add(receiver);
        defineOwn(t, k, combined);
      }
    }
  }
}

/**
 * Resolves a write of `incoming` to a key that already holds `existing` in an
 * expansion result. The key was sent more than once:
 *   - `incoming` holds nested keys and `existing` has an open object for them
 *     (`openObject`): they are merged into that object (`mergePlainInto`). With
 *     two plain objects this is no duplicate, only two parts of one object;
 *   - anything else is a duplicate: the same leaf spelled twice (`a` / `a[]` /
 *     `a.` / `[a]`), or a value and nested keys for the same parameter (`a` and
 *     `a.b`, in either order). Both sides are kept in key order, each flattened
 *     one level, in an array that `detectAndReduce` then reports as pollution.
 *
 * `existing` may alias caller-owned data (expansion passes non-plain values
 * through by reference), so the first collision at a leaf builds a NEW array and
 * records it in `owned`; later collisions at that leaf append to it in place,
 * which keeps many colliding spellings linear instead of quadratic. An object
 * hppx created is recorded too when it enters such an array: that is how
 * `openObject` tells it from an object of the caller's in the same array.
 */
function mergeExpandedValue(existing: unknown, incoming: unknown, owned: WeakSet<object>): unknown {
  if (isPlainObject(incoming)) {
    const receiver = openObject(existing, owned);
    if (receiver) {
      mergePlainInto(receiver, incoming, owned);
      return existing;
    }
    owned.add(incoming);
  }
  if (Array.isArray(existing) && owned.has(existing)) {
    pushFlat(existing, incoming);
    return existing;
  }
  if (isPlainObject(existing)) owned.add(existing);
  const out: unknown[] = [];
  pushFlat(out, existing);
  pushFlat(out, incoming);
  owned.add(out);
  return out;
}

/**
 * Writes `value` at `key` of an expansion result. Dangerous keys are dropped.
 * Only an OWN property counts as a collision (resolved by `mergeExpandedValue`);
 * inherited names such as `toString` are plain writes.
 */
function assignExpanded(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
  owned: WeakSet<object>,
): void {
  if (BLOCKED_KEYS.has(key)) return;
  if (Object.prototype.hasOwnProperty.call(target, key)) {
    defineOwn(target, key, mergeExpandedValue(target[key], value, owned));
  } else {
    defineOwn(target, key, value);
  }
}

/**
 * Expansion-path counterpart of `setIn`: it combines where `setIn` overwrites.
 * Each intermediate segment is walked into the open object of the value it holds
 * (`openObject`, own properties only). Where there is none, a fresh `{}` is
 * written through `assignExpanded`, so a value already there is kept beside it as
 * a duplicate. The leaf goes through `assignExpanded` as well. A dangerous
 * segment aborts the write and leaves the objects created before it in place.
 * Callers guarantee a non-empty `path`.
 */
function setInExpanded(
  target: Record<string, unknown>,
  path: string[],
  value: unknown,
  owned: WeakSet<object>,
): void {
  let cur: Record<string, unknown> = target;
  for (let i = 0; i < path.length - 1; i++) {
    const k = path[i]!;
    if (BLOCKED_KEYS.has(k)) return;
    const held = Object.prototype.hasOwnProperty.call(cur, k) ? cur[k] : undefined;
    let next = openObject(held, owned);
    if (!next) {
      next = {};
      assignExpanded(cur, k, next, owned);
    }
    cur = next;
  }
  assignExpanded(cur, path[path.length - 1]!, value, owned);
}

/**
 * True when a parsed key path has a segment that starts with `$`. Key
 * expansion never creates such a key: MongoDB and similar stores read
 * `$`-prefixed keys as query operators, so turning the flat key
 * `password[$ne]` (how Express 5's default parser delivers it) into
 * `{ password: { $ne: ... } }` would hand an operator to any code that passes
 * the value to a query. Keys the input already contains (a flat `$top`, or an
 * operator nested by the `extended` parser or a JSON body) are left as they
 * are: hppx did not create them.
 */
function hasOperatorSegment(segments: readonly string[]): boolean {
  return segments.some((segment) => segment.startsWith("$"));
}

/**
 * Returns the array an expanded object stands for when its keys are exactly
 * `"0"` to `"n-1"` (n at least 2), and the object itself otherwise.
 *
 * `qs` (Express's `extended` query parser and `express.urlencoded({ extended:
 * true })`) delivers a repeated parameter as an object keyed by position, not as
 * an array, when it is repeated more often than the parser's array limit, or
 * when a nested key was sent for it as well. Left as it is, that object would
 * hide the duplicate from `detectAndReduce`.
 *
 * It takes the EXPANDED object, because the keys hppx drops (`constructor`, a key
 * with a control character, `x.$y`) are gone from it: judged by the raw keys, one
 * such key would be enough to keep the object from being read as a list. An object
 * with any other key stays an object: it can be ordinary index or nested
 * parameters, and nothing in it tells them from a duplicate.
 *
 * The array is deliberately not recorded in `owned`: when other spellings of the
 * same parameter are combined with it, it is treated like the array the parser
 * delivers for fewer repeats.
 */
function listFromIndexKeys(expanded: Record<string, unknown>): unknown {
  const keys = Object.keys(expanded);
  if (keys.length < 2 || !keys.every((key, i) => key === String(i))) return expanded;
  return keys.map((key) => expanded[key]);
}

/**
 * Expands the dotted and bracketed keys of `obj`, at every level of plain
 * objects, into a new nested object. Unwanted keys are dropped, duplicates are
 * combined (`mergeExpandedValue`), `obj` is never changed.
 *
 * With `indexedLists`, a nested object that `obj` already holds becomes, when it
 * is keyed by index, the array it stands for (`listFromIndexKeys`). Only for input
 * that `qs` may have parsed: anywhere else such an object can be ordinary data. It
 * never applies to `obj` itself, whose keys are parameter names, to objects this
 * expansion creates from a dotted or bracketed key, or inside arrays, which are not
 * expanded (they are reported as duplicates anyway).
 */
function expandObjectPaths(
  obj: Record<string, unknown>,
  maxKeyLength?: number,
  maxDepth = 20,
  currentDepth = 0,
  seen?: WeakSet<object>,
  owned: WeakSet<object> = new WeakSet<object>(),
  indexedLists = false,
): Record<string, unknown> {
  if (currentDepth > maxDepth) {
    throw new Error(`Maximum object depth (${maxDepth}) exceeded`);
  }
  // Path-stack cycle detection: only detect references currently on the recursion
  // stack (true cycles), not previously-visited-but-fully-emitted nodes (shared
  // acyclic subtrees, which must be fully cloned at each occurrence).
  const seenSet = seen ?? new WeakSet<object>();
  if (seenSet.has(obj)) return {};
  seenSet.add(obj);
  try {
    const result: Record<string, unknown> = {};
    for (const rawKey of Object.keys(obj)) {
      const safeKey = sanitizeKey(rawKey, maxKeyLength);
      if (!safeKey) continue;
      const segments =
        safeKey.includes(".") || safeKey.includes("[") ? parsePathSegments(safeKey) : undefined;
      // A key whose expansion would create a `$`-prefixed key is dropped as a
      // whole, before its value is read or expanded, so nothing of it is written.
      if (segments && hasOperatorSegment(segments)) continue;
      const value = obj[rawKey];

      // Recursively expand nested objects first
      let expandedValue: unknown = value;
      if (isPlainObject(value)) {
        const expanded = expandObjectPaths(
          value,
          maxKeyLength,
          maxDepth,
          currentDepth + 1,
          seenSet,
          owned,
          indexedLists,
        );
        expandedValue = indexedLists ? listFromIndexKeys(expanded) : expanded;
      }

      if (segments && segments.length > 0) {
        setInExpanded(result, segments, expandedValue, owned);
        continue;
      }
      assignExpanded(result, safeKey, expandedValue, owned);
    }
    return result;
  } finally {
    seenSet.delete(obj);
  }
}

/**
 * Attempts to set a property on a request-like object.
 *
 * Returns `true` if the property is observable as the requested value after the call,
 * `false` if every attempt failed.
 *
 * Strategy:
 * 1. If no own descriptor exists, or the descriptor is configurable, redefine via
 *    `Object.defineProperty` so the assigned value shadows any prototype-level getter
 *    (e.g. Express 5's lazy `req.query` getter on `IncomingMessage.prototype`).
 * 2. If the descriptor is non-configurable BUT writable, fall through to direct
 *    assignment.
 * 3. If the descriptor is non-configurable AND non-writable, attempt direct assignment
 *    in a `try/catch` (in strict mode it will throw); on failure, surface a warning via
 *    the supplied logger so the user knows the request continues to expose the original
 *    (potentially polluted) value.
 */
function setReqPropertySafe(
  target: Record<string, unknown>,
  key: string,
  value: unknown,
  onFailure?: (message: string) => void,
  enumerable = true,
): boolean {
  try {
    const desc = Object.getOwnPropertyDescriptor(target, key);
    if (!desc || desc.configurable !== false) {
      Object.defineProperty(target, key, dataDescriptor(value, true, enumerable));
      return true;
    }
    // desc is non-configurable; defineProperty cannot be used.
    if (desc.writable) {
      target[key] = value;
      return true;
    }
    // Non-configurable + non-writable: attempt direct assignment which will throw in
    // strict mode. Do NOT silently skip — surface the failure.
    try {
      target[key] = value;
      /* istanbul ignore next -- sloppy-mode read-back unreachable here:
         this module is ESM (implicitly strict mode), so the assignment above
         throws on any non-writable target. The read-back guards against the
         sloppy-mode case where the assignment silently no-ops. */
      if (target[key] === value) return true;
    } catch (_assignErr) {
      // fall through to the warning below
    }
    if (onFailure) {
      onFailure(
        `[hppx] Could not write sanitized value to req.${key}: property is non-configurable and non-writable. The original (potentially polluted) value remains on req.${key}.`,
      );
    }
    return false;
  } catch (_definePropErr) {
    // defineProperty itself threw — try plain assignment as a last resort.
    try {
      target[key] = value;
      if (target[key] === value) return true;
    } catch (_assignErr) {
      // fall through
    }
    /* istanbul ignore next -- defensive fallback for an extreme edge case:
       reaching here requires defineProperty to throw AND the subsequent
       direct assignment to either throw or silently no-op AND an onFailure
       callback to be configured. Exercised indirectly via the assignment
       fallback test (which patches defineProperty to throw). */
    {
      if (onFailure) {
        onFailure(`[hppx] Could not write sanitized value to req.${key}: defineProperty failed.`);
      }
      return false;
    }
  }
}

/**
 * Sets an internal `__hppx*` flag on the request: a non-enumerable,
 * non-writable, non-configurable own property, invisible to serializers and
 * spreads. If `req` refuses `defineProperty` (for example a frozen request),
 * plain assignment is tried so the flag holds for the current request; if
 * that fails too, the flag is skipped.
 */
function setInternalFlag(req: Record<string, unknown>, key: string): void {
  try {
    Object.defineProperty(req, key, dataDescriptor(true, false, false));
  } catch (_) {
    try {
      req[key] = true;
    } catch (_assignErr) {
      // Last resort: skip.
    }
  }
}

function safeDeepClone<T>(
  input: T,
  maxKeyLength?: number,
  maxArrayLength?: number,
  maxDepth = 20,
  currentDepth = 0,
  seen?: WeakSet<object>,
): T {
  // Path-stack cycle detection: a node is added to `seen` on entry and removed
  // on exit (via `finally`). This correctly distinguishes true cycles
  // (currently on the recursion stack) from shared acyclic subtrees (already
  // emitted but no longer on the stack — must be cloned independently).
  if (Array.isArray(input)) {
    if (currentDepth > maxDepth) {
      throw new Error(`Maximum object depth (${maxDepth}) exceeded`);
    }
    const seenSet = seen ?? new WeakSet<object>();
    if (seenSet.has(input)) return [] as T;
    seenSet.add(input);
    try {
      // Limit array length to prevent memory exhaustion
      const limit = maxArrayLength ?? 1000;
      const limited = input.slice(0, limit);
      return limited.map((v) =>
        safeDeepClone(v, maxKeyLength, maxArrayLength, maxDepth, currentDepth + 1, seenSet),
      ) as T;
    } finally {
      seenSet.delete(input);
    }
  }
  if (isPlainObject(input)) {
    if (currentDepth > maxDepth) {
      throw new Error(`Maximum object depth (${maxDepth}) exceeded`);
    }
    const seenSet = seen ?? new WeakSet<object>();
    if (seenSet.has(input as object)) return {} as T;
    seenSet.add(input as object);
    try {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(input)) {
        if (!sanitizeKey(k, maxKeyLength)) continue;
        defineOwn(
          out,
          k,
          safeDeepClone(
            (input as Record<string, unknown>)[k],
            maxKeyLength,
            maxArrayLength,
            maxDepth,
            currentDepth + 1,
            seenSet,
          ),
        );
      }
      return out as T;
    } finally {
      seenSet.delete(input as object);
    }
  }
  return input;
}

function mergeValues(values: unknown[], strategy: MergeStrategy): unknown {
  switch (strategy) {
    case "keepFirst":
      return values[0];
    case "keepLast":
      return values[values.length - 1];
    case "combine": {
      const out: unknown[] = [];
      for (const v of values) {
        if (Array.isArray(v)) {
          for (const el of v) out.push(el);
        } else {
          out.push(v);
        }
      }
      return out;
    }
    /* istanbul ignore next -- exhaustiveness check unreachable from outside:
       validateSanitizeOptions rejects every non-listed strategy at construction
       time, so the only way to reach this branch is a programmer error (a new
       MergeStrategy union member added without updating this switch). Failing
       loudly here is preferable to a silent fallback. */
    default: {
      const _exhaustive: never = strategy;
      throw new Error(`Unknown mergeStrategy: ${_exhaustive as string}`);
    }
  }
}

function isUrlEncodedContentType(req: any): boolean {
  const ct = String(req?.headers?.["content-type"] || "").toLowerCase();
  return ct.startsWith("application/x-www-form-urlencoded");
}

function shouldExcludePath(path: string | undefined, excludePaths: readonly string[]): boolean {
  if (!path || excludePaths.length === 0) return false;
  const currentPath = path;
  for (const p of excludePaths) {
    if (p.endsWith("*")) {
      if (currentPath.startsWith(p.slice(0, -1))) return true;
    } else if (currentPath === p) {
      return true;
    }
  }
  return false;
}

function normalizeWhitelist(whitelist?: string[] | string): string[] {
  if (!whitelist) return [];
  if (typeof whitelist === "string") return [whitelist];
  return whitelist.filter((w) => typeof w === "string");
}

const WHITELIST_PATH_CACHE_LIMIT = 1000;

function buildWhitelistHelpers(whitelist: string[]) {
  const exact = new Set(whitelist);
  const prefixes = whitelist.filter((w) => w.length > 0);
  // Pre-build a cache for commonly checked paths for performance. Uses a
  // clear-on-full eviction policy (matching `pathSegmentCache`) to prevent a
  // poisoning attack where an attacker pumps unique paths to permanently
  // disable caching for legitimate paths.
  const pathCache = new Map<string, boolean>();

  return {
    exact,
    prefixes,
    isWhitelistedPath(pathParts: string[]): boolean {
      /* istanbul ignore if -- defensive: always called with non-empty path from walk() */
      if (pathParts.length === 0) return false;
      const full = pathParts.join(".");

      // Check cache first for performance
      const cached = pathCache.get(full);
      if (cached !== undefined) return cached;

      let result = false;

      // Exact match
      if (exact.has(full)) {
        result = true;
      }
      // Leaf match
      else if (exact.has(pathParts[pathParts.length - 1]!)) {
        result = true;
      }
      // Prefix match (treat any listed segment as prefix of a subtree)
      else {
        for (const p of prefixes) {
          if (full === p || full.startsWith(p + ".")) {
            result = true;
            break;
          }
        }
      }

      // Clear-on-full eviction: prevents permanent cache disablement after a
      // flood of unique paths, while keeping the implementation O(1) on insert.
      if (pathCache.size >= WHITELIST_PATH_CACHE_LIMIT) {
        pathCache.clear();
      }
      pathCache.set(full, result);

      return result;
    },
  };
}

function setIn(target: Record<string, unknown>, path: string[], value: unknown): void {
  /* istanbul ignore if */
  if (path.length === 0) {
    return;
  }
  let cur: Record<string, unknown> = target;
  for (let i = 0; i < path.length - 1; i++) {
    const k = path[i]!;
    // Additional prototype pollution protection
    if (BLOCKED_KEYS.has(k)) return;
    // Descend only into an OWN plain object: an inherited one, such as a plain
    // object planted on Object.prototype by pollution elsewhere in the process,
    // is shared by every object, and writing into it would spread request data
    // process-wide. Any other value is replaced: unlike setInExpanded, this
    // function overwrites, it never combines.
    if (!Object.prototype.hasOwnProperty.call(cur, k) || !isPlainObject(cur[k])) {
      // Create a new plain object to avoid pollution
      defineOwn(cur, k, {});
    }
    cur = cur[k] as Record<string, unknown>;
  }
  const lastKey = path[path.length - 1]!;
  // Final check on the last key
  if (BLOCKED_KEYS.has(lastKey)) return;
  defineOwn(cur, lastKey, value);
}

/**
 * Returns a copy of `value` with every string trimmed, at any depth of arrays
 * and plain objects; other values are returned as they are. Used for
 * whitelisted values restored with `trimValues`, so the polluted tree they
 * come from keeps the original strings. Dangerous keys are never copied (the
 * tree could have been changed by other code between stacked instances). No
 * cycle guard, as in `moveWhitelistedFromPolluted`'s walk: the polluted tree
 * hppx builds is acyclic (see `detectAndReduce`), and a cycle planted by other
 * in-process code surfaces as a `RangeError` passed to `next(err)`.
 */
function trimStringsDeep(value: unknown): unknown {
  if (typeof value === "string") return value.trim();
  if (Array.isArray(value)) return value.map(trimStringsDeep);
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value)) {
      if (BLOCKED_KEYS.has(k)) continue;
      defineOwn(out, k, trimStringsDeep(value[k]));
    }
    return out;
  }
  return value;
}

function moveWhitelistedFromPolluted(
  reqPart: Record<string, unknown>,
  polluted: Record<string, unknown>,
  isWhitelisted: (path: string[]) => boolean,
  trimValues: boolean,
): void {
  function walk(node: Record<string, unknown>, path: string[] = []) {
    for (const k of Object.keys(node)) {
      const v = node[k];
      const curPath = [...path, k];
      if (isPlainObject(v)) {
        walk(v as Record<string, unknown>, curPath);
        // prune empty objects
        if (Object.keys(v as Record<string, unknown>).length === 0) {
          delete node[k];
        }
      } else {
        if (isWhitelisted(curPath)) {
          // put back into request
          /* istanbul ignore next -- defensive: polluted tree keys never contain dots after expansion */
          const normalizedPath = curPath.flatMap((seg) =>
            seg.includes(".") ? seg.split(".") : [seg],
          );
          setIn(reqPart, normalizedPath, trimValues ? trimStringsDeep(v) : v);
          delete node[k];
        }
      }
    }
  }
  walk(polluted);
}

function detectAndReduce(
  input: Record<string, unknown>,
  opts: Required<
    Pick<
      SanitizeOptions,
      | "mergeStrategy"
      | "maxDepth"
      | "maxKeys"
      | "maxArrayLength"
      | "maxKeyLength"
      | "trimValues"
      | "preserveNull"
    >
  >,
): SanitizedResult<Record<string, unknown>> {
  let keyCount = 0;
  const polluted: Record<string, unknown> = {};
  // Use a Set for de-duplication. Multiple arrays can land at the same dotted
  // path (e.g. `[{tags:[...]}, {tags:[...]}]` produces two array sites at
  // `items.tags`); the user-facing `pollutedKeys` list should report each
  // affected leaf path exactly once, not once per occurrence. The `inArray`
  // flag below also prevents nested array-in-array recursion from recording
  // duplicate entries at the same path (e.g. `{a: [[1,2],[3,4]]}`).
  const pollutedKeysSet = new Set<string>();

  // === Detachment invariant ===
  //
  // The single upfront `safeDeepClone` enforces maxKeyLength / maxArrayLength /
  // maxDepth and produces `cloned`, a tree detached from `input`:
  //
  //   1. No array or plain object inside `cloned` is one of the caller's. This
  //      holds because safeDeepClone walks plain objects and arrays recursively
  //      and re-emits each as a freshly-created container. Any other value (a
  //      primitive, but also a `Date` or a class instance) is passed on as it is.
  //   2. Cycles in `input` are broken by safeDeepClone's path-stack `WeakSet`
  //      (a node currently on the recursion stack is replaced with `{}` / `[]`
  //      on its second visit), so `cloned` is acyclic.
  //
  // processNode walks `cloned` (NOT `input`) and:
  //   - records `node` (a reference INTO `cloned`) into the polluted tree,
  //     which is safe precisely because (1) guarantees that the polluted tree
  //     exposes none of the caller's arrays or plain objects, and
  //   - rebuilds the cleaned output as a fresh structure (objects via the
  //     `out` literal in this function; arrays via `Array.prototype.map`).
  //
  // No nested safeDeepClone is performed here — it would be redundant work
  // and, if invoked with a fresh WeakSet, could re-introduce traversal of
  // cycles that the upfront clone already broke.
  const cloned = safeDeepClone(input, opts.maxKeyLength, opts.maxArrayLength, opts.maxDepth);

  // With trimValues, every string written into the cleaned output (an object
  // property or an array element, at any depth) is trimmed. The polluted tree
  // records `cloned` nodes, which keep the original strings.
  const trimIfString = (value: unknown): unknown =>
    opts.trimValues && typeof value === "string" ? value.trim() : value;

  function processNode(node: unknown, path: string[] = [], depth = 0, inArray = false): unknown {
    if (node === null) return opts.preserveNull ? null : undefined;
    if (node === undefined) return node;

    if (Array.isArray(node)) {
      // Array is already truncated to maxArrayLength by the upfront clone, so
      // we can use it directly without re-slicing.
      //
      // Pollution is recorded only at the OUTERMOST array site for a given
      // `path`. When `inArray` is true, we are recursing into elements of an
      // already-recorded outer array (e.g. `{a: [[1,2],[3,4]]}` reaches the
      // inner arrays at the same `path` as the outer one); in that case we
      // skip the redundant `setIn` / `pollutedKeys.push` so consumers of
      // `pollutedKeys` and `pollutedTree` see one entry per affected leaf.
      const mapped = node.map((v) => trimIfString(processNode(v, path, depth, true)));
      if (!inArray) {
        // Record pollution for ALL strategies (including combine). The combined
        // output remains the cleaned value, but the security signal — polluted
        // tree, pollutedKeys, onPollutionDetected callback — must still fire so
        // consumers of those signals are not silently bypassed in combine mode.
        //
        // Per the detachment invariant above, `node` is part of `cloned` (NOT
        // `input`); storing it in the polluted tree therefore cannot leak one of
        // the caller's arrays or plain objects, and the polluted tree is itself
        // acyclic because `cloned` is acyclic.
        setIn(polluted, path, node);
        pollutedKeysSet.add(path.join("."));
      }
      return mergeValues(mapped, opts.mergeStrategy);
    }

    if (isPlainObject(node)) {
      /* istanbul ignore if -- defensive: safeDeepClone enforces the same depth limit first */
      if (depth > opts.maxDepth)
        throw new Error(`Maximum object depth (${opts.maxDepth}) exceeded`);
      const out: Record<string, unknown> = {};
      for (const rawKey of Object.keys(node)) {
        keyCount++;
        /* istanbul ignore if -- defensive: opts.maxKeys is always provided by callers */
        if (keyCount > (opts.maxKeys ?? Number.MAX_SAFE_INTEGER)) {
          throw new Error(`Maximum key count (${opts.maxKeys}) exceeded`);
        }
        const safeKey = sanitizeKey(rawKey, opts.maxKeyLength);
        /* istanbul ignore if -- defensive: keys already filtered by expandObjectPaths + safeDeepClone */
        if (!safeKey) continue;
        const child = (node as Record<string, unknown>)[rawKey];
        const childPath = path.concat([safeKey]);
        // Walking into an object key resets `inArray` — each key starts a fresh
        // path under which a new array site can record pollution exactly once.
        defineOwn(out, safeKey, trimIfString(processNode(child, childPath, depth + 1, false)));
      }
      return out;
    }

    return node;
  }

  const cleaned = processNode(cloned, [], 0, false) as Record<string, unknown>;
  return { cleaned, pollutedTree: polluted, pollutedKeys: Array.from(pollutedKeysSet) };
}

export function sanitize<T extends Record<string, unknown>>(
  input: T,
  options: SanitizeOptions = {},
): T {
  validateSanitizeOptions(options);
  // Normalize and expand keys prior to sanitization
  const maxKeyLength = options.maxKeyLength ?? 200;
  const maxDepthVal = options.maxDepth ?? 20;
  const expandedInput = isPlainObject(input)
    ? expandObjectPaths(input, maxKeyLength, maxDepthVal)
    : input;
  const whitelist = normalizeWhitelist(options.whitelist);
  const { isWhitelistedPath } = buildWhitelistHelpers(whitelist);
  const {
    mergeStrategy = DEFAULT_STRATEGY,
    maxDepth = 20,
    maxKeys = 5000,
    maxArrayLength = 1000,
    trimValues = false,
    preserveNull = true,
  } = options;

  // First: reduce arrays and collect polluted
  const { cleaned, pollutedTree } = detectAndReduce(expandedInput, {
    mergeStrategy,
    maxDepth,
    maxKeys,
    maxArrayLength,
    maxKeyLength,
    trimValues,
    preserveNull,
  });

  // Second: move back whitelisted arrays
  moveWhitelistedFromPolluted(cleaned, pollutedTree, isWhitelistedPath, trimValues);

  return cleaned as T;
}

type ExpressLikeNext = (err?: unknown) => void;

function validateSanitizeOptions(options: SanitizeOptions): void {
  if (
    options.maxDepth !== undefined &&
    (typeof options.maxDepth !== "number" ||
      Number.isNaN(options.maxDepth) ||
      options.maxDepth < 1 ||
      options.maxDepth > 100)
  ) {
    throw new TypeError("maxDepth must be a number between 1 and 100");
  }
  if (
    options.maxKeys !== undefined &&
    (typeof options.maxKeys !== "number" || Number.isNaN(options.maxKeys) || options.maxKeys < 1)
  ) {
    throw new TypeError("maxKeys must be a positive number");
  }
  if (
    options.maxArrayLength !== undefined &&
    (typeof options.maxArrayLength !== "number" ||
      Number.isNaN(options.maxArrayLength) ||
      options.maxArrayLength < 1)
  ) {
    throw new TypeError("maxArrayLength must be a positive number");
  }
  if (
    options.maxKeyLength !== undefined &&
    (typeof options.maxKeyLength !== "number" ||
      Number.isNaN(options.maxKeyLength) ||
      options.maxKeyLength < 1 ||
      options.maxKeyLength > 1000)
  ) {
    throw new TypeError("maxKeyLength must be a number between 1 and 1000");
  }
  if (
    options.mergeStrategy !== undefined &&
    !["keepFirst", "keepLast", "combine"].includes(options.mergeStrategy)
  ) {
    throw new TypeError("mergeStrategy must be 'keepFirst', 'keepLast', or 'combine'");
  }
  if (options.trimValues !== undefined && typeof options.trimValues !== "boolean") {
    throw new TypeError("trimValues must be a boolean");
  }
  if (options.preserveNull !== undefined && typeof options.preserveNull !== "boolean") {
    throw new TypeError("preserveNull must be a boolean");
  }
  if (options.whitelist !== undefined) {
    if (typeof options.whitelist !== "string" && !Array.isArray(options.whitelist)) {
      throw new TypeError("whitelist must be a string or an array of strings");
    }
    if (Array.isArray(options.whitelist)) {
      for (const entry of options.whitelist) {
        if (typeof entry !== "string") {
          throw new TypeError("whitelist must be a string or an array of strings");
        }
      }
    }
  }
}

/**
 * Maps a configured source to its canonical literal, or throws. The middleware
 * uses each source as a computed key on `req` (`req[source]`), so it must only
 * ever hold one of these three constants, never a string taken from caller
 * data: a value such as `"__proto__"` would make the middleware read and write
 * a prototype object instead of a request part.
 */
function toRequestSource(value: unknown): RequestSource {
  switch (value) {
    case "query":
      return "query";
    case "body":
      return "body";
    case "params":
      return "params";
    default:
      throw new TypeError("sources must only contain 'query', 'body', or 'params'");
  }
}

function validateOptions(options: HppxOptions): void {
  validateSanitizeOptions(options);
  if (options.sources !== undefined && !Array.isArray(options.sources)) {
    throw new TypeError("sources must be an array");
  }
  if (options.sources !== undefined) {
    if (options.sources.length === 0) {
      throw new TypeError("sources must contain at least one of 'query', 'body', 'params'");
    }
    for (const source of options.sources) {
      toRequestSource(source);
    }
  }
  if (
    options.checkBodyContentType !== undefined &&
    !["urlencoded", "any", "none"].includes(options.checkBodyContentType)
  ) {
    throw new TypeError("checkBodyContentType must be 'urlencoded', 'any', or 'none'");
  }
  if (options.excludePaths !== undefined) {
    if (!Array.isArray(options.excludePaths)) {
      throw new TypeError("excludePaths must be an array");
    }
    for (const entry of options.excludePaths) {
      if (typeof entry !== "string") {
        throw new TypeError("excludePaths must contain only strings");
      }
    }
  }
  if (options.logger !== undefined && typeof options.logger !== "function") {
    throw new TypeError("logger must be a function");
  }
  if (
    options.onPollutionDetected !== undefined &&
    typeof options.onPollutionDetected !== "function"
  ) {
    throw new TypeError("onPollutionDetected must be a function");
  }
  if (options.strict !== undefined && typeof options.strict !== "boolean") {
    throw new TypeError("strict must be a boolean");
  }
  if (options.logPollution !== undefined && typeof options.logPollution !== "boolean") {
    throw new TypeError("logPollution must be a boolean");
  }
}

/**
 * Handles the promise a user callback may return, without waiting for it: an
 * unhandled rejection ends a Node.js process by default. Only real promises
 * are touched. Calling `then` on any other thenable could start it, as with a
 * query builder that runs when it is awaited.
 */
function catchRejection(result: unknown, onRejected: (reason: unknown) => void): void {
  // The tag, not `instanceof`: an async function returns the engine's own promise
  // even where the global `Promise` was replaced.
  if (Object.prototype.toString.call(result) === "[object Promise]") {
    (result as Promise<unknown>).catch(onRejected);
  }
}

/**
 * Calls the configured `logger`. If it throws, or returns a promise that is
 * rejected, `fallback` gets the reason, so what was logged is not lost and a
 * failing logger cannot break the request or the process.
 */
function callLogger(
  logger: (payload: unknown) => unknown,
  payload: unknown,
  fallback: (reason: unknown) => void,
): void {
  try {
    catchRejection(logger(payload), fallback);
  } catch (err) {
    fallback(err);
  }
}

export default function hppx(options: HppxOptions = {}) {
  // Validate options on middleware creation
  validateOptions(options);

  const {
    whitelist = [],
    mergeStrategy = DEFAULT_STRATEGY,
    sources = DEFAULT_SOURCES,
    checkBodyContentType = "urlencoded",
    excludePaths = [],
    maxDepth = 20,
    maxKeys = 5000,
    maxArrayLength = 1000,
    maxKeyLength = 200,
    trimValues = false,
    preserveNull = true,
    strict = false,
    onPollutionDetected,
    logger,
    logPollution = true,
  } = options;

  const whitelistArr = normalizeWhitelist(whitelist);
  const { isWhitelistedPath } = buildWhitelistHelpers(whitelistArr);
  // Snapshot the array options now, so every request uses exactly what was
  // validated above. Neither the caller's arrays nor the exported
  // DEFAULT_SOURCES are read again: changing them after hppx() returns cannot
  // bypass validation or alter this middleware. Sources become canonical
  // literals (and an invalid entry in a modified DEFAULT_SOURCES throws here).
  const activeSources: readonly RequestSource[] = Object.freeze(
    Array.from(sources, toRequestSource),
  );
  const activeExcludePaths: readonly string[] = Object.freeze([...excludePaths]);

  // Every warning goes through here: to the logger, or to the console when there
  // is none or it fails.
  const notify = (message: string): void => {
    const toConsole = () => console.warn(message);
    if (logger) callLogger(logger, message, toConsole);
    else toConsole();
  };

  return function hppxMiddleware(req: any, res: any, next: ExpressLikeNext) {
    try {
      // Read req.path defensively. Some upstream middleware decorates `req`
      // with a `path` getter that throws under specific conditions; if so,
      // that error must NOT propagate as a 500 — exclusion lookup is best
      // effort. On failure, treat the path as unknown (no exclusion match,
      // proceed to process the request normally) and surface a warning via
      // the configured logger so the upstream bug stays visible.
      let pathForExclusion: string | undefined;
      try {
        pathForExclusion = req?.path;
      } catch (pathErr) {
        const message = `[hppx] Failed to read req.path during exclusion check; proceeding without path-based exclusion. Underlying error: ${
          pathErr instanceof Error ? pathErr.message : String(pathErr)
        }`;
        notify(message);
        pathForExclusion = undefined;
      }
      if (shouldExcludePath(pathForExclusion, activeExcludePaths)) return next();

      let anyPollutionDetected = false;
      const allPollutedKeys: string[] = [];

      // This instance logs each warning once per request. The same write can fail again
      // when `sources` lists a source twice and the request cannot hold the processed
      // flag: the source is then processed again.
      const warned = new Set<string>();
      const warn = (message: string) => {
        if (warned.has(message)) return;
        warned.add(message);
        notify(message);
      };

      for (const source of activeSources) {
        /* istanbul ignore next -- defensive: Express always invokes middleware
           with a non-null request object; this guard exists only so the loop
           degrades gracefully if a non-Express harness invokes the middleware
           with a missing/non-object req. */
        if (!req || typeof req !== "object") break;
        // Read the source exactly once before sanitizing: Express 5 exposes
        // `req.query` as a getter that re-runs the query parser on every access.
        const part = req[source];
        if (part === undefined) continue;

        if (source === "body") {
          if (checkBodyContentType === "none") continue;
          if (checkBodyContentType === "urlencoded" && !isUrlEncodedContentType(req)) continue;
        }

        if (!isPlainObject(part)) continue;

        const pollutedKey = `${source}Polluted`;
        const processedKey = `__hppxProcessed_${source}`;
        const trimKey = `__hppxTrimValues_${source}`;
        // Use hasOwnProperty.call to avoid prototype-chain traversal — protects against
        // upstream prototype pollution gadgets that set `Object.prototype.__hppxProcessed_*`.
        const hasProcessedBefore = Object.prototype.hasOwnProperty.call(req, processedKey);

        if (!hasProcessedBefore) {
          // Preprocess: expand dotted and bracketed keys into nested objects. Only the
          // first pass expands: subsequent instances ignore maxDepth/maxKeyLength
          // (documented option precedence) and only restore their whitelist.
          // In the two sources `qs` may have parsed, the query and an urlencoded body,
          // nested objects keyed by index are read as the lists they were.
          const expandedPart = expandObjectPaths(
            part,
            maxKeyLength,
            maxDepth,
            0,
            undefined,
            undefined,
            source === "query" || (source === "body" && isUrlEncodedContentType(req)),
          );

          // First pass for this request part: reduce arrays and collect polluted
          const { cleaned, pollutedTree, pollutedKeys } = detectAndReduce(expandedPart, {
            mergeStrategy,
            maxDepth,
            maxKeys,
            maxArrayLength,
            maxKeyLength,
            trimValues,
            preserveNull,
          });

          // Express 5 exposes `req.query` only as a getter on the prototype chain (no
          // own descriptor by default), so the standard defineProperty path inside
          // setReqPropertySafe shadows it cleanly. If a downstream framework version
          // ever installs a non-configurable, non-writable descriptor, the helper
          // surfaces a clear warning instead of failing silently.
          setReqPropertySafe(req, source, cleaned, warn);

          // Attach polluted object (always present as {} when source processed)
          // Non-enumerable: keeps attacker-controlled duplicate payload out of
          // generic req serializations (JSON.stringify, spreads, audit middleware)
          // while remaining readable by name — consistent with __hppxProcessed_*.
          setReqPropertySafe(req, pollutedKey, pollutedTree, warn, false);
          // Mark as processed in a tamper-resistant, non-enumerable way so it is not
          // visible to user code, response serializers, or attackers. If the flag
          // cannot be written at all, downstream middleware simply re-processes.
          setInternalFlag(req, processedKey);
          // Later instances restore whitelisted values with this instance's
          // trimValues, since this instance processed the source. If the flag
          // cannot be written, they restore the original, untrimmed values.
          if (trimValues) setInternalFlag(req, trimKey);

          // Apply whitelist now: move whitelisted arrays back
          const sourceData = req[source];
          const pollutedData = req[pollutedKey];
          if (isPlainObject(sourceData) && isPlainObject(pollutedData)) {
            moveWhitelistedFromPolluted(sourceData, pollutedData, isWhitelistedPath, trimValues);
          }

          if (pollutedKeys.length > 0) {
            anyPollutionDetected = true;
            for (const k of pollutedKeys) allPollutedKeys.push(`${source}.${k}`);
          }
        } else {
          // Subsequent middleware: only put back whitelisted entries, trimmed
          // when the instance that processed the source trims (own property
          // only, so a polluted Object.prototype cannot switch it on).
          const sourceData = req[source];
          const pollutedData = req[pollutedKey];
          if (isPlainObject(sourceData) && isPlainObject(pollutedData)) {
            const trimRestored =
              Object.prototype.hasOwnProperty.call(req, trimKey) && req[trimKey] === true;
            moveWhitelistedFromPolluted(sourceData, pollutedData, isWhitelistedPath, trimRestored);
          }
          // pollution already accounted for in previous pass
        }
      }

      if (anyPollutionDetected) {
        // Log pollution detection if enabled
        if (logPollution) {
          const logMessage = `[hppx] HTTP Parameter Pollution detected - ${allPollutedKeys.length} parameter(s) affected: ${allPollutedKeys.join(", ")}`;
          notify(logMessage);
        }

        if (onPollutionDetected) {
          // Determine which sources had pollution. Each is reported once, also when
          // `sources` lists it twice, and has its own `try`: a callback that fails for
          // one of them is still called for the next.
          for (const source of new Set(activeSources)) {
            try {
              const pollutedKey = `${source}Polluted`;
              const pollutedData = req[pollutedKey];
              if (pollutedData && Object.keys(pollutedData).length > 0) {
                const sourcePollutedKeys = allPollutedKeys.filter((k) =>
                  k.startsWith(`${source}.`),
                );
                if (sourcePollutedKeys.length > 0) {
                  const result: unknown = onPollutionDetected(req, {
                    source: source,
                    pollutedKeys: sourcePollutedKeys,
                  });
                  catchRejection(result, () => {
                    /* ignore user callback errors */
                  });
                }
              }
            } catch (_) {
              /* ignore user callback errors */
            }
          }
        }
        if (strict && res && typeof res.status === "function") {
          return res.status(400).json({
            error: "Bad Request",
            message: "HTTP Parameter Pollution detected",
            pollutedParameters: allPollutedKeys,
            code: "HPP_DETECTED",
          });
        }
      }

      return next();
    } catch (err) {
      // hppx logs a caught error only through a configured `logger`; either
      // way it is passed to `next(error)`, and the error handler that receives
      // it decides whether to log (Express's default handler does, outside
      // NODE_ENV=test). Logging here as well would log every error twice.
      const error = err instanceof Error ? err : new Error(String(err));

      if (logger) {
        callLogger(logger, error, (logErr) => {
          // If custom logger fails, surface via console.error so the developer
          // sees their logger bug regardless of NODE_ENV. Using `process.env`
          // directly here would crash in edge runtimes (Cloudflare Workers,
          // Vercel Edge, Deno without Node-compat) where `process` may be
          // undefined or `process.env` may be a throwing Proxy.
          console.error("[hppx] Logger failed:", logErr);
          console.error("[hppx] Original error:", error);
        });
      }

      // Pass error to next middleware for proper error handling
      return next(error);
    }
  };
}

export { DANGEROUS_KEYS, DEFAULT_STRATEGY, DEFAULT_SOURCES };
