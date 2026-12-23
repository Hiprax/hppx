/**
 * Structural conflicts: a parameter that arrives both as a value and with keys
 * nested under it (`a=1&a.b=2`) is a duplicate.
 *
 * One spelling assigns `a` a value, another one makes it an object. The request
 * carried `a` twice, so both shapes are combined, in key order, into the array
 * hppx builds for any duplicate: `["1", { b: "2" }]`. It is reported, reduced by
 * `mergeStrategy` and rejected by `strict` like `a=1&a[]=2`. Before 0.6.0 the
 * later shape silently replaced the earlier one, which also hid a duplicate
 * whose spellings surrounded the nested key (`role=user&role[x]=1&role[]=admin`).
 *
 * Nested keys go into the object that is last in that array, so keys that follow
 * each other stay in one object. The reference is simple: nested input gives what
 * the same values give when they are sent flat, in the same order.
 *
 * Duplicates of a plain value (`a` / `a[]`) are pinned in
 * `tests/hppx.key-collision.test.ts`.
 */
import { inspect } from "node:util";
import hppx, { sanitize } from "../src/index";
import type { HppxOptions, MergeStrategy } from "../src/index";

type Tree = Record<string, unknown>;

const STRATEGIES: MergeStrategy[] = ["keepLast", "keepFirst", "combine"];

/**
 * Runs the real middleware on a plain request object that only has a `query`.
 * Everything it can do to the request is in the result.
 */
function runQuery(query: Tree, opts: HppxOptions = {}) {
  const req: Tree = { query };
  const reported: string[][] = [];
  const answers: { status: number; body: unknown }[] = [];
  const nextCalls: unknown[][] = [];
  const res = {
    status: (status: number) => ({ json: (body: unknown) => answers.push({ status, body }) }),
  };
  hppx({
    logPollution: false,
    sources: ["query"],
    onPollutionDetected: (_req, info) => reported.push(info.pollutedKeys),
    ...opts,
  })(req, res, (...args: unknown[]) => nextCalls.push(args));
  return { query: req.query, polluted: req.queryPolluted, reported, answers, nextCalls };
}

// ---------------------------------------------------------------------------
// A value and nested keys for the same parameter
// ---------------------------------------------------------------------------

interface ConflictCase {
  name: string;
  input: Tree;
  keepLast: Tree;
  keepFirst: Tree;
  /** The value `combine` keeps, and what every strategy records in `req.queryPolluted`. */
  combine: Tree;
  /** Reported paths, innermost first. */
  keys: string[];
}

const conflictCases: ConflictCase[] = [
  {
    name: "a value, then a nested key",
    input: { a: "1", "a.b": "2" },
    keepLast: { a: { b: "2" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: "2" }] },
    keys: ["query.a"],
  },
  {
    name: "a nested key, then a value",
    input: { "a.b": "2", a: "1" },
    keepLast: { a: "1" },
    keepFirst: { a: { b: "2" } },
    combine: { a: [{ b: "2" }, "1"] },
    keys: ["query.a"],
  },
  {
    name: "a nested key between two plain spellings",
    input: { role: "user", "role[x]": "1", "role[]": "admin" },
    keepLast: { role: "admin" },
    keepFirst: { role: "user" },
    combine: { role: ["user", { x: "1" }, "admin"] },
    keys: ["query.role"],
  },
  {
    name: "two nested keys after a value stay in one object",
    input: { a: "1", "a.b": "2", "a.c": "3" },
    keepLast: { a: { b: "2", c: "3" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: "2", c: "3" }] },
    keys: ["query.a"],
  },
  {
    name: "two nested keys before a value stay in one object",
    input: { "a.b": "1", "a.c": "2", a: "3" },
    keepLast: { a: "3" },
    keepFirst: { a: { b: "1", c: "2" } },
    combine: { a: [{ b: "1", c: "2" }, "3"] },
    keys: ["query.a"],
  },
  {
    name: "nested keys separated by a value are two objects",
    input: { a: "1", "a.b": "2", "a.": "3", "a.c": "4" },
    keepLast: { a: { c: "4" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: "2" }, "3", { c: "4" }] },
    keys: ["query.a"],
  },
  {
    name: "a duplicate inside the nested object is reported as well",
    input: { a: "1", "a.b": "2", "a[b]": "3" },
    keepLast: { a: { b: "3" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: ["2", "3"] }] },
    keys: ["query.a.b", "query.a"],
  },
  {
    name: "a second conflict inside the nested object",
    input: { a: "1", "a.b": "2", "a.b.c": "3" },
    keepLast: { a: { b: { c: "3" } } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: ["2", { c: "3" }] }] },
    keys: ["query.a.b", "query.a"],
  },
  {
    name: "a conflict one level down",
    input: { "x.a": "1", "x.a.b": "2" },
    keepLast: { x: { a: { b: "2" } } },
    keepFirst: { x: { a: "1" } },
    combine: { x: { a: ["1", { b: "2" }] } },
    keys: ["query.x.a"],
  },
  {
    name: "a nested key two levels below the value",
    input: { a: "1", "a.b.c": "2" },
    keepLast: { a: { b: { c: "2" } } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: { c: "2" } }] },
    keys: ["query.a"],
  },
  {
    name: "null, then a nested key",
    input: { a: null, "a.b": "1" },
    keepLast: { a: { b: "1" } },
    keepFirst: { a: null },
    combine: { a: [null, { b: "1" }] },
    keys: ["query.a"],
  },
  {
    name: "a nested key, then null",
    input: { "a.b": "1", a: null },
    keepLast: { a: null },
    keepFirst: { a: { b: "1" } },
    combine: { a: [{ b: "1" }, null] },
    keys: ["query.a"],
  },
  {
    name: "the caller's array, then a nested key",
    input: { a: ["1", "2"], "a.b": "3" },
    keepLast: { a: { b: "3" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", "2", { b: "3" }] },
    keys: ["query.a"],
  },
  {
    name: "a nested key, then the caller's array",
    input: { "a.b": "3", a: ["1", "2"] },
    keepLast: { a: "2" },
    keepFirst: { a: { b: "3" } },
    combine: { a: [{ b: "3" }, "1", "2"] },
    keys: ["query.a"],
  },
  {
    name: "an empty array between two nested keys adds no value: they stay in one object",
    input: { "a.b": "1", a: [], "a.c": "2" },
    keepLast: { a: { b: "1", c: "2" } },
    keepFirst: { a: { b: "1", c: "2" } },
    combine: { a: [{ b: "1", c: "2" }] },
    keys: ["query.a"],
  },
  {
    name: "an empty array, then a nested key",
    input: { a: [], "a.b": "1" },
    keepLast: { a: { b: "1" } },
    keepFirst: { a: { b: "1" } },
    combine: { a: [{ b: "1" }] },
    keys: ["query.a"],
  },
  {
    name: "the caller's array that ends in an object is a value: nested keys start a new object",
    input: { a: ["1", { z: "1" }], "a.b": "2" },
    keepLast: { a: { b: "2" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { z: "1" }, { b: "2" }] },
    keys: ["query.a"],
  },
  {
    name: "the same after hppx has already combined the caller's array with a value",
    input: { a: "1", "a.": [{ z: "1" }], "a.b": "2" },
    keepLast: { a: { b: "2" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { z: "1" }, { b: "2" }] },
    keys: ["query.a"],
  },
  {
    name: "a value, then the caller's object, then one more nested key",
    input: { a: "1", "a.": { b: "2" }, "a.c": "3" },
    keepLast: { a: { b: "2", c: "3" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: "2", c: "3" }] },
    keys: ["query.a"],
  },
  {
    name: "a value, a nested key, then the caller's object: its keys join the open object",
    input: { a: "1", "a.b": "2", "a.": { c: "3" } },
    keepLast: { a: { b: "2", c: "3" } },
    keepFirst: { a: "1" },
    combine: { a: ["1", { b: "2", c: "3" }] },
    keys: ["query.a"],
  },
  {
    name: "the caller's object, then a value",
    input: { a: { b: "2" }, "a.": "1" },
    keepLast: { a: "1" },
    keepFirst: { a: { b: "2" } },
    combine: { a: [{ b: "2" }, "1"] },
    keys: ["query.a"],
  },
  {
    name: "a blocked segment after a value leaves an empty object",
    input: { a: "1", "a.__proto__.x": "2" },
    keepLast: { a: {} },
    keepFirst: { a: "1" },
    combine: { a: ["1", {}] },
    keys: ["query.a"],
  },
  {
    name: "a blocked segment before a value leaves an empty object",
    input: { "a.__proto__.x": "2", a: "1" },
    keepLast: { a: "1" },
    keepFirst: { a: {} },
    combine: { a: [{}, "1"] },
    keys: ["query.a"],
  },
  {
    name: "an inherited name is a conflict only with its own value",
    input: { toString: "1", "toString.b": "2" },
    keepLast: { toString: { b: "2" } },
    keepFirst: { toString: "1" },
    combine: { toString: ["1", { b: "2" }] },
    keys: ["query.toString"],
  },
];

/** The same conflicts, met while two objects are merged (`x.a...` and `x: { ... }`). */
const mergeCases: ConflictCase[] = [
  {
    name: "nested keys that follow an open object join it, then the value is appended",
    input: { "x.a.c": "0", x: { "a.b": "1", a: "2" } },
    keepLast: { x: { a: "2" } },
    keepFirst: { x: { a: { c: "0", b: "1" } } },
    combine: { x: { a: [{ c: "0", b: "1" }, "2"] } },
    keys: ["query.x.a"],
  },
  {
    name: "an empty array adds no value, and the two objects are still one",
    input: { "x.a.c": "0", x: { "a.b": "1", a: [] } },
    keepLast: { x: { a: { c: "0", b: "1" } } },
    keepFirst: { x: { a: { c: "0", b: "1" } } },
    combine: { x: { a: [{ c: "0", b: "1" }] } },
    keys: ["query.x.a"],
  },
  {
    name: "a value in front: the open object is the last one of a combined array",
    input: { "x.a": "9", "x.a.c": "0", x: { "a.b": "1", a: "2" } },
    keepLast: { x: { a: "2" } },
    keepFirst: { x: { a: "9" } },
    combine: { x: { a: ["9", { c: "0", b: "1" }, "2"] } },
    keys: ["query.x.a"],
  },
  {
    name: "every value behind the leading object is appended, in order",
    input: { "x.a.c": "0", x: { "a.b": "1", a: "2", "a.d": "3", "a.": "4" } },
    keepLast: { x: { a: "4" } },
    keepFirst: { x: { a: { c: "0", b: "1" } } },
    combine: { x: { a: [{ c: "0", b: "1" }, "2", { d: "3" }, "4"] } },
    keys: ["query.x.a"],
  },
  {
    name: "a later nested key joins the object the merge left last",
    input: { "x.a.c": "0", x: { a: "1", "a.b": "2" }, "x[a].d": "3" },
    keepLast: { x: { a: { b: "2", d: "3" } } },
    keepFirst: { x: { a: { c: "0" } } },
    combine: { x: { a: [{ c: "0" }, "1", { b: "2", d: "3" }] } },
    keys: ["query.x.a"],
  },
  {
    name: "a later nested key joins the leading object when nothing follows it",
    input: { "x.a.c": "0", x: { "a.b": "1", a: [] }, "x[a].d": "3" },
    keepLast: { x: { a: { c: "0", b: "1", d: "3" } } },
    keepFirst: { x: { a: { c: "0", b: "1", d: "3" } } },
    combine: { x: { a: [{ c: "0", b: "1", d: "3" }] } },
    keys: ["query.x.a"],
  },
  {
    name: "an object joins the open object of a combined array",
    input: { "x.a": "9", "x.a.c": "0", x: { a: { b: "1" } } },
    keepLast: { x: { a: { c: "0", b: "1" } } },
    keepFirst: { x: { a: "9" } },
    combine: { x: { a: ["9", { c: "0", b: "1" }] } },
    keys: ["query.x.a"],
  },
  {
    name: "an object after a value opens a new object for the keys that follow",
    input: { "x.a": "9", x: { a: { b: "1" } }, "x[a].c": "2" },
    keepLast: { x: { a: { b: "1", c: "2" } } },
    keepFirst: { x: { a: "9" } },
    combine: { x: { a: ["9", { b: "1", c: "2" }] } },
    keys: ["query.x.a"],
  },
  {
    name: "the caller's array of objects is a value, not nested keys",
    input: { "x.a.c": "0", x: { a: [{ z: "1" }], "a.": "2" } },
    keepLast: { x: { a: "2" } },
    keepFirst: { x: { a: { c: "0" } } },
    combine: { x: { a: [{ c: "0" }, { z: "1" }, "2"] } },
    keys: ["query.x.a"],
  },
  {
    name: "two leading objects that share a key combine that key too",
    input: { "x.a.b": "0", x: { "a.b": "1", a: "2" } },
    keepLast: { x: { a: "2" } },
    keepFirst: { x: { a: { b: "0" } } },
    combine: { x: { a: [{ b: ["0", "1"] }, "2"] } },
    keys: ["query.x.a.b", "query.x.a"],
  },
];

describe.each([
  { group: "sent flat", cases: conflictCases },
  { group: "met while two objects are merged", cases: mergeCases },
])("a value and nested keys for one parameter, $group", ({ cases }) => {
  describe.each(STRATEGIES)("%s", (mergeStrategy) => {
    it.each(cases)("sanitize(): $name", (testCase) => {
      const before = JSON.stringify(testCase.input);
      expect(sanitize(testCase.input, { mergeStrategy })).toStrictEqual(testCase[mergeStrategy]);
      expect(JSON.stringify(testCase.input)).toBe(before);
    });

    it.each(cases)("middleware reports it: $name", (testCase) => {
      const before = JSON.stringify(testCase.input);
      expect(runQuery(testCase.input, { mergeStrategy })).toStrictEqual({
        query: testCase[mergeStrategy],
        polluted: testCase.combine,
        reported: [testCase.keys],
        answers: [],
        nextCalls: [[]],
      });
      expect(JSON.stringify(testCase.input)).toBe(before);
    });
  });

  it.each(cases)("strict answers 400 and never calls next: $name", ({ input, keys }) => {
    const { answers, nextCalls } = runQuery(input, { strict: true });
    expect(answers).toStrictEqual([
      {
        status: 400,
        body: {
          error: "Bad Request",
          message: "HTTP Parameter Pollution detected",
          pollutedParameters: keys,
          code: "HPP_DETECTED",
        },
      },
    ]);
    expect(nextCalls).toEqual([]);
  });
});

describe("what a structural conflict must not touch", () => {
  it.each(STRATEGIES)("reports only the parameter in conflict, not its siblings (%s)", (s) => {
    const result = runQuery({ b: "0", a: "1", "a.b": "2", "ab.c": "3" }, { mergeStrategy: s });
    expect(result.query).toMatchObject({ b: "0", ab: { c: "3" } });
    expect(result.polluted).toStrictEqual({ a: ["1", { b: "2" }] });
    expect(result.reported).toEqual([["query.a"]]);
  });

  it("never writes through a blocked segment, in either key order", () => {
    const afterValue = sanitize<Tree>(
      { a: "1", "a.__proto__.polluted": "yes", "a.constructor.prototype.polluted": "yes" },
      { mergeStrategy: "combine" },
    );
    const beforeValue = sanitize<Tree>(
      { "a.__proto__.polluted": "yes", a: "1" },
      { mergeStrategy: "combine" },
    );
    expect(afterValue).toStrictEqual({ a: ["1", {}] });
    expect(beforeValue).toStrictEqual({ a: [{}, "1"] });
    expect(({} as Tree).polluted).toBeUndefined();
    expect(([] as unknown as Tree).polluted).toBeUndefined();
  });

  describe("with a plain object planted on Object.prototype by other code", () => {
    let planted: Tree;
    beforeEach(() => {
      planted = {};
      Object.defineProperty(Object.prototype, "hppxPlanted", {
        value: planted,
        configurable: true,
        writable: true,
        enumerable: false,
      });
    });
    afterEach(() => {
      delete (Object.prototype as Tree).hppxPlanted;
    });

    it.each([
      {
        name: "a nested key",
        input: { "hppxPlanted.b": "1" },
        expected: { hppxPlanted: { b: "1" } },
      },
      {
        name: "a merged object",
        input: { "x.c": "0", x: { hppxPlanted: { b: "1" } } },
        expected: { x: { c: "0", hppxPlanted: { b: "1" } } },
      },
    ])("$name goes into an own object, never into the shared one", ({ input, expected }) => {
      const { query, polluted, reported } = runQuery(input);
      expect(query).toStrictEqual(expected);
      expect(planted).toStrictEqual({});
      expect(polluted).toStrictEqual({});
      expect(reported).toEqual([]);
    });
  });

  it("the caller's nested object and array keep their identity and content", () => {
    const callerObject = { z: "1" };
    const callerArray = ["1", callerObject];
    const input: Tree = { a: callerArray, "a.b": "2", "x.a": "3", x: { a: callerObject } };
    const out = sanitize<Tree>(input, { mergeStrategy: "combine" });
    expect(out).toStrictEqual({
      a: ["1", { z: "1" }, { b: "2" }],
      x: { a: ["3", { z: "1" }] },
    });
    expect(input.a).toBe(callerArray);
    expect(callerArray).toStrictEqual(["1", { z: "1" }]);
    expect(callerArray[1]).toBe(callerObject);
    expect((out.a as unknown[])[1]).not.toBe(callerObject);
  });
});

describe("requests without a conflict are not reported", () => {
  const cleanCases: { name: string; input: Tree; expected: Tree }[] = [
    {
      name: "two nested keys of one parameter",
      input: { "a.b": "1", "a.c": "2" },
      expected: { a: { b: "1", c: "2" } },
    },
    {
      name: "an object and one more nested key",
      input: { a: { b: "1" }, "a.c": "2" },
      expected: { a: { b: "1", c: "2" } },
    },
    {
      name: "two objects merged two levels down",
      input: { "x.a.b": "1", x: { a: { c: "2" }, d: "3" } },
      expected: { x: { a: { b: "1", c: "2" }, d: "3" } },
    },
    {
      name: "a nested key of an inherited name",
      input: { "toString.b": "1", x: { "valueOf.c": "2" }, "x.valueOf.d": "3" },
      expected: { toString: { b: "1" }, x: { valueOf: { c: "2", d: "3" } } },
    },
    {
      name: "a dropped $ key next to a value",
      input: { a: "1", "a.$ne": "2", "a[$gt]": "3" },
      expected: { a: "1" },
    },
  ];

  it.each(
    cleanCases.flatMap((testCase) =>
      STRATEGIES.map((mergeStrategy) => ({ ...testCase, mergeStrategy })),
    ),
  )("$name ($mergeStrategy)", ({ input, expected, mergeStrategy }) => {
    expect(sanitize(input, { mergeStrategy })).toStrictEqual(expected);
    expect(runQuery(input, { mergeStrategy, strict: true })).toStrictEqual({
      query: expected,
      polluted: {},
      reported: [],
      answers: [],
      nextCalls: [[]],
    });
  });
});

// ---------------------------------------------------------------------------
// Random inputs: against an independent model, and nested against flat
// ---------------------------------------------------------------------------

/** Small seeded generator (mulberry32): the same seed always gives the same inputs. */
function seededRandom(seed: number) {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), state | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
  const upTo = (n: number): number => 1 + Math.floor(next() * n);
  return {
    chance: (probability: number): boolean => next() < probability,
    upTo,
    pick: <T>(options: readonly T[]): T => options[upTo(options.length) - 1]!,
  };
}
type Random = ReturnType<typeof seededRandom>;

/** One value of a request and the path its key stands for. */
interface Write {
  path: string[];
  value: string | unknown[];
}

const SPELLINGS: ((path: string[]) => string)[] = [
  (path) => path.join("."),
  ([first, ...rest]) => first + rest.map((segment) => `[${segment}]`).join(""),
  (path) => `${path.join(".")}[]`,
];

const randomPath = (random: Random, segments: readonly string[], longest: number): string[] =>
  Array.from({ length: random.upTo(longest) }, () => random.pick(segments));

const isTree = (value: unknown): value is Tree =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const pathKey = (path: string[]): string => path.join("/");

/**
 * Compares two results of one random input as single lines, without regard to key
 * order. Jest shows only a few lines around a difference, so the seed and the input
 * of a large result would be cut off; in one line they are always printed.
 */
function expectSame(sample: string, observed: unknown, expected: unknown): void {
  const oneLine = {
    depth: null,
    sorted: true,
    compact: true,
    breakLength: Infinity,
    maxArrayLength: null,
    maxStringLength: null,
  };
  const line = (value: unknown): string => `${sample} gives ${inspect(value, oneLine)}`;
  expect(line(observed)).toBe(line(expected));
}

describe("random flat inputs match a model computed from the input alone", () => {
  const SEED = 20261223;
  const INPUTS = 2000;

  function flatInput(random: Random): { input: Tree; writes: Write[] } {
    const input: Tree = {};
    const writes: Write[] = [];
    for (let i = random.upTo(6); i > 0; i--) {
      const path = randomPath(random, ["a", "b", "x"], 3);
      const key = random.pick(SPELLINGS)(path);
      if (key in input) continue;
      const value = random.chance(0.2)
        ? Array.from({ length: random.upTo(3) }, (_, n) => `v${i}.${n}`)
        : `v${i}`;
      input[key] = value;
      writes.push({ path, value });
    }
    return { input, writes };
  }

  /** A path sent twice, an array, or a path that another path continues. */
  function hasDuplicate(writes: Write[]): boolean {
    return writes.some(
      ({ path, value }, i) =>
        Array.isArray(value) ||
        writes.some(
          (other, j) => i !== j && `${pathKey(other.path)}/`.startsWith(`${pathKey(path)}/`),
        ),
    );
  }

  /** The values of each key in the order sent; nested keys in a row form one object. */
  function combined(writes: Write[]): Tree {
    const tree: Tree = {};
    for (const key of new Set(writes.map(({ path }) => path[0]!))) {
      const parts: (string | Write[])[] = [];
      let isList = false;
      for (const { path, value } of writes.filter((write) => write.path[0] === key)) {
        const last = parts[parts.length - 1];
        const nested = { path: path.slice(1), value };
        if (nested.path.length === 0) {
          isList ||= Array.isArray(value);
          parts.push(...([value].flat() as string[]));
        } else if (Array.isArray(last)) last.push(nested);
        else parts.push([nested]);
      }
      const values = parts.map((part) => (Array.isArray(part) ? combined(part) : part));
      tree[key] = isList || values.length > 1 ? values : values[0];
    }
    return tree;
  }

  /** Plain assignment, one value after another: the later one replaces the earlier one. */
  function writtenInOrder(writes: Write[]): Tree {
    const tree: Tree = {};
    for (const { path, value } of writes) {
      let node = tree;
      for (const segment of path.slice(0, -1)) {
        if (!isTree(node[segment])) node[segment] = {};
        node = node[segment] as Tree;
      }
      node[path[path.length - 1]!] = [value].flat().pop();
    }
    return tree;
  }

  /** What the first write of each top-level key makes it: its first value, or an object. */
  function firstShapes(writes: Write[]): Tree {
    const shapes: Tree = {};
    for (const { path, value } of writes) {
      const key = path[0]!;
      if (key in shapes) continue;
      shapes[key] = path.length === 1 ? [value].flat()[0] : "an object";
    }
    return shapes;
  }

  const shapesOf = (tree: Tree): Tree =>
    Object.fromEntries(Object.entries(tree).map(([k, v]) => [k, isTree(v) ? "an object" : v]));

  const random = seededRandom(SEED);
  const samples = Array.from({ length: INPUTS }, (_, index) => {
    const { input, writes } = flatInput(random);
    const before = JSON.stringify(input);
    const sample = `seed ${SEED}, input ${index}: ${before}`;
    return { input, before, writes, sample, duplicate: hasDuplicate(writes) };
  });

  it("the generator produces clean and duplicated inputs", () => {
    const duplicated = samples.filter(({ duplicate }) => duplicate).length;
    const clean = INPUTS - duplicated;
    expectSame(
      `seed ${SEED}, ${duplicated} duplicated and ${clean} clean inputs`,
      { duplicated: duplicated > INPUTS / 4, clean: clean > INPUTS / 10 },
      { duplicated: true, clean: true },
    );
  });

  it.each(STRATEGIES)("pollution is recorded and reported exactly for a duplicate (%s)", (s) => {
    for (const { input, before, sample, duplicate } of samples) {
      const { polluted, reported, answers, nextCalls } = runQuery(input, { mergeStrategy: s });
      expectSame(
        sample,
        {
          recorded: isTree(polluted) ? Object.keys(polluted).length > 0 : "no tree attached",
          reports: reported.length,
          answers,
          nextCalls,
          inputAfter: JSON.stringify(input),
        },
        {
          recorded: duplicate,
          reports: duplicate ? 1 : 0,
          answers: [],
          nextCalls: [[]],
          inputAfter: before,
        },
      );
    }
  });

  it.each(STRATEGIES)("strict answers 400 exactly for a duplicate (%s)", (mergeStrategy) => {
    for (const { input, sample, duplicate } of samples) {
      const { answers, nextCalls } = runQuery(input, { mergeStrategy, strict: true });
      expectSame(
        sample,
        { statuses: answers.map(({ status }) => status), nextCalls },
        { statuses: duplicate ? [400] : [], nextCalls: duplicate ? [] : [[]] },
      );
    }
  });

  it("combine keeps every value, in order, with nested keys in a row in one object", () => {
    for (const { input, writes, sample } of samples) {
      const { query } = runQuery(input, { mergeStrategy: "combine" });
      expectSame(sample, query, combined(writes));
    }
  });

  it("keepLast equals writing the values one after another in key order", () => {
    for (const { input, writes, sample } of samples) {
      const { query } = runQuery(input, { mergeStrategy: "keepLast" });
      expectSame(sample, query, writtenInOrder(writes));
    }
  });

  it("keepFirst keeps the first-written shape of each top-level key and leaves no array", () => {
    for (const { input, writes, sample } of samples) {
      const query = runQuery(input, { mergeStrategy: "keepFirst" }).query as Tree;
      expectSame(
        sample,
        { shapes: shapesOf(query), arrays: JSON.stringify(query).includes("[") },
        { shapes: firstShapes(writes), arrays: false },
      );
    }
  });
});

describe("random nested inputs give what the same values give when sent flat", () => {
  const SEED = 6000;
  const INPUTS = 1000;

  /** Up to three levels of objects, each with colliding spellings; never an empty object. */
  function nestedInput(random: Random, writes: Write[], level = 1, prefix: string[] = []): Tree {
    const node: Tree = {};
    for (let i = random.upTo(5); i > 0; i--) {
      const path = randomPath(random, ["a", "b"], 2);
      const key = random.pick(SPELLINGS)(path);
      if (key in node) continue;
      if (level < 3 && random.chance(0.45)) {
        node[key] = nestedInput(random, writes, level + 1, [...prefix, ...path]);
        continue;
      }
      const id = `v${writes.length}`;
      const value = random.pick<Write["value"]>([id, id, id, [id, `${id}+`], [{ a: id }], []]);
      node[key] = value;
      writes.push({ path: [...prefix, ...path], value });
    }
    return node;
  }

  /** The same values as flat keys; trailing dots make repeated spellings distinct. */
  function sentFlat(writes: Write[]): Tree {
    const flat: Tree = {};
    for (const { path, value } of writes) {
      let key = path.join(".");
      while (key in flat) key += ".";
      flat[key] = value;
    }
    return flat;
  }

  const random = seededRandom(SEED);
  const samples = Array.from({ length: INPUTS }, (_, index) => {
    const writes: Write[] = [];
    const input = nestedInput(random, writes);
    const before = JSON.stringify(input);
    return {
      input,
      before,
      flat: sentFlat(writes),
      sample: `seed ${SEED}, input ${index}: ${before}`,
    };
  });

  const outcome = (input: Tree, mergeStrategy: MergeStrategy) => {
    const { query, polluted, reported, nextCalls } = runQuery(input, {
      mergeStrategy,
      maxDepth: 100,
      maxKeyLength: 1000,
    });
    // Key order inside objects may differ, and with it the order of the reports.
    return { query, polluted, reported: reported.flat().sort(), nextCalls };
  };

  it("the generator nests objects and produces clean and duplicated inputs", () => {
    const nested = samples.filter(({ input }) => Object.values(input).some(isTree)).length;
    const duplicated = samples.filter(
      ({ flat }) => outcome(flat, "keepLast").reported.length > 0,
    ).length;
    const clean = INPUTS - duplicated;
    expectSame(
      `seed ${SEED}, ${nested} nested, ${duplicated} duplicated and ${clean} clean inputs`,
      {
        nested: nested > INPUTS / 2,
        duplicated: duplicated > INPUTS / 2,
        clean: clean > INPUTS / 50,
      },
      { nested: true, duplicated: true, clean: true },
    );
  });

  it.each(STRATEGIES)("req.query, req.queryPolluted and the reports are equal (%s)", (s) => {
    for (const { input, before, flat, sample } of samples) {
      expectSame(
        sample,
        { ...outcome(input, s), inputAfter: JSON.stringify(input) },
        { ...outcome(flat, s), nextCalls: [[]], inputAfter: before },
      );
    }
  });
});

// ---------------------------------------------------------------------------
// Depth and size
// ---------------------------------------------------------------------------

describe("conflicts at every level of a deep overlap", () => {
  /**
   * Two spellings of `x` whose objects overlap for `segments * nesting` levels, with
   * a conflict at every one: in `x` each level is a value followed by nested keys,
   * in `x.` it is nested keys followed by a value. Merging one level therefore
   * always continues in the next, from inside one combined array into the other.
   */
  function overlapping(segments: number, nesting: number): Tree {
    const prefixes = Array.from({ length: segments }, (_, i) =>
      Array(i + 1)
        .fill("k")
        .join("."),
    );
    const full = prefixes[segments - 1]!;
    // `full` names the next level, so the value at the same path is spelled `full.`.
    const spelled = prefixes.map((prefix) => (prefix === full ? `${full}.` : prefix));
    let valueFirst: unknown = "leaf 1";
    let nestedFirst: unknown = "leaf 2";
    for (let i = 0; i < nesting; i++) {
      valueFirst = { ...Object.fromEntries(spelled.map((k) => [k, "before"])), [full]: valueFirst };
      nestedFirst = {
        [full]: nestedFirst,
        ...Object.fromEntries([...spelled].reverse().map((k) => [k, "after"])),
      };
    }
    return { x: valueFirst, "x.": nestedFirst };
  }

  it("every level keeps the value before, one shared object, and the value after", () => {
    const input = overlapping(2, 2);
    expect(input).toStrictEqual({
      x: {
        k: "before",
        "k.k.": "before",
        "k.k": { k: "before", "k.k.": "before", "k.k": "leaf 1" },
      },
      "x.": {
        "k.k": { "k.k": "leaf 2", "k.k.": "after", k: "after" },
        "k.k.": "after",
        k: "after",
      },
    });
    const innermost = ["before", "leaf 1", "leaf 2", "after"];
    const level = (nested: unknown) => ["before", { k: nested }, "after"];
    expect(sanitize(input, { mergeStrategy: "combine" })).toStrictEqual({
      x: { k: level(level(level(innermost))) },
    });
    expect(sanitize(input, { mergeStrategy: "keepLast" })).toStrictEqual({ x: { k: "after" } });
    expect(sanitize(input, { mergeStrategy: "keepFirst" })).toStrictEqual({ x: { k: "before" } });
  });

  it("an overlap of 12,000 levels reports the depth limit, never a stack overflow", () => {
    // A merge that recursed once per level overflows the call stack already at half
    // of this depth (observed on Node.js 18, 24 and 26).
    let thrown: unknown;
    try {
      sanitize(overlapping(120, 100), { maxDepth: 100, maxKeyLength: 1000 });
    } catch (err) {
      thrown = err;
    }
    // `toThrow(Error)` would also accept a RangeError (a subclass), so pin the
    // exact constructor and message.
    expect((thrown as Error).constructor).toBe(Error);
    expect((thrown as Error).message).toBe("Maximum object depth (100) exceeded");
  });
});

describe("many spellings of one parameter", () => {
  it("8,000 spellings, values and nested keys in turn, are all kept once and in order", () => {
    // "a" followed by the binary digits of i as "[" and ".": distinct keys that
    // all parse to `a` (or to `a.b` with the suffix).
    const input: Tree = {};
    const expected: unknown[] = [];
    for (let i = 1; i <= 8000; i++) {
      const spelling = "a" + i.toString(2).replace(/1/g, "[").replace(/0/g, ".");
      const nested = i % 2 === 0;
      input[nested ? `${spelling}.b` : spelling] = `v${i}`;
      expected.push(nested ? { b: `v${i}` } : `v${i}`);
    }
    expect(Object.keys(input)).toHaveLength(8000);
    const { query, polluted, reported } = runQuery(input, {
      mergeStrategy: "combine",
      maxKeys: 10000,
      maxArrayLength: 10000,
    });
    expect(query).toStrictEqual({ a: expected });
    expect(polluted).toStrictEqual({ a: expected });
    expect(reported).toEqual([["query.a"]]);
  });
});
