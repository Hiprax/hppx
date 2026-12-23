# hppx

**Superior HTTP Parameter Pollution protection middleware** for Node.js/Express, written in TypeScript. It sanitizes `req.query`, `req.body`, and `req.params`, blocks prototype-pollution keys, supports nested whitelists, multiple merge strategies, and plays nicely with stacked middlewares.

[![npm version](https://img.shields.io/npm/v/hppx)](https://www.npmjs.com/package/hppx)
[![CI](https://github.com/Hiprax/hppx/actions/workflows/ci.yml/badge.svg)](https://github.com/Hiprax/hppx/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Hiprax/hppx/actions/workflows/codeql.yml/badge.svg)](https://github.com/Hiprax/hppx/actions/workflows/codeql.yml)
[![codecov](https://codecov.io/gh/Hiprax/hppx/branch/main/graph/badge.svg)](https://codecov.io/gh/Hiprax/hppx)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](https://github.com/Hiprax/hppx/blob/main/package.json)
[![npm provenance](https://img.shields.io/badge/npm-provenance-success?logo=npm&logoColor=white)](https://www.npmjs.com/package/hppx)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/Node.js-%E2%89%A518-green.svg)](https://nodejs.org/)

---

## Features

- **Zero runtime dependencies** — minimal attack surface and bundle size
- **Multiple merge strategies** — `keepFirst`, `keepLast` (default), `combine`
- **Enhanced security:**
  - Blocks dangerous keys: `__proto__`, `prototype`, `constructor`
  - Rejects control characters (null byte included), bidirectional control characters (Arabic letter mark included), line and paragraph separators, and the BOM in keys
  - Rejects malformed keys (dot/bracket-only patterns)
  - Validates key lengths to prevent DoS attacks
  - Limits array sizes to prevent memory exhaustion
- **Flexible whitelisting** — nested whitelist with dot-notation, leaf, and prefix/subtree matching
- **Pollution tracking** — records polluted parameters on the request (`queryPolluted`, `bodyPolluted`, `paramsPolluted`)
- **Multi-middleware support** — works with multiple middlewares on different routes (whitelists applied incrementally)
- **DoS protection** — `maxDepth`, `maxKeys`, `maxArrayLength`, `maxKeyLength`
- **Performance optimized** — path caching and Set-based lookups for fast whitelist checks
- **Fully typed API** — TypeScript-first with comprehensive type definitions for both ESM and CommonJS

---

## Installation

```bash
npm install hppx
```

### Upgrading to 0.6.0

Two kinds of request that used to pass unnoticed are now duplicates like any other: hppx reduces and
reports them, and `strict` answers 400. No option turns this off. FAQ 9 has the details, the
[CHANGELOG](CHANGELOG.md) the full list.

- **A parameter sent both as a value and with nested keys** (`?a=1&a.b=2`, in either order). With the
  `simple` query parser (the default of Express 5), or with dotted names, the later form used to replace
  the earlier one without a report. What to do: send a parameter either as a value or with nested keys,
  not both. A `whitelist` entry for the nested key (`"a.b"`) now restores nothing while `a` also has a
  value; an entry for `"a"` restores an array that mixes both forms (FAQ 9).
- **A long list in a query under the `extended` query parser**: in current releases of Express 5, more
  than 20 repeats of one parameter, or an index list such as `row[0]` to `row[20]`. The parser delivers
  it as an object keyed by index, which hppx used to pass on unreported; shorter lists were already
  treated as duplicates. Some Express 4 releases before 4.22.2 can do the same; 4.22.2 and later deliver
  an array. What to do: add the parameter to `whitelist` and read it as an array. The same rule catches
  a repeated parameter that reached hppx as such an object because of a nested key that is dropped (FAQ
  9).

`whitelist` does not stop `strict` from rejecting the request (FAQ 6): do not use `strict` on a route
that has to accept such a parameter.

Keys that contain the Arabic letter mark, a line separator or a paragraph separator are now dropped,
like keys with any other control character (FAQ 4).

### Upgrading to 0.5.0

Two behavior changes, both explained in the [CHANGELOG](CHANGELOG.md):

- A dotted or bracketed key whose expansion would create a `$`-prefixed key (`password[$ne]`, `password.$ne`) is dropped instead of becoming `{ password: { $ne: ... } }` (FAQ 11).
- With `trimValues: true`, strings inside arrays kept by `combine` or `whitelist` are trimmed too.

---

## Quick Start

### ESM (ES Modules)

```typescript
import express from "express";
import hppx from "hppx";

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(
  hppx({
    whitelist: ["tags", "user.roles", "ids"],
    mergeStrategy: "keepLast",
    sources: ["query", "body"],
  }),
);

app.get("/search", (req, res) => {
  res.json({
    query: req.query,
    queryPolluted: req.queryPolluted ?? {},
    body: req.body ?? {},
    bodyPolluted: req.bodyPolluted ?? {},
    params: req.params,
    paramsPolluted: req.paramsPolluted ?? {},
  });
});
```

### CommonJS

```javascript
const express = require("express");
const hppx = require("hppx");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(
  hppx({
    whitelist: ["tags", "user.roles", "ids"],
    mergeStrategy: "keepLast",
    sources: ["query", "body"],
  }),
);

app.get("/search", (req, res) => {
  res.json({
    query: req.query,
    queryPolluted: req.queryPolluted ?? {},
    body: req.body ?? {},
    bodyPolluted: req.bodyPolluted ?? {},
    params: req.params,
    paramsPolluted: req.paramsPolluted ?? {},
  });
});
```

### Polluted Parameter Tree

For each enabled source, hppx attaches a parallel `*Polluted` object to the
request that records the original (pre-reduction, untrimmed even with
`trimValues`) array values for any keys that were detected as polluted:

| Source   | Cleaned data on `req` | Polluted tree on `req` |
| -------- | --------------------- | ---------------------- |
| `query`  | `req.query`           | `req.queryPolluted`    |
| `body`   | `req.body`            | `req.bodyPolluted`     |
| `params` | `req.params`          | `req.paramsPolluted`   |

A recorded array holds the values in the order in which hppx combined them, at most `maxArrayLength` of
them. It can be mixed: for a parameter that arrived both as a value and with nested keys, `?a=1&a.b=2`,
`req.queryPolluted` is `{ a: ["1", { b: "2" }] }`. If the nested key is repeated as well
(`?a=1&a.b=2&a.b=3`), the tree is `{ a: ["1", { b: ["2", "3"] }] }`, and the pollution log,
`onPollutionDetected` and the `strict` answer name both `query.a.b` and `query.a` (FAQ 9).

These properties are typed via a TypeScript module augmentation included in
the published types — no extra import is needed.

---

## API

### Default Export: `hppx(options?: HppxOptions)`

Creates an Express-compatible middleware. Applies sanitization to each selected source and exposes `*.Polluted` objects on the request.

> **Note:** Invalid options throw a `TypeError` at middleware creation time, not at request time. This ensures misconfiguration is caught early. Options are also captured at that point: changing the arrays you passed (`sources`, `excludePaths`, `whitelist`) or the exported `DEFAULT_SOURCES` after `hppx()` returns does not affect that middleware, and an invalid entry added to `DEFAULT_SOURCES` makes later `hppx()` calls that omit `sources` throw.

#### Options

**Whitelist & Strategy:**

| Option          | Type                                     | Default      | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------- | ---------------------------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `whitelist`     | `string[] \| string`                     | `[]`         | Keys allowed to remain as arrays. Supports exact dot-notation (`"user.tags"`), leaf matching (`"tags"` matches any path ending in `tags`), and prefix/subtree matching (`"user"` whitelists every key under the `user.*` subtree). When a parameter arrives both as a value and with nested keys, an entry for the parameter (`"a"`) restores an array that mixes both, and an entry for a nested key (`"a.b"`) restores nothing (FAQ 9). `strict` still rejects a whitelisted duplicate (FAQ 6). |
| `mergeStrategy` | `'keepFirst' \| 'keepLast' \| 'combine'` | `'keepLast'` | How to reduce duplicate/array parameters when not whitelisted. `keepFirst` takes the first value, `keepLast` takes the last, `combine` flattens all values into a single array.                                                                                                                                                                                                                                                                                                                   |

**Source Selection:**

| Option                 | Type                                   | Default                       | Description                                                                                                                                                                                                                                                          |
| ---------------------- | -------------------------------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sources`              | `Array<'query' \| 'body' \| 'params'>` | `['query', 'body', 'params']` | Which request parts to sanitize.                                                                                                                                                                                                                                     |
| `checkBodyContentType` | `'urlencoded' \| 'any' \| 'none'`      | `'urlencoded'`                | When to process `req.body`. `urlencoded` only processes URL-encoded bodies, `any` processes all content types, `none` skips body processing entirely. A body whose top level is an array (possible in JSON) is never processed, also with `any`.                     |
| `excludePaths`         | `string[]`                             | `[]`                          | Paths to exclude from sanitization. Supports `*` wildcard suffix (e.g., `"/assets*"`). Compared with `req.path`, which is relative to the mount point: with `app.use("/api", hppx({ ... }))`, or in a router mounted at `/api`, write `"/public"` for `/api/public`. |

**Security Limits (DoS Protection):**

| Option           | Type     | Default | Range    | Description                                                                           |
| ---------------- | -------- | ------- | -------- | ------------------------------------------------------------------------------------- |
| `maxDepth`       | `number` | `20`    | 1 - 100  | Maximum object nesting depth. Exceeding this throws an error passed to `next()`.      |
| `maxKeys`        | `number` | `5000`  | >= 1     | Maximum number of keys to process. Exceeding this throws an error passed to `next()`. |
| `maxArrayLength` | `number` | `1000`  | >= 1     | Maximum array length. Arrays are truncated before processing.                         |
| `maxKeyLength`   | `number` | `200`   | 1 - 1000 | Maximum key string length. Longer keys are silently dropped.                          |

> **Note:** A limit outside its range, a value that is not a number (`undefined` selects the default), or `NaN` (for example `Number(process.env.UNSET)` for an unset setting) throws a `TypeError` when the middleware is created, and `sanitize()` throws the same error. `Infinity` is accepted for `maxKeys` and `maxArrayLength`, which have no upper bound.

> **Note — in-order, in-place commit model:** Sources are processed in the order specified by the `sources` array and each source's sanitized result is committed in-place to `req` before the next source begins. When `maxDepth` or `maxKeys` is exceeded, the error is forwarded to `next()` immediately — but **any earlier sources that already completed are already sanitized on `req`** while the throwing source stays raw. Error handlers should not assume an atomic all-or-nothing transform across sources.

**Behavior & Callbacks:**

| Option                | Type                              | Default | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------------- | --------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `trimValues`          | `boolean`                         | `false` | Trim whitespace from every string in the sanitized output, including elements of arrays kept by `combine` or `whitelist`. `req.*Polluted` keeps the original values.                                                                                                                                                                                                                                                                                                                     |
| `preserveNull`        | `boolean`                         | `true`  | Preserve `null` values in the output. `false` turns them into `undefined`, except inside an array that `whitelist` restores: it keeps its `null` values.                                                                                                                                                                                                                                                                                                                                 |
| `strict`              | `boolean`                         | `false` | Respond with HTTP 400 when pollution is detected; the route does not run. Response includes `error`, `message`, `pollutedParameters`, and `code` (`"HPP_DETECTED"`) fields.                                                                                                                                                                                                                                                                                                              |
| `onPollutionDetected` | `(req, info) => void`             | —       | Callback fired on pollution detection. Called **once per polluted source** (e.g., fires twice if both query and body are polluted), except for a source whose duplicates were all restored by `whitelist` (FAQ 7). `info` contains `{ source: RequestSource, pollutedKeys: string[] }`. It is not awaited. If it throws, or returns a promise that is rejected, the failure is ignored: the callback is still called for the next source, and the answer to the request does not change. |
| `logger`              | `(err: Error \| unknown) => void` | —       | Custom logger for errors and pollution warnings. Receives `string` for pollution warnings and `Error` for caught errors. Falls back to `console.warn`/`console.error` if the logger throws or returns a promise that is rejected (an `async` logger that fails). It is not awaited. Without a `logger`, pollution warnings go to `console.warn` and hppx does not log errors itself (see [Error Handling](#error-handling)).                                                             |
| `logPollution`        | `boolean`                         | `true`  | Enable automatic logging when pollution is detected.                                                                                                                                                                                                                                                                                                                                                                                                                                     |

---

### Named Export: `sanitize(input, options?)`

```typescript
function sanitize<T extends Record<string, unknown>>(input: T, options?: SanitizeOptions): T;
```

Sanitize a plain object using the same rules as the middleware, with one exception: `sanitize()` never
reads an object keyed by index as a list (FAQ 9).

**Return shape:** `sanitize()` returns **only** the cleaned object: dotted and
bracketed keys expanded, unwanted keys dropped, and arrays reduced according to
the chosen merge strategy. It does **not** return the internal `SanitizedResult`
(`{ cleaned, pollutedTree, pollutedKeys }`); polluted-tree data is
deliberately discarded. If you need access to the polluted tree or polluted
keys, use the middleware factory `hppx()` and read `req.queryPolluted` /
`req.bodyPolluted` / `req.paramsPolluted` instead.

**Options:** `sanitize()` accepts only `SanitizeOptions` —
`whitelist`, `mergeStrategy`, `maxDepth`, `maxKeys`, `maxArrayLength`,
`maxKeyLength`, `trimValues`, and `preserveNull`. Middleware-only options
(`sources`, `excludePaths`, `strict`, `onPollutionDetected`, `logger`,
`logPollution`, `checkBodyContentType`) are silently ignored when passed
to `sanitize()` — use `hppx()` if you need any of those features.

**ESM:**

```typescript
import { sanitize } from "hppx";

const clean = sanitize(payload, {
  whitelist: ["user.tags"],
  mergeStrategy: "keepFirst",
});
```

**CommonJS:**

```javascript
const { sanitize } = require("hppx");

const clean = sanitize(payload, {
  whitelist: ["user.tags"],
  mergeStrategy: "keepFirst",
});
```

---

### Exported Types

All types are available for both ESM and CommonJS consumers. CommonJS projects on TypeScript 7
need hppx 0.5.0 or later: earlier declarations relied on a leniency that TypeScript 7 removed, so
named imports such as `import { sanitize } from "hppx"` failed there.

```typescript
import type {
  RequestSource, // "query" | "body" | "params"
  MergeStrategy, // "keepFirst" | "keepLast" | "combine"
  SanitizeOptions, // Options for sanitize()
  HppxOptions, // Full middleware options (extends SanitizeOptions)
  SanitizedResult, // { cleaned, pollutedTree, pollutedKeys }
} from "hppx";
```

### Exported Constants

```typescript
import { DANGEROUS_KEYS, DEFAULT_SOURCES, DEFAULT_STRATEGY } from "hppx";

DANGEROUS_KEYS; // ReadonlySet<string>: "__proto__", "prototype", "constructor" (a copy for inspection)
DEFAULT_SOURCES; // ["query", "body", "params"]
DEFAULT_STRATEGY; // "keepLast"
```

> **Note:** `DANGEROUS_KEYS` is a copy of the keys hppx blocks. Its own `add`, `delete` and `clear`
> throw a `TypeError`, but JavaScript cannot freeze the contents of a `Set`: calling
> `Set.prototype.delete` or `Set.prototype.add` on it directly still changes the copy. That never
> affects hppx, whose guards use a private list, so treat the export as information and do not
> build your own security checks on it.

---

## Advanced Usage

### Strict Mode (Respond 400 on Pollution)

```typescript
app.use(hppx({ strict: true }));

// Polluted requests receive:
// {
//   "error": "Bad Request",
//   "message": "HTTP Parameter Pollution detected",
//   "pollutedParameters": ["query.x"],
//   "code": "HPP_DETECTED"
// }
```

### Process JSON Bodies Too

```typescript
app.use(express.json());
app.use(hppx({ checkBodyContentType: "any" }));
```

### Exclude Specific Paths

```typescript
app.use(hppx({ excludePaths: ["/public", "/assets*"] }));
```

### Custom Logging

```typescript
// Use your application's logger
app.use(
  hppx({
    logger: (msg) => {
      if (typeof msg === "string") {
        myLogger.warn(msg); // Pollution warnings
      } else {
        myLogger.error(msg); // Errors
      }
    },
  }),
);

// Disable automatic pollution logging
app.use(hppx({ logPollution: false }));
```

### Error Handling

hppx passes an error to `next(err)` when a request exceeds `maxDepth` or `maxKeys`, and when
anything else fails while it processes a request (a thrown value that is not an `Error` is wrapped
in one). Invalid options never reach a request: they throw a `TypeError` when `hppx()` is called.

- hppx logs these errors only through `logger`. Without one it writes nothing, and the error
  handler that receives the error decides: Express's default handler logs it (outside
  `NODE_ENV=test`), and a custom handler should log it itself. Logging in both places would write
  every error twice.
- They are plain `Error` objects without a `status`, so Express answers 500 unless your handler maps
  them. The limit errors are caused by the request, so a 400 is usually the better answer:

```typescript
import type { ErrorRequestHandler } from "express";

const hppLimitErrors: ErrorRequestHandler = (err, _req, res, next) => {
  if (
    err instanceof Error &&
    /^Maximum (object depth|key count) \([^)]*\) exceeded$/.test(err.message)
  ) {
    res.status(400).json({ error: "Bad Request" });
    return;
  }
  next(err);
};

app.use(hppx({ maxDepth: 10, maxKeys: 500 }));
// ... routes ...
app.use(hppLimitErrors);
```

Sources processed before the failing one are already sanitized on `req` (see the in-order commit
note under Security Limits).

### Multi-Middleware Stacking

hppx supports incremental whitelisting across multiple middleware instances. Each subsequent middleware applies its own whitelist to the already-collected polluted data:

```typescript
// Global middleware — whitelist "a"
app.use(hppx({ whitelist: ["a"] }));

// Route-level middleware — additionally whitelist "b" and "c"
const router = express.Router();
router.use(hppx({ whitelist: ["b", "c"] }));

// On this route, "a", "b", and "c" are all allowed as arrays
router.get("/data", (req, res) => {
  res.json({ query: req.query });
});

app.use("/api", router);
```

#### Option Precedence Across Stacked Middleware

When the same source (`query` / `body` / `params`) has already been processed by an
earlier `hppx()` instance on the same request, a subsequent `hppx()` only applies its
own **`whitelist`** — used to restore additional whitelisted entries from the
polluted tree the first middleware already collected. Its own `sources`,
`checkBodyContentType` and `excludePaths` still decide whether it looks at the source
at all: to restore values in a JSON body, for example, the later instance needs
`checkBodyContentType: "any"` as well. Every other option on the later instance is
**silently ignored for that source** because the source is no longer available in its
original (un-reduced) form.

The options ignored on subsequent middleware (per-source) are:

- `mergeStrategy`
- `maxDepth`, `maxKeys`, `maxArrayLength`, `maxKeyLength`
- `trimValues`, `preserveNull`
- `strict` (will **not** trigger HTTP 400 if the earlier middleware already cleaned the source)
- `onPollutionDetected`, `logger`, `logPollution`

Whitelisted values that a later instance restores follow the **first** instance's `trimValues`:
they are trimmed when the instance that processed the source trims, and left as they arrived
otherwise. (If the request object refuses the internal flag that records the setting, restored
values stay untrimmed.)

Each source is sanitized once per request. If other code replaces it after that, for example by
assigning a new `req.body`, no later `hppx()` sanitizes the new value, and a later instance that
whitelists a parameter recorded in the first pass still restores it, over the new value. Put middleware
that replaces a source before the first `hppx()`.

**Footgun example:**

```typescript
// Global middleware — keepLast strategy, no strict mode
app.use(hppx({ mergeStrategy: "keepLast" }));

// Route-level middleware — strict mode, but it's TOO LATE
app.use(
  "/api/admin",
  hppx({ strict: true }), // SILENTLY IGNORED — the source was already
  // cleaned by the global middleware, so strict
  // mode here will NOT cause a 400 response.
);
```

If you need strict mode on a specific route, configure `strict: true` on the
**first** `hppx()` instance that processes the relevant source — typically the
global middleware. Equivalent options (`maxDepth`, `mergeStrategy`, callbacks,
loggers) must likewise be set on the first instance. Subsequent instances are
useful only for **expanding** the whitelist to recover additional fields from
`req.queryPolluted`/`req.bodyPolluted`/`req.paramsPolluted` on a per-route basis.

A subsequent middleware can only ever _expand_ the whitelist (by restoring more
fields back from the polluted tree). It cannot restrict an already-whitelisted
field, because the previous middleware has already moved that field back into
the source.

### Pollution Detection Callback

```typescript
app.use(
  hppx({
    onPollutionDetected: (req, info) => {
      // Called once per polluted source (query, body, params)
      securityLogger.warn("HPP detected", {
        source: info.source,
        pollutedKeys: info.pollutedKeys,
      });
    },
  }),
);
```

---

## Security

### What hppx Protects Against

These protections cover what the query and body parsers hand to hppx. An `extended` parser can hide some
duplicates before hppx sees them: see [What hppx Does NOT Protect Against](#what-hppx-does-not-protect-against).

| Threat                            | Protection                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Parameter pollution**           | Duplicate parameters, including a parameter repeated under alternate key spellings, are reduced via the chosen merge strategy, recorded and reported.                                                                                                                                                                                                      |
| **Alternate-syntax duplicates**   | Spellings that expand to the same key (`a` / `a[]` / `a.` / `[a]`, `a.b` / `a[b]`) are combined and reported as duplicates, so `strict` mode rejects them (FAQ 9)                                                                                                                                                                                          |
| **A value plus nested keys**      | A parameter sent both as a value and with nested keys (`a=1&a.b=2`, in either order) is a duplicate too: both are combined and reported, and `strict` mode rejects the request (FAQ 9)                                                                                                                                                                     |
| **Lists that arrive as objects**  | The `extended` parser can deliver a list, a long one for example, as an object keyed by index. In queries and urlencoded bodies hppx reads such an object as the array it stands for, so it is reduced, reported and rejected like any other list (FAQ 9)                                                                                                  |
| **Prototype pollution**           | `__proto__`, `constructor`, `prototype` keys are blocked at every processing level, from a private list that other code cannot change (the exported `DANGEROUS_KEYS` is a copy for inspection)                                                                                                                                                             |
| **`$` keys created by expansion** | Key expansion never creates a key that starts with `$`: `password[$ne]=x` or `password.$ne=x` is dropped instead of becoming `{ password: { $ne: "x" } }`. Keys that the parser or a JSON body already nested are passed through (FAQ 11)                                                                                                                  |
| **DoS via deep nesting**          | `maxDepth` limit throws error on excessive nesting                                                                                                                                                                                                                                                                                                         |
| **DoS via key flooding**          | `maxKeys` limit throws error when key count is exceeded                                                                                                                                                                                                                                                                                                    |
| **DoS via large arrays**          | `maxArrayLength` truncates arrays before processing                                                                                                                                                                                                                                                                                                        |
| **DoS via long keys**             | `maxKeyLength` silently drops excessively long keys                                                                                                                                                                                                                                                                                                        |
| **Null-byte injection**           | Keys containing `\u0000` are silently dropped                                                                                                                                                                                                                                                                                                              |
| **Control / bidi key chars**      | Keys containing ASCII / C1 control characters (`\x00`-`\x1F`, `\x7F`-`\x9F`), Unicode bidirectional control characters (Arabic letter mark, LRM/RLM, LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI), the line or paragraph separator (U+2028, U+2029), or the BOM are dropped (FAQ 4)                                                                               |
| **Frozen or poisoned prototype**  | hppx writes own data properties, so `Object.freeze(Object.prototype)` or an inherited setter cannot make a key such as `toString` fail the request or divert its value. A `get` or `set` planted on `Object.prototype` after hppx is loaded cannot fail the request or keep a duplicate in place. Both hold with Express 5's default query parser (FAQ 10) |
| **Malformed keys**                | Keys of two or more characters that are only dots/brackets (e.g., `"..."`, `"[["`) are dropped                                                                                                                                                                                                                                                             |

### Production Configuration

```typescript
app.use(
  hppx({
    maxDepth: 10,
    maxKeys: 1000,
    maxArrayLength: 100,
    maxKeyLength: 100,
    strict: true,
    onPollutionDetected: (req, info) => {
      securityLogger.warn("HPP detected", {
        ip: req.ip,
        path: req.path,
        source: info.source,
        pollutedKeys: info.pollutedKeys,
      });
    },
  }),
);
```

### Express 5 Note

In Express 5, `req.query` is exposed as a lazy getter on the prototype chain rather than
an own property. hppx handles this transparently: it uses `Object.defineProperty` to
install the sanitized value as a writable own property that shadows the proto-level
getter. After the middleware runs, `req.query` reflects the cleaned value (e.g.
`req.query.x === "2"` after `?x=1&x=2` with `mergeStrategy: "keepLast"`).

If a downstream layer makes `req.query` non-configurable AND non-writable before hppx
runs (uncommon), hppx will not silently leave the polluted value in place — it will
emit a warning via the configured `logger` (or `console.warn` if none is provided) so
the misconfiguration is visible. An instance logs such a warning at most once per request
and property.

### What hppx Does NOT Protect Against

hppx is not a complete security solution. You still need:

- **SQL injection protection** — use parameterized queries
- **XSS protection** — sanitize output, use CSP headers
- **CSRF protection** — use CSRF tokens
- **Authentication/Authorization** — validate user permissions
- **Rate limiting** — prevent brute-force attacks
- **Input validation** — use schema validation libraries (Joi, Yup, Zod) alongside hppx
- **NoSQL / ORM operator injection**: any parameter can still arrive as an object. Express's
  `extended` query parser nests `password[$ne]` itself, a JSON body can send
  `{ "password": { "$ne": "x" } }` directly, and hppx expands keys without a `$` (`id[not]=0` becomes
  `{ id: { not: "0" } }`). Validate and cast every value before it reaches a query (a schema, or
  `String(req.query.email)`). With Mongoose,
  [`sanitizeFilter`](https://mongoosejs.com/docs/api/mongoose.html) wraps objects with `$`-prefixed
  keys in `$eq`, and `mongoose.trusted()` marks the operators your own code adds

**Some duplicates under the `extended` parsers stay undetected.** Express's `extended` query parser and
`express.urlencoded({ extended: true })` can turn a mix of repeats, index parameters and nested keys for
one parameter into an object. With current versions of `qs`, the parser behind both, that object is
identical to what ordinary index and nested parameters produce, so hppx cannot tell the two apart: it
passes the object on and reports nothing. Versions before 6.15.0 hide more duplicates than later ones.
Where `strict` mode has to catch every duplicate in a query or a form, keep the `simple` query parser
(the default of Express 5; in Express 4, set it with `app.set("query parser", "simple")`) and parse forms
with `express.urlencoded({ extended: false })`. With these two, names that differ only in a bracketed
index are different parameters, not a list: hppx turns them into an object keyed by index and does not
report them. With any parser, a key that hppx drops may go unreported (FAQ 4 and 11).

---

## FAQ / Known Behaviors

A short reference for behaviors that surprise people most often.

**1. The `combine` strategy still records pollution.**
Earlier versions silently dropped pollution events when `mergeStrategy: "combine"`
was in effect, because the array was preserved as-is. This was a footgun for
security logging. Today, `combine` records polluted keys into `req.queryPolluted`
(etc.) and fires `onPollutionDetected` and `logPollution` exactly like the other
strategies — the cleaned data simply contains the flattened array rather than a
reduced single value.

**2. Multi-middleware: subsequent passes only honor `whitelist`.**
When two `hppx()` instances run on the same request (e.g. global + router), the
second one only applies its own `whitelist` — to restore additional fields out
of the polluted tree the first instance already collected. All other options
(`mergeStrategy`, `strict`, `onPollutionDetected`, limits, etc.) on the second
instance are silently ignored for any source the first instance already
processed; only its `sources`, `checkBodyContentType` and `excludePaths` still
decide whether it looks at that source at all. See **Multi-Middleware Stacking → Option Precedence** above for the
full list. Configure `strict: true`, callbacks, and limits on the **first**
`hppx()` that processes the source — typically the global middleware.

**3. Express 5 frozen `req.query` fallback.**
Express 5 exposes `req.query` as a lazy getter on the prototype chain. hppx
shadows it with a writable own property carrying the cleaned value. If an
unusual downstream layer makes `req.query` non-configurable AND non-writable
before hppx runs, hppx will emit a warning via the configured `logger` (or
`console.warn`) instead of silently leaving the polluted array in place.

**4. Control, bidirectional and line-separator characters in keys are rejected.**
Keys containing ASCII / C1 control characters (`\x00`-`\x1F`, `\x7F`-`\x9F`),
Unicode bidirectional control characters (the Arabic letter mark U+061C, LRM/RLM,
LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI), the line separator (U+2028), the paragraph
separator (U+2029), or the BOM (`\uFEFF`) are silently dropped. This prevents
log-injection / DB-corruption tricks that use these characters to disguise key
names or to forge a line in a log. Other invisible characters, such as the
zero-width space and the zero-width joiners, stay accepted because real names use
them, and values are not checked.

**5. `sanitize()` returns only the cleaned object.**
The standalone `sanitize()` function returns the cleaned object itself, with keys
expanded and arrays reduced. It does **not** return `{cleaned, pollutedTree, pollutedKeys}`
— if you need the polluted tree, use the middleware factory `hppx()` and read
`req.queryPolluted` / `req.bodyPolluted` / `req.paramsPolluted`. Middleware-only
options (`sources`, `excludePaths`, `strict`, callbacks, etc.) are silently
ignored when passed to `sanitize()`.

**6. `whitelist` is a data-preservation control; `strict` / `logPollution` are wire-level detection signals.**

These two concerns are deliberately independent:

- **`whitelist`** controls what happens _after_ reduction. Whitelisted keys have their raw
  arrays (with their strings trimmed when `trimValues` is on) moved back from the polluted tree
  into `req.query` (etc.) and are pruned from `req.queryPolluted`. The route handler sees the original
  multi-value array for whitelisted keys (at most `maxArrayLength` values) — they are not further
  reduced. Restoration does not look inside a recorded array, so a key inside one is not restored:
  `a.b` while `a` also arrived as a value (FAQ 9), or `items.tags` where `items` is an array of objects.
- **`strict`** and **`logPollution`** are driven by pre-restoration data — the `pollutedKeys`
  set returned by `detectAndReduce` captures every duplicate hppx detects, regardless of whitelist
  configuration (what it cannot detect is described in
  [What hppx Does NOT Protect Against](#what-hppx-does-not-protect-against)). Because
  `anyPollutionDetected` is set from that pre-restoration snapshot, a whitelisted key that arrives
  duplicated on the wire still causes `strict: true` to return HTTP 400 and `logPollution: true` to
  emit a warning.

If you need certain keys to carry multiple values without triggering strict mode, do not use
`strict: true` in combination with `whitelist` for those keys: use a non-strict `hppx()` on the routes
that accept them, and make sure that no strict instance runs on those routes.

**7. `onPollutionDetected` and `req.*Polluted` reflect the post-restoration state.**

After `detectAndReduce` collects all duplicated keys, `moveWhitelistedFromPolluted` restores
whitelisted entries back into `req.query` (etc.) and prunes them from `req.queryPolluted`.
Two consequences:

- A whitelisted array is no longer in `req.queryPolluted` (or `req.bodyPolluted`,
  `req.paramsPolluted`): it has been moved back to the main request object. Restoration does not look
  inside a recorded array, though: with `whitelist: ["a.b"]`, `?a=1&a.b=2&a.b=3` leaves the values of `a.b` in
  the array recorded for `a` (FAQ 9).
- `onPollutionDetected` is invoked only when `req.queryPolluted` is **non-empty** after
  restoration. If _all_ polluted keys are whitelisted, the polluted tree is `{}` after
  restoration and the callback is **not** called (even though `logPollution` still fires for
  the wire-level signal). If anything is left in the polluted tree, the callback fires for that
  source, and its `info.pollutedKeys` array contains **all** pre-restoration polluted keys (both
  whitelisted and non-whitelisted ones). Restoring an array also takes along the duplicates recorded
  inside it: with `whitelist: ["a"]`, `?x.a=1&x.a.b=2&x.a.b=3` restores the array of `x.a`, nothing is
  left, and the callback is not called, although no entry covers `x.a.b`.

**8. Express 5 wildcard route params are arrays.**

Express 5 delivers a wildcard (splat) route param as an array of path segments: with
`app.get("/files/*filepath", ...)`, `GET /files/a/b/c.txt` gives `req.params.filepath` as
`["a", "b", "c.txt"]`. hppx cannot tell a framework-built array from an injected duplicate, so it
treats the splat like any other array-valued parameter:

- A route-level `hppx()` with the default `sources` reduces it (`keepLast` leaves
  `req.params.filepath === "c.txt"`), keeps the full array in `req.paramsPolluted`, and reports
  `params.filepath` to `onPollutionDetected` and the pollution log. A required `*name` wildcard
  always yields an array, so a single-segment path such as `/files/c.txt` (`["c.txt"]`) is
  flagged too.
- With `strict: true`, that route-level instance rejects every request that matches a required
  wildcard route with HTTP 400 (`pollutedParameters: ["params.filepath"]`).
- Workaround: pass `sources: ["query", "body"]` to the `hppx()` on wildcard routes. The splat
  array reaches the handler intact, and duplicated query parameters are still reduced, or
  rejected in strict mode. Body handling is unchanged (it still follows `checkBodyContentType`).
- A global `app.use(hppx())` runs before routing, when `req.params` is still an empty object, so
  it never sees route params and leaves the splat array untouched. Because it marks `params` as
  processed for that request, a later route-level `hppx()` on the same request only restores its
  `whitelist` and neither reduces nor rejects the splat (see FAQ 2).

**9. Keys that normalize to the same path are duplicates.**

hppx expands dotted and bracketed keys into nested objects before it looks for duplicates, and
spellings that expand to the same path count as a repeated parameter: `a`, `a[]`, `a.` and `[a]`
all name `a`; `a.b`, `a[b]` and a nested `{ a: { b: ... } }` all name `a.b`. This matters most under
Express 5's default `"simple"` query parser, which keeps `?a=1&a[]=2` as two separate keys (`a` and
`a[]`), but it applies to every source and to `sanitize()`. It does not reach into arrays in the input:
the keys of objects inside them are neither expanded nor combined, although dangerous and malformed keys
are still dropped there.

- The values are combined into one array, which is then treated like any duplicate: the merge
  strategy reduces it (for `?a=1&a[]=2`, `keepLast` gives `"2"`, `keepFirst` gives `"1"` and
  `combine` gives `["1", "2"]`), the array is recorded in `req.queryPolluted` (etc.) and reported
  to `onPollutionDetected` and the pollution log, and `strict: true` rejects the request with HTTP
  400 (`?user.role=user&user[role]=admin` is reported as `query.user.role`).
- A `whitelist` entry for the key keeps the combined array, as it does for a repeated parameter.
  As FAQ 6 explains, `strict` and `logPollution` still react to the duplicate.
- Values are combined in the order in which the parser presents the keys, which is not always
  wire order. The simple parser groups repeats of the same spelling, so `?a=1&b=x&a[]=2&a=3`
  arrives as `{ a: ["1", "3"], b: "x", "a[]": "2" }` and combines to `["1", "3", "2"]`.
- The limits apply to the combined array as to any array: `maxArrayLength` truncates it before
  reduction, so when it is longer than the limit `keepLast` can keep an earlier spelling; and a
  nested duplicate whose path is exactly `maxDepth + 1` keys long throws the depth error, because
  the combined array adds a nesting level (an exact duplicate at that depth already did).
- Plain objects reached through different spellings are merged instead of the later one
  replacing the earlier: `{ "a.b": "1", a: { c: "2" } }` gives `{ a: { b: "1", c: "2" } }`.
- A value and nested keys for the same parameter are a duplicate as well, and so is a list that arrives
  as an object keyed by index. Both rules are new in 0.6.0 and described below.

_A value plus nested keys._ When one spelling assigns a value to a key and another nests keys under it
(`a` and `a.b`, in either order), both go into the combined array, in key order. Nested keys that follow
each other stay in one object: `?a=1&a.b=2&a.c=3` is recorded as `["1", { b: "2", c: "3" }]`. With
Express 5's default query parser:

| Request                             | `keepLast` (default) | `keepFirst`         | `combine`, and `req.queryPolluted`        | `strict` answers 400 with  |
| ----------------------------------- | -------------------- | ------------------- | ----------------------------------------- | -------------------------- |
| `?a=1&a.b=2`                        | `{ a: { b: "2" } }`  | `{ a: "1" }`        | `{ a: ["1", { b: "2" }] }`                | `["query.a"]`              |
| `?a.b=2&a=1`                        | `{ a: "1" }`         | `{ a: { b: "2" } }` | `{ a: [{ b: "2" }, "1"] }`                | `["query.a"]`              |
| `?role=user&role[x]=1&role[]=admin` | `{ role: "admin" }`  | `{ role: "user" }`  | `{ role: ["user", { x: "1" }, "admin"] }` | `["query.role"]`           |
| `?a=1&a.b=2&a.b=3`                  | `{ a: { b: "3" } }`  | `{ a: "1" }`        | `{ a: ["1", { b: ["2", "3"] }] }`         | `["query.a.b", "query.a"]` |

No option switches this off. What follows from it:

- `strict` rejects a request that sends both forms, such as `?a=1&a.b=2`. Send one form only.
- `keepFirst` and `combine` give other results than before 0.6.0, when the later form silently replaced
  the earlier one under every strategy. `keepLast` still gives the later form. Its result can differ
  from earlier versions where the two forms meet inside a nested object (in a JSON body, in
  `sanitize()`, or nested by an `extended` parser), where an empty array takes part, where the value is
  a list that arrives as an object (below), or where a whitelist or a limit below applies.
- `whitelist: ["a"]` restores the mixed array: `?a=1&a.b=2` gives `{ a: ["1", { b: "2" }] }`.
- `whitelist: ["a.b"]` restores nothing while `a` also has a value: `?a=1&a.b=2&a.b=3` gives
  `{ a: { b: "3" } }`. Without `a=1` it gives `{ a: { b: ["2", "3"] } }`.
- The array counts as one level for `maxDepth`: with `maxDepth: 1`, `?a.b=2` passes and `?a=1&a.b=2`
  throws the depth error.
- `maxArrayLength` can cut the later form: with `maxArrayLength: 1`, `?a=1&a.b=2` gives `{ a: "1" }`,
  also under `keepLast`.
- `maxKeys` counts the keys of every object in the array, also of one that a later value replaces under
  `keepLast`: with `maxKeys: 2`, `?a.b=1&a.c=2&a=3` throws the key-count error.

Under the `extended` parser, `qs` builds the mixed array itself for a value plus a bracketed nested key
(`?a=1&a[b]=2`; in the reverse order from `qs` 6.15.0 on), so `strict` rejected that request before 0.6.0
as well. The change mainly affects the default `simple` parser and dotted keys.

_A list that arrives as an object._ `qs` parses the query under `extended` and the body under
`express.urlencoded({ extended: true })`. It can deliver the values of one parameter as an object keyed by
index instead of an array:

- In a query, for a long list. In current releases of Express 5 that is more than 20 values, repeated
  (`ids=...` 21 times) or sent as an index list (`row[0]` to `row[20]`). Some Express 4 releases before
  4.22.2 can do the same; 4.22.2 and later deliver an array.
- In a query or an urlencoded body, for a repeated parameter that also has a nested key. If hppx or the
  parser then drops that key, as in `?r=1&r=2&r[constructor]=x`, only the repeats are left.

hppx reads a nested object as the array of its values when its keys, once the unwanted ones are dropped,
are exactly `0` to `n-1` in order (at least two). 21 values are therefore treated like 20: reduced,
reported, and rejected by `strict`.

- This applies to the query and to urlencoded bodies. JSON bodies, `req.params` and `sanitize()` are left
  alone, because such an object can be ordinary data there. So are top-level parameters named `0`, `1` and
  so on, objects inside an array (that array is reported anyway), and the objects hppx itself builds from
  dotted or bracketed keys.
- A custom query parser that never builds arrays is affected from two entries: if it returns
  `{ r: { 0: "a", 1: "b" } }`, `r` is a duplicate.
- `whitelist` restores an array, where the route used to get the object, with at most `maxArrayLength`
  values (1000 by default).
- Some mixes still arrive as an object that hppx cannot recognize: see
  [What hppx Does NOT Protect Against](#what-hppx-does-not-protect-against).

**10. hppx works with a frozen `Object.prototype`.**
Freezing `Object.prototype` (a common prototype-pollution mitigation) makes every inherited
method name read-only, and a plain assignment such as `out.toString = value` then throws. hppx
writes each key of the objects it builds as an own data property, the way `JSON.parse` does, so
`?toString=1` or `?valueOf=a&valueOf=b` are sanitized like any other key. Before 0.4.0 such a
request failed with a `TypeError` (a 500 in Express) whenever `Object.prototype` was frozen.
This covers hppx's own processing: Express's `extended` query parser (`qs`) makes the same
assignment itself and fails before hppx runs, while the `simple` parser (the default of Express 5) does
not.

A property named `get` or `set` that other code plants on `Object.prototype` after hppx is loaded does
not stop it either. Before 0.6.0 it did: under Express 5 without `strict`, a duplicate stayed in
`req.query` with only a warning, and `?toString=1` failed with a 500 in every mode. If such a property is
there earlier, loading hppx throws.

**11. Key expansion never creates `$` operator keys.**
MongoDB and similar stores read keys that start with `$` as query operators. Express 5's default
`simple` query parser delivers `?password[$ne]=x` as the flat key `"password[$ne]"`, harmless on its
own, so hppx drops every dotted or bracketed key whose expansion would contain a segment starting
with `$` (`password[$ne]`, `password.$ne`, `user[role][$in]`, `[$ne]`, `$where.`) before any part of
it is written. Versions before 0.5.0 turned it into `{ password: { $ne: "x" } }`.

- This applies to every source and to `sanitize()`, except inside arrays in the input, where such a key
  stays flat, as it was sent (FAQ 9). A dropped key is not reported as pollution (no `*Polluted` entry,
  no `strict` rejection).
- Only a leading `$` counts: `a[b$]` is expanded as usual.
- Keys that expansion does not create are left alone: a flat `$top` or `$filter` (OData-style
  parameters), and operators that the `extended` parser or a JSON body already nested
  (`?password[$ne]=x` under `extended` still gives `{ password: { $ne: "x" } }`; see "What hppx Does
  NOT Protect Against").
- FAQ 9 treats `a` and `a[]` as one parameter. For `$` names that no longer holds: under the
  default `simple` parser, `?$top=1&$top[]=2` drops `$top[]` and `$top` stays `"1"` (the
  `extended` parser merges both spellings into an array itself).
- If you rely on operator syntax in query strings, use the `extended` parser, which nests brackets
  itself, and validate the result.

---

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Links

- [NPM Package](https://www.npmjs.com/package/hppx)
- [GitHub Repository](https://github.com/Hiprax/hppx)
- [Issue Tracker](https://github.com/Hiprax/hppx/issues)
- [Changelog](CHANGELOG.md)
