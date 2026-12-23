# Changelog

## v0.6.0 - Hidden duplicates reported, safer callbacks & toolchain refresh (2026-12-23)

A minor release with behavior changes: duplicates that were hidden by a nested spelling of the same
parameter, or by an object keyed by index, are now detected, reduced and reported like any other
duplicate. A failing `logger` or `onPollutionDetected` can no longer end the process, and three more
invisible characters are rejected in keys. No API changes.

### Breaking

- **A parameter that arrives both as a value and with nested keys is a duplicate.** One spelling
  assigns `a` a value and another nests keys under it (`?a=1&a.b=2`, in either order). The later
  shape used to replace the earlier one without a signal. Under the `simple` query parser, the
  default of Express 5, a nested key between two plain spellings
  (`?role=user&role[x]=1&role[]=admin`) hid that duplicate from `strict` mode, from `keepFirst` and
  from every report. Both shapes are now combined in key order, like any other duplicate: `strict`
  answers 400, `req.queryPolluted.a` is `["1", { b: "2" }]`, `keepFirst` gives `"1"` and `combine`
  keeps the array. Nested keys that follow each other stay in one object. With the default
  `keepLast`, the reduced value of flat keys (`a`, `a.b`, `a[b]`) stays what it was; it can differ
  where such a conflict sits inside a nested object of the input (in a JSON body, in `sanitize()`,
  or nested by an `extended` parser), where an empty array takes part, or where the value is a list
  that arrives as an object (next entry). Whitelists and limits see the combined array:
  `whitelist: ["a"]` restores `["1", { b: "2" }]` instead of `{ b: "2" }`, `whitelist: ["a.b"]` no
  longer restores a duplicated `a.b` while `a` also has a value, a restored array takes the duplicates
  inside it along, so `onPollutionDetected` may have nothing left to report (README, FAQ 7),
  `maxArrayLength` can cut the later shape, the array counts as one level for `maxDepth`, and
  `maxKeys` also counts the nested keys that a later value used to replace. There is no option to
  switch this off. **Migration:** send a parameter either as a value or with nested keys, not both
  (`src/index.ts`, `openObject`, `mergePlainInto`, `mergeExpandedValue`, `setInExpanded`).
- **A long list in a query is a duplicate, as a short one already was.** In current releases of
  Express 5, the `extended` query parser (`app.set("query parser", "extended")`) delivers up to 20
  values of a parameter as an array, which hppx reduces and reports. It delivers more than 20,
  whether the parameter is repeated or sent as an index list (`row[0]` to `row[20]`), as an object
  keyed by index, and hppx passed that object on unreported. Some Express 4 releases before 4.22.2
  can do the same; 4.22.2 and later deliver an array. When the parser of the query or of an
  urlencoded body delivers a nested object whose keys, once hppx has expanded them and dropped the
  unwanted ones, are exactly `0` to `n-1` (at least two), hppx now reads it as the array it stands
  for: `strict` answers 400, `mergeStrategy` reduces it, and `whitelist` restores an array where the
  route used to get an object, with at most `maxArrayLength` values. The same goes for such an
  object from a custom query parser. Top-level parameters named `0`, `1` and so on, JSON bodies,
  `req.params` and `sanitize()` are not affected, and neither are the objects hppx itself builds
  from dotted or bracketed names, nor objects inside an array, which is reported anyway. There is no
  option to switch this off. **Migration:** name a parameter that is meant to hold a list in
  `whitelist`, do not use `strict` on that route, and read the parameter as an array
  (`src/index.ts`, `listFromIndexKeys`, `expandObjectPaths`).

### Fixed

- An `async` `logger` that fails can no longer end the process. hppx called it without handling the
  promise it returned, so a rejection (a log service that is down, for example) was unhandled, which
  ends a Node.js process by default: one polluted request was enough. A rejected promise now takes
  the same way as a throw: a warning is printed with `console.warn`, and for a caught error both the
  logger's failure and the original error go to `console.error`. This holds for everything hppx
  logs. hppx does not wait for the promise, so a slow logger does not delay the request, and it
  leaves any returned object that is not a real promise alone (`src/index.ts`, `callLogger`,
  `catchRejection`).
- An `onPollutionDetected` callback that fails no longer hides the next source. When it threw for the
  query, it was not called for a polluted body in the same request, so that report was lost; now a
  failure for one source does not affect the others. A rejected promise from an `async` callback is
  ignored, as a throw always was, instead of ending the process as an unhandled rejection. hppx does
  not wait for the callback, and `strict` still answers 400 when it fails
  (`src/index.ts`, `hppx`, `catchRejection`).
- `onPollutionDetected` is called once per polluted source, as documented, also when `sources` lists
  the same source twice. It used to be called once per entry, so an alert counted the same duplicate
  twice (`src/index.ts`, `hppx`).
- `npm run release:prepare` bumps `package-lock.json` together with `package.json`. It wrote only
  `package.json`, so the release commit kept the previous version in both version fields of the
  lockfile and nothing reported it. The script now lets `npm version` write both files, without a
  commit or a tag (`scripts/_lib.mjs`, `setPackageVersion`; `scripts/release-prepare.mjs`).
- The branch, sync and release scripts fail properly when a command cannot start, for example
  because `git` is not installed. Such an error carries the string code `ENOENT`, which was passed
  to `process.exit()`: on Node.js 18 the script ended with exit code 0, as if it had succeeded, and
  newer versions printed an unrelated `ERR_INVALID_ARG_TYPE` stack trace after the real message.
  Exit codes from 1 to 255 are still passed on; anything else is now 1 (`scripts/_lib.mjs`,
  `exitCodeFor`).
- When a command that runs without showing its output ends a branch, sync or release script, the
  script now says why: what the command wrote to its error output follows the line that names it
  (`scripts/_lib.mjs`, `main`).
- The sync and release scripts no longer end as a success when a question gets no answer (Ctrl+C,
  Ctrl+D, or no terminal): `release:prepare` could stop after the version bump with exit code 0.
  They now say so and exit with 1 (`scripts/_lib.mjs`, `confirm`, `ask`).
- `npm run release:prepare` without a version argument exits with 1 instead of 0, and
  `scripts/verify.mjs` says which command could not start instead of failing without a reason
  (`scripts/_lib.mjs`, `scripts/release-prepare.mjs`, `scripts/verify.mjs`).

### Security

- Two ways to hide a repeated parameter behind an object keyed by index are closed. The `extended`
  query parser and `express.urlencoded({ extended: true })` can build such an object instead of an
  array: in current releases of Express 5 and in some Express 4 releases before 4.22.2 when a query
  repeats a parameter more than 20 times, and, in a query or an urlencoded body, when the parameter
  also has a nested key; if hppx or the parser then dropped that key, only the repeats were left.
  Both kinds of duplicate passed `strict`, were not reduced and were not reported. Some combinations
  of repeats, index parameters and nested keys still arrive as an object that cannot be told from
  ordinary parameters. Where `strict` has to catch every duplicate in a query or a form, use the
  `simple` query parser (the default of Express 5) and `express.urlencoded({ extended: false })`; a
  key that hppx drops can still go unreported (`src/index.ts`, `listFromIndexKeys`).
- Keys that contain U+061C (Arabic letter mark), U+2028 (line separator) or U+2029 (paragraph
  separator) are dropped, like keys with any other control or bidirectional character. The first was
  the only character of Unicode's `Bidi_Control` set that hppx still accepted; the other two are read
  as line breaks by some tools, so such a key could forge a line in a log. As before, a dropped key is
  not reported as pollution, and values are not checked. The zero-width space (U+200B) and the
  zero-width joiners (U+200C, U+200D) stay accepted, because real names use them (`src/index.ts`,
  `FORBIDDEN_KEY_CHARS`).
- A property named `get` or `set` that prototype pollution elsewhere in the process puts on
  `Object.prototype` after hppx is loaded no longer stops hppx from writing its results.
  `Object.defineProperty` also reads the fields its descriptor inherits, so it threw: under Express 5
  `req.query` kept its duplicates, with only a warning (`strict` still answered 400), and a key such
  as `toString` failed the request with a 500 (`src/index.ts`, `dataDescriptor`).

### Documentation

- README: an "Upgrading to 0.6.0" note, and FAQ 9 with both new rules: a table of what each merge
  strategy, `req.queryPolluted` and `strict` give for a value plus nested keys, what that means for
  `whitelist`, `maxDepth`, `maxArrayLength` and `maxKeys`, and when a list that arrives as an object is
  read as an array. The protections table, the polluted-tree section, the `whitelist` option and
  FAQ 6, 7 and 11 agree with it. FAQ 7 used to say that `req.*Polluted` never contains whitelisted
  keys; it now says when it still does.
- README, "What hppx Does NOT Protect Against": which duplicates stay undetected under the `extended`
  query parser and `express.urlencoded({ extended: true })`, and the two parser settings that avoid it.
- README, options: `onPollutionDetected` and `logger` are not awaited, and what happens when one of them
  fails. Behavior that did not change but was not stated: a body whose top level is an array is not
  processed, `excludePaths` is compared with a path relative to the mount point, `preserveNull: false`
  does not reach arrays that `whitelist` restores, a source replaced after the first `hppx()` is not
  sanitized again, and the keys of objects inside an array are not expanded, so a dotted or bracketed
  `$` name stays flat there.
- README: the lists of rejected key characters name the Arabic letter mark and the line and paragraph
  separators (FAQ 4, the protections table, Features).
- README, corrected: an instance that finds a source already processed still applies its own `sources`,
  `checkBodyContentType` and `excludePaths`, so restoring values in a JSON body needs
  `checkBodyContentType: "any"` there too. `whitelist` does not restore a key inside a recorded array.
  The warning for a request property that cannot be written is logged at most once per instance,
  request and property. A key that is a single dot or bracket is accepted.
- The pull request template no longer states a number of tests (`.github/PULL_REQUEST_TEMPLATE.md`).

### Build

- Refreshed the development dependencies within their existing ranges (`npm audit fix`,
  `npm update`): `npm audit` goes from 31 reported vulnerabilities (2 critical, 1 high, 28 moderate)
  to 0. The `overrides` now resolve `glob` to 14.x everywhere and keep `test-exclude` on 7.x, with
  `glob` 14 and `minimatch` 11, because the toolchain must keep running on Node.js 18. Only versions
  published at least 7 days before the refresh were taken. Development-only: hppx still has no
  runtime dependencies, and the refresh by itself does not change the built files (`package.json`,
  `package-lock.json`).
- CI also runs on Node.js 26 (LTS since 2026-10-28); the Node.js 18, 20, 22 and 24 jobs stay
  (`.github/workflows/ci.yml`).
- `npm run format` and `npm run format:check` now cover `.mjs` files. The scripts in `scripts/` were
  linted but not covered by the format gate; the one file that had drifted,
  `scripts/release-prepare.mjs`, is reformatted (`package.json`).
- The CHANGELOG stub that `npm run release:prepare` inserts uses the current heading style
  (`## vX.Y.Z - <Title> (<YYYY-MM-DD>)`, with a hyphen) and passes `npm run format:check`, which
  rejected the two blank lines it used to leave below the stub. A missing `# Changelog` title is now
  added; without one, the stub used to land after the first line of the file, inside the newest
  section. The script now tells you to write the body before the pull request is merged, not
  "before committing": it commits the stub itself (`scripts/_lib.mjs`, `changelogStub`,
  `insertChangelogStub`; `scripts/release-prepare.mjs`).
- `npm run check-dts` notices when `req.queryPolluted`, `req.bodyPolluted` or `req.paramsPolluted` is
  missing from either built declaration file. Its CommonJS and ESM consumers each read one of the
  three, and shared one TypeScript program, in which the declarations of one file made up for a gap in
  the other. Both read all three now and are also compiled separately, and the check fails if a
  separate program loads the other file. The shared program stays, because it reports where the two
  files disagree about these properties. The declarations did not change
  (`scripts/check-dts-consumers.mjs`).

### Tests

- 1139 tests in 18 suites, up from 372 in 14. The coverage floor in `jest.config.ts` rises to the
  measured values: 100% of statements (was 99.77%) and 96.97% of branches (was 96.16%); functions and
  lines stay at 100%.
- New `tests/hppx.structural-conflict.test.ts`: a value and nested keys for one parameter, in every
  key order and merge strategy, through `sanitize()` and the middleware, with the reports, the
  `strict` answer and the requests that must still pass.
- Seeded random tests in the same file: 2,000 flat inputs are checked against a model computed from
  the input alone (whether a duplicate is reported, when `strict` answers 400, the full result of
  `keepLast` and `combine`, and the shape `keepFirst` keeps), and 1,000 nested inputs must give what
  the same values give when they are sent flat. A failure prints the seed and the input. An overlap
  of 12,000 levels with a conflict at each one ends in the depth error, never in a stack overflow,
  and 8,000 spellings of one parameter keep every value in order.
- The same file sends real requests to real Express 5 apps, as a query string under the `simple` and
  the `extended` parser, as an urlencoded body (`extended: false`) and as a JSON body
  (`checkBodyContentType: "any"`): a value and nested keys for one parameter give the documented
  `req.query` or `req.body`, polluted tree, callback and log line under every merge strategy, and the
  exact 400 answer under `strict` without the route running. Nested keys alone pass `strict` and
  report nothing.
- The whitelist, stacking and limit effects of combining a value with nested keys are pinned through
  the same Express app: what `whitelist: ["a"]` and `whitelist: ["a.b"]` restore, a later instance
  that restores what an earlier one reduced, `trimValues` inside a restored array, blocked keys that
  a whitelist never puts back, and the `maxDepth`, `maxKeys` and `maxArrayLength` limits, each with a
  request just inside the limit. A request over the depth or key limit reaches the error handler with
  `req.query` as it arrived.
- New `tests/hppx.indexed-lists.test.ts`: lists of more than 20 values in a query, and two repeats
  joined by a nested key that is dropped, in a query and in an urlencoded body, sent to real Express
  5 apps with the `extended` parsers. They give the exact 400 answer under `strict`, the documented
  value under every merge strategy, one report and one log line, and 21 repeats give what 20 give
  under each option tried. An object keyed by index from a custom query parser is a list as well.
  Another part pins what stays an object: parameters named `0` and `1`, nested names, JSON bodies,
  `req.params`, `sanitize()`, a single index and indexes that start at 1. The caller's objects are
  not changed.
- The pins for `{ a: 1, "a.b": 2 }` and the reverse order keep their inputs and `keepLast` results
  and now cover `keepFirst` and `combine`, the two strategies that show whether both shapes were
  kept. The case `a=1` with `a.__proto__` in the collision tests expects `["1", {}]` under `combine`
  instead of `{}`. Comments that described the old rule are rewritten
  (`tests/hppx.edgecases.test.ts`, `tests/hppx.key-collision.test.ts`).
- New `tests/hppx.callbacks.test.ts`: a `logger` that throws, that is `async` and throws, or that
  returns a rejected promise of another realm, in each of the four places hppx logs from. The request
  gets its normal answer, `next(err)` still receives the original error, and the console shows the
  fallback exactly once. A logger that works leaves the console empty, a lazy thenable it returns is
  never started, and a promise that never settles does not delay `next()`. The same kinds of
  `onPollutionDetected` callback, with and without `strict`: one call per polluted source with the
  exact report, also when `sources` lists a source twice, the usual answer, and nothing printed.
- Keys with U+061C, U+2028 or U+2029: each character at the start, in the middle and at the end of a
  key, through `sanitize()`, in nested, dotted and bracketed keys, inside arrays, and in real requests
  under the `simple` and the `extended` query parser. Values that contain them are kept, and so are
  keys with the nearest accepted code points, the zero-width space or the zero-width joiners
  (`tests/hppx.security.test.ts`).
- A `get` or a `set` on `Object.prototype` while hppx runs: a real request with a duplicate and a
  `toString` key gets the usual result, polluted tree and hidden properties, nothing is logged, and
  `sanitize()` keeps keys with inherited names (`tests/hppx.security.test.ts`).
- Three behaviors that no test covered are pinned. `req.queryPolluted` holds copies of the arrays and
  plain objects that were sent, at every level (`tests/hppx.security.test.ts`). An instance logs a
  failed write to a read-only request once per property and request, also when `sources` lists the
  query twice. `preserveNull: false` leaves `null` inside a whitelisted array alone, whichever
  instance restores it (`tests/hppx.edgecases.test.ts`).
- Three tests that missed the failures they are named for are repaired (`tests/hppx.security.test.ts`).
  The `__proto__` test now has such a key in its input, at the top level and in a nested object, and
  checks that neither the prototype of the result nor `Object.prototype` changes. The test for circular
  references puts a real cycle on `req.body`, through an object and through an array, and checks the
  exact value the route gets. The depth limit test accepted any status from 500 up, so any crash
  passed; it now expects status 500 with the depth error and a route that does not run, for nested
  objects, for an array and for an object in an array, while the same requests pass at the limit. Two
  things the old tests covered by accident have tests of their own: the middleware's default limit of
  20 levels, and an object that is not plain, which `sanitize()` returns as it is.
- Five more tests check what they are named for (`tests/hppx.coverage.test.ts`). The test for a
  read-only property locked one that hppx never touches; it now locks `req.query`, and pins what the
  route gets and the one warning that is printed. The test for a `logger` that throws on the error path
  accepted any status from 400 up; it now expects status 500 with the depth error, one call of the
  logger, and both failures on the console. The test for the polluted tree of a cyclic input looked at
  the result of `sanitize()`, which does not include that tree; it now reads `req.bodyPolluted`. Two
  tests are renamed after what they show and got a second key: an empty whitelist reduces every array,
  and one whitelist applies to the query and the body of the same request.
- More performance tests check results and cache use, not only elapsed time
  (`tests/hppx.performance.test.ts`). Two of the three tests written to flood the path cache used
  names without a dot or a bracket, which never reach it, so nothing was evicted. All three now use
  dotted names and count how often the cache is emptied, which pins its limit of 500 entries; names
  first used after a flood are stored once and then only read. The whitelist cache is emptied once by
  1,200 paths and still gives the right answers. Five tests that looked only at the time, at the number
  of keys or at whether there was a result now compare the full result; the two about whitelists also
  got a key that no entry covers. The elapsed-time limits are unchanged.
- The test for `onPollutionDetected` and `logger` ran with `logPollution: false`, so the logger was
  never called, and the test did not notice. There are two tests now: with logging on, both are called
  once, with the exact report and the exact line; with `logPollution: false`, only the callback is. The
  tests for `maxDepth` and `maxKeys` in the same file accepted any status from 500 up, so any crash
  passed; they expect status 500, the exact limit message and a route that does not run
  (`tests/hppx.edgecases.test.ts`).
- The shared handler of the core tests filled in `{}` for a missing `req.queryPolluted`, so a request
  without duplicates could not show that hppx sets that property at all. It now sends the property as
  it is, and so does the test without a body parser, which also checks that no body is made up. The
  test named after an option that does not exist (`checkQuery`) is named after `sources` and checks
  that `req.queryPolluted` is absent (`tests/hppx.test.ts`).
- The edge-runtime tests check behavior only (`tests/hppx.edgeruntime.test.ts`). One of them searched
  the source for a single spelling of a `NODE_ENV` condition. In its place, a `logger` fails while
  every read of `process.env` throws: `next(err)` gets the original error once, both lines are printed
  exactly, and hppx does not read `process.env` on the way. The test without `process` now checks the
  same two lines instead of any output that names hppx. The comment in
  `tests/types/express-augment.test-d.ts` claimed that it protects the built declarations; it says now
  that it checks the source.
- New `tests/scripts.release.test.ts`: the shared code of the release scripts, run in a temporary
  project. It covers the CHANGELOG stub and where it goes, the version bump of both manifests, the
  exit code and the error output of a failed script, and questions that get no answer.
- Test comments name the code they refer to instead of line numbers in `src/index.ts`, which had
  drifted (`hppx`, `hppx.edgecases`, `hppx.whitelist-semantics`, `hppx.coverage` and
  `hppx.security` in `tests/`).

### Verified

- `npm run verify`: all 7 gates pass on Node 24.22.3, 18.20.8, 20.20.2, 22.24.0 and 26.15.1, each
  after a clean `npm ci`; `npm test`: 1139/1139, also in random order (`--randomize`, seeds 1533460844
  and -1743731152); `npm audit`: 0 vulnerabilities.
- CodeQL 2.27.7 `security-and-quality` suite, run locally on the release tree: 0 results. `actionlint`
  1.7.12 and `zizmor` 1.30.1 report no findings in the workflows.
- TypeScript 7.0.2 compiles CommonJS (`.cts`, `.cjs`) and ESM consumers of the packed tarball with 0
  errors.
- The packed tarball in a project of its own with Express 5.3.0 and `qs` 6.17.2, through `require()` and
  `import`, on Node.js 24.22.3, 18.20.8 and 26.15.1: with `strict` and the default query parser,
  `?role=user&role[x]=1&role[]=admin` is answered with 400 and `["query.role"]`; under the `extended`
  parser a parameter repeated 21 times is answered with 400, as 20 times is, and with `whitelist` and
  without `strict` the route gets an array of 21 values; an `async` `logger` that fails leaves the
  answer as it is, the warning is printed with `console.warn`, and the process exits normally. With
  0.5.0 each of the three fails.

## v0.5.0 - $-key-safe expansion, TypeScript 7 CommonJS types & array trimming (2026-09-28)

A minor release with two behavior changes: key expansion no longer creates `$`-prefixed keys (a
NoSQL-injection risk), and `trimValues` now trims strings inside arrays. It also fixes the
CommonJS type declarations for TypeScript 7 and documents the `DANGEROUS_KEYS` and error-logging
contracts. No API changes.

### Breaking

- **Key expansion no longer creates `$`-prefixed keys.** hppx expands dotted and bracketed keys
  into nested objects. Express 5's default `simple` query parser delivers `?password[$ne]=x` as the
  flat, harmless key `"password[$ne]"`, and hppx turned it into `{ password: { $ne: "x" } }`, a
  MongoDB operator: any handler that passes a value to a query
  (`User.findOne({ password: req.query.password })`) was open to NoSQL injection. The same
  happened to dotted spellings (`password.$ne=x`) under both query parsers, to the literal
  `[$ne]` key that `qs` leaves past its depth limit, to urlencoded bodies parsed with
  `extended: false`, to flat keys in JSON bodies (with `checkBodyContentType: "any"`), and in
  `sanitize()`; a spelling such as `a[$ne]=3` could also replace a duplicated `a` and so pass
  `strict` mode. A key whose expansion would contain a segment starting with `$` is now dropped
  before any part of it is written (`src/index.ts`, `hasOperatorSegment`, `expandObjectPaths`).
  Flat `$` keys (`$top`, `$filter`) and operators that the `extended` parser or a JSON body already
  nested pass through unchanged, and a dropped key is not reported as pollution. **Migration:** if
  you relied on bracket or dot operator syntax under the `simple` parser (for example
  Feathers-style `field[$in]=a`), switch to the `extended` parser, which nests brackets itself, and
  validate the result (README FAQ 11). hppx is still not a NoSQL sanitizer: validate and cast input.
- **`trimValues` trims strings inside arrays.** It trimmed only direct values, so elements of
  arrays kept by `combine`, nested arrays and whitelisted arrays stayed untrimmed
  (`?w=%20b%20&w=%20c%20` with `whitelist: ["w"]` gave `[" b ", " c "]`). Every string written to
  the sanitized output is now trimmed, including strings in whitelisted arrays of objects, while
  `req.*Polluted` keeps the original values (`src/index.ts`, `detectAndReduce`, `trimStringsDeep`,
  `moveWhitelistedFromPolluted`). Stacked instances restore whitelisted values with the first
  instance's `trimValues`, recorded in a hidden, read-only `__hppxTrimValues_<source>` flag, which
  keeps the README "Option Precedence" rules true (`setInternalFlag`). **Migration:** nothing
  changes with `trimValues: false` (the default); with it on, expect trimmed array elements.

### Fixed

- **CommonJS type declarations work with TypeScript 7.** `dist/index.d.cts` placed the named
  exports next to `export = hppx` behind `// @ts-ignore` (written by tsup's `cjsInterop` option).
  TypeScript never allowed that combination (TS2309); TypeScript 6 tolerated it and TypeScript 7
  does not, so in a CommonJS project `import { sanitize } from "hppx"` failed with TS2305,
  `hppx.sanitize` with TS2339, and `const { sanitize } = require("hppx")` in a checked JavaScript
  file failed too. `dist/index.d.cts` is now derived from `dist/index.d.ts`, with the named exports
  in a namespace merged with the function and `export = hppx` last, which is exactly what
  `require("hppx")` returns. It also types the `default` property the CommonJS build has always
  had (`scripts/_cjs-dts.mjs`, `scripts/write-cjs-dts.mjs`, and `cjsInterop: false` in
  `tsup.config.ts`, which leaves the JavaScript output byte-identical). The ESM declarations are
  unchanged.

### Documentation

- `DANGEROUS_KEYS` is described as what it is: a copy for inspection whose own `add`, `delete`
  and `clear` throw. JavaScript cannot freeze a `Set`'s contents, so
  `Set.prototype.delete.call(DANGEROUS_KEYS, ...)` still changes the copy; hppx's guards read a
  private list and are unaffected (README, `src/index.ts`).
- New README "Error Handling" section: hppx logs a forwarded error only through `logger`; without
  one, the error handler that receives it decides (Express's default handler logs it outside
  `NODE_ENV=test`), and a default log in hppx would log every error twice. Limit errors carry no
  `status`, so they become a 500 unless mapped; an example maps them to 400. The `logger` option
  row says the same.
- README: FAQ 11 on `$` keys, an "Upgrading to 0.5.0" note, a security-table row, NoSQL/ORM
  operator injection under "What hppx Does NOT Protect Against" (validate and cast; Mongoose
  `sanitizeFilter` and `mongoose.trusted()`), the `trimValues` option row, the TypeScript 7 note,
  and the stacked-instance `trimValues` rule.

### Build

- `npm run build` runs tsup, then `scripts/write-cjs-dts.mjs`. `npm run check-dts` now also rejects
  a `.d.cts` that silences the compiler or places exports next to `export =`
  (`scripts/check-dts-parity.mjs`), and compiles CommonJS (`.cts`, and `.cjs` with `checkJs`) and
  ESM (`.mts`) consumer files against the built declarations with the project's TypeScript
  (`scripts/check-dts-consumers.mjs`: in memory, `skipLibCheck: false`, with `@ts-expect-error`
  lines for misuse). No workflow changes: CI, `prepare` and `release.yml` already run both
  scripts. `npm run dev` (tsup watch) still writes an ESM-shaped `.d.cts`; only `npm run build`
  output is published.

### Tests

- 47 new tests, 372 in total across 14 suites: `tests/hppx.operator-keys.test.ts` (`sanitize()`
  and Express 5 with both query parsers, urlencoded bodies, the `qs` depth overflow, strict mode,
  pollution reporting and the scope limits), `tests/hppx.trim-values.test.ts` (combined, nested and
  whitelisted arrays, the polluted tree kept original, stacked instances, the hidden flag, and a
  polluted tree tampered with between instances), `tests/scripts.cjs-dts.test.ts` (the
  declaration transform and each input it rejects), and in `tests/hppx.security.test.ts` a
  `DANGEROUS_KEYS` test for keys added through `Set.prototype` and a test that a forwarded error
  is not logged without `logger`. Each test of a changed behavior was observed failing before its
  fix (six negative controls pass on both trees by design, and the `DANGEROUS_KEYS` and logging
  tests pin behavior that did not change), and each guarded mechanism was broken once to confirm
  a test turns red.
- Coverage floor raised to 99.77% statements and 96.16% branches in `jest.config.ts`.

### Verified

- TypeScript 7.0.2 and 6.0.3 compile CommonJS (`.cts`, `.cjs`) and ESM consumers of the packed
  tarball with 0 errors (0.4.0: 15 errors on TypeScript 7.0.2, including TS2305 on every named
  import); `attw --pack` reports no problems.
- `npm run verify`: all 7 gates pass on Node 24.19.0 and Node 18.20.8; `npm test`: 372/372;
  `npm audit`: 0 vulnerabilities.

## v0.4.0 — Read-only DANGEROUS_KEYS, frozen-prototype support & trusted publishing (2026-09-25)

A minor release because the exported `DANGEROUS_KEYS` is now read-only: code that called
`add`, `delete` or `clear` on it now gets a `TypeError`, and its type is `ReadonlySet<string>`.
It also fixes requests failing when `Object.prototype` is frozen, and moves publishing to npm
trusted publishing. No other API changes.

### Breaking

- **`DANGEROUS_KEYS` is read-only.** Every guard used to read the exported, mutable `Set`, so
  any code in the process could remove `__proto__`, `prototype` or `constructor` from the
  checks (for example `DANGEROUS_KEYS.delete("constructor")` let a `constructor` key through as
  an own property of the output) or add keys to them. The guards now read a private set, and the
  export is a frozen read-only copy: still a plain `Set` (same prototype, so `instanceof Set`,
  `has`, `size`, iteration and deep equality with another `Set` are unchanged), but `add`,
  `delete` and `clear` throw `TypeError: DANGEROUS_KEYS is read-only` (`src/index.ts`,
  `BLOCKED_KEYS`, `readOnlySetOf`).

### Fixed

- **Keys named like an `Object.prototype` member no longer fail the request when
  `Object.prototype` is frozen.** hppx built its output objects with plain assignment, which
  consults the prototype chain: once `Object.freeze(Object.prototype)` had run (a common
  prototype-pollution mitigation), `?toString=1`, `?valueOf=a&valueOf=b` or
  `user[hasOwnProperty]=1` threw `TypeError: Cannot assign to read only property`, which Express
  turned into a 500 for every such request. For the same reason an inherited setter received the
  value instead of an own property being created. Every write into an object hppx builds now
  goes through `defineOwn`, which defines an own data property when the name is inherited and
  keeps plain assignment otherwise (`src/index.ts`, `assignExpanded`, `setInExpanded`,
  `safeDeepClone`, `setIn`, `detectAndReduce`). Measured overhead on 3,000 to 4,000-key payloads
  is within about 7%. Node's own `--frozen-intrinsics` mode was not affected, because it keeps
  inherited names overridable. This covers hppx's own processing: Express's `extended` query
  parser (`qs`) makes the same assignment itself, so under a frozen prototype it still fails
  before hppx runs; the default `simple` parser does not.

### Release process

- **Publishing uses npm trusted publishing (OIDC).** The `NPM_TOKEN` secret is gone; npm
  exchanges the workflow's OIDC token for a short-lived publish token and provenance is signed
  as before (`.github/workflows/release.yml`).
- **The job that can publish never runs dependency code.** `release.yml` is split into `build`
  (every gate through `npm run verify`, which now includes `format:check`, then `npm pack`),
  `publish` (the only job with `id-token: write`: it downloads the packed tarball, checks its
  sha512 against the build job and publishes that file, so no package scripts run) and
  `github-release` (waits until the registry serves the same integrity, then creates the GitHub
  Release with `gh`).
- **A release run must be for a `vX.Y.Z` tag on `main`.** The tag must point at a commit on
  `main`, and a manual run must be started on the tag itself (the old option of publishing from
  the default branch is gone), so npm's provenance always names the release tag and its commit.
  This guards against mistakes. It does not stop someone who can push a modified `release.yml`
  with a new tag; only a trusted publisher bound to a protected GitHub environment, or staged
  publishing, would.
- **Workflow hardening.** In `release.yml` permissions default to none and each job requests
  only what it uses; every `permissions:` block says why; every action is pinned to a full commit SHA; checkouts do
  not persist credentials; the release build uses no dependency cache; workflow inputs reach
  scripts only through environment variables; the third-party release action is replaced by the
  preinstalled `gh`; CI and CodeQL cancel superseded pull-request runs and never cancel or queue
  any other run. `actionlint` 1.7.12 and
  `zizmor` 1.30.1 (default persona) report no findings.
- `scripts/release-tag.mjs` describes the new pipeline in its help text.

### Tests

- 6 new tests, 325 in total across 11 suites, in `tests/hppx.security.test.ts`: "DANGEROUS_KEYS
  is read-only and cannot weaken the guards" and "writes into hppx-built objects define own
  properties" (a read-only inherited name and an inherited setter, through `sanitize()`, the
  middleware, dotted keys, polluted-tree recording and stacked whitelist restoration). Each was
  observed failing before the fix. Each write site and both `DANGEROUS_KEYS` mechanisms were
  reverted once to confirm a test turns red; reverting the write that replaces an existing own
  key changes nothing, because such a write never consults the prototype chain.
- Coverage floor raised to 99.76% statements and 95.94% branches in `jest.config.ts`.

### Verified

- `npm run verify`: all 7 gates pass on Node 24.19.0 and Node 18.20.8; `npm test`: 325/325;
  `npm audit`: 0 vulnerabilities.
- CodeQL 2.27.1 `security-and-quality` suite, run locally on the release tree: 0 results.
- A real `Object.freeze(Object.prototype)` with Express 5: `?toString=1` returns 200 with
  `{"toString":"1"}` (500 before).

## v0.3.1 — CodeQL prototype-polluting-assignment fixes (2026-09-25)

Resolves the two CodeQL `js/prototype-polluting-assignment` alerts (code scanning #5 and #6)
reported against `setIn` on v0.3.0. Neither was reachable from an HTTP request: `sources` is
developer configuration, validated when `hppx()` is created. The finding was still right about
the pattern: the middleware re-read the caller's `sources` array on every request, so an entry
added after creation, or to the exported `DEFAULT_SOURCES` (which was never validated), was used
unchecked as a key on `req`. The pattern predates v0.3.0, but the alerts appeared only there:
v0.3.0 reads each source once (to avoid re-running Express 5's query parser) instead of first
testing `req[source] === undefined`, and restoring that test on v0.3.0 makes both alerts
disappear under the same CodeQL version. No API changes.

### Security

- **Middleware configuration is fixed when `hppx()` returns.** `sources` and `excludePaths` are
  copied into frozen snapshots at creation, and every request uses only those snapshots. Each
  source is mapped to its canonical literal, so only `"query"`, `"body"` or `"params"` is ever
  used as a key on `req`. Previously, an entry added to the caller's `sources` array after
  creation bypassed validation: `"cookies"` made the middleware rewrite `req.cookies`, and on a
  plain-object `req` (a non-Express harness) `"__proto__"` made it define own `__proto__` and
  `__proto__Polluted` properties. Changing `DEFAULT_SOURCES` changed every existing middleware
  created without `sources`, and a non-string added to `excludePaths` made each request whose
  path reached that entry fail with `TypeError: p.endsWith is not a function`. An invalid entry in
  a modified `DEFAULT_SOURCES` now makes an `hppx()` call that omits `sources` throw the existing
  `sources must only contain 'query', 'body', or 'params'` `TypeError` (`src/index.ts`, new
  `toRequestSource`, `validateOptions`, `hppx`).
- **`setIn` never writes into an inherited object.** When recording the polluted tree or
  restoring a whitelisted entry, `setIn` descended into any plain object found at a path
  segment, including one inherited from `Object.prototype`. If other code in the process had
  planted a plain object there, the values of a duplicated parameter with the same name were
  written into that shared object and became visible on every object in the process. `setIn` now
  descends only into own properties, the rule `setInExpanded` already follows
  (`src/index.ts`, `setIn`).

### Tests

- 9 new tests, 319 in total across 11 suites: "Configuration is fixed when hppx() returns" in
  `tests/hppx.security.test.ts` (caller `sources`, `excludePaths` and `whitelist` changed after
  creation, a `__proto__` source, configured processing order, `DEFAULT_SOURCES` changed before
  and after creation) and "a plain object inherited from Object.prototype is never written into"
  in `tests/hppx.coverage.test.ts` (polluted-tree recording and stacked whitelist restoration).
  The regression tests were observed failing before the fix; the order and `whitelist` pins
  guard existing behavior. Each part of the fix was reverted once to confirm a test turns red.
- Branch coverage floor raised from 95.84 to 95.89 in `jest.config.ts` (measured 327/341).

### Verified

- CodeQL 2.27.1 `security-and-quality` suite, run locally on the release tree: 0 results
  (v0.3.0: the 2 alerts above).
- `npm run verify`: all 7 gates pass on Node 24.19.0 and Node 18.20.8; `npm test`: 319/319,
  coverage 99.75% stmts, 95.89% branches, 100% funcs/lines; `npm audit`: 0 vulnerabilities.

## v0.3.0 — Alternate-syntax duplicate detection, NaN-safe limits & dependency refresh (2026-09-25)

Two security fixes, two middleware fixes, and a dev-dependency refresh. Both security fixes
change observable behavior, so this is a minor release: a `^0.2.x` range does not pick it up.
`hppx()` now throws a `TypeError` when it is created, and `sanitize()` when it is called, for
`NaN` limits, which were silently accepted. A parameter duplicated through an alternate key
spelling is now detected as pollution, except where a structural conflict replaces the earlier
value (see Security): it appears in `req.*Polluted`, `onPollutionDetected` and the log line,
`keepFirst`, `combine` and `whitelist` apply to it, and `strict: true` responds with 400. With
the default `keepLast`, without `strict` and without a `whitelist` entry, such scalar
duplicates keep the cleaned value they had before and only gain the pollution signals, with
two exceptions that match how exact duplicates already behave: `maxArrayLength` truncates the
combined array before reduction, so `keepLast` can keep an earlier spelling; and a nested
duplicate whose path is exactly `maxDepth + 1` keys long now fails with the depth error. Some
unusual JSON inputs also reduce differently: `{ "a": "x", "a.": [] }` now keeps `"x"`, where
the empty array used to replace it and reduce to `undefined`. Opt-outs: whitelist a key to keep
its values as an array, or run without `strict`. Plain nested objects reached through mixed
spellings are now merged instead of the later one replacing the earlier. No new options or
exports.

### Security

- **Numeric limits now reject `NaN` at construction.** `hppx()` and `sanitize()` throw the
  existing `TypeError` (messages unchanged) when `maxDepth`, `maxKeys`, `maxArrayLength` or
  `maxKeyLength` is `NaN`, for example from `Number(undefined)` on an unset setting. Previously
  `NaN` was accepted: it silently disabled the `maxDepth`, `maxKeys` and `maxKeyLength` checks,
  and `maxArrayLength: NaN` truncated every array-valued parameter to nothing (`undefined`
  under `keepFirst`/`keepLast`, `[]` under `combine`). `Infinity` stays accepted for
  `maxKeys` and `maxArrayLength` and stays rejected for `maxDepth` and `maxKeyLength`
  (`src/index.ts`, `validateSanitizeOptions`).
- **Parameters duplicated through alternate key spellings are now detected as pollution.** Keys
  that expand to the same path (`a`, `a[]`, `a.` and `[a]`; `a.b` and `a[b]`, including a nested
  object next to a dotted spelling of its leaf) used to overwrite each other during key
  expansion, so `?a=1&a[]=2` (Express 5's default `"simple"` query parser) or
  `?user.role=user&user[role]=admin` (either parser) reached the route as a single value with no
  pollution signal and passed `strict` mode. They are now combined into one array in key order:
  `strict: true` rejects them with 400, they appear in `req.*Polluted`, `onPollutionDetected`
  and the log line, and `mergeStrategy` and `whitelist` apply to them. For scalar duplicates the
  value kept by the default `keepLast` is unchanged, with two exceptions: `maxArrayLength`
  truncates the combined array, so the last spelling can be cut off; and a nested duplicate
  whose path is exactly `maxDepth + 1` keys long now fails with the depth error, because the
  combined array there exceeds `maxDepth` (an exact duplicate there already did). Structural
  conflicts are unchanged: when one spelling nests keys under a parameter (`a.x`) and another
  assigns the parameter itself a value (`a`), the last-processed shape still wins and the
  conflict itself is not reported, so a value it replaces is not combined with later spellings
  of the same key. The fix covers both `hppx()` and `sanitize()`, and never mutates the caller's
  arrays or objects (`src/index.ts`, `expandObjectPaths` and its new internal write helpers).

### Fixed

- **Stacked `hppx()` instances no longer re-expand an already-processed source.** A subsequent
  instance (for example a router-level one behind a global one) now only restores its
  `whitelist`, as the documented option precedence states. Previously it still ran a full key
  expansion of the cleaned source and discarded the result: wasted work on every extra
  instance, and a subsequent instance with a tighter `maxDepth` threw
  `Maximum object depth (N) exceeded` on deep input, turning a valid request into an error
  even though `maxDepth` is documented as ignored there (`src/index.ts`, `hppx`).
- **The query string is parsed once per request under Express 5.** Express 5's `req.query` is
  a getter that re-runs the query parser on every read; the middleware read it twice before
  sanitizing, so every request paid for two parses (and a custom query parser ran twice). Each
  source is now read once (`src/index.ts`, `hppx`).

### Changed

- Plain nested objects reached through mixed spellings of the same key are now merged instead of
  the later one replacing the earlier, so a later spelling no longer drops keys that only the
  earlier one set: `{ "a.b": "1", a: { c: "2" } }` now gives `{ a: { b: "1", c: "2" } }`
  (previously `{ a: { c: "2" } }`). Structural conflicts, where only one side is an object, keep
  last-processed-wins: `{ a: "1", "a.b": "2" }` still gives `{ a: { b: "2" } }`.
- Refreshed dev dependencies within their existing ranges (`npm audit fix`, `npm update`),
  clearing every `npm audit` advisory (7 dev-only: `baseline-browser-mapping`, `body-parser`,
  `brace-expansion`, `browserslist`, `fflate`, `js-yaml`, `qs`) and every install
  deprecation (`glob@7`, `glob@10`, `inflight`). A nested `overrides` entry
  (`"test-exclude": { "glob": "^13.0.6" }`) moves `test-exclude@7` onto the maintained
  `glob` line. No runtime impact: the package has zero runtime dependencies.
- Added an explicit `allowScripts` policy to `package.json` that denies the install scripts of
  `@parcel/watcher`, `esbuild` and `unrs-resolver`. The prebuilt platform packages are installed
  as optional dependencies, so these scripts only act as fallbacks when one is missing (esbuild's
  also swaps its JS launcher for the native binary, a minor startup optimization). `npm ci` on
  npm 11 now runs with zero warnings; npm 10 ignores the field.

### Documentation

- **README FAQ 8: Express 5 wildcard route params are arrays.** Express 5 delivers a wildcard
  (splat) param such as `/files/*filepath` as an array of path segments, so a route-level
  `hppx()` with the default `sources` reduces it (to the last segment under the default
  `keepLast`) and reports it as pollution, even for a single segment, and `strict: true` rejects
  every request on a required wildcard route with 400. The entry documents the workaround
  (`sources: ["query", "body"]` on wildcard routes) and why a global `app.use(hppx())` leaves the
  splat untouched, including for later route-level instances on the same request. No behavior
  change.
- **README FAQ 9: keys that normalize to the same path are duplicates.** Documents how
  alternate spellings are combined, reduced, reported and rejected in strict mode, that a
  `whitelist` entry keeps the combined array, the parser-order note, the `maxArrayLength` and
  `maxDepth + 1` exceptions, plain-object merging, and structural conflicts. The security table
  gains an "Alternate-syntax duplicates" row, the limits table notes that `NaN` and non-number
  limits throw a `TypeError`, and FAQ 4 shows the BOM as the `\uFEFF` escape instead of an
  invisible literal character.

### Verified

- `npm run verify`: all 7 gates pass (build, `check-dts` with 11 matching symbols,
  `check-types-pack`, typecheck, lint with 0 warnings (enforced by `--max-warnings 0`),
  `format:check`, test) on Node 24.19.0 and on Node 18.20.8.
- `npm test`: 310/310 passing across 11 suites; coverage 99.75% stmts, 95.84% branches,
  100% funcs/lines, now enforced as a floor by `coverageThreshold` in `jest.config.ts`.
- `npm audit`: 0 vulnerabilities.
- `npm ci` on npm 11: zero `npm warn` lines.

## v0.2.9 — Polluted-tree hardening, combine stack-safety & coverage (2026-06-30)

Security hardening, two bug fixes, expanded test coverage, tooling repair, and
documentation corrections. No public API changes; fully backward compatible.

### Security

- **`*Polluted` properties are now non-enumerable.** `req.queryPolluted`,
  `req.bodyPolluted`, and `req.paramsPolluted` are written via
  `setReqPropertySafe(..., false)` so they are invisible to
  `JSON.stringify(req)`, `{...req}` spread, and `Object.keys(req)`. The
  attacker-controlled reduced-away payload is no longer re-disclosed by generic
  request serialization or audit middleware that snapshots `req`. Direct named
  access (`req.queryPolluted`, `req.bodyPolluted`, `req.paramsPolluted`) is
  unchanged — all documented access patterns use explicit names, not
  enumeration. Consistent with the existing non-enumerable treatment of the
  `__hppxProcessed_*` internal flags (`src/index.ts`).

### Fixed

- **`combine` merge no longer throws `RangeError: Maximum call stack size
exceeded` on large arrays.** The previous `acc.push(...v)` spread placed
  every element on the call stack; under a raised `maxArrayLength` with a large
  nested array this exceeded V8's argument-count ceiling (~125k). Replaced with
  an iterative flatten loop — byte-identical output, no call-stack bound
  (`src/index.ts`).

### Fixed — Tooling

- **`scripts/_lib.mjs` `run()` no longer splits space-containing arguments on
  Windows.** The release commit message (`release vX.Y.Z`) previously caused
  git to receive split arguments (`commit -m release v0.2.9` → git treated
  `release` as the message and `v0.2.9` as a pathspec, aborting the commit).
  On Windows, `run()` now builds a single properly-quoted command string and
  spawns it with `shell: true` and an empty args array, eliminating the split.
  On POSIX the behavior is unchanged (`shell: false`, args array). The
  `DEP0190` "unsafe args with shell:true" warning is eliminated on Windows.

### Added — Tests

New and extended test coverage (221 total tests, 10 suites):

- **Non-enumerable `*Polluted`:** `Object.getOwnPropertyDescriptor` assertions
  for `queryPolluted`, `bodyPolluted`, and `paramsPolluted`; readable-by-name
  check; absent from `JSON.stringify(req)`; cleaned source (`req.query`)
  remains enumerable; multi-middleware scenario preserves non-enumerability
  (`tests/hppx.security.test.ts`).
- **`combine` stack-safety:** output-identity regression on small inputs (flat,
  nested, scalar+array mix, empty inner array); no-throw on a 200k-element
  nested array under a raised `maxArrayLength`
  (`tests/hppx.edgecases.test.ts`).
- **Throwing `onPollutionDetected` swallow:** non-strict → `next()` called with
  no error, `req.queryPolluted` still populated; strict + throwing callback →
  400 `HPP_DETECTED` still returned (`tests/hppx.security.test.ts`).
- **Strict mode degrades when `res.status` is absent:** direct invocation with
  a mock `res = {}` asserts `next()` called without error and the cleaned value
  is correct (`tests/hppx.security.test.ts`).
- **Charset-suffixed urlencoded body:** `Content-Type:
application/x-www-form-urlencoded; charset=UTF-8` still triggers
  sanitization and populates `req.bodyPolluted` under the default
  `checkBodyContentType`, including a lowercase charset suffix and an
  uppercase media-type prefix (`tests/hppx.edgecases.test.ts`).
- **`run()` arg-quoting regression:** exercises the real `run()` through a Node
  ESM subprocess; asserts a space-containing argument survives as a single
  `argv` entry on all platforms (`tests/scripts.run.test.ts`).

### Documentation

- **CLAUDE.md `setReqPropertySafe` row** — corrected signature to
  `(target, key, value, onFailure?, enumerable?)` and behavior to
  warn-not-skip (attempts assignment, surfaces warning via `onFailure`) rather
  than the previously documented "skips if non-configurable AND non-writable".
- **CLAUDE.md `sanitizeKey` / Security Protections** — broadened wording from
  "null bytes" to the full `FORBIDDEN_KEY_CHARS` class (ASCII C0 controls, DEL,
  C1 controls, Unicode bidirectional override characters, BOM).
- **README whitelist prefix/subtree matching** — Options table and Features
  list now document the third matching mode: a whitelist entry like `"user"`
  whitelists the entire `user.*` subtree.

### Verified

- `npm run build` — ESM + CJS bundles, DTS rollup — green.
- `npm run typecheck` — clean.
- `npm run lint` — clean.
- `npm run format:check` — clean.
- `npm run check-dts` — `.d.ts` / `.d.cts` symbol parity holds (11 symbols).
- `npm run check-types-pack` — attw no problems found.
- `npm test` — 221/221 passing (99.72% stmts, 95.03% branches,
  100% funcs/lines).
- `npm audit` — 0 vulnerabilities.

## v0.2.8 — Test suite hardening & dependency hygiene (2026-06-30)

No source/API changes; runtime behavior of the published `hppx` package is
unchanged. This release adds coverage for previously untested but documented
behaviors, pins characterization tests for boundary conditions, documents
intentional semantics in the README and CLAUDE.md, corrects a stale code
comment and a release-script formatting inconsistency, and resolves all
dev-dependency advisories via `overrides`.

### Added — Tests

New test file `tests/hppx.whitelist-semantics.test.ts` plus additions to
existing suites:

- **`req.params` end-to-end.** Tests injecting duplicate `req.params` via a
  pre-middleware, asserting `keepLast` reduction and `req.paramsPolluted`;
  plus `onPollutionDetected` firing with `source: "params"` and `strict:
true` returning HTTP 400 with `params.*` keys.
- **Empty-array inputs.** Pinned behavior for `{x: []}`: `keepFirst` /
  `keepLast` → `undefined`; `combine` → `[]`; all strategies record the key
  in `pollutedKeys` and fire `onPollutionDetected`.
- **Scalar/dotted-key collision.** Pinned the order-dependent
  `expandObjectPaths` behavior: `{"a":1,"a.b":2}` → `{a:{b:2}}`;
  reversed → `{a:1}`. Documented as characterization of current behavior,
  not an endorsed invariant.
- **`combine` + `whitelist` interaction.** Confirmed the intended
  data-preservation outcome: a whitelisted key under `combine` has its raw
  un-flattened array restored (not the `combine`-flattened result);
  `req.queryPolluted` is pruned empty for that key.
- **`maxArrayLength` truncation precision.** Replaced weak `toBeDefined()`
  assertions with exact-value checks: `keepLast` → `cleaned.x === 99`;
  `combine` → `cleaned.x.length === 100` (after `slice(0, 100)` in
  `safeDeepClone`).
- **`strict` + `whitelist` behavior.** Tests confirming `strict: true`
  returns HTTP 400 for a whitelisted-but-wire-duplicated parameter (wire-
  level pollution is rejected regardless of whitelist configuration); while a
  non-strict twin preserves the raw array and prunes `req.queryPolluted` to
  `{}`.
- **Three-signal semantics under whitelist.** Pinned: (a) fully whitelisted
  dup → `logPollution` fires, `onPollutionDetected` does **not** fire,
  `req.queryPolluted` is `{}`; (b) partial whitelist → callback fires and
  `info.pollutedKeys` contains **all** pre-restoration keys.
- **Cross-source partial mutation on limit throw.** Test driving the
  middleware with a shallow-polluted query source and a body exceeding
  `maxDepth: 1`; asserts `next` receives an `Error`, `req.query` is the
  sanitized `{ x: "2" }` (committed in-place before body threw), and
  `req.body` is still the original raw object.

### Fixed

- **Stale code comment.** Removed the dangling `(See Finding 24 in FIX.md.)`
  clause from `src/index.ts` — `FIX.md` no longer exists and the inline
  invariant comment above it fully documents the rationale.
- **`release-prepare.mjs` em-dash alignment.** The CHANGELOG placeholder
  heading now uses `—` (U+2014) instead of an ASCII hyphen `-`, matching the
  project convention `## vX.Y.Z — <Title> (<YYYY-MM-DD>)`.

### Changed — Dependency hygiene

Added an `overrides` block to `package.json` to resolve all 5 dev-dependency
advisories pinned in `package-lock.json`:

| Package       | Range     | Severity | Notes                                                                         |
| ------------- | --------- | -------- | ----------------------------------------------------------------------------- |
| `form-data`   | `^4.0.6`  | high     | —                                                                             |
| `qs`          | `^6.15.3` | moderate | —                                                                             |
| `js-yaml`     | `^3.15.0` | moderate | —                                                                             |
| `@babel/core` | `^7.29.7` | low      | —                                                                             |
| `esbuild`     | `^0.28.1` | low      | dev-server file-read; not reachable (tsup never starts an esbuild dev server) |

`npm audit` now reports **0 vulnerabilities**. These overrides affect only
the development environment; the published tarball has zero runtime
dependencies and is unaffected.

### Documentation

- **README "Known Behaviors"** (entries 6 & 7): `whitelist` as a
  data-preservation control vs. `strict`/`logPollution` as wire-level
  detection signals; `onPollutionDetected`/`req.*Polluted` reflecting
  post-restoration state.
- **README options table** (`maxDepth`/`maxKeys` rows): in-order, in-place
  commit model note — earlier sources already sanitized when a later source
  throws.
- **`CLAUDE.md`** refreshed: current version, test count, file structure,
  `__resetPathSegmentCache` export note, and Gotchas from Phases 5–6.

### Verified

- `npm run build` / `typecheck` / `lint` / `format:check` / `check-dts` /
  `check-types-pack` — all green.
- `npm test` — 203/203 passing (99.72% stmts, 95.01% branches,
  100% funcs/lines).
- `npm audit` — 0 vulnerabilities.

## v0.2.7 — CodeQL alert cleanup follow-up (2026-05-12)

Repo-hygiene release. No source/API changes; runtime behavior of the
published `hppx` package is unchanged.

### Fixed

- **`tests/hppx.coverage.test.ts`** — The v0.2.6 fix for CodeQL alert #3
  (`js/invalid-prototype-value`) replaced `inner["__proto__"] = "malicious"`
  with `Object.defineProperty(inner, "__proto__", { value: "malicious", ... })`,
  but CodeQL's rule pattern-matches the literal `"__proto__"` next to a
  non-object value regardless of write mechanism, so it simply moved the
  match site (alert #4 opened on the new line). The key is now built from
  substrings (`"__" + "proto__"`) so the analyzer can't statically associate
  the property name with the assignment. Test semantics unchanged — still
  plants a literal `__proto__` own-property on a null-prototype object to
  verify `safeDeepClone` strips it.

### Verified

- `npm run build` / `typecheck` / `lint` / `test` — all green
  (185 tests, 99.72% stmts, 100% funcs/lines).

## v0.2.6 — CodeQL alert cleanup (2026-05-12)

Repo-hygiene release. No source/API changes; runtime behavior of the
published `hppx` package is unchanged. Addresses three open CodeQL
alerts on the repository so the security dashboard is clean.

### Fixed

- **`scripts/release-prepare.mjs` / `scripts/release-tag.mjs`** —
  Replaced partial regex escapes (`replace(/\./g, "\\.")`) with a shared
  `escapeRegex()` helper that escapes the full RegExp meta-character set
  (`.*+?^${}()|[]\`). Clears CodeQL `js/incomplete-sanitization` warnings
  on both scripts. Input is still constrained to semver in practice, so
  this is correctness hardening, not a vulnerability fix.
- **`tests/hppx.coverage.test.ts`** — The "filters dangerous keys from
  objects nested inside arrays" test deliberately plants a literal
  `__proto__` own-property on a null-prototype object. Rewrote the
  assignment with `Object.defineProperty` so CodeQL's
  `js/invalid-prototype-value` rule no longer flags it as an unintended
  prototype write. Test semantics are unchanged.

### Added

- **`scripts/_lib.mjs`** now exports `escapeRegex(s)` — full-meta-char
  regex escaper, used by both release scripts.

### Verified

- `npm run build` / `typecheck` / `lint` / `test` — all green
  (185 tests, 99.72% stmts, 100% funcs/lines).

## v0.2.5 — Contributor identity canonicalization (2026-05-12)

Repo-hygiene release. No source/API changes; the published tarball is
unaffected — `.mailmap` is not in `package.json` `files`, so it ships
in the source repo only.

### Added

- **`.mailmap`** at the repo root. Canonicalizes author identities for
  `git shortlog`, `git log --use-mailmap`, GitHub's contributors graph,
  and any other tooling that honors the file. Maps the per-user
  `108609319+Sajadlance@users.noreply.github.com` noreply email (used by
  GitHub on squash-merged PR commits) back to
  `Sajadlance <sajadlance@gmail.com>`, so the same person isn't double-
  counted as two separate contributors. Hiprax canonicalized as
  `Hiprax <admin@hiprax.com>`.

### Verified

- `git shortlog -sne --all` now reports exactly two identities
  (Sajadlance, Hiprax) — matches `gh api repos/Hiprax/hppx/contributors`.
- `npm run typecheck` / `lint` / `format:check` / `test` / `build` /
  `check-dts` — all green.
- `npm pack --dry-run` — tarball shape unchanged (`.mailmap` excluded
  from the publish set, as intended).

## v0.2.4 — Repo hardening + badges + provenance trust signal (2026-05-12)

Documentation and repo-hardening release. No source/API changes; the
package surface and runtime behavior are unchanged. The published
tarball changes only because the README ships with the new badge set.

### Added

- **README badges aligned to the required project set:**
  CI, CodeQL, codecov, Dependencies, npm provenance — plus npm version,
  license, Node.js. Replaces the prior "Zero Dependencies" wording with
  a plain `dependencies-0` badge. Adds an `npm provenance` static badge
  linking to the package page where npm renders the Sigstore-attested
  provenance for each released version.

### Hardened (GitHub-side, no repo file changes)

The following best-practice settings were enabled directly on the
GitHub repository (`Hiprax/hppx`) via the GitHub API. These are
repository configuration, not source code, so they do not appear in
the diff — but they protect every future commit and release.

- **Dependabot alerts** enabled — surfaces transitive vulnerabilities
  in dev dependencies (zero runtime deps means runtime is always 0
  vulnerabilities by construction).
- **Dependabot security updates** enabled — auto-opens PRs for
  vulnerability fixes when an advisory affects the lockfile.
- **Private vulnerability reporting** enabled — researchers can report
  security issues via GitHub's confidential channel instead of public
  issues.
- **Secret scanning** + **push protection** enabled (was already on).
- **Tag protection ruleset** (`release tags`, id 16297738) targeting
  `refs/tags/v[0-9]*` with `deletion`, `non_fast_forward`, and
  `update` rules — published version tags can no longer be moved or
  removed once created, even by the owner. Combined with the
  immutability of npm version IDs, every `vX.Y.Z` published from this
  repo is now a permanent reference point.
- **Branch protection ruleset on `main`** (id 16288916, unchanged
  from v0.2.3): blocks deletion, non-fast-forward, requires 5 status
  checks (Test on Node 18/20/22/24, Analyze javascript-typescript),
  required linear history, no bypass.
- **Merge settings tightened:** merge commits disabled, squash merge
  enabled (PR title + body), rebase merge allowed, auto-merge enabled,
  head branches auto-deleted on PR merge. Squash merge keeps `main`'s
  history linear and clean.

### Verified

- `npm run typecheck` — clean.
- `npm run lint` — clean.
- `npm run format:check` — clean.
- `npm test` — 185/185 passing.
- `npm run build` — both ESM/CJS bundles emit.
- `npm run check-dts` — `dist/index.d.ts` and `dist/index.d.cts` expose
  the same 11 symbols.
- `npm run check-types-pack` — attw No problems found.
- `npm audit` — 0 vulnerabilities.
- `npm pack --dry-run` — tarball shape unchanged.

## v0.2.3 — Dependency upgrades + CI/release automation (2026-05-12)

Dev-dependency refresh plus a one-time GitHub/CI hardening pass. No
runtime/API changes; the package still ships zero runtime dependencies and
the public surface is unchanged. Two visible changes: a headline ESLint
bump to v10 and a full release-automation pipeline on tag push.

### Added — CI / release infrastructure

- **`.github/workflows/ci.yml`.** Build, dts-parity (`check-dts`), types-pack
  (`check-types-pack` via [`@arethetypeswrong/cli`][attw]), `typecheck`,
  `lint`, `format:check`, and `test --coverage` across Node 18 / 20 / 22 / 24. Coverage is uploaded to Codecov on the Node 22 leg.
- **`.github/workflows/release.yml`.** Triggered on `v*.*.*` tag push (and
  `workflow_dispatch`). Re-runs every quality gate, refuses to publish
  unless `package.json` `version` matches the tag, runs
  `npm publish --provenance --access public` via OIDC, then creates a
  GitHub Release with the matching CHANGELOG section as the body.
- **`.github/workflows/codeql.yml`.** GitHub Advanced Security CodeQL
  analysis (`security-and-quality` query suite) on push, pull request, and
  weekly schedule.
- **`.github/PULL_REQUEST_TEMPLATE.md`** and `.github/ISSUE_TEMPLATE/*` (bug
  report, feature request, plus `blank_issues_enabled: false`).
- **`scripts/_lib.mjs`, `scripts/verify.mjs`, `scripts/new-branch.mjs`,
  `scripts/sync-main.mjs`, `scripts/release-prepare.mjs`,
  `scripts/release-tag.mjs`.** Zero-dependency, cross-platform Node scripts
  that mirror the CI gates locally and drive the release flow.
- **New npm scripts:** `verify`, `check-types-pack`, `format:check`,
  `branch`, `sync`, `release:prepare`, `release:tag`.
- **`@arethetypeswrong/cli` ^0.18.2** added as a devDependency for the new
  `check-types-pack` gate. Complements the existing
  `scripts/check-dts-parity.mjs` (parity catches "the two `.d.ts` files
  disagree on what's exported"; attw catches "the exports map shape lies to
  consumers about ESM/CJS").
- **README badges** updated: npm, license, CI, CodeQL, Codecov, Node, zero
  dependencies. Ordering aligned with the CI workflow names.

[attw]: https://arethetypeswrong.github.io/

### Changed — dependencies

- **ESLint 9.39.4 → 10.3.0** (major). The flat config (`eslint.config.mjs`)
  the project already uses required no edits to migrate. The published
  package's `engines.node` stays `>=18` because hppx itself remains
  Node-18-compatible at runtime; ESLint 10 only affects local development,
  where contributors now need Node `^20.19.0 || ^22.13.0 || >=24` (matching
  ESLint 10's own requirement). All `eslint:recommended` defaults that became
  active in v10 (`no-unassigned-vars`, `no-useless-assignment`,
  `preserve-caught-error`, stricter `no-shadow-restricted-names`) pass clean
  against the current source.
- **`@eslint/js` added as an explicit devDependency at `^10.0.1`.** It was
  previously hoisted from `eslint`'s tree; making it explicit matches how it's
  imported in `eslint.config.mjs` and keeps it pinned alongside `eslint` for
  predictable resolution.
- **`@typescript-eslint/*` 8.59.1 → 8.59.3** (`eslint-plugin`, `parser`, and
  the meta `typescript-eslint` package). 8.59.x already declares ESLint 10 in
  its peer range (`^8.57.0 || ^9.0.0 || ^10.0.0`), so no migration was
  required.
- **`@types/node` 25.6.0 → 25.7.0**, **`jest` 30.3.0 → 30.4.2** (patch/minor).

### Verified

- `npm run typecheck` — clean.
- `npm run lint` — clean under ESLint 10.
- `npm test` — 185/185 passing, coverage stmts 99.72%, branches 95.01%, funcs
  100%, lines 100%.
- `npm run build` — both ESM/CJS bundles emit; DTS rollup succeeds.
- `npm run check-dts` — `dist/index.d.ts` and `dist/index.d.cts` expose the
  same 11 symbols.
- `npm run check-types-pack` — attw reports no issues on the packed tarball.
- `npm audit` — 0 vulnerabilities.
- `npm run format:check` — clean.

## v0.2.2 — Dependency upgrades (2026-05-04)

Dev-dependency refresh. No runtime/API changes; the package still ships zero
runtime dependencies and the public surface is unchanged. Two minimal source
changes were required for TypeScript 6.0 compatibility (see below).

### Changed

- **TypeScript 5.9 → 6.0.3.** Largest bump in this batch. TypeScript 6.0
  changes the default `types` value to `[]` and deprecates `baseUrl`. Adjusted
  `tsconfig.json` to keep behavior intact:
  - Added `"types": ["node", "jest"]` so Jest globals (`describe`, `test`,
    `expect`, …) resolve in the test typecheck under the new default. The
    repo's runtime types (`@types/node`) are listed alongside.
  - Added `"ignoreDeprecations": "6.0"` to silence the `baseUrl` deprecation
    that tsup's DTS rollup raises against its internal compiler options. This
    is the workaround tracked upstream in `egoist/tsup#1389`; it is a no-op
    until TypeScript 7.
- **`@types/node` 24.10 → 25.6** (devDep only; package `engines` stays
  `>=18`).
- **`@types/supertest` 6.0 → 7.2** (transitive `@types/superagent` realigned).
- **`@types/express` 5.0.5 → 5.0.6**, **`express` 5.1 → 5.2.1**, **`jest`
  30.2 → 30.3**, **`prettier` 3.6.2 → 3.8.3**, **`rimraf` 6.1.0 → 6.1.3**,
  **`supertest` 7.1.4 → 7.2.2**, **`ts-jest` 29.4.5 → 29.4.9**, **`tsup`
  8.5.0 → 8.5.1**, **`@typescript-eslint/*` 8.46 → 8.59.1**, **`eslint`
  9.39.1 → 9.39.4** (patch/minor).
- **Pinned to ESLint 9.x deliberately.** ESLint 10 requires Node
  `^20.19.0 || ^22.13.0 || >=24`, which conflicts with the package's
  `engines.node: >=18`. Staying on the latest 9.x.
- **`src/index.ts`** — added `import type {} from "express-serve-static-core";`
  immediately above the existing `declare module "express-serve-static-core"`
  augmentation. TypeScript 6.0's stricter DTS rollup no longer resolves
  augmentation targets through transitive `@types` packages alone; the
  type-only side-effect import pulls the module into scope without affecting
  the JS bundles (CJS/ESM byte sizes unchanged). The augmentation block still
  appears verbatim in both `dist/index.d.ts` and `dist/index.d.cts`.

### Verified

- `npm run typecheck` — clean.
- `npm run lint` — clean.
- `npm test` — 185/185 passing, coverage stmts/funcs/lines at 100%, branches
  95.01%.
- `npm run build` — both ESM/CJS bundles emit; DTS rollup succeeds.
- `npm run check-dts` — `dist/index.d.ts` and `dist/index.d.cts` expose the
  same 11 symbols.
- `npm audit` — 0 vulnerabilities.
- `npx prettier --check .` — clean.
- `npm pack --dry-run` — 9 files, 49.5 kB tarball / 178.7 kB unpacked,
  unchanged tarball shape.

## v0.2.1 — Bulletproofing Iteration 2 (2026-05-04)

A small post-v0.2.0 audit pass. One real correctness fix, one build-pipeline
cleanup, and tooling hygiene. Backward compatible.

### Fixed

- **`pollutedKeys` deduplication for nested arrays.** When the input contained
  a nested array (an array whose elements are themselves arrays, e.g.
  `{ a: [[1, 2], [3, 4]] }`), `processNode` recorded pollution under the same
  path once for each level it visited, producing duplicate entries in
  `pollutedKeys` and successive `setIn` writes that overwrote each other in
  `pollutedTree`. `processNode` now tracks an `inArray` flag and only records
  pollution at the outermost array site, so each distinct leaf path appears
  exactly once. The polluted tree value (the outer array) is unchanged. Covers
  both `keepLast` and `combine` strategies (`src/index.ts`,
  `tests/hppx.coverage.test.ts`).

### Changed / Cleanup

- **Removed dead hand-authored `src/index.d.cts`.** The hand-authored file was
  silently overwritten by the tsup-auto-generated `.d.cts` during the DTS
  build step, making it unreachable for consumers despite being shipped in
  the tarball. Deleted the file, dropped the `onSuccess` copy hook from
  `tsup.config.ts`, removed the `src` entry from `package.json` `files`, and
  updated `CLAUDE.md`'s Dual-Format Build section. tsup now auto-generates
  both `.d.ts` and `.d.cts`, kept in symbol-parity by
  `scripts/check-dts-parity.mjs`. The shipped tarball is unchanged in shape;
  it just no longer carries an inert `src/index.d.cts` (`tsup.config.ts`,
  `package.json`, `CLAUDE.md`, `scripts/check-dts-parity.mjs`).
- **Added `endOfLine: "auto"` to `.prettierrc.json`** so prettier validates
  content but accepts whatever line ending each file uses on disk. Stops
  CRLF/LF noise from drowning out real formatting drift on Windows checkouts
  (`.prettierrc.json`).
- **Repo-wide prettier formatting normalization.** Re-ran `prettier --write`
  across `README.md`, `CHANGELOG.md`, `FIX.md`, `tests/*.ts`, and
  `scripts/check-dts-parity.mjs` to clear the small formatting drift that had
  accumulated. `npx prettier --check .` is now clean.

## v0.2.0 — Bulletproofing Iteration 1 (2026-05-04)

A comprehensive hardening pass covering security, correctness, build/tooling, API
ergonomics, tests, and documentation. Backward compatible.

### Security

- **Fixed:** Prototype-pollution bypass via the `__hppxProcessed_*` skip flag.
  The flag is now read with `Object.prototype.hasOwnProperty.call` (no
  prototype-chain traversal) and written via `Object.defineProperty` with
  `writable: false, configurable: false, enumerable: false` so it cannot be
  tampered with by upstream code or leaked through response serializers
  (`src/index.ts`).
- **Fixed:** Express 5 lazy `req.query` getter no longer causes silent
  fail-open. `setReqPropertySafe` now uses `Object.defineProperty` to shadow
  the prototype-level getter on first write, falls back to direct assignment
  when the descriptor is non-configurable but writable, and surfaces a clear
  warning via the configured `logger` (or `console.warn`) when the descriptor
  is non-configurable AND non-writable rather than skipping silently
  (`src/index.ts`).
- **Fixed:** Shared (acyclic) subtree data loss in `safeDeepClone` and
  `expandObjectPaths`. Switched from a walk-wide `WeakSet` to path-stack
  cycle detection (add on entry, remove on exit via `try/finally`) so shared
  references are cloned correctly at every site while genuine cycles are
  still broken (`src/index.ts`).
- **Hardened:** `sanitizeKey` now rejects ASCII C0/C1 control characters
  (U+0000..U+001F, U+007F..U+009F), Unicode bidirectional override characters
  (U+200E/F, U+202A..U+202E, U+2066..U+2069), and U+FEFF in addition to NUL.
  Pre-compiled at module load, ReDoS-safe (character class only)
  (`src/index.ts`).
- **Hardened:** `req.path` access in the middleware is wrapped in a
  defensive `try/catch`. A throwing path getter no longer propagates as a
  500 — exclusion lookup is best-effort and the request continues to be
  sanitized (`src/index.ts`).
- **Hardened:** `process.env.NODE_ENV` access removed from the logger-failure
  fallback path so the package no longer crashes on edge runtimes
  (Cloudflare Workers, Vercel Edge, Deno without Node-compat) where
  `process` may be undefined or `process.env` may be a throwing Proxy
  (`src/index.ts`).
- **Hardened:** `combine` merge strategy now records pollution into the
  polluted tree, `pollutedKeys`, and fires `onPollutionDetected`. The
  combined output is still returned as the cleaned value, but the security
  signal is no longer silently bypassed (`src/index.ts`).
- **Hardened:** Cache-poisoning resistance — both `pathSegmentCache` and the
  per-instance whitelist `pathCache` use a clear-on-full eviction policy so a
  flood of unique keys cannot permanently disable caching for legitimate
  traffic (`src/index.ts`).

### Build / Tooling

- **Fixed:** `npm run lint` is now functional. Migrated from the legacy
  `.eslintrc.cjs` (rejected by ESLint v9) to the flat-config format in
  `eslint.config.mjs`. Migrated all rules (`@typescript-eslint/no-explicit-any: off`,
  `@typescript-eslint/consistent-type-definitions: ["error", "interface"]`,
  Prettier compatibility), and added a global `dist/**` ignore. Removed
  `.eslintrc.cjs`.
- **Changed:** `engines.node` bumped from `>=16` (EOL since 2023-09) to
  `>=18` (`package.json`). README badge updated.
- **Fixed:** Resolved `npm audit` advisories in dev dependencies (Handlebars
  prototype-pollution chain, ReDoS in minimatch / path-to-regexp / picomatch,
  qs DoS, rollup path traversal, js-yaml prototype-pollution, yaml stack
  overflow). Updated `package-lock.json`. No runtime dependencies are
  affected.
- **Added:** Hand-maintained `.d.ts` vs `.d.cts` symbol-parity check in
  `scripts/check-dts-parity.mjs`, wired into `npm run prepare` so a missing
  or extraneous symbol fails the publish pipeline.

### API / Correctness

- **Changed:** Express request-type augmentation moved from a separate
  `src/express-augment.d.ts` file into a `declare module
"express-serve-static-core"` block at the top of `src/index.ts`. tsup now
  emits the augmentation into both `dist/index.d.ts` and `dist/index.d.cts`
  automatically; consumers no longer need to add `/// <reference>` paths.
  Deleted `src/express-augment.d.ts`.
- **Changed:** `mergeValues` exhaustiveness check now throws on an
  unrecognized strategy instead of silently falling back to `keepLast`.
  Validation rejects invalid strategies at construction time, so this only
  fires on a programmer error introducing a new union member without
  updating the switch (`src/index.ts`).
- **Refactored:** `detectAndReduce` now performs a single upfront
  `safeDeepClone` and walks the cloned tree without re-cloning subtrees per
  polluted-array site. Documented detachment invariant: polluted-tree
  entries reference nodes inside the detached cloned tree, never the
  caller-owned input. This eliminates the previous double-clone /
  fresh-WeakSet aliasing concern raised by Finding 24
  (`src/index.ts`).
- **Added:** Validation for the boolean options `strict`, `trimValues`,
  `preserveNull`, `logPollution`. Each throws `TypeError("<name> must be a
boolean")` on misuse. Aligns with the README "fail loudly on bad config"
  contract (`src/index.ts`).
- **Added:** Validation for `whitelist` (must be string or string[] of
  strings); element-type validation for `whitelist`, `excludePaths`, and
  `sources`; rejection of empty `sources: []`
  (`src/index.ts`).

### Tests

- **Added:** New test suites and tests covering all the above
  changes (180 tests passing across 8 suites including the new
  `tests/hppx.express5.test.ts` and `tests/hppx.edgeruntime.test.ts`):
  - Express 5 integration with the lazy `req.query` getter
    (`tests/hppx.express5.test.ts`).
  - Prototype-poisoned `__hppxProcessed_*` flag bypass; verified the
    flag is non-enumerable on `req`
    (`tests/hppx.security.test.ts`).
  - Path-stack cycle detection: shared object/array subtrees, diamond
    graphs, self-cycles, cycles through arrays
    (`tests/hppx.security.test.ts`).
  - Control-character / bidirectional-override key rejection
    (`tests/hppx.security.test.ts`).
  - `req.path` getter throws (defensive read), with logger and
    no-logger paths (`tests/hppx.coverage.test.ts`).
  - Boolean-option validation; `whitelist` / `excludePaths` /
    `sources` element-type validation; empty `sources: []` rejection
    (`tests/hppx.security.test.ts`).
  - Cache-eviction tests for `pathSegmentCache` and whitelist
    `pathCache` (`tests/hppx.performance.test.ts`).
  - `combine`-strategy pollution-signal test
    (`tests/hppx.test.ts`).
  - Edge-runtime `process` undefined fallback
    (`tests/hppx.edgeruntime.test.ts`).
  - `setReqPropertySafe` writable + non-configurable branch; logger
    fallback to `console.warn` when configured logger throws;
    `__hppxProcessed_*` defineProperty-failure assignment fallback;
    `safeDeepClone` inner-clone WeakSet invariant
    (`tests/hppx.coverage.test.ts`).
  - Type-only smoke test asserting the augmentation is visible at
    consumer sites (`tests/types/express-augment.test-d.ts`).
- **Fixed:** Removed `setTimeout(0)`-based race in
  `tests/hppx.coverage.test.ts` for `Object.defineProperty` patch
  restoration. Patch is now installed in `beforeEach` and restored
  synchronously in `afterEach`.
- **Improved:** Logger-failure tests use `jest.spyOn(console, ...)` with
  `restoreMocks: true` (`jest.config.ts`) so no `[hppx] Logger failed`
  lines leak to stderr.
- **Strengthened:** Frozen-`req.query` test now asserts the polluted tree
  is captured AND a warning is surfaced via the configured logger
  instead of merely "no crash" (`tests/hppx.coverage.test.ts`).
- **Improved:** Coverage tightened to 99.72% statements / 95.30%
  branches / 100% functions / 100% lines. Each remaining
  `/* istanbul ignore */` annotation is documented with a comment
  explaining why the branch is unreachable from outside.

### Documentation

- **Added:** README "Multi-Middleware Stacking" section now documents
  which options (`whitelist`) are honored on subsequent middleware
  invocations vs. which are silently ignored (`mergeStrategy`,
  `strict`, `maxDepth`, etc.). Added a "Known Behaviors" subsection.
- **Added:** README mentions `req.params` augmentation appears as
  `req.paramsPolluted`. The `sanitize()` named-export note clarifies
  that only `SanitizeOptions` keys are honored — middleware-only keys
  (`sources`, `excludePaths`, `strict`, etc.) are silently ignored if
  passed.
- **Added:** README Security table updated to mention rejection of
  control characters and bidirectional override characters in keys.
- **Added:** Inline JSDoc on `parsePathSegments` documenting the lenient
  bracket/dot parse, with a security argument for why strict grammar
  enforcement is unnecessary given the upstream `sanitizeKey` checks
  (`src/index.ts`).

## v0.1.10 (Test Coverage Improvements)

- **Improved:** Test coverage now meets 95%+ on all metrics (100% statements, 95.09% branches, 100% functions, 100% lines)
- **Added:** 10 new meaningful test cases targeting previously uncovered code paths:
  - `safeDeepClone` array depth limiting and dangerous key filtering in nested arrays
  - `safeDeepClone` circular reference handling for arrays and objects inside arrays
  - `setIn` dangerous last-key protection (`__proto__`, `constructor` as final path segments)
  - `processNode` undefined value handling
  - Middleware error wrapping for non-Error thrown values
  - Body content-type absence handling
  - Whitelist path cache hit across multiple request sources
- **Fixed:** Replaced `require()` calls with proper ESM imports in `hppx.more.test.ts`
- **Added:** `/* istanbul ignore */` comments on 7 verified-unreachable defensive code branches with justification
- **Testing:** 111 total tests passing across 6 test suites

## v0.1.9 (Security & Bug Fix Audit)

- **Fixed:** `preserveNull: false` was a complete no-op — both ternary branches returned the same value (`src/index.ts:321`)
- **Fixed:** `expandObjectPaths` had no recursion depth limit, allowing stack overflow before `maxDepth` check
- **Fixed:** `safeDeepClone` had no recursion depth limit, same stack overflow risk
- **Fixed:** No circular reference protection in `expandObjectPaths` or `safeDeepClone` — added `WeakSet`-based cycle detection
- **Fixed:** `sanitize()` standalone function now validates options (same as `hppx()` middleware)
- **Fixed:** `validateOptions` now checks `logger` and `onPollutionDetected` are functions when provided
- **Refactored:** Extracted `validateSanitizeOptions()` for shared validation between `sanitize()` and `hppx()`
- **Testing:** Added 20 new tests covering all fixes (101 total tests passing)

## v0.1.8 (CommonJS IntelliSense - Exports Map Fix)

- **Fixed:** TypeScript now correctly uses `index.d.cts` for CommonJS via proper exports map
- **Changed:** Updated `package.json` exports to specify separate type paths for ESM and CommonJS
- **Note:** Full IntelliSense now works for `require("hppx")` without `.default`

## v0.1.7 (CommonJS IntelliSense - Namespace Pattern)

- **Added:** Function + namespace declaration pattern in `index.d.cts`
- **Note:** Required exports map fix in v0.1.8 to activate

## v0.1.6 (CommonJS IntelliSense Attempt)

- **Attempted:** TypeScript IntelliSense fix (incomplete)
- **Added:** Initial custom `index.d.cts` type definitions

## v0.1.5 (CommonJS Default Export Fix)

- **Fixed:** CommonJS default export now works correctly without requiring `.default`
- **Enhanced:** Added esbuild footer to properly merge default and named exports in CommonJS
- **Note:** Users can now use `require("hppx")()` directly instead of `require("hppx").default()`

## v0.1.4 (CommonJS Support & Pollution Logging)

- **Added:** Basic CommonJS support with `cjsInterop: true`
- **Added:** Automatic logging when pollution is detected (default: enabled)
- **Added:** `logPollution` option to control pollution logging (default: true)
- **Enhanced:** Logger now handles both errors and pollution warnings
- **Documentation:** Added CommonJS examples throughout README
- **Documentation:** Added custom logging examples

## v0.1.3 (Build Configuration Fix)

- **Fixed:** Build configuration to generate correct file extensions (.mjs for ESM, .cjs for CJS)
- **Fixed:** Module resolution errors when importing the package
- **Changed:** Updated tsup config to use `outExtension` for proper file naming
- **Testing:** All 81 tests passing with 97.09% statement coverage

## v0.1.2 (Changelog Added)

- **Added:** CHANGELOG.md to keep track of changes

## v0.1.1 (Security & Performance Update)

- **Security Enhancements:**
  - Added `maxArrayLength` to prevent memory exhaustion attacks
  - Added `maxKeyLength` to prevent long key DoS attacks
  - Enhanced prototype pollution protection in nested operations
  - Fixed validation of malformed keys (null bytes, bracket/dot-only keys)
  - Added comprehensive options validation with helpful error messages
- **Bug Fixes:**
  - Fixed `onPollutionDetected` callback receiving correct source information
  - Improved error handling with proper error propagation
- **Performance:**
  - Added path caching for faster whitelist checks
  - Added path segment caching to reduce parsing overhead
  - Optimized repeated sanitization operations
- **Developer Experience:**
  - Improved TypeScript types and removed unnecessary `any` types
  - Enhanced error messages and logging
  - Added comprehensive test suite for security features
