/**
 * An object keyed by index is the list it was.
 *
 * The `extended` query parser and `express.urlencoded({ extended: true })` use `qs`,
 * which delivers a repeated parameter as an array. In two cases it delivers an object
 * keyed by position instead (`{ "0": "v1", "1": "v2" }`):
 *   - a query repeats the parameter more often than the parser keeps in an array (20);
 *   - the parameter also has a nested key. When hppx or the parser drops that key, only
 *     the positions are left.
 *
 * hppx reads such an object as an array again, so the duplicate is reported, reduced by
 * `mergeStrategy` and rejected by `strict` like any other. Before 0.6.0 it passed all
 * three. The keys are looked at after the object's own expansion, when dropped keys are
 * gone.
 *
 * Anywhere else such an object can be ordinary data, so it stays an object: the names of
 * the parameters themselves, JSON bodies, `req.params` and `sanitize()`.
 *
 * Most tests send real requests to real Express 5 apps with the `extended` parser. A few
 * give the parsed object to hppx directly, on a plain request object.
 */
import express from "express";
import request from "supertest";
import type { Test } from "supertest";
import hppx, { sanitize } from "../src/index";
import type { HppxOptions, MergeStrategy } from "../src/index";

type Tree = Record<string, unknown>;
type Source = "query" | "body";

const STRATEGIES: MergeStrategy[] = ["keepLast", "keepFirst", "combine"];

/** `["v1", "v2", ...]` */
const values = (count: number): string[] => Array.from({ length: count }, (_, i) => `v${i + 1}`);

/** `key=v1&key=v2&...` */
const repeat = (key: string, count: number): string =>
  values(count)
    .map((value) => `${key}=${value}`)
    .join("&");

/** The object that holds `value` at a dotted path: `at("n.r", 1)` is `{ n: { r: 1 } }`. */
const at = (path: string, value: unknown): Tree =>
  path.split(".").reduceRight<unknown>((inner, key) => ({ [key]: inner }), value) as Tree;

/** The value a tree holds at a dotted path. */
const read = (tree: unknown, path: string): unknown =>
  path.split(".").reduce<unknown>((node, key) => (node as Tree)[key], tree);

interface Report {
  source: string;
  pollutedKeys: string[];
}

/** Everything a route can see of the two sources; `null` where nothing is attached. */
const received = (req: express.Request) => ({
  query: req.query,
  queryPolluted: req.queryPolluted ?? null,
  body: (req.body as unknown) ?? null,
  bodyPolluted: req.bodyPolluted ?? null,
});

/** What the route receives from a request without parameters. */
const NOTHING_SENT = { query: {}, queryPolluted: {}, body: null, bodyPolluted: null };

/**
 * The parsers, a recorder of what they delivered, then hppx, then one route that answers
 * with what it received, and an error handler that answers 500 with the message. hppx
 * logs where it does by default, with `console.warn`, which is replaced here
 * (`restoreMocks` puts it back before the next test).
 */
function appWith(opts: HppxOptions, parser: "extended" | (() => Tree) = "extended") {
  const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
  const arrived: Record<Source, unknown>[] = [];
  const reported: Report[] = [];
  const route = jest.fn((req: express.Request, res: express.Response) => {
    res.json(received(req));
  });
  const onError: express.ErrorRequestHandler = (err, _req, res, _next) => {
    res.status(500).json({ message: (err as Error).message });
  };
  const app = express();
  app.set("query parser", parser);
  app.use(express.urlencoded({ extended: true }), express.json());
  app.use((req, _res, next) => {
    arrived.push({ query: req.query, body: req.body as unknown });
    next();
  });
  app.use(hppx({ onPollutionDetected: (_req, info) => reported.push(info), ...opts }));
  app.all("/t", route);
  app.use(onError);
  return { app, arrived, reported, route, warn };
}

type Ask = (app: express.Express) => Test;

const send: Record<Source, (app: express.Express, sent: string) => Test> = {
  query: (app, sent) => request(app).get(`/t?${sent}`),
  body: (app, sent) => request(app).post("/t").type("form").send(sent),
};

const logLine = (key: string): string =>
  `[hppx] HTTP Parameter Pollution detected - 1 parameter(s) affected: ${key}`;

const rejection = (key: string) => ({
  error: "Bad Request",
  message: "HTTP Parameter Pollution detected",
  pollutedParameters: [key],
  code: "HPP_DETECTED",
});

/** What each strategy keeps of a list. */
const kept: Record<MergeStrategy, (list: unknown[]) => unknown> = {
  keepLast: (list) => list[list.length - 1],
  keepFirst: (list) => list[0],
  combine: (list) => list,
};

interface SentList {
  name: string;
  sent: string;
  /** The parameter, as a dotted path. */
  path: string;
  /** Every value it was sent with, in order. */
  list: unknown[];
}

/** Nested keys of `r` that never reach the application, and who drops them. */
const droppedKeys: { key: string; name: string }[] = [
  { key: "constructor", name: "r[constructor]" },
  { key: "prototype", name: "r[prototype]" },
  { key: "__proto__", name: "r[__proto__] (dropped by the parser)" },
  { key: "%00", name: "r[%00]" },
  { key: "constructor.x", name: "r[constructor.x]" },
  { key: "x.$y", name: "r[x.$y]" },
  { key: "..", name: "r[..]" },
  { key: "k".repeat(201), name: "a nested key longer than maxKeyLength" },
];

const twoRepeatsAndDroppedKey: SentList[] = droppedKeys.flatMap(({ key, name }) => [
  {
    name: `r twice, then ${name}`,
    sent: `r=v1&r=v2&r[${key}]=x`,
    path: "r",
    list: values(2),
  },
  {
    name: `${name}, then r twice`,
    sent: `r[${key}]=x&r=v1&r=v2`,
    path: "r",
    list: values(2),
  },
]);

const indexes = Array.from({ length: 21 }, (_, i) => i);

const longLists: SentList[] = [
  { name: "r 21 times", sent: repeat("r", 21), path: "r", list: values(21) },
  { name: "r[] 21 times", sent: repeat("r[]", 21), path: "r", list: values(21) },
  {
    name: "r 11 times and r[] 10 times",
    sent: `${repeat("r", 11)}&${repeat("r[]", 10)}`,
    path: "r",
    list: [...values(11), ...values(10)],
  },
  { name: "n[r] 25 times", sent: repeat("n[r]", 25), path: "n.r", list: values(25) },
  {
    name: "r 21 times and r[constructor]",
    sent: `${repeat("r", 21)}&r[constructor]=x`,
    path: "r",
    list: values(21),
  },
  {
    name: "row[0] to row[20]",
    sent: indexes.map((i) => `row[${i}]=v${i}`).join("&"),
    path: "row",
    list: indexes.map((i) => `v${i}`),
  },
  {
    name: "row[0][id] to row[20][id]",
    sent: indexes.map((i) => `row[${i}][id]=v${i}`).join("&"),
    path: "row",
    list: indexes.map((i) => ({ id: `v${i}` })),
  },
  // The list is one value of the parameter, combined with its other spellings.
  {
    name: "a 21 times, then a.b",
    sent: `${repeat("a", 21)}&a.b=1`,
    path: "a",
    list: [...values(21), { b: "1" }],
  },
  {
    name: "a.b, then a 21 times",
    sent: `a.b=1&${repeat("a", 21)}`,
    path: "a",
    list: [{ b: "1" }, ...values(21)],
  },
  {
    // Each row stays a value of its own: the nested key does not join the last one.
    name: "row[0][id] to row[20][id], then row.x",
    sent: `${indexes.map((i) => `row[${i}][id]=v${i}`).join("&")}&row.x=1`,
    path: "row",
    list: [...indexes.map((i) => ({ id: `v${i}` })), { x: "1" }],
  },
  {
    name: "a 21 times, then a.",
    sent: `${repeat("a", 21)}&a.=last`,
    path: "a",
    list: [...values(21), "last"],
  },
];

const requests: { transport: string; source: Source; opts: HppxOptions; lists: SentList[] }[] = [
  {
    transport: "query string",
    source: "query",
    opts: {},
    lists: [...longLists, ...twoRepeatsAndDroppedKey],
  },
  {
    // Only these: the body parser raises its array limit to the number of parameters.
    transport: "urlencoded body",
    source: "body",
    opts: {},
    lists: twoRepeatsAndDroppedKey,
  },
  {
    transport: 'urlencoded body, checkBodyContentType: "any"',
    source: "body",
    opts: { checkBodyContentType: "any" },
    lists: twoRepeatsAndDroppedKey.slice(0, 2),
  },
];

describe.each(requests)(
  "a list that arrives keyed by index: $transport",
  ({ source, opts, lists }) => {
    it.each(lists)(
      "strict answers 400, never runs the route, and still reports: $name",
      async ({ sent, path }) => {
        const { app, arrived, reported, route, warn } = appWith({ ...opts, strict: true });
        const res = await send[source](app, sent);
        // If this fails after a `qs` update, the request no longer covers this file's subject.
        expect(Array.isArray(read(arrived[0]![source], path))).toBe(false);
        expect(res.status).toBe(400);
        expect(res.body).toStrictEqual(rejection(`${source}.${path}`));
        expect(route).not.toHaveBeenCalled();
        expect(reported).toStrictEqual([{ source, pollutedKeys: [`${source}.${path}`] }]);
        expect(warn.mock.calls).toEqual([[logLine(`${source}.${path}`)]]);
      },
    );

    describe.each(STRATEGIES)("%s", (mergeStrategy) => {
      it.each(lists)(
        "the route gets what the strategy keeps, the polluted tree holds the array: $name",
        async ({ sent, path, list }) => {
          const { app, reported, route, warn } = appWith({ ...opts, mergeStrategy });
          const res = await send[source](app, sent);
          expect(res.status).toBe(200);
          expect(res.body).toStrictEqual({
            ...NOTHING_SENT,
            [source]: at(path, kept[mergeStrategy](list)),
            [`${source}Polluted`]: at(path, list),
          });
          expect(route).toHaveBeenCalledTimes(1);
          expect(reported).toStrictEqual([{ source, pollutedKeys: [`${source}.${path}`] }]);
          expect(warn.mock.calls).toEqual([[logLine(`${source}.${path}`)]]);
        },
      );
    });
  },
);

// 20 repeats arrive as an array, 21 as an object. The route and the reports must not show it.
describe.each([
  { count: 20, delivered: "an array" },
  { count: 21, delivered: "an object" },
])("$count repeats in a query, delivered as $delivered", ({ count, delivered }) => {
  const all = values(count);
  const last = all[count - 1];

  const accepted: { opts: HppxOptions; query: Tree; polluted: Tree }[] = [
    { opts: {}, query: { r: last }, polluted: { r: all } },
    { opts: { mergeStrategy: "keepFirst" }, query: { r: "v1" }, polluted: { r: all } },
    { opts: { mergeStrategy: "combine" }, query: { r: all }, polluted: { r: all } },
    { opts: { whitelist: ["r"] }, query: { r: all }, polluted: {} },
    // An object with 21 keys would exceed `maxKeys: 1` and ignore `maxArrayLength: 3`.
    { opts: { maxKeys: 1 }, query: { r: last }, polluted: { r: all } },
    { opts: { maxArrayLength: 3 }, query: { r: "v3" }, polluted: { r: ["v1", "v2", "v3"] } },
    { opts: { maxDepth: 1 }, query: { r: last }, polluted: { r: all } },
  ];

  it.each(accepted)("are one duplicated parameter for $opts", async ({ opts, query, polluted }) => {
    const { app, arrived, reported, route, warn } = appWith(opts);
    const res = await send.query(app, repeat("r", count));
    expect(Array.isArray(read(arrived[0]!.query, "r"))).toBe(delivered === "an array");
    expect(res.body).toStrictEqual({ ...NOTHING_SENT, query, queryPolluted: polluted });
    expect(res.status).toBe(200);
    expect(route).toHaveBeenCalledTimes(1);
    // A whitelisted list is handed to the route in full: only the log tells of it.
    expect(reported).toStrictEqual(
      opts.whitelist ? [] : [{ source: "query", pollutedKeys: ["query.r"] }],
    );
    expect(warn.mock.calls).toEqual([[logLine("query.r")]]);
  });

  it("are rejected by strict, whitelisted or not", async () => {
    for (const whitelist of [[], ["r"]]) {
      const { app, route } = appWith({ strict: true, whitelist });
      const res = await send.query(app, repeat("r", count));
      expect(res.status).toBe(400);
      expect(res.body).toStrictEqual(rejection("query.r"));
      expect(route).not.toHaveBeenCalled();
    }
  });
});

// ---------------------------------------------------------------------------
// Where an object keyed by index stays an object, and where it does not
// ---------------------------------------------------------------------------

/** What a parser, a router or the caller of `sanitize()` may hold: built anew for each use. */
const keyedByIndex = (): Tree => ({ r: { "0": "a", "1": "b" } });

describe("an object that is ordinary data", () => {
  const ordinary: { name: string; opts: HppxOptions; source: Source; value: Tree; ask: Ask }[] = [
    {
      name: "query parameters named 0 and 1",
      opts: {},
      source: "query",
      value: { "0": "a", "1": "b" },
      ask: (app) => send.query(app, "0=a&1=b"),
    },
    {
      name: "nested names in a query",
      opts: {},
      source: "query",
      value: { user: { name: "x", role: "y" } },
      ask: (app) => send.query(app, "user[name]=x&user[role]=y"),
    },
    {
      name: "urlencoded body parameters named 0 and 1",
      opts: {},
      source: "body",
      value: { "0": "a", "1": "b" },
      ask: (app) => send.body(app, "0=a&1=b"),
    },
    {
      name: 'a JSON body, checkBodyContentType: "any"',
      opts: { checkBodyContentType: "any" },
      source: "body",
      value: keyedByIndex(),
      ask: (app) => request(app).post("/t").type("json").send('{"r":{"0":"a","1":"b"}}'),
    },
  ];

  it.each(ordinary)(
    "reaches the route unchanged, passes strict and is not reported: $name",
    async ({ opts, source, value, ask }) => {
      const { app, reported, route, warn } = appWith({ ...opts, strict: true });
      const res = await ask(app);
      expect(res.status).toBe(200);
      expect(res.body).toStrictEqual({
        ...NOTHING_SENT,
        [source]: value,
        [`${source}Polluted`]: {},
      });
      expect(route).toHaveBeenCalledTimes(1);
      expect(reported).toEqual([]);
      expect(warn).not.toHaveBeenCalled();
    },
  );

  it.each(STRATEGIES)("is returned unchanged by sanitize(), %s", (mergeStrategy) => {
    const input = keyedByIndex();
    expect(sanitize(input, { mergeStrategy })).toStrictEqual(keyedByIndex());
    expect(input).toStrictEqual(keyedByIndex());
  });

  const urlencoded = { "content-type": "application/x-www-form-urlencoded" };

  const plainRequests: {
    name: string;
    source: Source | "params";
    headers: Tree;
    build: () => Tree;
  }[] = [
    // With this content type a body would be converted: only the source keeps it.
    { name: "params", source: "params", headers: urlencoded, build: keyedByIndex },
    { name: "a body without a content type", source: "body", headers: {}, build: keyedByIndex },
    // In the query, where only the keys decide: these are not the indexes of a list.
    { name: "one value", source: "query", headers: {}, build: () => ({ r: { "0": "a" } }) },
    {
      name: "indexes that start at 1",
      source: "query",
      headers: {},
      build: () => ({ r: { "1": "a", "2": "b" } }),
    },
    { name: "no value at all", source: "query", headers: {}, build: () => ({ r: {} }) },
  ];

  it.each(plainRequests)(
    "stays as it is on a plain request object, under strict: $name",
    ({ source, headers, build }) => {
      const input = build();
      const req: Tree = { headers, [source]: input };
      const reported: Report[] = [];
      const answers: number[] = [];
      const next = jest.fn();
      const warn = jest.spyOn(console, "warn").mockImplementation(() => undefined);
      hppx({
        checkBodyContentType: "any",
        strict: true,
        onPollutionDetected: (_req, info) => reported.push(info),
      })(
        req,
        { status: (status: number) => ({ json: () => answers.push(status) }) },
        next as (err?: unknown) => void,
      );
      expect(req[source]).toStrictEqual(build());
      expect(req[`${source}Polluted`]).toStrictEqual({});
      expect(input).toStrictEqual(build());
      expect(next.mock.calls).toEqual([[]]);
      expect(answers).toEqual([]);
      expect(reported).toEqual([]);
      expect(warn).not.toHaveBeenCalled();
    },
  );
});

describe("the same object from a custom query parser is a list", () => {
  it.each(STRATEGIES)(
    "%s reduces it, and the parser's own object is not changed",
    async (mergeStrategy) => {
      const delivered = keyedByIndex();
      const { app, reported, route, warn } = appWith({ mergeStrategy }, () => delivered);
      const res = await send.query(app, "");
      expect(res.status).toBe(200);
      expect(res.body).toStrictEqual({
        ...NOTHING_SENT,
        query: { r: kept[mergeStrategy](["a", "b"]) },
        queryPolluted: { r: ["a", "b"] },
      });
      expect(route).toHaveBeenCalledTimes(1);
      expect(reported).toStrictEqual([{ source: "query", pollutedKeys: ["query.r"] }]);
      expect(warn.mock.calls).toEqual([[logLine("query.r")]]);
      expect(delivered).toStrictEqual(keyedByIndex());
    },
  );

  it("strict rejects it", async () => {
    const { app, reported, route, warn } = appWith({ strict: true }, keyedByIndex);
    const res = await send.query(app, "");
    expect(res.status).toBe(400);
    expect(res.body).toStrictEqual(rejection("query.r"));
    expect(route).not.toHaveBeenCalled();
    expect(reported).toStrictEqual([{ source: "query", pollutedKeys: ["query.r"] }]);
    expect(warn.mock.calls).toEqual([[logLine("query.r")]]);
  });
});
