import express from "express";
import request from "supertest";
import hppx, { sanitize } from "../src/index";

describe("hppx - strict, excludePaths, callbacks", () => {
  test("strict mode returns 400 with polluted keys", async () => {
    const app = express();
    app.use(hppx({ strict: true, logPollution: false }));
    app.get("/a", (req, res) => res.json({ ok: true }));
    const res = await request(app).get("/a?x=1&x=2&y=3");
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("HPP_DETECTED");
    expect(Array.isArray(res.body.pollutedParameters)).toBe(true);
  });

  test("excludePaths exact and wildcard", async () => {
    const app = express();
    app.use(hppx({ excludePaths: ["/public", "/assets*"], logPollution: false }));
    app.get("/public", (req, res) => res.json({ query: req.query }));
    app.get("/assets/img", (req, res) => res.json({ query: req.query }));
    const r1 = await request(app).get("/public?x=1&x=2");
    const r2 = await request(app).get("/assets/img?x=1&x=2");
    expect(r1.body).toEqual({ query: { x: ["1", "2"] } });
    expect(r2.body).toEqual({ query: { x: ["1", "2"] } });
  });

  /** Sends one repeated parameter; returns what the callback and the logger were given. */
  async function reportDuplicate(logPollution: boolean) {
    const consoleWarn = jest.spyOn(console, "warn").mockImplementation(() => {});
    const infos: unknown[] = [];
    const logged: unknown[] = [];
    const app = express();
    app.use(
      hppx({
        onPollutionDetected: (_req, info) => infos.push(info),
        logger: (entry) => logged.push(entry),
        logPollution,
      }),
    );
    app.get("/b", (req, res) => res.json({ query: req.query }));

    const res = await request(app).get("/b?a=1&a=2");

    // Reporting does not change the answer, and a configured logger replaces the console.
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ query: { a: "2" } });
    expect(consoleWarn).not.toHaveBeenCalled();
    return { infos, logged };
  }

  test("onPollutionDetected & logger are called once each for a repeated parameter", async () => {
    const { infos, logged } = await reportDuplicate(true);

    expect(infos).toStrictEqual([{ source: "query", pollutedKeys: ["query.a"] }]);
    expect(logged).toStrictEqual([
      "[hppx] HTTP Parameter Pollution detected - 1 parameter(s) affected: query.a",
    ]);
  });

  test("logPollution: false silences the pollution log line, not onPollutionDetected", async () => {
    const { infos, logged } = await reportDuplicate(false);

    expect(infos).toStrictEqual([{ source: "query", pollutedKeys: ["query.a"] }]);
    expect(logged).toStrictEqual([]);
  });
});

describe("hppx - content type handling", () => {
  test("body processed when checkBodyContentType=any", async () => {
    const app = express();
    app.use(express.json());
    app.use(hppx({ checkBodyContentType: "any", logPollution: false }));
    app.post("/json", (req, res) =>
      res.json({ body: req.body, bodyPolluted: req.bodyPolluted || {} }),
    );
    const res = await request(app)
      .post("/json")
      .set("content-type", "application/json")
      .send({ x: [1, 2], y: "z" });
    expect(res.body).toEqual({ body: { x: 2, y: "z" }, bodyPolluted: { x: [1, 2] } });
  });

  test("charset-suffixed urlencoded content-type is still sanitized (default checkBodyContentType)", async () => {
    // Pins: isUrlEncodedContentType uses startsWith, not strict equality, so browsers and
    // fetch clients appending "; charset=UTF-8" to the content-type do not bypass sanitization.
    // Regression: a change to === would silently skip the most common real urlencoded variant.
    const app = express();
    app.use(express.urlencoded({ extended: true }));
    app.use(hppx({ logPollution: false }));
    app.post("/t", (req, res) =>
      res.json({ body: req.body, bodyPolluted: req.bodyPolluted || {} }),
    );
    const res = await request(app)
      .post("/t")
      .set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
      .send("x=1&x=2");
    expect(res.status).toBe(200);
    expect(res.body.body.x).toBe("2");
    expect(res.body.bodyPolluted.x).toEqual(["1", "2"]);
  });

  test("lowercase charset suffix still matches (media-type prefix already lowercase)", async () => {
    // The media-type prefix is already lowercase, so startsWith matches regardless of the
    // charset suffix's case — a charset-suffixed header is never a sanitization bypass.
    // (The load-bearing .toLowerCase() is pinned separately by the uppercase-prefix test.)
    const app = express();
    app.use(express.urlencoded({ extended: true }));
    app.use(hppx({ logPollution: false }));
    app.post("/t", (req, res) =>
      res.json({ body: req.body, bodyPolluted: req.bodyPolluted || {} }),
    );
    const res = await request(app)
      .post("/t")
      .set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
      .send("x=1&x=2");
    expect(res.status).toBe(200);
    expect(res.body.body.x).toBe("2");
    expect(res.body.bodyPolluted.x).toEqual(["1", "2"]);
  });

  test("uppercase media-type prefix is still sanitized (isUrlEncodedContentType lowercases the header)", () => {
    // Pins the load-bearing .toLowerCase() in isUrlEncodedContentType: an uppercase
    // media-type prefix only matches startsWith("application/x-www-form-urlencoded")
    // AFTER lowercasing. Direct invocation isolates the helper from body-parser —
    // remove .toLowerCase() and the body source is skipped, leaving req.body.x as the
    // raw ["1","2"] array, which fails this test.
    const mw = hppx({ logPollution: false });
    const req: any = {
      headers: { "content-type": "APPLICATION/X-WWW-FORM-URLENCODED; charset=UTF-8" },
      body: { x: ["1", "2"] },
    };
    const next = jest.fn();
    mw(req, {} as any, next);
    expect(next).toHaveBeenCalledWith();
    expect(req.body.x).toBe("2");
    expect(req.bodyPolluted.x).toEqual(["1", "2"]);
  });
});

describe("hppx - limits and safety", () => {
  /** An app with one route behind `hppx(options)`, and an error handler that sends the message. */
  function appWithLimits(options: Parameters<typeof hppx>[0]) {
    const route = jest.fn();
    const app = express();
    app.use(hppx({ logPollution: false, ...options }));
    app.get("/limited", (_req, res) => {
      route();
      res.json({ ok: true });
    });
    // Answers with the status the error carries, else 500.
    app.use((err: any, _req: any, res: any, _next: any) => {
      res.status(err.status ?? err.statusCode ?? 500).json({ error: err.message });
    });
    return { app, route };
  }

  test("maxDepth throws and passes error to next", async () => {
    const { app, route } = appWithLimits({ maxDepth: 2, logger: () => {} });
    const deep = "a.b.c.d".split(".").reduce((acc: any, k) => ({ [k]: acc }), "v");
    const res = await request(app).get("/limited").query(deep);
    // The request does not get to the route: the error handler gets the depth error.
    expect(route).not.toHaveBeenCalled();
    expect(res.status).toBe(500);
    expect(res.body).toStrictEqual({ error: "Maximum object depth (2) exceeded" });
  });

  test("maxKeys throws on huge input", async () => {
    const { app, route } = appWithLimits({ maxKeys: 5 });
    const q: Record<string, string> = {};
    for (let i = 0; i < 10; i++) q["k" + i] = String(i);
    const res = await request(app).get("/limited").query(q);
    expect(route).not.toHaveBeenCalled();
    expect(res.status).toBe(500);
    expect(res.body).toStrictEqual({ error: "Maximum key count (5) exceeded" });
  });

  test("dangerous keys are stripped", async () => {
    const app = express();
    app.use(hppx({ logPollution: false }));
    app.get("/f", (req, res) => res.json({ query: req.query }));
    const res = await request(app).get("/f?__proto__=x&constructor=1&safe=ok");
    expect(res.body).toEqual({ query: { safe: "ok" } });
  });
});

describe("sanitize helper", () => {
  test("sanitize respects whitelist and strategies", () => {
    const input = { a: [1, 2], b: [3, 4], user: { tags: ["x", "y"], name: ["A", "B"] } } as any;
    const out = sanitize(input, { whitelist: ["a", "user.tags"], mergeStrategy: "keepFirst" });
    expect(out).toEqual({ a: [1, 2], b: 3, user: { tags: ["x", "y"], name: "A" } });
  });

  test("trimValues and preserveNull behavior", () => {
    const out = sanitize({ a: ["  x  ", null as any], b: "  y  " } as any, {
      mergeStrategy: "keepLast",
      trimValues: true,
      preserveNull: true,
    });
    expect(out).toEqual({ a: null, b: "y" });
  });

  test("sanitize validates options like hppx middleware", () => {
    expect(() => sanitize({}, { maxDepth: -1 })).toThrow(TypeError);
    expect(() => sanitize({}, { maxDepth: 0 })).toThrow(TypeError);
    expect(() => sanitize({}, { maxDepth: 1000 })).toThrow(TypeError);
    expect(() => sanitize({}, { maxKeys: -1 })).toThrow(TypeError);
    expect(() => sanitize({}, { maxArrayLength: 0 })).toThrow(TypeError);
    expect(() => sanitize({}, { maxKeyLength: 2000 })).toThrow(TypeError);
    expect(() => sanitize({}, { mergeStrategy: "invalid" as any })).toThrow(TypeError);
  });

  test("sanitize accepts valid options without throwing", () => {
    expect(() => sanitize({}, { maxDepth: 10 })).not.toThrow();
    expect(() => sanitize({}, { maxKeys: 100 })).not.toThrow();
    expect(() => sanitize({}, { maxArrayLength: 50 })).not.toThrow();
    expect(() => sanitize({}, { maxKeyLength: 100 })).not.toThrow();
    expect(() => sanitize({}, { mergeStrategy: "keepFirst" })).not.toThrow();
  });
});

describe("preserveNull behavior", () => {
  test("preserveNull: false strips null values to undefined", () => {
    const out = sanitize({ a: null, b: "ok" } as any, {
      preserveNull: false,
    });
    expect(out.a).toBeUndefined();
    expect(out.b).toBe("ok");
  });

  test("preserveNull: false strips nulls from array reduction", () => {
    const out = sanitize({ a: ["x", null as any] } as any, {
      mergeStrategy: "keepLast",
      preserveNull: false,
    });
    // preserveNull: false converts the null to undefined, then keepLast picks it
    expect(out.a).toBeUndefined();
  });

  test("preserveNull: false with nested objects", () => {
    const out = sanitize({ user: { name: null, age: 30 } } as any, {
      preserveNull: false,
    });
    expect(out.user.name).toBeUndefined();
    expect(out.user.age).toBe(30);
  });

  test("preserveNull: true (default) preserves null values", () => {
    const out = sanitize({ a: null, b: "ok" } as any, {
      preserveNull: true,
    });
    expect(out.a).toBeNull();
    expect(out.b).toBe("ok");
  });

  test("preserveNull: false in middleware integration", async () => {
    const app = express();
    app.use(express.json());
    app.use(hppx({ checkBodyContentType: "any", preserveNull: false, logPollution: false }));
    app.post("/test", (req, res) => res.json({ body: req.body }));
    const res = await request(app)
      .post("/test")
      .set("content-type", "application/json")
      .send({ a: null, b: "ok" });
    expect(res.status).toBe(200);
    // null should be stripped (converted to undefined, which is omitted from JSON)
    expect(res.body.body.a).toBeUndefined();
    expect(res.body.body.b).toBe("ok");
  });

  test.each([false, true])(
    "preserveNull: false does not reach a whitelisted array (trimValues: %s)",
    (trimValues) => {
      const out = sanitize(
        { a: ["x", null], b: ["y", null] },
        { whitelist: ["a"], preserveNull: false, trimValues },
      );
      // `a` is restored with its null. In `b` the null becomes undefined, which is the
      // last value, so `b` is reduced to it; the key itself stays.
      expect(out).toStrictEqual({ a: ["x", null], b: undefined });
    },
  );

  test("preserveNull: false does not reach an array that a later instance restores", () => {
    const req: Record<string, unknown> = {
      headers: {},
      query: { a: ["x", null], b: ["y", null], c: ["z", null] },
    };
    const next = jest.fn();
    const options = { preserveNull: false, logPollution: false };

    hppx({ ...options, whitelist: ["a"] })(req, {}, next);
    expect(req.query).toStrictEqual({ a: ["x", null], b: undefined, c: undefined });

    hppx({ ...options, whitelist: ["b"] })(req, {}, next);
    expect(req.query).toStrictEqual({ a: ["x", null], b: ["y", null], c: undefined });
    expect(req.queryPolluted).toStrictEqual({ c: ["z", null] });
    expect(next.mock.calls).toEqual([[], []]);
  });
});

describe("warnings about a request that accepts no writes", () => {
  test("an instance logs each failed write once per request, even when sources lists the query twice", () => {
    // This request cannot hold the flag that marks a source as processed either. So the
    // second "query" entry processes the query again, and the same two writes fail again.
    const warnings = [
      "[hppx] Could not write sanitized value to req.query: property is non-configurable and non-writable. The original (potentially polluted) value remains on req.query.",
      "[hppx] Could not write sanitized value to req.queryPolluted: defineProperty failed.",
    ];
    const consoleWarn = jest.spyOn(console, "warn").mockImplementation(() => {});
    const logged: unknown[] = [];
    const middleware = hppx({
      sources: ["query", "query"],
      logPollution: false,
      logger: (entry) => {
        logged.push(entry);
      },
    });
    const send = () => {
      const req = Object.defineProperty({ headers: {} }, "query", {
        value: { a: ["1", "2"] },
        writable: false,
        configurable: false,
        enumerable: true,
      });
      const next = jest.fn();
      middleware(Object.preventExtensions(req), {}, next);
      return { next: next.mock.calls, req, keys: Reflect.ownKeys(req) };
    };
    const untouched = {
      next: [[]],
      req: { headers: {}, query: { a: ["1", "2"] } },
      keys: ["headers", "query"],
    };

    expect(send()).toStrictEqual(untouched);
    expect(logged).toEqual(warnings);

    // The next request is another incident: it is logged again.
    expect(send()).toStrictEqual(untouched);
    expect(logged).toEqual([...warnings, ...warnings]);
    expect(consoleWarn).not.toHaveBeenCalled();
  });
});

describe("empty-array characterization — current intended behavior (C2)", () => {
  // Pins: keepLast/keepFirst on an empty array reduces to undefined because mergeValues
  // selects values[last]/values[0] from an empty array (both undefined). combine reduces
  // to [] because the accumulator starts empty and has nothing to push. Pollution IS
  // recorded in all three cases — the empty array is treated as a duplicate-parameter
  // event at the key level. Do NOT change mergeValues or the pollution recording logic.

  test("keepLast: sanitize({x:[]}) -> cleaned.x is undefined — pins current behavior", () => {
    const result = sanitize({ x: [] } as any, { mergeStrategy: "keepLast" });
    expect(result).toEqual({ x: undefined });
  });

  test("keepFirst: sanitize({x:[]}) -> cleaned.x is undefined — pins current behavior", () => {
    const result = sanitize({ x: [] } as any, { mergeStrategy: "keepFirst" });
    expect(result).toEqual({ x: undefined });
  });

  test("combine: sanitize({x:[]}) -> cleaned.x is [] — pins current behavior", () => {
    const result = sanitize({ x: [] } as any, { mergeStrategy: "combine" });
    expect(result).toEqual({ x: [] });
  });

  test("middleware: empty-array body key is recorded in bodyPolluted and fires onPollutionDetected", async () => {
    // Pins: even with no actual duplicate scalar values, an empty array at a body key
    // is treated as pollution. bodyPolluted captures the original [], and
    // onPollutionDetected fires. Do NOT suppress the pollution signal for empty arrays.
    const calls: { source: string; pollutedKeys: string[] }[] = [];
    const app = express();
    app.use(express.json());
    app.use(
      hppx({
        sources: ["body"],
        checkBodyContentType: "any",
        mergeStrategy: "keepLast",
        logPollution: false,
        onPollutionDetected: (_req, info) => calls.push(info),
      }),
    );
    app.post("/test", (req, res) => res.json({ bodyPolluted: req.bodyPolluted }));
    const res = await request(app)
      .post("/test")
      .set("content-type", "application/json")
      .send({ x: [] });
    // bodyPolluted must capture the original empty array
    expect(res.body.bodyPolluted).toEqual({ x: [] });
    // onPollutionDetected must fire once for the body source
    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({ source: "body", pollutedKeys: ["body.x"] });
  });
});

describe("a scalar and a dotted key for one parameter are a duplicate (C3)", () => {
  // Pins: expandObjectPaths processes keys in JavaScript object insertion order.
  // When a scalar key and a dotted key share a path prefix ('a' and 'a.b'), one
  // spelling assigns the parameter a value and the other nests keys under it: a
  // structural conflict. It is a duplicate like 'a' and 'a[]': both shapes are
  // combined in key order and reduced by mergeStrategy, so neither one silently
  // replaces the other. keepLast alone cannot show that (it gave the same results
  // when the later key overwrote the earlier one), so all three strategies are
  // pinned. Reports, strict mode and the merge rules are covered in
  // tests/hppx.structural-conflict.test.ts.

  test.each([
    { mergeStrategy: "keepLast", expected: { a: { b: 2 } } },
    { mergeStrategy: "keepFirst", expected: { a: 1 } },
    { mergeStrategy: "combine", expected: { a: [1, { b: 2 }] } },
  ] as const)(
    "scalar, then dotted key {a:1,'a.b':2}: both shapes count, in key order ($mergeStrategy)",
    ({ mergeStrategy, expected }) => {
      const result = sanitize<Record<string, unknown>>({ a: 1, "a.b": 2 }, { mergeStrategy });
      expect(result).toEqual(expected);
      expect(Object.keys(result)).toEqual(["a"]);
    },
  );

  test.each([
    { mergeStrategy: "keepLast", expected: { a: 1 } },
    { mergeStrategy: "keepFirst", expected: { a: { b: 2 } } },
    { mergeStrategy: "combine", expected: { a: [{ b: 2 }, 1] } },
  ] as const)(
    "dotted key, then scalar {'a.b':2,a:1}: both shapes count, in key order ($mergeStrategy)",
    ({ mergeStrategy, expected }) => {
      const result = sanitize<Record<string, unknown>>({ "a.b": 2, a: 1 }, { mergeStrategy });
      expect(result).toEqual(expected);
      expect(Object.keys(result)).toEqual(["a"]);
    },
  );
});

describe("cross-source partial mutation on limit error — in-order in-place commit model (C9)", () => {
  // Pins: sources are processed in order (the `sources` array) and each source's sanitized
  // result is committed in-place to req via setReqPropertySafe before the
  // next source begins. When a later source exceeds maxDepth or maxKeys, the error is forwarded
  // to next() immediately — but any earlier sources that already completed are already sanitized
  // on req while the throwing source stays raw.
  // This is intentional: error handlers must NOT assume an atomic all-or-nothing transform.
  // Staging/rollback is deliberately absent to preserve __hppxProcessed_* flag timing and
  // the multi-middleware incremental-whitelist contract.

  test("earlier source (query) committed in-place before later source (body) throws on maxDepth — pins current behavior", () => {
    // Pins the in-order, in-place commit model: req.query is reduced and written
    // to req before body processing even starts. A body that exceeds maxDepth causes
    // expandObjectPaths to throw, which the outer catch forwards to
    // next(error). At that point req.query is already { x: "2" } and req.body is unchanged.
    const middleware = hppx({
      maxDepth: 1,
      sources: ["query", "body"],
      checkBodyContentType: "any",
      logPollution: false,
    });

    const originalBody = { a: { b: { c: 1 } } }; // depth 3 > maxDepth 1 → throws in expandObjectPaths
    const req: any = {
      query: { x: ["1", "2"] }, // flat array: succeeds; reduced to { x: "2" } by keepLast
      body: originalBody, // deep object: throws at depth 2 inside expandObjectPaths
      path: "/test",
      headers: {},
    };
    const res: any = {};
    let capturedError: unknown = undefined;
    let nextCalled = false;
    const next = (err?: unknown) => {
      nextCalled = true;
      capturedError = err;
    };

    middleware(req, res, next);

    // next was called with an Error — the body maxDepth throw propagated to next()
    expect(nextCalled).toBe(true);
    expect(capturedError).toBeInstanceOf(Error);
    // Earlier source (query) was committed in-place before the body throw
    expect(req.query).toEqual({ x: "2" });
    // Later source (body) is the original reference — hppx never wrote to it before the throw
    expect(req.body).toBe(originalBody);
  });
});

describe("combine + whitelist interaction — current intended behavior (C4)", () => {
  // Pins: detectAndReduce stores the original (pre-combine) cloned array in the polluted tree
  // (setIn in processNode), then mergeValues flattens it for the cleaned output. Afterwards,
  // moveWhitelistedFromPolluted restores the raw polluted-tree entry into cleaned for whitelisted
  // keys. This means whitelisted keys preserve the un-flattened array —
  // the data-preservation contract documented in the README as "Keys allowed to remain as arrays".
  // Do NOT alter this two-pass flow (detectAndReduce → moveWhitelistedFromPolluted).

  test("combine + whitelist: whitelisted key restored as raw un-flattened array — pins current behavior", () => {
    // x = [["1"],["2"]]: combine would flatten to ["1","2"], but whitelist ["x"] causes
    // moveWhitelistedFromPolluted to restore the polluted-tree entry [["1"],["2"]] (the
    // original cloned nested array) back into cleaned, overwriting the combined output.
    const result = sanitize({ x: [["1"], ["2"]] } as any, {
      mergeStrategy: "combine",
      whitelist: ["x"],
    });
    expect(result.x).toEqual([["1"], ["2"]]);
  });

  test("combine + whitelist: non-whitelisted key still gets combine-flattened output — pins current behavior", () => {
    // x (whitelisted) is restored as the raw nested array; y (not whitelisted) remains as the
    // combine-flattened output ["a","b"] — demonstrating both behaviors in one call.
    const result = sanitize({ x: [["1"], ["2"]], y: [["a"], ["b"]] } as any, {
      mergeStrategy: "combine",
      whitelist: ["x"],
    });
    expect(result.x).toEqual([["1"], ["2"]]); // whitelisted: raw un-flattened restored
    expect(result.y).toEqual(["a", "b"]); // non-whitelisted: combine-flattened
  });

  test("combine + whitelist middleware: req.queryPolluted pruned empty for whitelisted key — pins current behavior", async () => {
    // Pins: after moveWhitelistedFromPolluted restores x from polluted tree, pollutedTree.x is
    // deleted, so req.queryPolluted becomes {} even though pollution was
    // detected. The query value is preserved as the raw array from the polluted tree.
    const app = express();
    app.use(
      hppx({
        sources: ["query"],
        mergeStrategy: "combine",
        whitelist: ["x"],
        logPollution: false,
      }),
    );
    app.get("/test", (req, res) =>
      res.json({ query: req.query, queryPolluted: req.queryPolluted }),
    );
    const res = await request(app).get("/test?x=1&x=2");
    expect(res.status).toBe(200);
    // x restored from polluted tree (raw array ["1","2"] — combine output equals polluted entry
    // for flat-string query params, but the restoration path is the same).
    expect(res.body.query.x).toEqual(["1", "2"]);
    // Polluted tree pruned of x after whitelist restoration — current intended behavior.
    expect(res.body.queryPolluted).toEqual({});
  });
});

describe("combine merge — stack-safety and output identity", () => {
  // Pins: mergeValues combine branch uses an iterative flatten (no call-stack bound).
  // Output must be byte-identical to the previous spread-based reduce.

  test("output identity: nested integer arrays flatten correctly", () => {
    const result = sanitize(
      {
        a: [
          [1, 2],
          [3, 4],
        ],
      } as any,
      { mergeStrategy: "combine" },
    );
    expect(result.a).toEqual([1, 2, 3, 4]);
  });

  test("output identity: scalar + array mix flattens in order", () => {
    // a = [5, [6, 7]]: scalars are kept in-place; inner arrays are flattened one level
    const result = sanitize({ a: [5, [6, 7]] } as any, { mergeStrategy: "combine" });
    expect(result.a).toEqual([5, 6, 7]);
  });

  test("output identity: empty inner arrays contribute no elements", () => {
    const result = sanitize({ a: [[], [1], []] } as any, { mergeStrategy: "combine" });
    expect(result.a).toEqual([1]);
  });

  test("stack-safety: large nested array under raised maxArrayLength does not throw", () => {
    // Reproduces the RangeError that acc.push(...v) triggered when v was a 200k-element
    // array: spreading >125k arguments overflows V8's call-stack argument ceiling.
    // The iterative flatten has no call-stack bound and handles any array size.
    const big = Array.from({ length: 200000 }, (_, i) => i);
    const run = () =>
      sanitize({ a: [big] } as any, { mergeStrategy: "combine", maxArrayLength: 200000 });
    expect(run).not.toThrow();
    const result = run();
    expect(Array.isArray(result.a)).toBe(true);
    expect((result.a as number[]).length).toBe(200000);
  });
});
