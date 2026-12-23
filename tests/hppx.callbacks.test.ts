/**
 * The functions an application passes to hppx cannot break the process or the request.
 *
 * `logger` may be an `async` function, or return a promise in another way. If it fails,
 * the failure is then a rejected promise instead of a throw. Before 0.6.0 nothing handled
 * that promise, and an unhandled rejection ends a Node.js process by default: one polluted
 * request was enough. Now both kinds of failure take the same way out, the console. hppx
 * calls the logger in four places, and each of them is tested here: three warnings, which
 * fall back to `console.warn`, and the error path, which falls back to `console.error`.
 *
 * `onPollutionDetected` is the other such function. Its failures are ignored, as before,
 * and now that includes a rejected promise. It is called once per polluted source, and a
 * failure for one source no longer keeps the next one from being reported.
 *
 * Jest reports a rejection that nobody handles inside the running test, so every test
 * with a rejected promise also proves that it was handled. No test waits for an amount of
 * time: a promise rejected during a request is handled long before the response arrives,
 * and without a server one turn of the event loop is enough (`pendingWork`).
 */
import * as vm from "vm";
import express from "express";
import request from "supertest";
import hppx from "../src/index";
import type { HppxOptions } from "../src/index";

type Tree = Record<string, unknown>;
type LoggerMock = jest.Mock<unknown, [unknown]>;

/** A logger that records its calls and does what `act` does. */
const loggerThat = (act: () => unknown): LoggerMock => jest.fn((_payload: unknown) => act());

/** The `Promise` of another realm: its promises are real, but not `instanceof Promise` here. */
const ForeignPromise = vm.runInNewContext("Promise") as PromiseConstructor;

/** Resolves when the promise callbacks that are due now have run. */
const pendingWork = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** Replaces the console; every line it would print is recorded as `[method, ...arguments]`. */
function recordConsole(): unknown[][] {
  const lines: unknown[][] = [];
  for (const method of ["debug", "log", "info", "warn", "error"] as const) {
    jest.spyOn(console, method).mockImplementation((...args: unknown[]) => {
      lines.push([method, ...args]);
    });
  }
  return lines;
}

/** A request object without a server, for what Express does not let a client cause. */
async function callDirectly(req: Tree, middleware: ReturnType<typeof hppx>) {
  const next = jest.fn();
  middleware(req, {}, next);
  // Counted here, before any promise can settle: hppx does not wait for one.
  const callsAtReturn = next.mock.calls.length;
  await pendingWork();
  return {
    callsAtReturn,
    next: next.mock.calls,
    query: req.query,
    queryPolluted: req.queryPolluted,
  };
}

/** An object that does its work only when `then` is called, like an unexecuted query. */
const lazyThenable = () => ({ then: jest.fn((resolve: (value: unknown) => void) => resolve(1)) });

/** The three places that log a warning, each with a request that reaches only that one. */
const warnings: {
  name: string;
  message: string;
  send: (logger: LoggerMock) => Promise<unknown>;
  outcome: unknown;
}[] = [
  {
    name: "the pollution warning",
    message: "[hppx] HTTP Parameter Pollution detected - 1 parameter(s) affected: query.a",
    send: async (logger) => {
      const app = express();
      app.use(hppx({ logger }));
      app.get("/t", (req, res) => {
        res.json({ query: req.query, queryPolluted: req.queryPolluted });
      });
      const { status, body } = await request(app).get("/t?a=1&a=2");
      return { status, body: body as unknown };
    },
    outcome: { status: 200, body: { query: { a: "2" }, queryPolluted: { a: ["1", "2"] } } },
  },
  {
    name: "the warning about an unreadable req.path",
    message:
      "[hppx] Failed to read req.path during exclusion check; proceeding without path-based exclusion. Underlying error: no path",
    send: (logger) => {
      const req = {
        headers: {},
        query: { a: ["1", "2"] },
        get path(): string {
          throw new Error("no path");
        },
      };
      return callDirectly(req, hppx({ logger, logPollution: false, excludePaths: ["/t"] }));
    },
    outcome: {
      callsAtReturn: 1,
      next: [[]],
      query: { a: "2" },
      queryPolluted: { a: ["1", "2"] },
    },
  },
  {
    name: "the warning about a read-only req.query",
    message:
      "[hppx] Could not write sanitized value to req.query: property is non-configurable and non-writable. The original (potentially polluted) value remains on req.query.",
    send: (logger) => {
      const req = Object.defineProperty({ headers: {}, path: "/t" }, "query", {
        value: { a: ["1", "2"] },
        writable: false,
        configurable: false,
      });
      return callDirectly(req, hppx({ logger, logPollution: false }));
    },
    outcome: {
      callsAtReturn: 1,
      next: [[]],
      query: { a: ["1", "2"] },
      queryPolluted: { a: ["1", "2"] },
    },
  },
];

/** The fourth place: an error during a request, here a query nested deeper than `maxDepth`. */
async function sendTooDeep(logger: LoggerMock) {
  const forwarded: unknown[] = [];
  const route = jest.fn((_req: express.Request, res: express.Response) => {
    res.json({});
  });
  const onError: express.ErrorRequestHandler = (err, _req, res, _next) => {
    forwarded.push(err);
    res.status(500).json({ message: (err as Error).message });
  };
  const app = express();
  app.use(hppx({ logger, maxDepth: 1 }));
  app.get("/t", route);
  app.use(onError);
  const { status, body } = await request(app).get("/t?a.b.c=1");
  return { status, body: body as unknown, forwarded, route };
}

const tooDeep = "Maximum object depth (1) exceeded";

/** The ways a logger or a callback fails. The promises are made during the call, never before a test. */
const failures: { name: string; fail: (reason: Error) => unknown }[] = [
  {
    name: "throws",
    fail: (reason) => {
      throw reason;
    },
  },
  {
    name: "is async and throws",
    fail: async (reason) => {
      throw reason;
    },
  },
  {
    name: "returns a rejected promise of another realm",
    fail: (reason) => ForeignPromise.reject(reason),
  },
];

/** The ways it works. */
const successes: { name: string; answer: () => unknown }[] = [
  { name: "returns nothing", answer: () => undefined },
  { name: "returns a value that is no promise", answer: () => 1 },
  { name: "is async", answer: async () => "written" },
];

describe("a logger that fails", () => {
  describe.each(warnings)("$name", ({ message, send, outcome }) => {
    test.each(failures)("goes to console.warn once when the logger $name", async ({ fail }) => {
      const lines = recordConsole();
      const logger = loggerThat(() => fail(new Error("down")));

      expect(await send(logger)).toEqual(outcome);

      expect(logger.mock.calls).toEqual([[message]]);
      expect(lines).toEqual([["warn", message]]);
    });
  });

  describe("the error path", () => {
    test.each(failures)(
      "both errors go to console.error, and next() still gets the original, when the logger $name",
      async ({ fail }) => {
        const lines = recordConsole();
        const reason = new Error("down");
        const logger = loggerThat(() => fail(reason));

        const { status, body, forwarded, route } = await sendTooDeep(logger);

        expect({ status, body }).toEqual({ status: 500, body: { message: tooDeep } });
        expect(route).not.toHaveBeenCalled();
        expect(forwarded).toHaveLength(1);
        expect(logger.mock.calls).toEqual([[forwarded[0]]]);
        expect(lines).toEqual([
          ["error", "[hppx] Logger failed:", reason],
          ["error", "[hppx] Original error:", forwarded[0]],
        ]);
        // `toEqual` compares errors by their message: these are the very same objects.
        expect(logger.mock.calls[0]![0]).toBe(forwarded[0]);
        expect(lines[0]![2]).toBe(reason);
        expect(lines[1]![2]).toBe(forwarded[0]);
      },
    );
  });
});

describe("a logger that works", () => {
  describe.each(warnings)("$name", ({ message, send, outcome }) => {
    test.each(successes)("is not printed as well when the logger $name", async ({ answer }) => {
      const lines = recordConsole();
      const logger = loggerThat(answer);

      expect(await send(logger)).toEqual(outcome);

      expect(logger.mock.calls).toEqual([[message]]);
      expect(lines).toEqual([]);
    });

    test("does not start a lazy thenable that the logger returns", async () => {
      const lines = recordConsole();
      const lazy = lazyThenable();

      expect(await send(loggerThat(() => lazy))).toEqual(outcome);

      expect(lazy.then).not.toHaveBeenCalled();
      expect(lines).toEqual([]);
    });
  });

  describe("the error path", () => {
    test.each(successes)("is not printed as well when the logger $name", async ({ answer }) => {
      const lines = recordConsole();
      const logger = loggerThat(answer);

      const { status, body, forwarded, route } = await sendTooDeep(logger);

      expect({ status, body }).toEqual({ status: 500, body: { message: tooDeep } });
      expect(route).not.toHaveBeenCalled();
      expect(forwarded).toHaveLength(1);
      expect(logger.mock.calls).toEqual([[forwarded[0]]]);
      expect(logger.mock.calls[0]![0]).toBe(forwarded[0]);
      expect(lines).toEqual([]);
    });

    test("does not start a lazy thenable that the logger returns", async () => {
      const lines = recordConsole();
      const lazy = lazyThenable();

      const { status, forwarded } = await sendTooDeep(loggerThat(() => lazy));

      expect(status).toBe(500);
      expect(forwarded).toHaveLength(1);
      expect(lazy.then).not.toHaveBeenCalled();
      expect(lines).toEqual([]);
    });
  });
});

// Without a server: a request that waits forever would keep the server, and Jest, running.
describe("a logger whose promise never settles", () => {
  test.each([
    { name: "a warning", query: { a: ["1", "2"] }, passedOn: [] },
    { name: "an error", query: { "a.b.c": "1" }, passedOn: [new Error(tooDeep)] },
  ])("does not delay next(): it is called before hppx returns, after $name", (sent) => {
    const lines = recordConsole();
    const logger = loggerThat(() => new Promise(() => undefined));
    const next = jest.fn();

    const req = { headers: {}, path: "/t", query: sent.query };
    hppx({ logger, maxDepth: 1 })(req, {}, next);

    expect(logger).toHaveBeenCalledTimes(1);
    expect(next.mock.calls).toEqual([sent.passedOn]);
    expect(lines).toEqual([]);
  });
});

/** A callback that records its calls and does what `act` does. */
const callbackThat = (act: () => unknown) =>
  jest.fn((_req: Tree, _info: { source: string; pollutedKeys: string[] }) => act());

/** One request that pollutes both the query and an urlencoded body. Nothing is logged. */
async function polluteTwoSources(options: HppxOptions) {
  const route = jest.fn((req: express.Request, res: express.Response) => {
    res.json({ query: req.query, body: req.body as unknown });
  });
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.use(hppx({ logPollution: false, ...options }));
  app.post("/t", route);
  const { status, body } = await request(app).post("/t?a=1&a=2").type("form").send("b=3&b=4");
  return { status, body: body as unknown, routeCalls: route.mock.calls.length };
}

/** The usual answer to that request, and the one in `strict` mode. */
const passed = { status: 200, body: { query: { a: "2" }, body: { b: "4" } }, routeCalls: 1 };
const rejected = {
  status: 400,
  body: {
    error: "Bad Request",
    message: "HTTP Parameter Pollution detected",
    pollutedParameters: ["query.a", "body.b"],
    code: "HPP_DETECTED",
  },
  routeCalls: 0,
};

/** What the callback is told about it: one call per source. */
const reports = [
  { source: "query", pollutedKeys: ["query.a"] },
  { source: "body", pollutedKeys: ["body.b"] },
];

describe("onPollutionDetected", () => {
  describe.each([
    { mode: "without strict", strict: false, answer: passed },
    { mode: "with strict", strict: true, answer: rejected },
  ])("$mode", ({ strict, answer }) => {
    test.each(failures)(
      "is still called for the body, and the answer stays the same, when it $name",
      async ({ fail }) => {
        const lines = recordConsole();
        const onPollutionDetected = callbackThat(() => fail(new Error("down")));

        expect(await polluteTwoSources({ strict, onPollutionDetected })).toEqual(answer);

        expect(onPollutionDetected.mock.calls.map(([, info]) => info)).toEqual(reports);
        expect(lines).toEqual([]);
      },
    );

    test.each(successes)("is called once per source when it $name", async ({ answer: act }) => {
      const lines = recordConsole();
      const onPollutionDetected = callbackThat(act);

      expect(await polluteTwoSources({ strict, onPollutionDetected })).toEqual(answer);

      expect(onPollutionDetected.mock.calls.map(([, info]) => info)).toEqual(reports);
      expect(lines).toEqual([]);
    });

    // The 400 answer names each parameter once here too.
    test.each([{ name: "works", fail: () => undefined }, ...failures])(
      "is called once per source, in order, when `sources` lists the query twice and it $name",
      async ({ fail }) => {
        const lines = recordConsole();
        const onPollutionDetected = callbackThat(() => fail(new Error("down")));

        expect(
          await polluteTwoSources({
            sources: ["query", "body", "query"],
            strict,
            onPollutionDetected,
          }),
        ).toEqual(answer);

        expect(onPollutionDetected.mock.calls.map(([, info]) => info)).toEqual(reports);
        expect(lines).toEqual([]);
      },
    );

    test("a lazy thenable that it returns is not started", async () => {
      const lines = recordConsole();
      const lazy = lazyThenable();
      const onPollutionDetected = callbackThat(() => lazy);

      expect(await polluteTwoSources({ strict, onPollutionDetected })).toEqual(answer);

      expect(onPollutionDetected.mock.calls.map(([, info]) => info)).toEqual(reports);
      expect(lazy.then).not.toHaveBeenCalled();
      expect(lines).toEqual([]);
    });
  });

  // Without a server, for the reason given above.
  test.each([
    { what: "next()", strict: false, nextCalls: [[]], answers: [] },
    { what: "the 400 answer", strict: true, nextCalls: [], answers: [[400, rejected.body]] },
  ])("a promise that never settles does not delay $what", ({ strict, nextCalls, answers }) => {
    const lines = recordConsole();
    const onPollutionDetected = callbackThat(() => new Promise(() => undefined));
    const req = {
      headers: { "content-type": "application/x-www-form-urlencoded" },
      path: "/t",
      query: { a: ["1", "2"] },
      body: { b: ["3", "4"] },
    };
    const answered: unknown[][] = [];
    const res = {
      status: (code: number) => ({ json: (body: unknown) => answered.push([code, body]) }),
    };
    const next = jest.fn();

    hppx({ strict, onPollutionDetected, logPollution: false })(req, res, next);

    expect(answered).toEqual(answers);
    expect(next.mock.calls).toEqual(nextCalls);
    expect(onPollutionDetected.mock.calls).toEqual(reports.map((info) => [req, info]));
    expect(onPollutionDetected.mock.calls[0]![0]).toBe(req);
    expect(lines).toEqual([]);
  });
});
