import hppx from "../src/index";

/**
 * These tests verify the logger-fallback path does not depend on `process` /
 * `process.env` being defined. In edge runtimes (Cloudflare Workers, Vercel
 * Edge, Deno without Node-compat) `process` may be `undefined` or
 * `process.env` may be a Proxy that throws. The dev/prod NODE_ENV gate that
 * previously wrapped `console.error` was removed, so the fallback now works
 * unconditionally.
 *
 * We invoke the middleware directly with a mock req/res/next instead of going
 * through supertest, because supertest/http internals reference `process` and
 * would crash when we delete it. By calling the middleware directly we can
 * narrowly assert that the hppx code path itself does not read `process`.
 */

describe("hppx - edge runtime portability (no usable `process`)", () => {
  const originalProcess: any = (globalThis as any).process;
  const originalConsoleError = console.error;

  afterEach(() => {
    if (typeof originalProcess !== "undefined") {
      (globalThis as any).process = originalProcess;
    }
    console.error = originalConsoleError;
  });

  /**
   * Sends one request over the depth limit through a middleware whose logger
   * fails, after `enterRuntime` has changed `globalThis.process`. Returns only
   * once `process` is restored, so assertions run in a normal environment.
   */
  function failInRuntime(enterRuntime: () => void) {
    const printed: unknown[][] = [];
    console.error = (...args: unknown[]) => {
      printed.push(args);
    };
    const loggerError = new Error("Logger failed!");

    // Build middleware while `process` is still usable (option validation
    // happens at construction time and is not the path under test).
    const middleware = hppx({
      maxDepth: 1,
      logger: () => {
        throw loggerError;
      },
      logPollution: false,
    });

    // Synthesize a request that will trigger the middleware's outer catch
    // block (deep-nested key blows the maxDepth=1 limit). The catch block is
    // exactly where the previous code read `process.env.NODE_ENV`.
    const req: any = {
      query: { "a[b][c][d][e]": "value" },
      path: "/test",
      headers: {},
    };
    const res: any = { status: () => res, json: () => res };
    const forwarded: unknown[] = [];
    const next = (err?: unknown) => {
      forwarded.push(err);
    };

    let threw: unknown = null;
    try {
      enterRuntime();
      middleware(req, res, next);
    } catch (err) {
      threw = err;
    } finally {
      // Restore `process` before any assertions so the test framework can
      // continue to function normally.
      (globalThis as any).process = originalProcess;
    }
    return { threw, forwarded, printed, loggerError };
  }

  /** The depth error went to `next()` once, and both failures were printed, in full and in order. */
  function expectBothErrorsPrinted(outcome: ReturnType<typeof failInRuntime>) {
    const { threw, forwarded, printed, loggerError } = outcome;
    expect(threw).toBeNull();
    expect(forwarded).toEqual([new Error("Maximum object depth (1) exceeded")]);
    expect(printed).toEqual([
      ["[hppx] Logger failed:", loggerError],
      ["[hppx] Original error:", forwarded[0]],
    ]);
    // `toEqual` compares errors by their message: these are the very same objects.
    expect(printed[0]![1]).toBe(loggerError);
    expect(printed[1]![1]).toBe(forwarded[0]);
  }

  test("logger-fallback path does not throw ReferenceError when `process` is undefined", () => {
    const outcome = failInRuntime(() => {
      delete (globalThis as any).process;
    });

    expectBothErrorsPrinted(outcome);
  });

  test("logger-fallback path works when every read of `process.env` throws", () => {
    const reads: string[] = [];
    const deny = (operation: string) => () => {
      reads.push(operation);
      throw new Error("process.env is not available");
    };
    const env: any = new Proxy(
      {},
      {
        get: deny("get"),
        has: deny("has"),
        ownKeys: deny("ownKeys"),
        getOwnPropertyDescriptor: deny("getOwnPropertyDescriptor"),
      },
    );
    // The environment is as hostile as the name says.
    expect(() => env.NODE_ENV).toThrow("process.env is not available");
    expect(reads.splice(0)).toEqual(["get"]);

    const outcome = failInRuntime(() => {
      (globalThis as any).process = Object.create(originalProcess, { env: { value: env } });
    });

    expectBothErrorsPrinted(outcome);
    // hppx does not even try, so nothing depends on the read being caught.
    expect(reads).toEqual([]);
  });
});
