import { sanitize, __resetPathSegmentCache } from "../src/index";

describe("hppx - Performance Optimizations", () => {
  describe("Path caching", () => {
    test("handles repeated path checks efficiently", () => {
      const input = {
        "user.name": ["John", "Doe"],
        "user.email": ["john@example.com", "doe@example.com"],
        "user.age": ["30", "31"],
      };

      let cleaned: unknown;
      const start = Date.now();
      // Run multiple times to test cache effectiveness
      for (let i = 0; i < 100; i++) {
        cleaned = sanitize(input, { whitelist: ["user.name"] });
      }
      const duration = Date.now() - start;

      // The last call, answered from the path cache, still keeps the whitelisted
      // array and reduces the other two.
      expect(cleaned).toStrictEqual({
        user: { name: ["John", "Doe"], email: "doe@example.com", age: "31" },
      });
      // Should complete quickly thanks to caching
      expect(duration).toBeLessThan(1000);
    });

    test("caching doesn't affect correctness", () => {
      const input = { a: [1, 2], b: [3, 4], c: [5, 6] };

      // First call
      const result1 = sanitize(input, { whitelist: ["a"], mergeStrategy: "keepFirst" });

      // Second call with same whitelist (should use cache)
      const result2 = sanitize(input, { whitelist: ["a"], mergeStrategy: "keepFirst" });

      expect(result1).toEqual(result2);
      expect(result1.a).toEqual([1, 2]);
      expect(result1.b).toBe(3);
    });
  });

  describe("Large object handling", () => {
    test("handles objects with many keys efficiently", () => {
      const input: Record<string, string> = {};
      for (let i = 0; i < 1000; i++) {
        input[`key${i}`] = `value${i}`;
      }

      const start = Date.now();
      const cleaned = sanitize(input, { maxKeys: 5000 });
      const duration = Date.now() - start;

      expect(Object.keys(cleaned).length).toBe(1000);
      expect(duration).toBeLessThan(1000);
    });

    test("handles deeply nested objects efficiently", () => {
      const input: any = {};
      let current = input;
      for (let i = 0; i < 15; i++) {
        current.nested = { value: i };
        current = current.nested;
      }
      // The same 15 levels, built separately from the innermost one outwards.
      let expected: Record<string, unknown> = {};
      for (let i = 14; i >= 0; i--) expected = { nested: { value: i, ...expected } };

      const start = Date.now();
      const cleaned = sanitize(input, { maxDepth: 20 });
      const duration = Date.now() - start;

      // Every level keeps its value: nothing is cut off, moved or reduced.
      expect(cleaned).toStrictEqual(expected);
      expect(duration).toBeLessThan(500);
    });
  });

  describe("Whitelist helpers performance", () => {
    test("exact match is fast with Set", () => {
      const whitelist = Array.from({ length: 100 }, (_, i) => `key${i}`);
      const input: Record<string, any> = {};
      const expected: Record<string, unknown> = {};

      for (let i = 0; i < 100; i++) {
        input[`key${i}`] = [1, 2, 3];
        expected[`key${i}`] = [1, 2, 3];
      }
      // Not in the whitelist, although `key1` and `key10` are: a name matches as a
      // whole, not by how it begins.
      input.key100 = [1, 2, 3];
      expected.key100 = 3;

      const start = Date.now();
      const cleaned = sanitize(input, { whitelist, mergeStrategy: "keepLast" });
      const duration = Date.now() - start;

      // All 100 whitelisted arrays are kept; the one key outside the list is reduced.
      expect(cleaned).toStrictEqual(expected);
      expect(duration).toBeLessThan(500);
    });

    test("prefix matching with many prefixes is efficient", () => {
      const whitelist = ["user", "profile", "settings", "preferences"];
      const input: Record<string, any> = {
        "user.name": [1, 2],
        "user.email": [3, 4],
        "profile.bio": [5, 6],
        "profile.avatar": [7, 8],
        "settings.theme": [9, 10],
        "settings.lang": [11, 12],
        "preferences.notifications": [13, 14],
        "preferences.privacy": [15, 16],
        // No prefix covers it: `user` ends at a dot, so it does not reach `users`.
        "users.count": [17, 18],
      };

      let cleaned: unknown;
      const start = Date.now();
      for (let i = 0; i < 100; i++) {
        cleaned = sanitize(input, { whitelist });
      }
      const duration = Date.now() - start;

      // The last result: every array under a whitelisted prefix is kept, the other reduced.
      expect(cleaned).toStrictEqual({
        user: { name: [1, 2], email: [3, 4] },
        profile: { bio: [5, 6], avatar: [7, 8] },
        settings: { theme: [9, 10], lang: [11, 12] },
        preferences: { notifications: [13, 14], privacy: [15, 16] },
        users: { count: 18 },
      });
      // Should be fast due to caching
      expect(duration).toBeLessThan(1000);
    });
  });

  describe("Memory efficiency", () => {
    test("limits cache sizes to prevent memory leaks", () => {
      // Flood the path-segment cache (limit 500) with 2000 unique keys to force
      // clear-on-full eviction. The cache must stay bounded AND keep producing
      // correct output — eviction must not corrupt or permanently disable parsing.
      // Only a key with a dot or a bracket is parsed, so only such a key is cached.
      __resetPathSegmentCache();
      const clear = jest.spyOn(Map.prototype, "clear");
      let lastOut: Record<string, unknown> = {};
      for (let i = 0; i < 2000; i++) {
        lastOut = sanitize({ [`flood_${i}.leaf`]: [1, 2] }, { mergeStrategy: "keepLast" });
      }
      const clearsInFlood = clear.mock.calls.length;
      const afterFlood = sanitize({ "a.b": [1, 2] }, { mergeStrategy: "keepLast" });
      const clearsAfterFlood = clear.mock.calls.length;
      clear.mockRestore();

      // The 501st, 1001st and 1501st key each find 500 entries and empty the cache, and
      // the 2001st key does so again: the cache never holds more than 500 entries.
      expect(clearsInFlood).toBe(3);
      expect(clearsAfterFlood).toBe(4);
      // Every flooded key is still correctly reduced after eviction (non-tautological:
      // a regression that broke parsing under eviction would fail this assertion).
      expect(lastOut).toEqual({ flood_1999: { leaf: 2 } });
      // A dotted key still expands into a nested object once the cache has cycled —
      // proving the parser survived clear-on-full eviction rather than silently breaking.
      expect(afterFlood).toEqual({ a: { b: 2 } });
    });

    test("array length limits prevent memory exhaustion", () => {
      // Distinct elements 0..9999; safeDeepClone slices to 100 (indices 0..99).
      // keepLast selects values[99] = 99. Pins truncation (safeDeepClone's
      // maxArrayLength slice) and the mergeValues keepLast path — current intended behavior.
      const hugeArray = Array.from({ length: 10000 }, (_, i) => i);
      const input = { data: hugeArray };

      const cleaned = sanitize(input, { maxArrayLength: 100, mergeStrategy: "keepLast" });

      expect(cleaned.data).toBe(99);
    });
  });

  describe("Cache eviction (clear-on-full)", () => {
    test("pathSegmentCache continues caching after a flood of unique keys", () => {
      __resetPathSegmentCache();

      // Pump well over the cache cap (500) of unique dotted keys to exercise
      // the eviction path. After this, the cache should not be permanently
      // disabled — it must be able to cache fresh entries again.
      const clear = jest.spyOn(Map.prototype, "clear");
      for (let i = 0; i < 1500; i++) {
        sanitize({ [`flood_${i}.leaf`]: [1, 2] }, { mergeStrategy: "keepLast" });
      }
      const clearsInFlood = clear.mock.calls.length;
      clear.mockRestore();

      // Now run a workload of repeated dotted keys; if the cache were stuck
      // (full and never evicted), this would re-parse every key on every call.
      // With clear-on-full, the cache is reset and starts caching the new keys
      // on first access, making subsequent runs O(1) per parse.
      const input = {
        "user.profile.name": [1, 2],
        "user.profile.email": [3, 4],
        "user.settings.theme": [5, 6],
      };

      // The keys the path cache stores. It is told by its values, arrays of path
      // segments: the whitelist cache of each call stores booleans under the same keys.
      const set = jest.spyOn(Map.prototype, "set");
      const storedPaths = () =>
        set.mock.calls.filter(([, value]) => Array.isArray(value)).map(([key]) => key);

      // Warm-up call (populates cache).
      const cleaned = sanitize(input, { mergeStrategy: "keepLast" });
      const storedByFirstCall = storedPaths();
      set.mockClear();
      const cleanedFromCache = sanitize(input, { mergeStrategy: "keepLast" });
      const storedByLaterCall = storedPaths();
      set.mockRestore();

      // The 501st and the 1001st key emptied the cache.
      expect(clearsInFlood).toBe(2);
      // After the flood each key is stored on its first use and only read after that.
      expect(storedByFirstCall).toEqual([
        "user.profile.name",
        "user.profile.email",
        "user.settings.theme",
      ]);
      expect(storedByLaterCall).toEqual([]);
      // A parsed and a cached path give the same result.
      const expected = { user: { profile: { name: 2, email: 4 }, settings: { theme: 6 } } };
      expect(cleaned).toStrictEqual(expected);
      expect(cleanedFromCache).toStrictEqual(expected);

      // Repeated calls should be fast — caching is alive again.
      const start = Date.now();
      for (let i = 0; i < 500; i++) {
        sanitize(input, { mergeStrategy: "keepLast" });
      }
      const duration = Date.now() - start;

      // Generous bound — main intent is to detect total breakage / unbounded
      // re-parsing rather than fine-grained perf regressions.
      expect(duration).toBeLessThan(2000);
    });

    test("pathSegmentCache parses correctly after eviction", () => {
      __resetPathSegmentCache();

      // Fill past the cap with unique dotted keys (a key without a dot or a bracket is
      // not parsed and never reaches the cache).
      const clear = jest.spyOn(Map.prototype, "clear");
      for (let i = 0; i < 1500; i++) {
        sanitize({ [`flood_${i}.leaf`]: [1, 2] }, { mergeStrategy: "keepLast" });
      }
      const clearsInFlood = clear.mock.calls.length;

      // Now feed other dotted keys — these must still parse correctly. The first of them
      // finds the cache full, so it is parsed by the very call that empties it.
      const cleaned = sanitize({ "a.b.c": [1, 2], "x.y": [3, 4] }, { mergeStrategy: "keepLast" });
      const clearsAfterFlood = clear.mock.calls.length;
      clear.mockRestore();

      expect(clearsInFlood).toBe(2);
      expect(clearsAfterFlood).toBe(3);
      expect(cleaned).toEqual({ a: { b: { c: 2 } }, x: { y: 4 } });
    });

    test("whitelist pathCache survives a flood and stays correct", () => {
      // Each call builds a fresh whitelist helpers instance, but within one
      // sanitize call the same pathCache is used. Flood >1000 unique paths,
      // then verify whitelist semantics still hold.
      const whitelist = ["user.profile.tags"];
      const input: Record<string, unknown> = {};
      const expected: Record<string, unknown> = { user: { profile: { tags: [1, 2] } } };
      for (let i = 0; i < 1200; i++) {
        input[`flood_${i}`] = [1, 2];
        expected[`flood_${i}`] = 2;
      }
      input["user.profile.tags"] = [1, 2];

      // The flood keys have no dot, so the path-segment cache holds one entry and the
      // only map that can be cleared is the whitelist cache.
      __resetPathSegmentCache();
      const clear = jest.spyOn(Map.prototype, "clear");
      const cleaned = sanitize(input, { whitelist, mergeStrategy: "keepLast" });
      const clears = clear.mock.calls.length;
      clear.mockRestore();

      // The 1001st path finds 1000 entries and empties the cache.
      expect(clears).toBe(1);
      // The whitelisted path, looked up after that, is preserved as an array; every other
      // key, looked up before or after that, is reduced.
      expect(cleaned).toStrictEqual(expected);
    });
  });

  describe("Clone-once detectAndReduce", () => {
    test("processes a 1000-key polluted object in well under 50ms baseline", () => {
      const input: Record<string, unknown> = {};
      const expected: Record<string, unknown> = {};
      for (let i = 0; i < 1000; i++) {
        input[`key${i}`] = [`a${i}`, `b${i}`, `c${i}`];
        expected[`key${i}`] = `c${i}`;
      }

      // Warm up to amortize first-call costs (JIT, cache misses).
      sanitize(input, { mergeStrategy: "keepLast" });

      const start = Date.now();
      const cleaned = sanitize(input, { mergeStrategy: "keepLast" });
      const duration = Date.now() - start;

      // Every key is reduced to its own last value, from `key0: "c0"` to `key999: "c999"`.
      expect(cleaned).toStrictEqual(expected);
      // 1000 polluted entries should be quick. Generous bound (250ms) to keep
      // the test deterministic across CI hardware while still catching gross
      // regressions back to double-clone behavior.
      expect(duration).toBeLessThan(250);
    });
  });

  describe("Collision merge scales linearly and never overflows the stack", () => {
    test("combining 30,000 distinct spellings of one key stays linear", () => {
      // Key i is "a" followed by the binary digits of i with 1 -> "[" and 0 -> ".",
      // e.g. "a[", "a[.", "a[[": all distinct, at most 16 characters, accepted by
      // sanitizeKey, and every one parses to the single path ["a"]. Each spelling
      // after the first is a collision at the same leaf, so a merge that copied
      // the growing array on every collision would be quadratic.
      const input: Record<string, unknown> = {};
      for (let i = 1; i <= 30000; i++) {
        const key = "a" + i.toString(2).replace(/1/g, "[").replace(/0/g, ".");
        input[key] = `v${i}`;
      }
      expect(Object.keys(input)).toHaveLength(30000);

      // Warm up to amortize first-call costs (JIT, path-segment cache).
      sanitize(input, { mergeStrategy: "combine" });

      const start = Date.now();
      const cleaned = sanitize<Record<string, unknown>>(input, { mergeStrategy: "combine" });
      const duration = Date.now() - start;

      // The combined array keeps key order and is truncated to the default
      // maxArrayLength (1000) afterwards; no other key survives.
      expect(Object.keys(cleaned)).toEqual(["a"]);
      const combined = cleaned.a as unknown[];
      expect(combined).toHaveLength(1000);
      expect(combined[0]).toBe("v1");
      expect(combined[999]).toBe("v1000");
      // Linear in-place appends finish in well under 1500 ms even with coverage
      // instrumentation; copying on every collision takes several seconds.
      expect(duration).toBeLessThan(1500);
    });

    test("a deep overlapping merge reports the depth limit, never a stack overflow", () => {
      // A 999-character dotted key expands into 500 nested levels, so two
      // spellings of `x` whose values nest it 100 times overlap for about
      // 50,000 levels. A recursive merge overflows the call stack there; the
      // iterative merge completes and the documented depth error is reported.
      const seg = Array.from({ length: 500 }, () => "k").join(".");
      expect(seg).toHaveLength(999);
      const nest = (n: number): unknown => {
        let node: unknown = "leaf";
        for (let i = 0; i < n; i++) node = { [seg]: node };
        return node;
      };

      let thrown: unknown;
      try {
        sanitize({ x: nest(100), "x.": nest(100) }, { maxDepth: 100, maxKeyLength: 1000 });
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeDefined();
      // `toThrow(Error)` would also accept a RangeError (a subclass), so pin the
      // exact constructor and message.
      expect((thrown as Error).constructor).toBe(Error);
      expect(thrown).not.toBeInstanceOf(RangeError);
      expect((thrown as Error).message).toBe("Maximum object depth (100) exceeded");
    });
  });
});
