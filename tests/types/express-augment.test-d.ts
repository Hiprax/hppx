/**
 * Compile-time smoke test for the Express Request augmentation declared in
 * `src/index.ts`. This file is not run by Jest (its `.test-d.ts` suffix is not
 * part of the default Jest match pattern); it is included in the project
 * tsconfig's `include: ["tests"]`, so `npm run typecheck` (`tsc --noEmit`)
 * compiles it.
 *
 * It must reference Request from express-serve-static-core / express directly
 * and use each augmented field: `req.queryPolluted`, `req.bodyPolluted`,
 * `req.paramsPolluted`. Dropping one of them from the source fails this typecheck.
 *
 * It does not look at the built files. `scripts/check-dts-consumers.mjs`
 * (`npm run check-dts`) reads the same fields through `dist/index.d.ts` and
 * through `dist/index.d.cts`.
 */
import type { Request } from "express-serve-static-core";
// Imported the way a consumer imports the package. In this project the `declare module`
// block applies even without this line: tsconfig.json includes `src`, and an augmentation
// holds for the whole program.
import "../../src/index";

function _smokeTest(req: Request): void {
  const q: Record<string, unknown> | undefined = req.queryPolluted;
  const b: Record<string, unknown> | undefined = req.bodyPolluted;
  const p: Record<string, unknown> | undefined = req.paramsPolluted;

  // Reference each variable so noUnused* rules don't complain.
  void q;
  void b;
  void p;
}
