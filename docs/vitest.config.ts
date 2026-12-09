import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";
import { rAlias, rInclude } from "./tools/vitest-r.js";

/**
 * The docs, examples and compatibility checks of package R, on their own. Run with
 * `npx vitest run --config docs/vitest.config.ts`. `npm test` runs the same files once the root
 * config spreads `rInclude` / `rAlias` (see `tools/vitest-r.ts`; `ci.test.ts` checks that it does).
 *
 * `ebicskit`, `ebicskit/veu` and `@ebicskit/mock-bank` are aliased to the sources, so the examples and the docs
 * import the library exactly as a user would, and the same code type-checks (see
 * `examples/tsconfig.json`, which has the same two paths).
 */
export default defineConfig({
  root: fileURLToPath(new URL("..", import.meta.url)),
  resolve: { alias: rAlias },
  test: {
    include: rInclude,
    environment: "node",
  },
});
