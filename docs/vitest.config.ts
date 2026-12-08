import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const at = (p: string) => fileURLToPath(new URL(p, import.meta.url));

/**
 * The docs, examples and compatibility checks of package R. Run with
 * `npx vitest run --config docs/vitest.config.ts`.
 *
 * `ebicskit` and `@ebicskit/mock-bank` are aliased to the sources, so the examples and the docs
 * import the library exactly as a user would, and the same code type-checks (see
 * `examples/tsconfig.json`, which has the same two paths).
 */
export default defineConfig({
  root: at(".."),
  resolve: {
    alias: {
      ebicskit: at("../src/index.ts"),
      "@ebicskit/mock-bank": at("../test/mock-bank/index.ts"),
    },
  },
  test: {
    include: ["examples/**/*.test.ts", "docs/**/*.test.ts", "compat/**/*.test.ts"],
    environment: "node",
    testTimeout: 60_000,
  },
});
