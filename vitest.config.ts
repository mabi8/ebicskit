import { defineConfig } from "vitest/config";
import { rAlias, rInclude } from "./docs/tools/vitest-r.js";

/**
 * The normal suite. Never talks to a bank, never starts the PHP oracle container:
 * `test/oracle/**` runs only through `npm run test:ebics-oracle` (its own config).
 * Golden vectors the oracle committed under `test/vectors/` ARE checked here.
 * Package R's examples, docs and compatibility checks run here too (Int-3): `rAlias` resolves
 * `ebicskit` and `@ebicskit/mock-bank` to the sources, as a user would import them.
 */
export default defineConfig({
  resolve: { alias: rAlias },
  test: {
    include: ["test/**/*.test.ts", "src/**/*.test.ts", ...rInclude],
    exclude: ["node_modules/**", "dist/**", "test/oracle/**"],
    environment: "node",
    // R's docs check runs the TypeScript compiler over every block; under a full parallel run
    // that can take longer than vitest's 5 s default (Int-3). Timing assertions keep their own bounds.
    testTimeout: 30_000,
    typecheck: {
      enabled: true,
      include: ["test/**/*.test-d.ts"],
      tsconfig: "./tsconfig.json",
    },
  },
});
