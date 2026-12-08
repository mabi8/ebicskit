import { defineConfig } from "vitest/config";

/**
 * The normal suite. Never talks to a bank, never starts the PHP oracle container:
 * `test/oracle/**` runs only through `npm run test:ebics-oracle` (its own config).
 * Golden vectors the oracle committed under `test/vectors/` ARE checked here.
 */
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts", "src/**/*.test.ts"],
    exclude: ["node_modules/**", "dist/**", "test/oracle/**"],
    environment: "node",
    typecheck: {
      enabled: true,
      include: ["test/**/*.test-d.ts"],
      tsconfig: "./tsconfig.json",
    },
  },
});
