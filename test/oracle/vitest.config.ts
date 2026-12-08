import { defineConfig } from "vitest/config";

/**
 * `npm run test:ebics-oracle` — the PHP oracle suite. Needs Docker; never part of `npm test`.
 *
 * - vectors.oracle.test.ts regenerates every golden vector twice and requires byte-identical
 *   output equal to the committed tree (EBICS_ORACLE_UPDATE=1 rewrites the committed tree).
 * - cross.oracle.test.ts cross-verifies the random outputs both ways against node:crypto.
 * - protocol.oracle.test.ts pins the CLI protocol (envelopes, exit codes, no network).
 */
export default defineConfig({
  test: {
    root: new URL("../../", import.meta.url).pathname,
    include: ["test/oracle/**/*.test.ts"],
    environment: "node",
    testTimeout: 600_000,
    hookTimeout: 600_000,
    fileParallelism: false,
  },
});
