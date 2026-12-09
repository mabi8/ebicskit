/**
 * What the root `vitest.config.ts` needs so that `npm test` (and so CI) runs package R's
 * acceptance tests: the examples, the docs checks and the compatibility reports.
 *
 * Integration spreads these two values into the root config:
 *
 *     import { rAlias, rInclude } from "./docs/tools/vitest-r.js";
 *     resolve: { alias: rAlias },
 *     test: { include: [...<existing>, ...rInclude], ... }
 *
 * `docs/vitest.config.ts` uses the same values, and `docs/ci.test.ts` fails while the root config
 * does not cover them.
 */
import { fileURLToPath } from "node:url";

const at = (p: string) => fileURLToPath(new URL(p, import.meta.url));

/** Test files of package R, relative to the repository root. */
export const rInclude: string[] = ["examples/**/*.test.ts", "docs/**/*.test.ts", "compat/**/*.test.ts"];

/** The examples and docs import the library exactly as a user would; these resolve that to the sources. */
export const rAlias: Record<string, string> = {
  // The subpath first: a string alias matches by prefix, and `ebicskit/veu` must not become `src/index.ts/veu`.
  "ebicskit/veu": at("../../src/veu/index.ts"),
  ebicskit: at("../../src/index.ts"),
  "@ebicskit/mock-bank": at("../../test/mock-bank/index.ts"),
};
