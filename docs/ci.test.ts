/**
 * Package R's acceptance criteria must run where CI runs them (plan section 12.1: "every example
 * runs in CI against the mock bank; every code block in the docs is extracted and type-checked").
 * CI runs `npm test`, which is `vitest run` with the ROOT config; a side config nobody runs by hand
 * proves nothing. These checks read the root config and the CI workflow as they are.
 */
import { execFile } from "node:child_process";
import { glob, readFile } from "node:fs/promises";
import { join, matchesGlob } from "node:path";
import { promisify } from "node:util";
import { describe, expect, test } from "vitest";
import { ROOT } from "./tools/blocks.js";
import { rAlias, rInclude } from "./tools/vitest-r.js";

interface RootConfig {
  resolve?: { alias?: Record<string, string> };
  test?: { include?: string[]; exclude?: string[] };
}

async function rootConfig(): Promise<RootConfig> {
  const path = join(ROOT, "vitest.config.ts");
  return ((await import(path)) as { default: RootConfig }).default;
}

async function rTestFiles(): Promise<string[]> {
  const files: string[] = [];
  for (const pattern of rInclude) for await (const f of glob(pattern, { cwd: ROOT })) files.push(f);
  return files.sort();
}

describe("package R's tests run under npm test, which is what CI runs", () => {
  test("CI runs `npm test`, and `npm test` is vitest with the root config", async () => {
    const ci = await readFile(join(ROOT, ".github/workflows/ci.yml"), "utf8");
    expect(ci).toMatch(/^\s*- run: npm test\s*$/m);
    const pkg = JSON.parse(await readFile(join(ROOT, "package.json"), "utf8")) as { scripts: Record<string, string> };
    expect(pkg.scripts.test).toBe("vitest run");
  });

  test("the root config includes every test file of examples/, docs/ and compat/", async () => {
    const files = await rTestFiles();
    expect(files.length).toBeGreaterThanOrEqual(4);
    const { test: t } = await rootConfig();
    const include = t?.include ?? [];
    const exclude = t?.exclude ?? [];
    const missed = files.filter((f) => !include.some((p) => matchesGlob(f, p)) || exclude.some((p) => matchesGlob(f, p)));
    expect(missed, "not run by `npm test`: spread rInclude from docs/tools/vitest-r.ts into the root config").toEqual([]);
  });

  test("the root config resolves `ebicskit` and `@ebicskit/mock-bank` to the sources, as the examples need", async () => {
    const alias = (await rootConfig()).resolve?.alias ?? {};
    for (const [name, target] of Object.entries(rAlias)) expect(alias[name], name).toBe(target);
  });
});

describe("the example sources type-check", () => {
  test("tsc over examples/, docs/ and compat/ (examples/tsconfig.json) reports nothing", async () => {
    const tsc = join(ROOT, "node_modules/typescript/bin/tsc");
    const run = promisify(execFile)(process.execPath, [tsc, "-p", join(ROOT, "examples/tsconfig.json")], { cwd: ROOT });
    await expect(run.then((r) => r.stdout)).resolves.toBe("");
  }, 120_000);
});
