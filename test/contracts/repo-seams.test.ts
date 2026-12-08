/**
 * Seams no single package owned (Int-0): the npm scripts, the CI gates, the lint scope of the Node
 * scripts, and the ownership amendments to plan section 12.1 recorded in OWNERSHIP.md.
 */
import { existsSync, readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";

const root = new URL("../../", import.meta.url);
const read = (f: string): string => readFileSync(new URL(f, root), "utf8");
const pkg = JSON.parse(read("package.json")) as { readonly scripts: Readonly<Record<string, string>> };

describe("npm scripts", () => {
  test("`npm run provenance` runs the clean-room check", () => {
    expect(pkg.scripts.provenance).toBe("node scripts/provenance-check.mjs");
    expect(pkg.scripts.check).toContain("npm run provenance");
  });
  test("`npm test` runs the provenance self-test (test/contracts/provenance-check.test.ts is in the suite)", () => {
    expect(existsSync(new URL("test/contracts/provenance-check.test.ts", root))).toBe(true);
    expect(read("test/contracts/provenance-check.test.ts")).toContain("--self-test");
  });
  test("test:ebics-oracle points at a config file that exists", () => {
    const m = /--config\s+(\S+)/.exec(pkg.scripts["test:ebics-oracle"] ?? "");
    expect(m).not.toBeNull();
    expect(existsSync(new URL(m?.[1] ?? "", root))).toBe(true);
  });
});

describe("CI gates", () => {
  test("ci.yml runs typecheck, lint, test and build", () => {
    const ci = read(".github/workflows/ci.yml");
    for (const step of ["npm run typecheck", "npm run lint", "npm test", "npm run build"]) {
      expect(ci, step).toMatch(new RegExp(`^\\s*- run: ${step.replace(/ /g, "\\s+")}\\s*$`, "m"));
    }
  });
});

describe("lint scope", () => {
  test("scripts/**/*.mjs are linted with Node globals", () => {
    const cfg = read("eslint.config.js");
    expect(cfg).toContain('"scripts/**/*.mjs"');
    expect(cfg).toMatch(/process:\s*"readonly"/);
  });
});

describe("OWNERSHIP.md amends plan section 12.1", () => {
  const own = existsSync(new URL("OWNERSHIP.md", root)) ? read("OWNERSHIP.md") : "";
  for (const [path, owner] of [
    ["package-lock.json", "P0"],
    ["test/contracts/**", "P0"],
    ["src/internal/wire.ts", "Int"],
  ] as const) {
    test(`${path} is owned by ${owner}`, () => {
      const row = own.split("\n").find((l) => l.startsWith("|") && l.includes(`\`${path}\``));
      expect(row, path).toBeDefined();
      expect(row?.split("|")[2]?.trim()).toBe(owner);
    });
  }
});
