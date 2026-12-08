/**
 * QA-0: an ActivatedBankKeySet is minted only in src/keys/** (by a cast there). Anywhere else a
 * cast to it would launder pending keys past the compiler, so it is refused here.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

const root = fileURLToPath(new URL("../../", import.meta.url));
const walk = (d: string): string[] =>
  readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : e.name.endsWith(".ts") ? [join(d, e.name)] : []));

test("no cast to ActivatedBankKeySet outside src/keys/", () => {
  const offenders = [...walk(join(root, "src")), ...walk(join(root, "test", "mock-bank"))]
    .map((f) => relative(root, f).split("\\").join("/"))
    .filter((f) => !f.startsWith("src/keys/"))
    .filter((f) => /\bas\s+(unknown\s+as\s+)?ActivatedBankKeySet\b|<ActivatedBankKeySet>/.test(readFileSync(join(root, f), "utf8")));
  expect(offenders).toEqual([]);
});
