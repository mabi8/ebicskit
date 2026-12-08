/**
 * D's acceptance: the golden vectors regenerate byte-identically on two runs, and the committed
 * tree is exactly what the oracle produces. `EBICS_ORACLE_UPDATE=1` replaces the committed tree
 * with the (twice-identical) fresh output instead of failing on a difference.
 */
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, unlinkSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { generateVectors } from "./generate.js";
import { VECTORS_DIR } from "./oracle.js";

const WORK = fileURLToPath(new URL("./.work/", import.meta.url));
const UPDATE = process.env["EBICS_ORACLE_UPDATE"] === "1";

/** The generated part of a vectors tree: keys/index.json, <command>/<suite>.json (never a *.pem). */
function generatedFiles(root: string): string[] {
  const out: string[] = [];
  for (const d of readdirSync(root).sort()) {
    if (!statSync(root + d).isDirectory()) continue;
    for (const f of readdirSync(root + d).sort()) {
      if (d === "keys" ? f === "index.json" : f.endsWith(".json")) out.push(`${d}/${f}`);
    }
  }
  return out.sort();
}

describe("golden vectors", () => {
  test("regenerate byte-identically twice and equal the committed tree", async () => {
    rmSync(WORK, { recursive: true, force: true });
    mkdirSync(WORK, { recursive: true });
    const run1 = `${WORK}run-1/`;
    const run2 = `${WORK}run-2/`;
    const a = await generateVectors(run1);
    const b = await generateVectors(run2);
    expect(b).toEqual(a);
    expect(generatedFiles(run1)).toEqual(a);
    for (const rel of a) {
      expect(readFileSync(run2 + rel).equals(readFileSync(run1 + rel)), `${rel} differs between two runs`).toBe(true);
    }

    if (UPDATE) {
      for (const rel of generatedFiles(VECTORS_DIR)) if (!a.includes(rel)) unlinkSync(VECTORS_DIR + rel);
      for (const rel of a) {
        mkdirSync(VECTORS_DIR + rel.slice(0, rel.lastIndexOf("/")), { recursive: true });
        copyFileSync(run1 + rel, VECTORS_DIR + rel);
      }
    }

    expect(generatedFiles(VECTORS_DIR)).toEqual(a);
    for (const rel of a) {
      expect(existsSync(VECTORS_DIR + rel)).toBe(true);
      expect(
        readFileSync(VECTORS_DIR + rel).equals(readFileSync(run1 + rel)),
        `${rel}: committed file differs from the oracle's output (EBICS_ORACLE_UPDATE=1 npm run test:ebics-oracle to accept)`,
      ).toBe(true);
    }
    rmSync(WORK, { recursive: true, force: true });
  });
});
