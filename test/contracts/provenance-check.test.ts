/**
 * QA-0: the clean-room check is a gate of `npm test` too, not only of CI: its self-test (planted
 * source name, IBAN, key block, blob, closed generated directories, binary and large files, history
 * content, deny list) and the working tree.
 */
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";

const script = fileURLToPath(new URL("../../scripts/provenance-check.mjs", import.meta.url));

test("provenance-check --self-test passes", () => {
  const out = execFileSync(process.execPath, [script, "--self-test"], { encoding: "utf8" });
  expect(out).toContain("provenance self-test: all passed");
  expect(out).not.toMatch(/^FAIL/m);
}, 60_000);

test("the working tree is clean", () => {
  const out = execFileSync(process.execPath, [script], { encoding: "utf8", env: { ...process.env, PROVENANCE_EXTRA_DENY: "" } });
  expect(out).toContain("provenance: clean");
}, 60_000);
