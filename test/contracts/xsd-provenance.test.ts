/**
 * QA-0: PROVENANCE.md must say where the vendored XSDs really come from, and must not claim a
 * comparison with ebics.org that SOURCES.json does not record. The release workflow must refuse
 * while the comparison or the redistribution question is open.
 */
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";

const root = new URL("../../", import.meta.url);
const read = (f: string): string => readFileSync(new URL(f, root), "utf8");

interface Status {
  readonly comparedWithEbicsOrg?: boolean;
  readonly redistribution?: string;
}
const sources = JSON.parse(read("test/fixtures/xsd/SOURCES.json")) as { readonly status?: Status; readonly files: readonly unknown[] };
const prov = read("PROVENANCE.md");
const cleared = sources.status?.comparedWithEbicsOrg === true && sources.status.redistribution === "permitted";

describe("vendored XSDs", () => {
  test("SOURCES.json records the open questions as data", () => {
    expect(typeof sources.status?.comparedWithEbicsOrg).toBe("boolean");
    expect(["unresolved", "permitted", "refused"]).toContain(sources.status?.redistribution);
  });
  test("PROVENANCE.md does not claim a cross-check that was not made", () => {
    if (!sources.status?.comparedWithEbicsOrg) expect(prov).not.toMatch(/cross-check of the ebics\.org originals/i);
    expect(prov).toContain("## XSD copies");
    if (!cleared) expect(prov).toMatch(/not settled|unresolved/);
  });
  test("the release workflow refuses while the XSDs are not cleared", () => {
    const rel = read(".github/workflows/release.yml");
    expect(rel).toContain('s.comparedWithEbicsOrg !== true || s.redistribution !== "permitted"');
    expect(rel).toContain("--require-extra-deny");
  });
});
