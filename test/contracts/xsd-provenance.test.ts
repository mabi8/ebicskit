/**
 * The vendored XSDs and the optional private deny list.
 *
 * Decision (maintainer, 2026-12-08): the EBICS schemas are vendored unmodified, the way
 * ebics-client-php vendors them in its `doc/schema/`. SOURCES.json and PROVENANCE.md say so plainly,
 * name that source and commit, and list every file's SHA-256. Comparing them with the ebics.org ZIPs
 * is an open TODO, not a release gate, and nothing may claim it was done while it was not.
 *
 * PROVENANCE_EXTRA_DENY is optional: every workflow passes without it, runs the extra deny list only
 * when it is set, and says in the log which of the two happened.
 */
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";

const root = new URL("../../", import.meta.url);
const read = (f: string): string => readFileSync(new URL(f, root), "utf8");

const PHP_COMMIT = "6f6d430c4adb2d93fd485abe36f20767bc8444bd";

interface Status {
  readonly vendored?: boolean;
  readonly vendoredFrom?: string;
  readonly comparedWithEbicsOrg?: boolean;
  readonly todo?: string;
}
interface XsdFile {
  readonly path: string;
  readonly url: string;
  readonly sha256: string;
}
const sources = JSON.parse(read("test/fixtures/xsd/SOURCES.json")) as {
  readonly pinnedCommit: string;
  readonly status?: Status;
  readonly files: readonly XsdFile[];
};
const prov = read("PROVENANCE.md");
const start = prov.indexOf("## XSD copies");
const end = prov.indexOf("\n## ", start + 1);
const xsdSection = start < 0 ? "" : prov.slice(start, end < 0 ? undefined : end);

describe("vendored XSDs", () => {
  test("SOURCES.json records the decision: vendored from ebics-client-php at the pinned commit", () => {
    expect(sources.pinnedCommit).toBe(PHP_COMMIT);
    expect(sources.status?.vendored).toBe(true);
    expect(sources.status?.vendoredFrom).toContain("ebics-client-php");
    expect(sources.status?.vendoredFrom).toContain(PHP_COMMIT);
    expect(sources.files.length).toBeGreaterThan(0);
    for (const f of sources.files) {
      expect(f.url, f.path).toContain(`/ebics-api/ebics-client-php/${PHP_COMMIT}/doc/schema/`);
      expect(f.sha256, f.path).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  test("the ebics.org comparison is recorded as data, and as an open TODO while not done", () => {
    expect(typeof sources.status?.comparedWithEbicsOrg).toBe("boolean");
    if (sources.status?.comparedWithEbicsOrg !== true) {
      expect(sources.status?.todo).toMatch(/ebics\.org/);
      expect(xsdSection).toMatch(/TODO/);
      expect(prov).not.toMatch(/cross-check of the ebics\.org originals/i);
    }
  });

  test("PROVENANCE.md names the source and commit and lists every file with its SHA-256", () => {
    expect(xsdSection).toContain("ebics-client-php");
    expect(xsdSection).toContain(PHP_COMMIT);
    for (const f of sources.files) {
      expect(xsdSection, f.path).toContain(`\`${f.path}\``);
      expect(xsdSection, f.path).toContain(f.sha256);
    }
    // The decision is made: the section no longer calls the copies a blocker or a gate.
    expect(xsdSection).not.toMatch(/blocker|unresolved|not settled|refuses/i);
  });

  test("the release workflow does not refuse on the XSD status, and still verifies the copies", () => {
    const rel = read(".github/workflows/release.yml");
    expect(rel).not.toContain("comparedWithEbicsOrg");
    expect(rel).not.toContain("redistribution");
    expect(rel).toContain("node scripts/gen-fixtures.mjs --verify-xsd");
  });
});

describe("PROVENANCE_EXTRA_DENY is optional", () => {
  const GUARD = 'if [ -n "${PROVENANCE_EXTRA_DENY:-}" ]; then';
  const workflows = [".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/workflows/provenance-fork.yml"];
  for (const wf of workflows) {
    test(`${wf}: the deny list runs only when set, and the log says which`, () => {
      const text = read(wf);
      expect(text).toContain("PROVENANCE_EXTRA_DENY: ${{ secrets.PROVENANCE_EXTRA_DENY }}");
      const lines = text.split("\n");
      const guards = lines.flatMap((l, i) => (l.includes(GUARD) ? [i] : []));
      expect(guards.length).toBeGreaterThan(0);
      // --require-extra-deny appears only inside the branch taken when the secret is set.
      lines.forEach((l, i) => {
        if (!l.includes("--require-extra-deny")) return;
        const guard = guards.filter((g) => g < i).at(-1);
        expect(guard, `${wf}:${i + 1}`).toBeDefined();
        const between = lines.slice((guard ?? 0) + 1, i).join("\n");
        expect(between, `${wf}:${i + 1}`).not.toMatch(/^\s*(else|fi)\s*$/m);
      });
      expect(text).toContain("PROVENANCE_EXTRA_DENY is set: the extra deny list is checked");
      expect(text).toContain("PROVENANCE_EXTRA_DENY is not set: the extra deny list is NOT checked");
    });
  }
});
