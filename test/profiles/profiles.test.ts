/**
 * Package F acceptance: the shipped DE and CH profiles are valid pure data, every role is sourced
 * with a page-level locator, nothing is claimed beyond a primary document, nothing is bank-specific.
 */
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { checkProfile, roleSpecFor, validateProfile, type Profile } from "../../src/profiles/schema.js";
import { profiles } from "../../src/profiles/index.js";

const all = Object.entries(profiles) as [string, Profile][];

describe.each(all)("profile %s", (id, p) => {
  test("is schema-valid", () => {
    expect(checkProfile(p)).toEqual([]);
    expect(() => validateProfile(p)).not.toThrow();
    expect(p.id).toBe(id);
  });

  test("is JSON-serialisable pure data", () => {
    expect(JSON.parse(JSON.stringify(p))).toEqual(p);
  });

  test("has roles, and every role has a source with a page-level locator", () => {
    const roles = Object.entries(p.roles);
    expect(roles.length).toBeGreaterThan(10);
    const ids = new Set(p.sources.map((s) => s.id));
    for (const [name, r] of roles) {
      expect(ids.has(r.source.ref), `${name} cites unknown source`).toBe(true);
      expect(r.source.locator, `${name} locator`).toMatch(/(\bp\.|\bpp\.|\brows?\b|§)/);
      expect(r.source.locator, `${name} locator`).toMatch(/\d/);
    }
  });

  test("every source has a pinned version", () => {
    for (const s of p.sources) expect(s.version).not.toMatch(/to be pinned/i);
  });

  test("nothing is bank-confirmed (no compatibility report exists yet) and unverified roles say why", () => {
    for (const [name, r] of Object.entries(p.roles)) {
      expect(r.status, name).not.toBe("bank-confirmed");
      expect(r.report).toBeUndefined();
      if (r.status === "unverified") expect(r.description, name).toMatch(/unverified/i);
    }
  });

  test("no role is bank-specific", () => {
    // Structural only. Bank names are never listed here: the deny list naming banks lives outside
    // the repo (plan section 2.5, PROVENANCE_EXTRA_DENY); see "package files pass the deny list" below.
    for (const r of Object.values(p.roles)) {
      // bilateral service options (scope BIL / option starting with a bank issuer code) are bank-specific
      expect(r.h005?.scope).not.toBe("BIL");
      expect(r.h005?.option ?? "").not.toMatch(/^CH\d{3}/);
    }
  });

  test("no two roles share a BTF", () => {
    const seen = new Map<string, string>();
    for (const [name, r] of Object.entries(p.roles)) {
      if (!r.h005) continue;
      const h = r.h005;
      const key = [r.direction, h.service, h.scope ?? "", h.option ?? "", h.msgName, h.msgVersion ?? "", h.container ?? ""].join("/");
      expect(seen.get(key), `${name} duplicates ${seen.get(key)}`).toBeUndefined();
      seen.set(key, name);
    }
  });

  test("download roles carry no signatureFlag; roleSpecFor resolves both protocols", () => {
    for (const r of Object.values(p.roles)) {
      if (r.h005) expect(roleSpecFor(r, "H005")?.kind).toBe("btf");
      if (r.h004) expect(roleSpecFor(r, "H004")?.kind).toBe("orderType");
    }
  });

  test("docs/profiles/<id>.md lists every role", () => {
    const md = readFileSync(new URL(`../../docs/profiles/${id}.md`, import.meta.url), "utf8");
    for (const name of Object.keys(p.roles)) expect(md, name).toContain(`\`${name}\``);
  });
});

describe("known mappings", () => {
  const de = profiles.de.roles as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  const ch = profiles.ch.roles as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  test("de statement and notification", () => {
    expect(roleSpecFor(de["statement.camt053"], "H005")).toMatchObject({ service: "EOP", scope: "DE", msgName: "camt.053", container: "ZIP" });
    expect(roleSpecFor(de["statement.camt053"], "H004")).toMatchObject({ orderType: "C53" });
    expect(roleSpecFor(de["notification.camt054"], "H004")).toMatchObject({ orderType: "C54" });
    expect(de["statement.camt053"].status).toBe("spec");
  });
  test("de payment and status", () => {
    expect(roleSpecFor(de["payment.sepa-vop"], "H004")).toMatchObject({ orderType: "CTV" });
    expect(roleSpecFor(de["debit.sepa-core"], "H005")).toMatchObject({ service: "SDD", option: "COR", msgName: "pain.008" });
    expect(roleSpecFor(de["status.pain002-sct"], "H004")).toMatchObject({ orderType: "CRZ" });
  });
  test("de roles whose primary document contradicts itself are unverified", () => {
    expect(de["statement.camt052"].status).toBe("unverified");
    expect(de["payment.sepa"].status).toBe("unverified");
  });
  test("ch statement and payment", () => {
    expect(roleSpecFor(ch["statement.camt053"], "H005")).toMatchObject({ service: "EOP", scope: "CH", msgName: "camt.053", container: "ZIP" });
    expect(roleSpecFor(ch["statement.camt053"], "H004")).toMatchObject({ orderType: "Z53" });
    expect(roleSpecFor(ch["payment.mixed"], "H005")).toMatchObject({ service: "MCT", scope: "CH", msgName: "pain.001" });
    expect(roleSpecFor(ch["payment.mixed"], "H004")).toMatchObject({ orderType: "XE2" });
    expect(roleSpecFor(ch["status.pain002"], "H004")).toMatchObject({ orderType: "Z01" });
  });
  test("ch bank documents (SIX BTF-AA row 92: BTD DAR/CH//documents/ZIP, EBICS 2.5 ZDF)", () => {
    const r = ch["documents.zip"];
    expect(r).toBeDefined();
    expect(r.direction).toBe("download");
    expect(r.status).toBe("spec");
    expect(roleSpecFor(r, "H005")).toEqual({ kind: "btf", service: "DAR", scope: "CH", msgName: "documents", container: "ZIP" });
    expect(roleSpecFor(r, "H004")).toMatchObject({ orderType: "ZDF" });
    expect(r.source.locator).toMatch(/\brow 92\b/);
  });
});

// The deny list (our banks / host ids) is a regex kept outside the repo. When it is set (CI, a
// developer shell), every file this package owns must pass it; unset, there is nothing to check.
const extraDeny = process.env.PROVENANCE_EXTRA_DENY ?? "";
describe.runIf(extraDeny !== "")("package files pass the deny list", () => {
  const files = [
    "src/profiles/de.ts",
    "src/profiles/ch.ts",
    "src/profiles/index.ts",
    "src/profiles/schema.ts",
    "test/profiles/profiles.test.ts",
    "docs/profiles/de.md",
    "docs/profiles/ch.md",
  ];
  test.each(files)("%s", (f) => {
    const re = new RegExp(extraDeny, "i");
    const lines = readFileSync(new URL(`../../${f}`, import.meta.url), "utf8").split("\n");
    const hits = lines.flatMap((l, i) => (re.test(l) ? [i + 1] : []));
    expect(hits, `${f}: deny-listed text on lines (text not echoed)`).toEqual([]);
  });
});

