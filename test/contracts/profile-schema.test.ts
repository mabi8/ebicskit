/**
 * P0 acceptance: the profile schema's accept / reject table (plan § 7.2).
 */
import { describe, expect, test } from "vitest";
import { checkProfile, roleSpecFor, validateProfile, type Profile } from "../../src/profiles/schema.js";
import { ClientError } from "../../src/errors.js";
import { profiles } from "../../src/profiles/index.js";

const base = {
  id: "test",
  label: "Test market",
  sources: [
    { id: "spec", title: "A specification", url: "https://example.org/spec.pdf", version: "1.0" },
    { id: "sheet", title: "A bank format sheet", url: "https://example.org/sheet.pdf", version: "2026-01" },
  ],
  protocols: ["H005", "H004"],
  keyManagement: { H005: "x509-self-signed", H004: "rsa-key-value" },
  letter: { hash: { H005: "certificate", H004: "public-key" }, langs: ["de", "en"] },
  roles: {
    "statement.camt053": {
      direction: "download",
      description: "End-of-day statement",
      h005: { service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP" },
      h004: { orderType: "C53" },
      status: "spec",
      source: { ref: "spec", locator: "annex 3, p. 12" },
    },
    "payment.sepa": {
      direction: "upload",
      description: "SEPA credit transfer",
      h005: { service: "SCT", msgName: "pain.001", msgVersion: "09", signatureFlag: "absent" },
      h004: { orderType: "CCT", attribute: "OZHNN" },
      status: "unverified",
      source: { ref: "sheet", locator: "§ 2.1" },
    },
  },
  quirks: ["segment-count-absent"],
} as const satisfies Profile;

/* eslint-disable @typescript-eslint/no-explicit-any -- the table builds deliberately invalid profiles */
const clone = (): any => structuredClone(base);
type Edit = (p: any) => void;

const rejects: [string, Edit, string][] = [
  ["unknown top-level key", (p) => (p.extra = 1), "extra"],
  ["bad id", (p) => (p.id = "DE"), "id"],
  ["empty label", (p) => (p.label = " "), "label"],
  ["no sources", (p) => (p.sources = []), "sources"],
  ["duplicate source id", (p) => (p.sources[1].id = "spec"), "sources[1].id"],
  ["source url not https", (p) => (p.sources[0].url = "http://example.org"), "sources[0].url"],
  ["no protocols", (p) => (p.protocols = []), "protocols"],
  ["unknown protocol", (p) => (p.protocols = ["H003"]), "protocols[0]"],
  ["duplicate protocol", (p) => (p.protocols = ["H005", "H005"]), "protocols[1]"],
  ["keyManagement missing for listed protocol", (p) => delete p.keyManagement.H004, "keyManagement.H004"],
  ["keyManagement wrong form for H005", (p) => (p.keyManagement.H005 = "rsa-key-value"), "keyManagement.H005"],
  ["letter hash missing for listed protocol", (p) => delete p.letter.hash.H005, "letter.hash.H005"],
  ["letter hash bad value", (p) => (p.letter.hash.H004 = "fingerprint"), "letter.hash.H004"],
  ["letter langs empty", (p) => (p.letter.langs = []), "letter.langs"],
  ["letter lang unknown", (p) => (p.letter.langs = ["it"]), "letter.langs[0]"],
  ["role name one part", (p) => (p.roles["statement"] = p.roles["statement.camt053"]), 'roles["statement"]'],
  ["role name upper case", (p) => (p.roles["Statement.camt053"] = p.roles["statement.camt053"]), 'roles["Statement.camt053"]'],
  ["role without source", (p) => delete p.roles["statement.camt053"].source, 'roles["statement.camt053"].source'],
  ["role source cites unknown id", (p) => (p.roles["statement.camt053"].source.ref = "nope"), 'roles["statement.camt053"].source.ref'],
  ["role source without locator", (p) => (p.roles["statement.camt053"].source.locator = ""), 'roles["statement.camt053"].source.locator'],
  ["role without any mapping", (p) => { delete p.roles["payment.sepa"].h005; delete p.roles["payment.sepa"].h004; }, 'roles["payment.sepa"]'],
  ["role bad direction", (p) => (p.roles["payment.sepa"].direction = "both"), 'roles["payment.sepa"].direction'],
  ["role bad status", (p) => (p.roles["payment.sepa"].status = "guessed"), 'roles["payment.sepa"].status'],
  ["bank-confirmed without report", (p) => (p.roles["payment.sepa"].status = "bank-confirmed"), 'roles["payment.sepa"].report'],
  ["report without bank-confirmed", (p) => (p.roles["payment.sepa"].report = "https://example.org/r/1"), 'roles["payment.sepa"].report'],
  ["service too long", (p) => (p.roles["payment.sepa"].h005.service = "SCTX"), 'roles["payment.sepa"].h005.service'],
  ["service lower case", (p) => (p.roles["payment.sepa"].h005.service = "sct"), 'roles["payment.sepa"].h005.service'],
  ["scope one char", (p) => (p.roles["statement.camt053"].h005.scope = "D"), 'roles["statement.camt053"].h005.scope'],
  ["option too short", (p) => (p.roles["payment.sepa"].h005.option = "VO"), 'roles["payment.sepa"].h005.option'],
  ["msgName upper case", (p) => (p.roles["payment.sepa"].h005.msgName = "PAIN.001"), 'roles["payment.sepa"].h005.msgName'],
  ["msgName too long", (p) => (p.roles["payment.sepa"].h005.msgName = "pain.001.001"), 'roles["payment.sepa"].h005.msgName'],
  ["msgVersion not digits", (p) => (p.roles["payment.sepa"].h005.msgVersion = "v9"), 'roles["payment.sepa"].h005.msgVersion'],
  ["container unknown", (p) => (p.roles["statement.camt053"].h005.container = "TAR"), 'roles["statement.camt053"].h005.container'],
  ["signatureFlag on a download role", (p) => (p.roles["statement.camt053"].h005.signatureFlag = "present"), 'roles["statement.camt053"].h005.signatureFlag'],
  ["signatureFlag unknown", (p) => (p.roles["payment.sepa"].h005.signatureFlag = "veu"), 'roles["payment.sepa"].h005.signatureFlag'],
  ["unknown h005 key", (p) => (p.roles["payment.sepa"].h005.params = {}), 'roles["payment.sepa"].h005.params'],
  ["h004 order type too long", (p) => (p.roles["payment.sepa"].h004.orderType = "CCTX"), 'roles["payment.sepa"].h004.orderType'],
  ["h004 attribute unknown", (p) => (p.roles["payment.sepa"].h004.attribute = "UZHNN"), 'roles["payment.sepa"].h004.attribute'],
  ["h004 mapping without H004 protocol", (p) => { p.protocols = ["H005"]; delete p.keyManagement.H004; delete p.letter.hash.H004; }, 'roles["payment.sepa"].h004'],
  ["unknown quirk", (p) => (p.quirks = ["skip-signature-check"]), "quirks[0]"],
  ["unknown role key (a typo must not silently drop a setting)", (p) => (p.roles["payment.sepa"].sttus = "spec"), 'roles["payment.sepa"].sttus'],
];

describe("checkProfile — accepts", () => {
  test("the reference profile", () => {
    expect(checkProfile(base)).toEqual([]);
    expect(validateProfile(base)).toBe(base);
  });
  test("a single-protocol profile", () => {
    const p = clone();
    p.protocols = ["H005"];
    delete p.keyManagement.H004;
    delete p.letter.hash.H004;
    for (const r of Object.values(p.roles) as any[]) delete r.h004;
    expect(checkProfile(p)).toEqual([]);
  });
  test("a bank-confirmed role with a report link", () => {
    const p = clone();
    p.roles["payment.sepa"].status = "bank-confirmed";
    p.roles["payment.sepa"].report = "https://example.org/compat/1";
    expect(checkProfile(p)).toEqual([]);
  });
  test("a profile spread from another, one role overridden", () => {
    const p = { ...base, id: "test-mybank", roles: { ...base.roles, "statement.camt053": { ...base.roles["statement.camt053"], h004: { orderType: "STA" } } } };
    expect(checkProfile(p)).toEqual([]);
  });
  test("roles: {} and no quirks", () => {
    const p = clone();
    p.roles = {};
    delete p.quirks;
    expect(checkProfile(p)).toEqual([]);
  });
  test("the shipped profiles (stubs until package F)", () => {
    expect(checkProfile(profiles.de)).toEqual([]);
    expect(checkProfile(profiles.ch)).toEqual([]);
  });
});

describe("checkProfile — rejects", () => {
  test.each([null, undefined, 42, "de", []])("non-object %j", (v) => {
    expect(checkProfile(v)).toHaveLength(1);
  });
  test.each(rejects)("%s", (_name, edit, path) => {
    const p = clone();
    edit(p);
    const issues = checkProfile(p);
    expect(issues.map((i) => i.path)).toContain(path);
  });
  test("validateProfile throws ClientError invalid_profile listing every issue, sent false", () => {
    const p = clone();
    p.id = "BAD";
    p.roles["payment.sepa"].h005.service = "x";
    let err: unknown;
    try {
      validateProfile(p);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ClientError);
    const ce = err as ClientError;
    expect(ce.code).toBe("invalid_profile");
    expect(ce.sent).toBe(false);
    expect(ce.issues).toHaveLength(2);
    expect(ce.issues.join("\n")).toMatch(/^id: /m);
  });
});

describe("roleSpecFor", () => {
  test("H005 upload defaults signatureFlag to absent; download has none", () => {
    expect(roleSpecFor(base.roles["payment.sepa"], "H005")).toEqual({
      kind: "btf", service: "SCT", msgName: "pain.001", msgVersion: "09", signatureFlag: "absent",
    });
    expect(roleSpecFor(base.roles["statement.camt053"], "H005")).toEqual({
      kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053", msgVersion: "08", container: "ZIP",
    });
  });
  test("H004 attribute defaults to DZHNN in both directions", () => {
    expect(roleSpecFor(base.roles["statement.camt053"], "H004")).toEqual({ kind: "orderType", orderType: "C53", attribute: "DZHNN" });
    expect(roleSpecFor({ ...base.roles["payment.sepa"], h004: { orderType: "CCT" } }, "H004")).toEqual({
      kind: "orderType", orderType: "CCT", attribute: "DZHNN",
    });
    // OZHNN (with ES) only when stated.
    expect(roleSpecFor({ ...base.roles["payment.sepa"], h004: { orderType: "CCT", attribute: "OZHNN" } }, "H004")).toEqual({
      kind: "orderType", orderType: "CCT", attribute: "OZHNN",
    });
  });
  test("the upload defaults carry the same authority in both protocols: authorised outside EBICS", () => {
    // QA-0: H005 defaulted to "absent" (no ES) while H004 defaulted to OZHNN (with ES), so the same
    // caller got different authority depending on the bank's protocol.
    const up = { ...base.roles["payment.sepa"], h004: { orderType: "CCT" } };
    const h005 = roleSpecFor(up, "H005");
    const h004 = roleSpecFor(up, "H004");
    expect(h005?.kind === "btf" && h005.signatureFlag).toBe("absent");
    expect(h004?.kind === "orderType" && h004.attribute).toBe("DZHNN");
  });
  test("null when the role has no mapping for the protocol", () => {
    const { h004: _drop, ...onlyH005 } = base.roles["payment.sepa"];
    expect(roleSpecFor(onlyH005, "H004")).toBeNull();
  });
});
