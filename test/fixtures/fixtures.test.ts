/**
 * Package I acceptance: the generator is deterministic; every fixture has a generator and the
 * committed bytes equal its output; the XSDs' SHA-256 are recorded and match; the hostile ZIPs
 * are hostile in the way their names claim (checked with an independent reader, not the
 * generator's writer); nothing in the tree looks like real bank data.
 *
 * Second half of this file — package VE (VEU run) acceptance, fixtures half (veu-plan § 5 "XSD validity" and "Hostile input"): the
 * synthetic VEU order data under test/fixtures/veu/ (and the big ones `veuFixture(path)` makes in
 * memory) are what test/fixtures/veu/INDEX.json says they are.
 *
 * - Each document's `xsdValid` claim holds against the vendored H005 orders schema (xmllint-wasm).
 * - The expected readings in INDEX.json agree with the bytes, read back with the library's XML
 *   reader (not with the generator's own data): order IDs, digests (= SHA-256 of the order files),
 *   sizes, signing counts, signers, totals, display files, HVT pages.
 * - Each hostile fixture is hostile in the way its `why` says (a count one over its VEU_LIMITS
 *   key, a digest that is not 32 bytes, the wrong namespace or root, a DOCTYPE, the depth, the size).
 * - Synthetic only: the made-up IDs, nothing IBAN-shaped.
 * - Pending until VB + VC land (veu-plan § 6 row VC acceptance, through the wiring, which builds both): VC's reader
 *   returns exactly the expected reading for every `ok` fixture and refuses every hostile one whole.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";
import { validateXML } from "xmllint-wasm";
import { describe, expect, test } from "vitest";
import { VerificationError } from "../../src/errors.js";
import { NS, VEU_LIMITS, type XmlElement } from "../../src/internal/contracts.js";
import { realVeuClientDeps, realXml } from "../../src/internal/wire.js";
import type { VeuOrderRef, VeuPage } from "../../src/veu/types.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const dir = join(root, "test", "fixtures");

interface Generated { path: string; bytes: Uint8Array; kind: string; description: string }
interface Gen {
  generate(): Generated[];
  manifestOf(files: Generated[]): { files: { path: string; bytes: number; sha256: string }[] };
  verifyXsd(): string[];
  buildZip(entries: unknown[], opts?: unknown): Uint8Array;
  deflateZeros(n: number): Uint8Array;
  seededBytes(seed: string, n: number): Uint8Array;
  crc32(d: Uint8Array): number;
}
const gen = (await import(new URL("../../scripts/gen-fixtures.mjs", import.meta.url).href)) as Gen;

const sha = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");
const read = (p: string): Buffer => readFileSync(join(dir, p));
const walk = (d: string): string[] =>
  readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));
const rel = (p: string): string => relative(dir, p).split(sep).join("/");

// --- an independent ZIP central-directory reader -------------------------------------------------
interface Member { name: string; method: number; flags: number; crc: number; csize: number; usize: number; attrs: number; dataOff: number }
function readZip(b: Buffer): Member[] {
  let e = -1;
  for (let i = b.length - 22; i >= Math.max(0, b.length - 22 - 65535); i--) if (b.readUInt32LE(i) === 0x06054b50) { e = i; break; }
  if (e < 0) throw new Error("no end record");
  const n = b.readUInt16LE(e + 10);
  let p = b.readUInt32LE(e + 16);
  const out: Member[] = [];
  for (let i = 0; i < n; i++) {
    if (b.readUInt32LE(p) !== 0x02014b50) throw new Error("bad central header");
    const nl = b.readUInt16LE(p + 28), xl = b.readUInt16LE(p + 30), cl = b.readUInt16LE(p + 32);
    const lho = b.readUInt32LE(p + 42);
    const lnl = b.readUInt16LE(lho + 26), lxl = b.readUInt16LE(lho + 28);
    out.push({
      name: b.toString("utf8", p + 46, p + 46 + nl), flags: b.readUInt16LE(p + 8), method: b.readUInt16LE(p + 10),
      crc: b.readUInt32LE(p + 16), csize: b.readUInt32LE(p + 20), usize: b.readUInt32LE(p + 24),
      attrs: b.readUInt32LE(p + 38), dataOff: lho + 30 + lnl + lxl,
    });
    p += 46 + nl + xl + cl;
  }
  return out;
}
const body = (b: Buffer, m: Member): Buffer => b.subarray(m.dataOff, m.dataOff + m.csize);
const unpack = (b: Buffer, m: Member, max = 64 * 1024 * 1024): Buffer =>
  m.method === 0 ? body(b, m) : inflateRawSync(body(b, m), { maxOutputLength: max });

describe("generator", () => {
  test("is deterministic: two runs are byte-identical", () => {
    const a = gen.generate(), b = gen.generate();
    expect(a.map((f) => f.path)).toEqual(b.map((f) => f.path));
    for (let i = 0; i < a.length; i++) expect(sha(a[i]!.bytes), a[i]!.path).toBe(sha(b[i]!.bytes));
  }, 120_000);

  test("seededBytes depends only on its seed", () => {
    expect(sha(gen.seededBytes("x", 100))).toBe(sha(gen.seededBytes("x", 100)));
    expect(sha(gen.seededBytes("x", 100))).not.toBe(sha(gen.seededBytes("y", 100)));
  });
});

describe("no fixture without a generator", () => {
  const files = gen.generate();
  const manifest = JSON.parse(read("MANIFEST.json").toString("utf8")) as ReturnType<Gen["manifestOf"]>;

  test("the committed bytes equal the generator's output", () => {
    for (const f of files) {
      expect(existsSync(join(dir, f.path)), `missing ${f.path}`).toBe(true);
      expect(sha(read(f.path)), f.path).toBe(sha(f.bytes));
    }
  });

  test("MANIFEST.json equals the generator's manifest", () => {
    expect(manifest).toMatchObject({ files: gen.manifestOf(files).files });
  });

  test("every file on disk is generated, vendored under xsd/, or a test / README", () => {
    const generated = new Set(files.map((f) => f.path));
    const stray = walk(dir).map(rel).filter((p) => !generated.has(p) && !p.startsWith("xsd/") && !["MANIFEST.json", "README.md", "fixtures.test.ts"].includes(p));
    expect(stray).toEqual([]);
  });

  test("every fixture has a description", () => {
    for (const f of files) expect(f.description.length, f.path).toBeGreaterThan(10);
  });
});

describe("XSDs", () => {
  const src = JSON.parse(read("xsd/SOURCES.json").toString("utf8")) as { files: { path: string; url: string; sha256: string }[] };

  test("each has an https URL and a recorded SHA-256 that matches the file", () => {
    expect(src.files.length).toBeGreaterThanOrEqual(17);
    for (const f of src.files) {
      expect(f.url).toMatch(/^https:\/\//);
      expect(f.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(sha(read(`xsd/${f.path}`)), f.path).toBe(f.sha256);
    }
    expect(gen.verifyXsd()).toEqual([]);
  });

  test("H004, H005 and H000 entry points are present with their includes", () => {
    const have = new Set(src.files.map((f) => f.path));
    for (const p of ["H000/ebics_hev.xsd", "H004/ebics_H004.xsd", "H005/ebics_H005.xsd", "H005/ebics_signature_S002.xsd", "H004/ebics_signature_S001.xsd"]) expect(have.has(p), p).toBe(true);
    for (const v of ["H004", "H005"]) {
      const entry = read(`xsd/${v}/ebics_${v}.xsd`).toString("utf8");
      for (const m of entry.matchAll(/schemaLocation="([^"]+)"/g)) expect(have.has(`${v}/${m[1]}`), `${v}/${m[1]}`).toBe(true);
    }
  });
});

describe("ZIP fixtures", () => {
  const zip = (p: string): { b: Buffer; ms: Member[] } => { const b = read(p); return { b, ms: readZip(b) }; };

  test("valid archives: every member's CRC and size match its content", () => {
    for (const p of walk(join(dir, "zip")).map(rel).filter((x) => x.startsWith("zip/valid-"))) {
      const { b, ms } = zip(p);
      for (const m of ms) {
        const data = unpack(b, m);
        expect(data.length, `${p}:${m.name}`).toBe(m.usize);
        expect(gen.crc32(data), `${p}:${m.name}`).toBe(m.crc);
      }
    }
  });

  test("valid-3-members and valid-deflated carry the same three members", () => {
    const a = zip("zip/valid-3-members.zip"), c = zip("zip/valid-deflated.zip");
    expect(a.ms.map((m) => m.name)).toEqual(["camt052_01.xml", "camt052_02.xml", "camt052_03.xml"]);
    expect(c.ms.map((m) => m.method)).toEqual([8, 8, 8]);
    expect(c.ms.map((m) => sha(unpack(c.b, m)))).toEqual(a.ms.map((m) => sha(unpack(a.b, m))));
  });

  test("bombs: honest ratio and size over the default limits, lying header caught", () => {
    const ratio = zip("zip/hostile/bomb-ratio.zip");
    const r = ratio.ms[0]!;
    expect(r.usize / r.csize).toBeGreaterThan(200);
    const out = unpack(ratio.b, r);
    expect(out.length).toBe(10 * 1024 * 1024);
    expect(out.every((x) => x === 0)).toBe(true);
    expect(gen.crc32(out)).toBe(r.crc);

    const big = zip("zip/hostile/bomb-member-size.zip").ms[0]!;
    expect(big.usize).toBeGreaterThan(256 * 1024 * 1024);

    const lie = zip("zip/hostile/bomb-lying-header.zip");
    expect(lie.ms[0]!.usize).toBe(100);
    expect(unpack(lie.b, lie.ms[0]!).length).toBe(10 * 1024 * 1024);
    // a reader that stops at the declared size would see something; one that counts real output must refuse
    expect(() => inflateRawSync(body(lie.b, lie.ms[0]!), { maxOutputLength: 1024 })).toThrow();
  });

  test("deflateZeros round-trips at awkward sizes and reaches the 1032:1 ceiling", () => {
    for (const n of [0, 1, 2, 257, 258, 259, 1000, 100_000]) expect(inflateRawSync(gen.deflateZeros(n)).length, `n=${n}`).toBe(n);
    expect(10 * 1024 * 1024 / gen.deflateZeros(10 * 1024 * 1024).length).toBeGreaterThan(1000);
  });

  test("traversal archives each contain one name an unpacker must refuse", () => {
    const names: Record<string, string> = {
      "parent-dir": "../evil.xml", "deep-parent-dir": "a/b/../../../evil.xml", "absolute-posix": "/etc/evil.xml",
      "backslash-parent": "..\\evil.xml", "drive-letter": "C:\\evil.xml", "unc-path": "\\\\host\\share\\evil.xml",
    };
    for (const [slug, name] of Object.entries(names)) expect(zip(`zip/hostile/traversal-${slug}.zip`).ms.map((m) => m.name)).toEqual([name]);
    expect(zip("zip/hostile/traversal-nul-in-name.zip").ms[0]!.name).toContain("\u0000");
    expect(zip("zip/hostile/traversal-mixed.zip").ms.map((m) => m.name)).toEqual(["ok.xml", "../evil.xml"]);
  });

  test("member counts: 1000 / 1001 / 2000", () => {
    expect(zip("zip/hostile/members-1000.zip").ms).toHaveLength(1000);
    expect(zip("zip/hostile/members-1001.zip").ms).toHaveLength(1001);
    expect(zip("zip/hostile/members-2000.zip").ms).toHaveLength(2000);
    expect(new Set(zip("zip/hostile/members-2000.zip").ms.map((m) => m.name)).size).toBe(2000);
  });

  test("malformed variants are malformed in the stated way", () => {
    const crc = zip("zip/hostile/bad-crc.zip");
    expect(gen.crc32(unpack(crc.b, crc.ms[0]!))).not.toBe(crc.ms[0]!.crc);
    expect(() => readZip(read("zip/hostile/truncated-end.zip"))).toThrow();
    expect(() => readZip(read("zip/hostile/not-a-zip.zip"))).toThrow();
    expect(zip("zip/hostile/encrypted.zip").ms[0]!.flags & 1).toBe(1);
    expect(zip("zip/hostile/unsupported-method.zip").ms[0]!.method).toBe(12);
    expect(zip("zip/hostile/duplicate-names.zip").ms.map((m) => m.name)).toEqual(["a.xml", "a.xml"]);
    const sym = zip("zip/hostile/symlink-entry.zip").ms[0]!;
    expect((sym.attrs >>> 16) & 0o170000).toBe(0o120000);
    const td = zip("zip/hostile/truncated-data.zip").ms[0]!;
    expect(td.csize).toBeGreaterThan(20);
    const nested = zip("zip/hostile/nested-zip.zip");
    expect(readZip(unpack(nested.b, nested.ms[0]!)).map((m) => m.name)).toEqual(["inner.xml"]);
  });

  test("the committed hostile set stays small", () => {
    for (const p of walk(join(dir, "zip")).map(rel)) expect(statSync(join(dir, p)).size, p).toBeLessThan(512 * 1024);
  });
});

describe("payloads and keys", () => {
  test("payloads look like what their names say", () => {
    expect(read("payloads/camt053-small.xml").toString()).toContain("camt.053.001.08");
    expect(read("payloads/camt054-small.xml").toString()).toContain("camt.054.001.08");
    expect(read("payloads/pain001-multi.xml").toString()).toContain("<NbOfTxs>25</NbOfTxs>");
    expect(read("payloads/statement.pdf").subarray(0, 5).toString()).toBe("%PDF-");
    expect(read("payloads/statement.pdf").toString("latin1").trimEnd().endsWith("%%EOF")).toBe(true);
    expect(read("payloads/empty.bin")).toHaveLength(0);
    expect(read("payloads/random-70k.bin")).toHaveLength(70 * 1024);
    expect([...read("payloads/camt053-crlf-bom.xml").subarray(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
  });

  test("pain.001 control sum equals the sum of its amounts", () => {
    const x = read("payloads/pain001-multi.xml").toString();
    const sum = [...x.matchAll(/<InstdAmt Ccy="EUR">([\d.]+)</g)].reduce((s, m) => s + Math.round(Number(m[1]) * 100), 0);
    expect(x).toContain(`<CtrlSum>${Math.floor(sum / 100)}.${String(sum % 100).padStart(2, "0")}</CtrlSum>`);
  });

  test("syntheticKeyPem is deterministic, 2048-bit PKCS#8, and not part of the committed tree", async () => {
    const { createPrivateKey } = await import("node:crypto");
    const k = (gen as unknown as { syntheticKeyPem(seed: string, bits: number): string }).syntheticKeyPem;
    const pem = k("test", 2048);
    expect(pem).toBe(k("test", 2048));
    expect(pem).not.toBe(k("other", 2048));
    expect(createPrivateKey(pem).asymmetricKeyDetails?.modulusLength).toBe(2048);
    expect(existsSync(join(dir, "keys"))).toBe(false);
  });

  // Built from parts so this file does not itself trip scripts/provenance-check.mjs.
  const FORBIDDEN_SOURCE_NAMES = new RegExp([["joo", "nis"].join(""), ["fin", "tech"].join("")].join("|"), "i");
  test("provenance: no IBAN-shaped string, no forbidden name, anywhere in the tree", () => {
    const iban = /\b[A-Z]{2}\d{2}[ ]?(?:[A-Z0-9]{4}[ ]?){2,7}[A-Z0-9]{1,4}\b/;
    for (const p of walk(dir).map(rel)) {
      if (p.startsWith("xsd/") || p.endsWith(".zip") || p.endsWith(".bin") || p.endsWith(".pk8") || p.endsWith(".test.ts")) continue;
      const t = read(p).toString("latin1");
      expect(t, p).not.toMatch(iban);
      expect(t, p).not.toMatch(FORBIDDEN_SOURCE_NAMES);
    }
  });
});

// =============================================================================================
// VEU order data (package VE)
// =============================================================================================

interface Spec {
  path: string;
  order: "HVZ" | "HVU" | "HVD" | "HVT" | "HVS" | "file";
  committed: boolean;
  xsdValid: boolean | null;
  description: string;
  expect: { result: "ok"; value: unknown } | { result: "refused"; why: string };
  bytes(): Uint8Array;
}
interface VeuGen {
  veuFixtureSpecs(): Spec[];
  veuFixture(path: string): Uint8Array;
  VEU_FIXTURE_LIMITS: typeof VEU_LIMITS;
}
const veuGen = (await import(new URL("../../scripts/gen-fixtures.mjs", import.meta.url).href)) as VeuGen;

const fixturesUrl = new URL("./", import.meta.url);
const specs = veuGen.veuFixtureSpecs();
const index = JSON.parse(readFileSync(new URL("veu/INDEX.json", fixturesUrl), "utf8")) as {
  limits: unknown;
  fixtures: (Omit<Spec, "bytes"> & { sha256: string | null })[];
};
const xml = realXml();
const H005 = NS.H005;
const text = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const T = 240_000;

const XSD_DIR = new URL("xsd/H005/", fixturesUrl);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((f) => f.endsWith(".xsd"))
  .map((f) => ({ fileName: f, contents: readFileSync(new URL(f, XSD_DIR), "utf8") }));
async function xsdValid(doc: Uint8Array): Promise<boolean> {
  const main = xsdFiles.find((f) => f.fileName === "ebics_orders_H005.xsd");
  if (!main) throw new Error("no orders schema");
  const r = await validateXML({ xml: [{ fileName: "veu.xml", contents: text(doc) }], schema: [main], preload: xsdFiles.filter((f) => f !== main) });
  return r.valid;
}

const okSpecs = specs.filter((s) => s.expect.result === "ok" && s.order !== "file");
const hostile = specs.filter((s) => s.expect.result === "refused");
const why = (s: Spec): string => (s.expect.result === "refused" ? s.expect.why : "");

describe("VEU fixture set", () => {
  test("the generator's limits are VEU_LIMITS (src/internal/contracts.ts)", () => {
    expect(veuGen.VEU_FIXTURE_LIMITS).toEqual({ ...VEU_LIMITS });
    expect(index.limits).toEqual({ ...VEU_LIMITS });
  });

  test("INDEX.json lists every spec, with the committed bytes' SHA-256", () => {
    expect(index.fixtures.map((f) => f.path)).toEqual(specs.map((s) => s.path));
    for (const s of specs) {
      const row = index.fixtures.find((f) => f.path === s.path);
      expect(row?.sha256, s.path).toBe(s.committed ? sha(readFileSync(new URL(s.path, fixturesUrl))) : null);
    }
  });

  test("covers every reader and every refusal rule the plan names", () => {
    expect(new Set(okSpecs.map((s) => s.order))).toEqual(new Set(["HVZ", "HVU", "HVD", "HVT", "HVS"]));
    expect(new Set(hostile.map(why))).toEqual(
      new Set(["digest-length", "schema", "namespace", "root", "integer-range", "dtd", "depth", "maxSigners", "maxOrders", "size", "maxDisplayFileBytes", "maxOrderInfos"]),
    );
    // veu-plan § 5: oversized, deeply nested, 10,000 orders, wrong namespace, a digest that is not 32 bytes.
    for (const p of ["hostile/hvz-oversized.xml", "hostile/hvz-deep-nesting.xml", "hostile/hvz-orders-10000.xml", "hostile/hvz-wrong-namespace.xml", "hostile/hvz-digest-31-bytes.xml"]) {
      expect(specs.some((s) => s.path === `veu/${p}`), p).toBe(true);
    }
  });

  test("veuFixture(path) returns a spec's bytes, committed or not", () => {
    const s = specs.find((x) => x.path === "veu/hvz-one-order.xml");
    expect(Buffer.from(veuGen.veuFixture("veu/hvz-one-order.xml")).equals(readFileSync(new URL("veu/hvz-one-order.xml", fixturesUrl)))).toBe(true);
    expect(s?.committed).toBe(true);
    expect(() => veuGen.veuFixture("veu/nope.xml")).toThrow();
  });
});

describe("XSD validity claims (H005 orders schema)", { timeout: T }, () => {
  const checked = specs.filter((s) => s.xsdValid !== null);
  test("every well-formed answer the readers must accept is schema-valid", () => {
    for (const s of okSpecs) expect(s.xsdValid, s.path).toBe(true);
  });
  test.each(checked.map((s) => [s.path, s] as const))("%s", async (_p, s) => {
    expect(await xsdValid(s.bytes())).toBe(s.xsdValid);
  });
});

// ---------------------------------------------------------------------------------------------
// The expected readings agree with the bytes (read back with the library's XML reader)
// ---------------------------------------------------------------------------------------------

const rootOf = (b: Uint8Array): XmlElement => xml.parse(b).root;
const kids = (e: XmlElement, n: string): XmlElement[] => xml.children(e, H005, n);
const one = (e: XmlElement, n: string): XmlElement => {
  const c = xml.child(e, H005, n);
  if (!c) throw new Error(`no ${n}`);
  return c;
};
const val = (e: XmlElement, n: string): string => xml.text(one(e, n));
const b64hex = (s: string): string => Buffer.from(s, "base64").toString("hex");
const fileOf = (id: string): Uint8Array => readFileSync(new URL(`veu/orders/${id}.xml`, fixturesUrl));

interface ExpOrder {
  orderId: string;
  dataDigest: string | null;
  dataSize: number;
  signing: { ready: boolean; required: number; done: number };
  signers: { userId: string; authorisationLevel: string; name: string | null }[];
  totalAmount: { value: string; isCredit: boolean | null } | null;
  totalOrders: number | null;
}

describe("expected readings agree with the bytes", () => {
  test.each(okSpecs.filter((s) => s.order === "HVZ" || s.order === "HVU").filter((s) => s.committed).map((s) => [s.path, s] as const))(
    "%s",
    (_p, s) => {
      const root = rootOf(s.bytes());
      expect([root.namespaceUri, root.localName]).toEqual([H005, `${s.order}ResponseOrderData`]);
      const exp = (s.expect as { value: ExpOrder[] }).value;
      const details = kids(root, "OrderDetails");
      expect(details).toHaveLength(exp.length);
      details.forEach((d, i) => {
        const e = exp[i]!;
        expect(val(d, "OrderID")).toBe(e.orderId);
        expect(Number(val(d, "OrderDataSize"))).toBe(e.dataSize);
        expect(e.dataSize).toBe(fileOf(e.orderId).length);
        const si = one(d, "SigningInfo");
        expect({
          ready: xml.attribute(si, null, "readyToBeSigned") === "true",
          required: Number(xml.attribute(si, null, "NumSigRequired")),
          done: Number(xml.attribute(si, null, "NumSigDone")),
        }).toEqual(e.signing);
        expect(kids(d, "SignerInfo").map((x) => val(x, "UserID"))).toEqual(e.signers.map((x) => x.userId));
        expect(kids(d, "SignerInfo").map((x) => xml.attribute(one(x, "Permission"), null, "AuthorisationLevel"))).toEqual(e.signers.map((x) => x.authorisationLevel));
        if (s.order === "HVZ") {
          const dd = one(d, "DataDigest");
          expect(xml.attribute(dd, null, "SignatureVersion")).toBe("A006");
          expect(b64hex(xml.text(dd))).toBe(e.dataDigest);
          // The digest is SHA-256 of the original order file (the fixtures' own convention).
          expect(e.dataDigest).toBe(sha(fileOf(e.orderId)));
          const ta = xml.child(d, H005, "TotalAmount");
          expect(ta ? { value: xml.text(ta), isCredit: xml.attribute(ta, null, "isCredit") === null ? null : xml.attribute(ta, null, "isCredit") === "true" } : null).toEqual(e.totalAmount);
          const to = xml.child(d, H005, "TotalOrders");
          expect(to ? Number(xml.text(to)) : null).toBe(e.totalOrders);
        } else {
          expect(e.dataDigest).toBeNull();
          for (const n of ["DataDigest", "OrderDataAvailable", "OrderDetailsAvailable", "TotalAmount"]) expect(xml.child(d, H005, n), n).toBeNull();
        }
      });
    },
  );

  test("HVZ totals are the sums of the order files' amounts", () => {
    const s = okSpecs.find((x) => x.path === "veu/hvz-three-orders.xml");
    for (const e of (s?.expect as { value: ExpOrder[] }).value) {
      if (!e.totalAmount) continue;
      const amounts = [...text(fileOf(e.orderId)).matchAll(/<InstdAmt Ccy="EUR">(\d+)\.(\d\d)</g)];
      expect(amounts).toHaveLength(e.totalOrders ?? -1);
      const cents = amounts.reduce((a, m) => a + Number(m[1]) * 100 + Number(m[2]), 0);
      expect(e.totalAmount.value).toBe(`${Math.floor(cents / 100)}.${String(cents % 100).padStart(2, "0")}`);
    }
  });

  test.each(okSpecs.filter((s) => s.order === "HVD").map((s) => [s.path, s] as const))("%s", (_p, s) => {
    const root = rootOf(s.bytes());
    const e = (s.expect as { value: { order: VeuOrderRef; dataDigest: string; displayFile: string; dataSize: number; signers: { userId: string }[] } }).value;
    expect(root.localName).toBe("HVDResponseOrderData");
    expect(b64hex(val(root, "DataDigest"))).toBe(e.dataDigest);
    expect(e.dataDigest).toBe(sha(fileOf(e.order.orderId)));
    expect(b64hex(val(root, "DisplayFile"))).toBe(e.displayFile);
    expect(Number(val(root, "OrderDataSize"))).toBe(e.dataSize);
    expect(kids(root, "SignerInfo").map((x) => val(x, "UserID"))).toEqual(e.signers.map((x) => x.userId));
  });

  test.each(okSpecs.filter((s) => s.order === "HVT").map((s) => [s.path, s] as const))("%s", (_p, s) => {
    const root = rootOf(s.bytes());
    const e = (s.expect as { value: { order: VeuOrderRef; total: number; page: VeuPage; items: { amount: { value: string } }[] } }).value;
    expect(Number(val(root, "NumOrderInfos"))).toBe(e.total);
    const infos = kids(root, "OrderInfo");
    expect(infos.map((x) => val(x, "Amount"))).toEqual(e.items.map((x) => x.amount.value));
    // The page is a slice of the order file's transactions.
    const all = [...text(fileOf(e.order.orderId)).matchAll(/<InstdAmt Ccy="EUR">([\d.]+)</g)].map((m) => m[1]);
    expect(all).toHaveLength(e.total);
    expect(infos.map((x) => val(x, "Amount"))).toEqual(all.slice(e.page.offset, e.page.offset + e.page.limit));
    for (const i of infos) expect(kids(i, "AccountInfo").length).toBeGreaterThanOrEqual(2);
  });

  test("HVS request order data carries the cancelled order's digest", () => {
    const s = okSpecs.find((x) => x.order === "HVS");
    const root = rootOf(s?.bytes() ?? new Uint8Array());
    expect(root.localName).toBe("HVSRequestOrderData");
    expect(b64hex(val(root, "CancelledDataDigest"))).toBe((s?.expect as { value: { cancelledDigest: string } }).value.cancelledDigest);
  });
});

// ---------------------------------------------------------------------------------------------
// Each hostile fixture is hostile the way its `why` says
// ---------------------------------------------------------------------------------------------

describe("hostile fixtures are what they claim", { timeout: T }, () => {
  const tryParse = (b: Uint8Array): XmlElement | null => {
    try {
      return rootOf(b);
    } catch {
      return null;
    }
  };
  const countIn = (s: string, tag: string): number => s.split(`<${tag}>`).length - 1 + (s.split(`<${tag} `).length - 1);

  test.each(hostile.map((s) => [s.path, why(s), s] as const))("%s (%s)", (_p, w, s) => {
    const b = s.bytes();
    const t = text(b);
    switch (w) {
      case "digest-length": {
        const root = rootOf(b);
        const digests =
          root.localName === "HVDResponseOrderData" ? [one(root, "DataDigest")] : kids(root, "OrderDetails").map((d) => one(d, "DataDigest"));
        expect(digests.some((d) => Buffer.from(xml.text(d), "base64").length !== 32)).toBe(true);
        break;
      }
      case "namespace": {
        const root = tryParse(b);
        expect(root?.localName).toBe("HVZResponseOrderData");
        expect(root?.namespaceUri).not.toBe(H005);
        break;
      }
      case "root": {
        const root = rootOf(b);
        expect(root.namespaceUri).toBe(H005);
        expect(root.localName).not.toBe(`${s.order}ResponseOrderData`);
        break;
      }
      case "dtd":
        expect(t).toContain("<!DOCTYPE");
        expect(t).toContain("<!ENTITY");
        expect(tryParse(b)).toBeNull(); // the library's XML reader refuses DTDs outright
        break;
      case "depth":
        expect(countIn(t, "x:n")).toBeGreaterThanOrEqual(10_000);
        expect(tryParse(b)).toBeNull(); // the XML reader's own depth limit
        break;
      case "size":
        expect(b.length).toBeGreaterThan(VEU_LIMITS.maxOrderDataBytes);
        break;
      case "maxOrders":
        expect(countIn(t, "OrderDetails")).toBeGreaterThan(VEU_LIMITS.maxOrders);
        break;
      case "maxSigners":
        expect(countIn(t, "SignerInfo")).toBe(VEU_LIMITS.maxSigners + 1);
        break;
      case "maxOrderInfos":
        expect(countIn(t, "OrderInfo")).toBe(VEU_LIMITS.maxOrderInfos + 1);
        break;
      case "maxDisplayFileBytes":
        expect(Buffer.from(val(rootOf(b), "DisplayFile"), "base64").length).toBe(VEU_LIMITS.maxDisplayFileBytes + 1);
        break;
      case "integer-range":
        expect(Number.isSafeInteger(Number(/NumSigRequired="(\d+)"/.exec(t)?.[1]))).toBe(false);
        break;
      case "schema":
        expect(s.xsdValid).toBe(false);
        break;
      default:
        throw new Error(`unknown why ${w}`);
    }
  });

  test("the 1000-order list is exactly at the limit and schema-valid; 1001 is one over", () => {
    const at = specs.find((s) => s.path === "veu/hvz-orders-1000.xml");
    const over = specs.find((s) => s.path === "veu/hostile/hvz-orders-1001.xml");
    expect(countIn(text(at?.bytes() ?? new Uint8Array()), "OrderDetails")).toBe(VEU_LIMITS.maxOrders);
    expect(countIn(text(over?.bytes() ?? new Uint8Array()), "OrderDetails")).toBe(VEU_LIMITS.maxOrders + 1);
  });
});

describe("synthetic only", () => {
  test("VEU fixtures carry only the made-up IDs, and nothing IBAN-shaped", () => {
    const all = specs.filter((s) => s.committed).map((s) => text(s.bytes())).join("\n") + readFileSync(new URL("veu/INDEX.json", fixturesUrl), "utf8");
    expect(new Set([...all.matchAll(/<PartnerID>([^<]*)</g)].map((m) => m[1]))).toEqual(new Set(["PARTNER1"]));
    for (const m of all.matchAll(/<UserID>([^<]*)</g)) expect(m[1]).toMatch(/^USER\d{4}$/);
    expect([...all.matchAll(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g)].map((m) => m[0])).toEqual([]);
    expect(all).not.toMatch(/(DE|ES|GB|FR|IT|NL|AT|CH|BE|IE|PT|LU|DK|SE|NO|FI)[0-9]{2}[A-Z0-9]{11,28}/);
  });
});

// ---------------------------------------------------------------------------------------------
// VC's reader against the fixtures (through the wiring; pending until VB and VC land, because
// realVeuClientDeps builds both)
// ---------------------------------------------------------------------------------------------

/** A reading with its byte fields as lower-case hex, to compare with INDEX.json. */
function hexed(v: unknown): unknown {
  if (v instanceof Uint8Array) return Buffer.from(v).toString("hex");
  if (Array.isArray(v)) return v.map(hexed);
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, hexed(x)]));
  return v;
}

describe("VC's reader on the fixtures", { timeout: T }, () => {
  const read = (s: Spec): unknown => {
    const r = realVeuClientDeps().veuOrderData;
    const exp = s.expect.result === "ok" ? (s.expect.value as { order?: VeuOrderRef; page?: VeuPage }) : {};
    const ref = exp.order ?? { orderId: "V001", service: { kind: "btf" as const, service: "SCT", msgName: "pain.001" }, partnerId: "PARTNER1" };
    switch (s.order) {
      case "HVZ":
      case "HVU":
        return r.parseOverview(s.order, s.bytes());
      case "HVD":
        return r.parseStatus(ref, s.bytes());
      case "HVT":
        return r.parseDetails(ref, exp.page ?? { offset: 0, limit: 100 }, s.bytes());
      default:
        throw new Error(`no reader for ${s.order}`);
    }
  };

  test("every well-formed answer reads to exactly its expected value", () => {
    for (const s of okSpecs.filter((x) => x.order !== "HVS")) {
      const got = hexed(read(s));
      const exp = (s.expect as { value: unknown }).value;
      if (s.path.endsWith("hvz-orders-1000.xml")) expect((got as unknown[]).length, s.path).toBe(1000);
      else expect(got, s.path).toEqual(exp);
    }
  });

  test("HVSRequestOrderData is built byte-for-byte as the fixture (P2)", () => {
    const s = okSpecs.find((x) => x.order === "HVS");
    const digest = Buffer.from((s?.expect as { value: { cancelledDigest: string } }).value.cancelledDigest, "hex");
    const mine = realVeuClientDeps().veuOrderData.hvsRequestOrderData(digest);
    // Same document; formatting may differ, so compare the canonical forms. C14N keeps
    // whitespace-only text, so the fixture's indentation between tags is dropped first (Int-1: the
    // fixture is pretty-printed, VC writes it compact; the element content has no whitespace).
    const compact = (b: Uint8Array): string => text(b).replace(/>\s+</g, "><").trim();
    expect(text(xml.canonicalize(xml.parse(compact(mine))))).toBe(text(xml.canonicalize(xml.parse(compact(s?.bytes() ?? new Uint8Array())))));
  });

  test("every hostile answer is refused whole: VerificationError order_data_invalid, nothing returned", () => {
    for (const s of hostile) {
      let got: unknown;
      let err: unknown;
      try {
        got = read(s);
      } catch (e) {
        err = e;
      }
      expect(got, s.path).toBeUndefined();
      expect(err, s.path).toBeInstanceOf(VerificationError);
      expect((err as VerificationError).code, s.path).toBe("order_data_invalid");
    }
  });
});
