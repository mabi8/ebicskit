/**
 * Package I acceptance: the generator is deterministic; every fixture has a generator and the
 * committed bytes equal its output; the XSDs' SHA-256 are recorded and match; the hostile ZIPs
 * are hostile in the way their names claim (checked with an independent reader, not the
 * generator's writer); nothing in the tree looks like real bank data.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";
import { describe, expect, test } from "vitest";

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
