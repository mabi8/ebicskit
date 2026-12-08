/**
 * Package Q acceptance: the unpacker. Every hostile fixture of package I is refused as a whole
 * (`VerificationError` `container_rejected`), except the three whose description says what to do
 * instead: `members-1000` (the boundary, accepted), `nested-zip` (accepted, not recursed into) and
 * `traversal-dot-segments` (cannot escape, accepted). Every valid fixture unpacks to its content.
 * Bigger bombs are built in memory with the fixture generator's own `buildZip` / `deflateZeros`.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { describe, expect, test } from "vitest";
import { VerificationError } from "./errors.js";
import { DEFAULT_UNPACK_LIMITS, type ResolvedUnpackLimits } from "./internal/contracts.js";
import { createUnpacker } from "./unpack.js";

interface ZipEntry {
  name?: string;
  nameBytes?: Uint8Array;
  data?: Uint8Array;
  method?: "store" | "deflate";
  raw?: Uint8Array;
  methodCode?: number;
  crc?: number;
  compressedSize?: number;
  uncompressedSize?: number;
  flags?: number;
  externalAttrs?: number;
}
interface Gen {
  buildZip(entries: ZipEntry[], opts?: { comment?: string; trailer?: Uint8Array; truncateEnd?: number }): Uint8Array;
  deflateZeros(n: number): Uint8Array;
  seededBytes(seed: string, n: number): Uint8Array;
}
const gen = (await import(new URL("../scripts/gen-fixtures.mjs", import.meta.url).href)) as Gen;

const fixtures = new URL("../test/fixtures/zip/", import.meta.url);
const read = (rel: string): Uint8Array => new Uint8Array(readFileSync(new URL(rel, fixtures)));
const unpacker = createUnpacker();
const L = DEFAULT_UNPACK_LIMITS;
const sha = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");
const enc = new TextEncoder();

function refused(data: Uint8Array, limits: ResolvedUnpackLimits = L, container: "ZIP" | "auto" = "ZIP"): VerificationError {
  try {
    unpacker.unpack(data, container, limits, "x");
  } catch (e) {
    expect(e).toBeInstanceOf(VerificationError);
    const v = e as VerificationError;
    expect(v.code).toBe("container_rejected");
    expect(v.sent).toBe(true);
    return v;
  }
  throw new Error("expected the container to be refused");
}

const ACCEPTED_HOSTILE = new Set(["members-1000.zip", "nested-zip.zip", "traversal-dot-segments.zip"]);
const hostile = readdirSync(new URL("hostile/", fixtures)).filter((f) => f.endsWith(".zip")).sort();

describe("hostile fixtures (test/fixtures/zip/hostile)", () => {
  test("the set is the one this test was written against", () => {
    expect(hostile).toHaveLength(26);
  });

  test.each(hostile.filter((f) => !ACCEPTED_HOSTILE.has(f)))("%s is refused as a whole", (f) => {
    refused(read(`hostile/${f}`));
    // Declared as ZIP or sniffed: the same refusal (not-a-zip is not sniffed as a ZIP).
    if (f !== "not-a-zip.zip") refused(read(`hostile/${f}`), L, "auto");
  });

  test("members-1000: exactly the default cap is accepted; 999 as the cap refuses it", () => {
    const data = read("hostile/members-1000.zip");
    expect(unpacker.unpack(data, "ZIP", L, "x")).toHaveLength(1000);
    refused(data, { ...L, maxMembers: 999 });
  });

  test("nested-zip: the inner ZIP is a member's bytes, not unpacked", () => {
    const m = unpacker.unpack(read("hostile/nested-zip.zip"), "ZIP", L, "x");
    expect(m).toHaveLength(1);
    expect(Array.from(m[0]?.data.subarray(0, 4) ?? [])).toEqual([0x50, 0x4b, 0x03, 0x04]);
  });

  test("traversal-dot-segments: kept as stored; cannot escape", () => {
    const m = unpacker.unpack(read("hostile/traversal-dot-segments.zip"), "ZIP", L, "x");
    expect(m.map((x) => x.name)).toEqual(["./a/./b.xml"]);
  });

  test("traversal-mixed: the safe member is not returned either", () => {
    const e = refused(read("hostile/traversal-mixed.zip"));
    expect(e.message).toMatch(/parent-directory/);
  });

  test("bomb-lying-header: limits count the bytes actually inflated", () => {
    expect(refused(read("hostile/bomb-lying-header.zip")).message).toMatch(/limits|declared/);
  });
});

describe("valid fixtures (test/fixtures/zip)", () => {
  test("valid-3-members (stored) and valid-deflated give the same members", () => {
    const a = unpacker.unpack(read("valid-3-members.zip"), "ZIP", L, "x");
    const b = unpacker.unpack(read("valid-deflated.zip"), "ZIP", L, "x");
    expect(a).toHaveLength(3);
    expect(b.map((m) => [m.name, m.sha256])).toEqual(a.map((m) => [m.name, m.sha256]));
    for (const m of a) {
      expect(m.sha256).toBe(sha(m.data));
      expect(new TextDecoder().decode(m.data)).toContain("camt.052");
    }
  });

  test("valid-single: one PDF", () => {
    const m = unpacker.unpack(read("valid-single.zip"), "ZIP", L, "x");
    expect(m).toHaveLength(1);
    expect(new TextDecoder().decode(m[0]?.data.subarray(0, 5))).toBe("%PDF-");
  });

  test("valid-empty: no members", () => {
    expect(unpacker.unpack(read("valid-empty.zip"), "ZIP", L, "x")).toEqual([]);
  });

  test("valid-utf8-names: names decoded as UTF-8", () => {
    const names = unpacker.unpack(read("valid-utf8-names.zip"), "ZIP", L, "x").map((m) => m.name);
    expect(names.some((n) => /[^\x20-\x7e]/.test(n))).toBe(true);
  });

  test("valid-with-comment, valid-zero-length-member", () => {
    expect(unpacker.unpack(read("valid-with-comment.zip"), "ZIP", L, "x").length).toBeGreaterThan(0);
    const z = unpacker.unpack(read("valid-zero-length-member.zip"), "ZIP", L, "x");
    expect(z).toHaveLength(1);
    expect(z[0]?.data).toHaveLength(0);
    expect(z[0]?.sha256).toBe(sha(new Uint8Array(0)));
  });

  test("valid-with-directory-entries: directories are left out, nested files kept", () => {
    const m = unpacker.unpack(read("valid-with-directory-entries.zip"), "ZIP", L, "x");
    expect(m.length).toBeGreaterThan(0);
    for (const x of m) expect(x.name.endsWith("/")).toBe(false);
    expect(m.some((x) => x.name.includes("/"))).toBe(true);
  });

  test("members are copies, not views into the input", () => {
    const data = read("valid-3-members.zip");
    const m = unpacker.unpack(data, "ZIP", L, "x");
    expect(m[0]?.data.buffer).not.toBe(data.buffer);
  });
});

describe("container types", () => {
  const xml = enc.encode("<Document/>");

  test("XML / SVC: the data is the single member, under the fallback name", () => {
    for (const c of ["XML", "SVC"] as const) {
      const m = unpacker.unpack(xml, c, L, "order.xml");
      expect(m).toEqual([{ name: "order.xml", data: xml, sha256: sha(xml) }]);
    }
  });

  test("auto: unpacks only data that starts with a local-file signature", () => {
    expect(unpacker.unpack(xml, "auto", L, "f")).toHaveLength(1);
    expect(unpacker.unpack(read("valid-3-members.zip"), "auto", L, "f")).toHaveLength(3);
    // A ZIP-shaped start must be a whole valid ZIP.
    refused(read("hostile/truncated-end.zip"), L, "auto");
  });

  test("ZIP declared, but an HTML page arrived: refused", () => {
    refused(enc.encode("<html><body>error</body></html>"));
    refused(new Uint8Array(0));
  });
});

describe("limits, on archives built in memory", () => {
  test("ratio: 1 MiB of zeros in a ~1 KiB stream is over 200; a higher ratio limit lets it through", () => {
    const zeros = gen.deflateZeros(1 << 20);
    const zip = gen.buildZip([{ name: "z.bin", raw: zeros, methodCode: 8, crc: crc32(new Uint8Array(1 << 20)), uncompressedSize: 1 << 20, compressedSize: zeros.length }]);
    refused(zip);
    const m = unpacker.unpack(zip, "ZIP", { ...L, maxCompressionRatio: 1e6 }, "x");
    expect(m[0]?.data.length).toBe(1 << 20);
  });

  test("member size and total size", () => {
    const data = gen.seededBytes("unpack-test", 5000);
    const zip = gen.buildZip([
      { name: "a.bin", data },
      { name: "b.bin", data },
    ]);
    expect(unpacker.unpack(zip, "ZIP", L, "x")).toHaveLength(2);
    expect(refused(zip, { ...L, maxMemberBytes: 4999 }).message).toMatch(/larger than 4999/);
    expect(refused(zip, { ...L, maxTotalBytes: 9999 }).message).toMatch(/together/);
    expect(unpacker.unpack(zip, "ZIP", { ...L, maxTotalBytes: 10000, maxMemberBytes: 5000 }, "x")).toHaveLength(2);
  });

  test("a DEFLATE member whose header under-declares its size is cut at the declared size + 1", () => {
    const data = gen.seededBytes("lie", 3000);
    const raw = new Uint8Array(deflateRawSync(data));
    const zip = gen.buildZip([{ name: "a.bin", raw, methodCode: 8, crc: crc32(data), uncompressedSize: 100, compressedSize: raw.length }]);
    expect(refused(zip).message).toMatch(/limits/);
  });

  test("a corrupt DEFLATE stream and a CRC mismatch", () => {
    const data = gen.seededBytes("crc", 300);
    const raw = new Uint8Array(deflateRawSync(data));
    const broken = gen.buildZip([{ name: "a", raw: raw.subarray(0, raw.length - 10), methodCode: 8, crc: crc32(data), uncompressedSize: 300 }]);
    refused(broken);
    const badCrc = gen.buildZip([{ name: "a", raw, methodCode: 8, crc: (crc32(data) ^ 1) >>> 0, uncompressedSize: 300 }]);
    expect(refused(badCrc).message).toMatch(/CRC/);
  });

  test("names: control characters, UNC, drive, absolute, parent — every one refused", () => {
    for (const name of ["a\u0001b", "\\\\srv\\x", "D:/x", "/x", "a/../../x", "a\\..\\x", ""]) {
      refused(gen.buildZip([{ name, data: enc.encode("x") }]));
    }
  });

  test("a symlink, a device and a fifo (Unix modes) are refused; a regular file is not", () => {
    for (const mode of [0o120777, 0o020644, 0o010644]) {
      refused(gen.buildZip([{ name: "a", data: enc.encode("x"), externalAttrs: (mode << 16) >>> 0 }]));
    }
    expect(unpacker.unpack(gen.buildZip([{ name: "a", data: enc.encode("x"), externalAttrs: (0o100644 << 16) >>> 0 }]), "ZIP", L, "x")).toHaveLength(1);
  });

  test("a directory entry with content is refused", () => {
    refused(gen.buildZip([{ name: "d/", data: enc.encode("hidden") }]));
  });

  test("names differing only by separator style count as duplicates", () => {
    refused(gen.buildZip([{ name: "a/b", data: enc.encode("1") }, { name: "a\\b", data: enc.encode("2") }]));
  });

  test("an invalid limit is a bug of the caller (TypeError), not a refusal of the data", () => {
    expect(() => unpacker.unpack(new Uint8Array(0), "ZIP", { ...L, maxMembers: 0 }, "x")).toThrow(TypeError);
  });
});

function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (const b of data) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  return (c ^ 0xffffffff) >>> 0;
}
