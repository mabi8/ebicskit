#!/usr/bin/env node
/**
 * Package I — the fixture generator. Every file under test/fixtures/ (except the vendored XSDs,
 * which are verified by SHA-256 instead) is produced here, deterministically, from nothing but
 * this script. No clock, no randomness, no network, no zlib output (zlib's bytes differ between
 * Node builds; the DEFLATE streams below are encoded by hand, so the ZIPs are byte-stable).
 *
 * Usage
 *   node scripts/gen-fixtures.mjs            regenerate test/fixtures/ in place and rewrite MANIFEST.json
 *   node scripts/gen-fixtures.mjs --check    regenerate in memory, twice; fail if the two runs differ, if
 *                                            the files on disk differ, or if a file has no generator
 *   node scripts/gen-fixtures.mjs --out DIR  write the generated tree to DIR instead
 *   node scripts/gen-fixtures.mjs --fetch-xsd   download the XSDs from the URLs in xsd/SOURCES.json
 *                                            (only network use; verifies SHA-256; rewrites the copies)
 *   node scripts/gen-fixtures.mjs --verify-xsd  verify the committed XSD copies against SOURCES.json
 *
 * Synthetic only (PROVENANCE.md): IDs look like HOSTID01 / PARTNER1 / USER0001, accounts are
 * `Othr` identifiers (never IBAN-shaped), names are "Example ... GmbH".
 *
 * The builders (`buildZip`, `deflateZeros`, `deflateStored`, `deflateFixedLiterals`, `seededBytes`,
 * `generate`) are exported so a test can make a bomb of any size without committing it.
 */
import { createHash, createPrivateKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const FIXTURES_DIR = resolve(here, "..", "test", "fixtures");

const enc = new TextEncoder();
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

// ------------------------------------------------------------------------------------------------
// Deterministic bytes
// ------------------------------------------------------------------------------------------------

/** `n` pseudo-random bytes from a seed: SHA-256 in counter mode. Portable across Node versions. */
export function seededBytes(seed, n) {
  const out = new Uint8Array(n);
  let off = 0;
  for (let ctr = 0; off < n; ctr++) {
    const block = createHash("sha256").update(`ebicskit-fixture/${seed}/${ctr}`).digest();
    const take = Math.min(block.length, n - off);
    out.set(block.subarray(0, take), off);
    off += take;
  }
  return out;
}

/** Tiny deterministic integer stream for building payload content. */
function rng(seed) {
  let s = 0;
  for (const c of String(seed)) s = (Math.imul(s, 31) + c.charCodeAt(0)) >>> 0;
  s = s || 1;
  return (max) => {
    // xorshift32
    s ^= s << 13; s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5; s >>>= 0;
    return s % max;
  };
}

// ------------------------------------------------------------------------------------------------
// CRC-32, DEFLATE (hand-encoded), ZIP
// ------------------------------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data) {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = CRC_TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

class BitWriter {
  constructor() { this.bytes = []; this.acc = 0; this.n = 0; }
  /** Value's low `n` bits, least-significant first (header fields, extra bits). */
  bits(value, n) {
    for (let i = 0; i < n; i++) this.#push((value >>> i) & 1);
  }
  /** A Huffman code of `len` bits, most-significant bit first. */
  code(value, len) {
    for (let i = len - 1; i >= 0; i--) this.#push((value >>> i) & 1);
  }
  #push(bit) {
    this.acc |= bit << this.n;
    if (++this.n === 8) { this.bytes.push(this.acc); this.acc = 0; this.n = 0; }
  }
  finish() {
    if (this.n > 0) this.bytes.push(this.acc);
    return Uint8Array.from(this.bytes);
  }
}

/** Raw DEFLATE, stored blocks only. */
export function deflateStored(data) {
  const parts = [];
  let off = 0;
  do {
    const len = Math.min(65535, data.length - off);
    const final = off + len >= data.length ? 1 : 0;
    parts.push(Uint8Array.of(final, len & 255, len >> 8, ~len & 255, (~len >> 8) & 255), data.subarray(off, off + len));
    off += len;
  } while (off < data.length);
  return concat(parts);
}

/** Raw DEFLATE, one final block with the fixed Huffman code (RFC 1951 3.2.6), literals only. */
export function deflateFixedLiterals(data) {
  const w = new BitWriter();
  w.bits(1, 1); w.bits(1, 2); // BFINAL, BTYPE=01
  for (const b of data) {
    if (b < 144) w.code(0x30 + b, 8);
    else w.code(0x190 + (b - 144), 9);
  }
  w.code(0, 7); // end of block (symbol 256)
  return w.finish();
}

/**
 * Raw DEFLATE of `n` zero bytes at the format's maximum ratio (1032:1): one dynamic block whose
 * literal/length tree has only {0 -> `10`, 256 -> `11`, 285 (length 258) -> `0`} and whose distance
 * tree has the single code `0` (distance 1). Hand-built, so it is byte-stable on every Node.
 */
export function deflateZeros(n) {
  const w = new BitWriter();
  w.bits(1, 1); w.bits(2, 2);            // BFINAL, BTYPE=10 (dynamic)
  w.bits(286 - 257, 5);                  // HLIT: 286 literal/length codes
  w.bits(1 - 1, 5);                      // HDIST: 1 distance code
  w.bits(18 - 4, 4);                     // HCLEN: 18 code-length-code lengths
  // code-length code lengths in the order 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1
  for (const l of [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2]) w.bits(l, 3);
  // canonical code-length codes: 18 -> `0`, 1 -> `10`, 2 -> `11`
  const cl2 = () => w.code(3, 2);
  const cl1 = () => w.code(2, 2);
  const cl18 = (run) => { w.code(0, 1); w.bits(run - 11, 7); };
  cl2();            // symbol 0 has length 2
  cl18(138); cl18(117); // symbols 1..255: unused
  cl2();            // symbol 256 has length 2
  cl18(28);         // symbols 257..284: unused
  cl1();            // symbol 285 has length 1
  cl1();            // distance code 0 has length 1
  // data: one literal zero, then length-258 distance-1 copies, then literals for the remainder
  if (n >= 1) {
    w.code(2, 2); // literal 0
    let left = n - 1;
    for (; left >= 258; left -= 258) { w.code(0, 1); w.code(0, 1); }
    for (; left > 0; left--) w.code(2, 2);
  }
  w.code(3, 2); // end of block
  return w.finish();
}

function concat(parts) {
  const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

const u16 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255);
const u32 = (v) => Uint8Array.of(v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255);
const DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1; // 2026-01-01, time 00:00:00

/**
 * Builds a ZIP. Every field a hostile archive might lie about can be overridden per entry:
 *  { name, data, method: "store" | "deflate", raw?: pre-encoded stream (with `method` as its code),
 *    methodCode?, crc?, compressedSize?, uncompressedSize?, flags?, externalAttrs?, nameBytes? }
 * `data` is the real content (CRC and sizes derive from it unless overridden); `raw` replaces the
 * stored/deflated stream, which is how a bomb is made without ever holding its content.
 * Options: { comment, truncateEnd: bytes cut from the end, trailer: bytes appended after EOCD }.
 */
export function buildZip(entries, opts = {}) {
  const chunks = [];
  const central = [];
  let off = 0;
  for (const e of entries) {
    const data = e.data ?? new Uint8Array(0);
    const method = e.method ?? "store";
    const stream = e.raw ?? (method === "deflate" ? deflateFixedLiterals(data) : data);
    const code = e.methodCode ?? (method === "deflate" ? 8 : 0);
    const crc = e.crc ?? e.crcOf ?? crc32(data);
    const csize = e.compressedSize ?? stream.length;
    const usize = e.uncompressedSize ?? e.declaredSize ?? data.length;
    const flags = e.flags ?? 0x0800; // UTF-8 names
    const name = e.nameBytes ?? enc.encode(e.name);
    const local = concat([
      u32(0x04034b50), u16(20), u16(flags), u16(code), u16(0), u16(DOS_DATE),
      u32(crc), u32(csize), u32(usize), u16(name.length), u16(0), name,
    ]);
    central.push({ name, code, flags, crc, csize, usize, off, attrs: e.externalAttrs ?? 0 });
    chunks.push(local, stream);
    off += local.length + stream.length;
  }
  const cdStart = off;
  for (const c of central) {
    const rec = concat([
      u32(0x02014b50), u16(0x031e), u16(20), u16(c.flags), u16(c.code), u16(0), u16(DOS_DATE),
      u32(c.crc), u32(c.csize), u32(c.usize), u16(c.name.length), u16(0), u16(0), u16(0), u16(0),
      u32(c.attrs), u32(c.off), c.name,
    ]);
    chunks.push(rec);
    off += rec.length;
  }
  const comment = enc.encode(opts.comment ?? "");
  chunks.push(concat([
    u32(0x06054b50), u16(0), u16(0), u16(central.length), u16(central.length),
    u32(off - cdStart), u32(cdStart), u16(comment.length), comment,
  ]));
  if (opts.trailer) chunks.push(opts.trailer);
  let out = concat(chunks);
  if (opts.truncateEnd) out = out.subarray(0, out.length - opts.truncateEnd);
  return out;
}

// ------------------------------------------------------------------------------------------------
// Payloads (synthetic, ISO-20022-shaped; the library never parses them)
// ------------------------------------------------------------------------------------------------

const money = (cents) => `${Math.floor(cents / 100)}.${String(cents % 100).padStart(2, "0")}`;
const day = (i) => `2026-03-${String(1 + (i % 28)).padStart(2, "0")}`;

function camtEntries(count, seed, withDetails = true) {
  const r = rng(seed);
  const names = ["Example Supplies GmbH", "Muster Handel AG", "Beispiel Services SARL", "Sample Trading Ltd", "Test Logistik GmbH"];
  let xml = "";
  for (let i = 0; i < count; i++) {
    const credit = r(3) === 0;
    const amt = money(100 + r(500000));
    const who = names[r(names.length)];
    xml += `      <Ntry>
        <NtryRef>NTRY${String(i + 1).padStart(6, "0")}</NtryRef>
        <Amt Ccy="EUR">${amt}</Amt>
        <CdtDbtInd>${credit ? "CRDT" : "DBIT"}</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>${day(i)}</Dt></BookgDt>
        <ValDt><Dt>${day(i)}</Dt></ValDt>
${withDetails ? `        <NtryDtls><TxDtls>
          <Refs><EndToEndId>E2E${String(i + 1).padStart(8, "0")}</EndToEndId></Refs>
          <RltdPties>${credit ? "<Dbtr>" : "<Cdtr>"}<Nm>${who}</Nm>${credit ? "</Dbtr>" : "</Cdtr>"}</RltdPties>
          <RmtInf><Ustrd>Example invoice ${1000 + i} &amp; reference</Ustrd></RmtInf>
        </TxDtls></NtryDtls>
` : ""}      </Ntry>
`;
  }
  return xml;
}

function camt(kind, count, seed) {
  const ns = { "052": "camt.052.001.08", "053": "camt.053.001.08", "054": "camt.054.001.08" }[kind];
  const root = { "052": "BkToCstmrAcctRpt", "053": "BkToCstmrStmt", "054": "BkToCstmrDbtCdtNtfctn" }[kind];
  const inner = { "052": "Rpt", "053": "Stmt", "054": "Ntfctn" }[kind];
  return `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:${ns}">
  <${root}>
    <GrpHdr><MsgId>SYNTH-${kind}-${seed}</MsgId><CreDtTm>2026-03-31T00:00:00</CreDtTm></GrpHdr>
    <${inner}>
      <Id>SYNTH-${kind}-${seed}-1</Id>
      <CreDtTm>2026-03-31T00:00:00</CreDtTm>
      <Acct><Id><Othr><Id>ACCT-0000001</Id></Othr></Id><Ccy>EUR</Ccy><Ownr><Nm>Example Holder GmbH</Nm></Ownr></Acct>
      <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="EUR">10000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
${camtEntries(count, `${kind}-${seed}`)}      <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="EUR">12345.67</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>
    </${inner}>
  </${root}>
</Document>
`;
}

function pain001(count, { ns = "pain.001.001.09", batch = true, seed = "p1" } = {}) {
  const r = rng(seed);
  const txs = [];
  let ctrl = 0;
  for (let i = 0; i < count; i++) {
    const cents = 1000 + r(900000);
    ctrl += cents;
    txs.push(`        <CdtTrfTxInf>
          <PmtId><InstrId>INSTR${String(i + 1).padStart(5, "0")}</InstrId><EndToEndId>E2E${String(i + 1).padStart(8, "0")}</EndToEndId></PmtId>
          <Amt><InstdAmt Ccy="EUR">${money(cents)}</InstdAmt></Amt>
          <Cdtr><Nm>Example Payee ${i + 1} GmbH</Nm></Cdtr>
          <CdtrAcct><Id><Othr><Id>PAYEE-ACCT-${String(i + 1).padStart(5, "0")}</Id></Othr></Id></CdtrAcct>
          <RmtInf><Ustrd>Example payment ${i + 1}</Ustrd></RmtInf>
        </CdtTrfTxInf>`);
  }
  return `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:${ns}">
  <CstmrCdtTrfInitn>
    <GrpHdr><MsgId>SYNTH-PAIN001-${seed}</MsgId><CreDtTm>2026-03-31T00:00:00</CreDtTm><NbOfTxs>${count}</NbOfTxs><CtrlSum>${money(ctrl)}</CtrlSum><InitgPty><Nm>Example Debtor GmbH</Nm></InitgPty></GrpHdr>
    <PmtInf>
      <PmtInfId>PMTINF-${seed}</PmtInfId><PmtMtd>TRF</PmtMtd><BtchBookg>${batch}</BtchBookg><NbOfTxs>${count}</NbOfTxs><CtrlSum>${money(ctrl)}</CtrlSum>
      <ReqdExctnDt><Dt>2026-04-01</Dt></ReqdExctnDt>
      <Dbtr><Nm>Example Debtor GmbH</Nm></Dbtr>
      <DbtrAcct><Id><Othr><Id>ACCT-0000001</Id></Othr></Id></DbtrAcct>
${txs.join("\n")}
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>
`;
}

function pain002(seed) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.002.001.10">
  <CstmrPmtStsRpt>
    <GrpHdr><MsgId>SYNTH-PAIN002-${seed}</MsgId><CreDtTm>2026-03-31T01:00:00</CreDtTm></GrpHdr>
    <OrgnlGrpInfAndSts><OrgnlMsgId>SYNTH-PAIN001-${seed}</OrgnlMsgId><OrgnlMsgNmId>pain.001.001.09</OrgnlMsgNmId><GrpSts>ACCP</GrpSts></OrgnlGrpInfAndSts>
  </CstmrPmtStsRpt>
</Document>
`;
}

/** A minimal, valid, one-page PDF with a fixed layout (xref offsets computed). */
function pdf(title, lines) {
  const esc = (s) => s.replace(/[\\()]/g, "\\$&");
  const stream = `BT /F1 14 Tf 72 760 Td (${esc(title)}) Tj ET\n` +
    lines.map((l, i) => `BT /F1 10 Tf 72 ${735 - i * 14} Td (${esc(l)}) Tj ET\n`).join("");
  const objs = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
    `<< /Length ${stream.length} >>\nstream\n${stream}endstream`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  let out = "%PDF-1.4\n%\u00e2\u00e3\u00cf\u00d3\n";
  const offs = [];
  objs.forEach((o, i) => { offs.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + offs.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("");
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  // latin1: every char above is < 256, so one byte each
  return Uint8Array.from(out, (c) => c.charCodeAt(0));
}

// ------------------------------------------------------------------------------------------------
// Synthetic RSA keys (test-only; deterministic prime search on BigInt — NOT src/crypto; run-time only, never committed)
// ------------------------------------------------------------------------------------------------

const modPow = (b, e, m) => {
  let r = 1n; b %= m;
  for (; e > 0n; e >>= 1n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; }
  return r;
};
const SMALL_PRIMES = (() => {
  const p = []; for (let i = 3; i < 2000; i += 2) if (p.every((q) => i % q)) p.push(i);
  return p.map(BigInt);
})();
function isPrime(n) {
  for (const p of SMALL_PRIMES) { if (n === p) return true; if (n % p === 0n) return false; }
  let d = n - 1n, s = 0;
  while (!(d & 1n)) { d >>= 1n; s++; }
  for (const a of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let ok = false;
    for (let i = 1; i < s; i++) { x = (x * x) % n; if (x === n - 1n) { ok = true; break; } }
    if (!ok) return false;
  }
  return true;
}
function primeFromSeed(seed, bits) {
  for (let ctr = 0; ; ctr++) {
    const bytes = seededBytes(`${seed}/${ctr}`, bits / 8);
    bytes[0] |= 0xc0; bytes[bytes.length - 1] |= 1; // top two bits set: p*q has full length
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    if (n % 65537n === 1n) continue;
    if (isPrime(n)) return n;
  }
}
const egcdInv = (a, m) => {
  let [r0, r1, s0, s1] = [a, m, 1n, 0n];
  while (r1) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  return ((s0 % m) + m) % m;
};
const b64u = (n) => {
  let h = n.toString(16); if (h.length % 2) h = `0${h}`;
  return Buffer.from(h, "hex").toString("base64url");
};

/** PKCS#8 PEM of a synthetic RSA key derived from `seed`; a banner says what it is. */
export function syntheticKeyPem(seed, bits = 2048) {
  const e = 65537n;
  let p, q, n, d;
  for (let i = 0; ; i++) {
    p = primeFromSeed(`${seed}/p${i}`, bits / 2);
    q = primeFromSeed(`${seed}/q${i}`, bits / 2);
    if (p === q) continue;
    if (p < q) [p, q] = [q, p];
    n = p * q;
    const phi = (p - 1n) * (q - 1n);
    try { d = egcdInv(e, phi); } catch { continue; }
    if ((d * e) % phi === 1n && n.toString(2).length === bits) break;
  }
  const jwk = {
    kty: "RSA", n: b64u(n), e: b64u(e), d: b64u(d), p: b64u(p), q: b64u(q),
    dp: b64u(d % (p - 1n)), dq: b64u(d % (q - 1n)), qi: b64u(egcdInv(q, p)),
  };
  const pem = createPrivateKey({ key: jwk, format: "jwk" }).export({ type: "pkcs8", format: "pem" });
  return `# SYNTHETIC TEST KEY. Generated by scripts/gen-fixtures.mjs from the seed "${seed}". Protects nothing.\n${pem}`;
}

// ------------------------------------------------------------------------------------------------
// The fixture set
// ------------------------------------------------------------------------------------------------

const MiB = 1024 * 1024;
const utf8 = (s) => enc.encode(s);
const camtName = (i) => `camt052_${String(i).padStart(2, "0")}.xml`;

/**
 * Returns [{ path, bytes, kind, description }] — the whole generated tree (relative to
 * test/fixtures/), in sorted order. Pure: same output on every call.
 */
export function generate() {
  const files = [];
  const add = (path, bytes, kind, description) => files.push({ path, bytes: bytes instanceof Uint8Array ? bytes : utf8(bytes), kind, description });

  // --- payloads: camt-shaped -------------------------------------------------------------------
  add("payloads/camt052-small.xml", camt("052", 3, "s"), "camt", "camt.052-shaped intraday report, 3 entries");
  add("payloads/camt053-small.xml", camt("053", 5, "s"), "camt", "camt.053-shaped statement, 5 entries");
  add("payloads/camt053-large.xml", camt("053", 400, "l"), "camt", "camt.053-shaped statement, 400 entries (about 300 KiB: forces many small segments)");
  add("payloads/camt054-small.xml", camt("054", 2, "s"), "camt", "camt.054-shaped debit/credit notification, 2 entries");
  add("payloads/camt053-crlf-bom.xml", `\uFEFF${camt("053", 2, "c").replace(/\n/g, "\r\n")}`, "camt", "camt.053-shaped with UTF-8 BOM and CRLF line ends");
  add("payloads/camt053-umlauts.xml", camt("053", 2, "u").replace("Example Holder GmbH", "Beispiel Hölzer & Söhne GmbH \u20AC"), "camt", "camt.053-shaped with non-ASCII text (umlauts, euro sign)");
  // --- payloads: pain-shaped -------------------------------------------------------------------
  add("payloads/pain001-single.xml", pain001(1, { batch: false, seed: "single" }), "pain", "pain.001-shaped credit transfer, 1 transaction");
  add("payloads/pain001-multi.xml", pain001(25, { seed: "multi" }), "pain", "pain.001-shaped credit transfer, 25 transactions");
  add("payloads/pain001-ch.xml", pain001(3, { ns: "pain.001.001.09.ch.03", seed: "ch" }), "pain", "pain.001-shaped, Swiss namespace variant, 3 transactions");
  add("payloads/pain002-status.xml", pain002("multi"), "pain", "pain.002-shaped payment status report");
  // --- payloads: PDF and binary ------------------------------------------------------------------
  add("payloads/statement.pdf", pdf("Example Bank - Account statement (SYNTHETIC)", ["Account: ACCT-0000001", "Period: 2026-03-01 to 2026-03-31", "Closing balance: EUR 12345.67", "This document is synthetic test data."]), "pdf", "one-page PDF statement");
  add("payloads/empty.bin", new Uint8Array(0), "binary", "zero-byte payload");
  add("payloads/random-1k.bin", seededBytes("random-1k", 1024), "binary", "1 KiB of seeded pseudo-random bytes");
  add("payloads/random-70k.bin", seededBytes("random-70k", 70 * 1024), "binary", "70 KiB of seeded pseudo-random bytes (crosses a 64 KiB boundary)");

  // --- ZIP containers: well-formed -----------------------------------------------------------------
  const m3 = [1, 2, 3].map((i) => ({ name: camtName(i), data: utf8(camt("052", 2, `z${i}`)) }));
  add("zip/valid-3-members.zip", buildZip(m3), "zip", "three camt.052-shaped members, stored");
  add("zip/valid-deflated.zip", buildZip(m3.map((e) => ({ ...e, method: "deflate" }))), "zip", "same members, DEFLATE (fixed Huffman, hand-encoded)");
  add("zip/valid-single.zip", buildZip([{ name: "statement.pdf", data: pdf("Zipped statement (SYNTHETIC)", ["one member"]), method: "deflate" }]), "zip", "one PDF member, DEFLATE");
  add("zip/valid-with-directory-entries.zip", buildZip([{ name: "reports/", data: new Uint8Array(0) }, { name: "reports/a.xml", data: utf8("<a/>") }, { name: "reports/sub/", data: new Uint8Array(0) }, { name: "reports/sub/b.xml", data: utf8("<b/>") }]), "zip", "directory entries and nested relative paths (all safe)");
  add("zip/valid-utf8-names.zip", buildZip([{ name: "Übersicht_März.xml", data: utf8("<u/>") }, { name: "日本語.xml", data: utf8("<j/>") }]), "zip", "UTF-8 member names (flag bit 11 set)");
  add("zip/valid-empty.zip", buildZip([]), "zip", "an archive with no members (only the end record)");
  add("zip/valid-zero-length-member.zip", buildZip([{ name: "empty.xml", data: new Uint8Array(0) }]), "zip", "one zero-byte member");
  add("zip/valid-with-comment.zip", buildZip([{ name: "a.xml", data: utf8("<a/>") }], { comment: "synthetic archive comment" }), "zip", "end record carries a comment");

  // --- ZIP containers: hostile -----------------------------------------------------------------
  const bombRatio = deflateZeros(10 * MiB);
  add("zip/hostile/bomb-ratio.zip", buildZip([{ name: "zeros.bin", data: new Uint8Array(0), raw: bombRatio, methodCode: 8, crcOf: zerosCrc(10 * MiB), uncompressedSize: 10 * MiB }]), "zip-hostile", "one member of 10 MiB of zeros in about 10 KiB (ratio about 1000: over the default 200, under the size caps)");
  add("zip/hostile/bomb-member-size.zip", buildZip([{ name: "zeros.bin", data: new Uint8Array(0), raw: deflateZeros(257 * MiB), methodCode: 8, crcOf: zerosCrc(257 * MiB), uncompressedSize: 257 * MiB }]), "zip-hostile", "one member of 257 MiB of zeros (over the default 256 MiB member cap), honest header");
  add("zip/hostile/bomb-lying-header.zip", buildZip([{ name: "zeros.bin", data: new Uint8Array(0), raw: bombRatio, methodCode: 8, crcOf: zerosCrc(10 * MiB), uncompressedSize: 100 }]), "zip-hostile", "header declares 100 bytes, the stream inflates to 10 MiB: limits must count real output");
  add("zip/hostile/bomb-many-small-ratio.zip", buildZip(Array.from({ length: 20 }, (_, i) => ({ name: `z${i}.bin`, data: new Uint8Array(0), raw: deflateZeros(MiB), methodCode: 8, crcOf: zerosCrc(MiB), uncompressedSize: MiB }))), "zip-hostile", "20 members of 1 MiB zeros each (ratio about 1000 each)");
  const inner = buildZip([{ name: "inner.xml", data: utf8("<inner/>") }]);
  add("zip/hostile/nested-zip.zip", buildZip([{ name: "inner.zip", data: inner }]), "zip-hostile", "a ZIP inside a ZIP: the library must not recurse");
  for (const [slug, name, why] of [
    ["parent-dir", "../evil.xml", "relative parent"],
    ["deep-parent-dir", "a/b/../../../evil.xml", "parent beyond the root after normalisation"],
    ["absolute-posix", "/etc/evil.xml", "absolute POSIX path"],
    ["backslash-parent", "..\\evil.xml", "Windows-style parent"],
    ["drive-letter", "C:\\evil.xml", "drive letter path"],
    ["unc-path", "\\\\host\\share\\evil.xml", "UNC path"],
    ["dot-segments", "./a/./b.xml", "dot segments (harmless after normalisation, must not escape)"],
  ]) add(`zip/hostile/traversal-${slug}.zip`, buildZip([{ name, data: utf8("<x/>") }]), "zip-hostile", `member name ${JSON.stringify(name)}: ${why}`);
  add("zip/hostile/traversal-nul-in-name.zip", buildZip([{ name: "x", nameBytes: Uint8Array.of(0x61, 0x2e, 0x78, 0x6d, 0x6c, 0x00, 0x2e, 0x70, 0x64, 0x66), data: utf8("<x/>") }]), "zip-hostile", "member name with an embedded NUL byte");
  add("zip/hostile/traversal-mixed.zip", buildZip([{ name: "ok.xml", data: utf8("<ok/>") }, { name: "../evil.xml", data: utf8("<x/>") }]), "zip-hostile", "one safe member then one traversal: the whole archive must be refused, not partly accepted");
  add("zip/hostile/duplicate-names.zip", buildZip([{ name: "a.xml", data: utf8("<first/>") }, { name: "a.xml", data: utf8("<second/>") }]), "zip-hostile", "two members with the same name");
  add("zip/hostile/members-2000.zip", buildZip(Array.from({ length: 2000 }, (_, i) => ({ name: `f${String(i).padStart(4, "0")}.xml`, data: utf8(`<n>${i}</n>`) }))), "zip-hostile", "2000 tiny members (over the default 1000-member cap)");
  add("zip/hostile/members-1000.zip", buildZip(Array.from({ length: 1000 }, (_, i) => ({ name: `f${String(i).padStart(4, "0")}.xml`, data: utf8(`<n>${i}</n>`) }))), "zip-hostile", "exactly 1000 members (the boundary: accepted by default limits)");
  add("zip/hostile/members-1001.zip", buildZip(Array.from({ length: 1001 }, (_, i) => ({ name: `f${String(i).padStart(4, "0")}.xml`, data: utf8(`<n>${i}</n>`) }))), "zip-hostile", "1001 members (one over the default cap)");
  const good = utf8(camt("052", 2, "x"));
  add("zip/hostile/bad-crc.zip", buildZip([{ name: "a.xml", data: good, crc: crc32(good) ^ 1 }]), "zip-hostile", "stored on-disk CRC does not match the content");
  add("zip/hostile/truncated-end.zip", buildZip([{ name: "a.xml", data: good }, { name: "b.xml", data: good }], { truncateEnd: 10 }), "zip-hostile", "end-of-central-directory record cut short");
  add("zip/hostile/truncated-data.zip", buildZip([{ name: "a.xml", data: good, compressedSize: good.length, raw: good.subarray(0, 20) }]), "zip-hostile", "member data shorter than its declared compressed size");
  add("zip/hostile/encrypted.zip", buildZip([{ name: "a.xml", data: good, flags: 0x0801 }]), "zip-hostile", "member flagged encrypted (general purpose bit 0)");
  add("zip/hostile/unsupported-method.zip", buildZip([{ name: "a.xml", data: good, methodCode: 12 }]), "zip-hostile", "compression method 12 (bzip2), not supported");
  add("zip/hostile/not-a-zip.zip", utf8("<html><body>502 Bad Gateway</body></html>"), "zip-hostile", "named .zip but an HTML error page");
  add("zip/hostile/trailing-garbage.zip", buildZip([{ name: "a.xml", data: good }], { trailer: seededBytes("trailer", 64) }), "zip-hostile", "valid archive with 64 bytes after the end record");
  add("zip/hostile/symlink-entry.zip", buildZip([{ name: "link", data: utf8("../../etc/passwd"), externalAttrs: (0o120777 << 16) >>> 0 }]), "zip-hostile", "member marked as a symlink (Unix mode in external attributes) pointing outside");

  // Keys are NOT part of the committed tree: the repo's pre-commit hook refuses key material, and
  // synthetic keys are no exception. `syntheticKeyPem(seed, bits)` is exported for tests that want a
  // deterministic key at run time (mock bank: `{ generate }` or `{ vectorKey }` instead of `{ fixture }`).

  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return files;
}

const zerosCrcCache = new Map();
/** CRC-32 of n zero bytes, computed in chunks (never holds n bytes). */
function zerosCrc(n) {
  if (zerosCrcCache.has(n)) return zerosCrcCache.get(n);
  let c = 0xffffffff;
  for (let i = 0; i < n; i++) c = CRC_TABLE[c & 0xff] ^ (c >>> 8);
  const v = (c ^ 0xffffffff) >>> 0;
  zerosCrcCache.set(n, v);
  return v;
}

/** The manifest for a generated tree. */
export function manifestOf(files) {
  return {
    format: "ebicskit-fixtures/1",
    generator: "scripts/gen-fixtures.mjs",
    note: "Every file below is produced by the generator and nothing else. Regenerate: node scripts/gen-fixtures.mjs; verify: node scripts/gen-fixtures.mjs --check. The XSDs under xsd/ are vendored, not generated: see xsd/SOURCES.json.",
    files: files.map((f) => ({ path: f.path, bytes: f.bytes.length, sha256: sha256(f.bytes), kind: f.kind, description: f.description })),
  };
}
const manifestBytes = (files) => utf8(`${JSON.stringify(manifestOf(files), null, 2)}\n`);

// ------------------------------------------------------------------------------------------------
// XSDs
// ------------------------------------------------------------------------------------------------

const xsdDir = () => join(FIXTURES_DIR, "xsd");
const readSources = () => JSON.parse(readFileSync(join(xsdDir(), "SOURCES.json"), "utf8"));

export function verifyXsd() {
  const src = readSources();
  const problems = [];
  for (const f of src.files) {
    const p = join(xsdDir(), f.path);
    if (!existsSync(p)) { problems.push(`missing ${f.path}`); continue; }
    const got = sha256(readFileSync(p));
    if (got !== f.sha256) problems.push(`${f.path}: sha256 ${got} != recorded ${f.sha256}`);
  }
  const listed = new Set(src.files.map((f) => f.path));
  for (const p of walk(xsdDir())) {
    const rel = relative(xsdDir(), p).split(sep).join("/");
    if (rel !== "SOURCES.json" && !listed.has(rel)) problems.push(`${rel} is not in SOURCES.json`);
  }
  return problems;
}

async function fetchXsd() {
  const src = readSources();
  for (const f of src.files) {
    const res = await fetch(f.url);
    if (!res.ok) throw new Error(`${f.url}: HTTP ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    const got = sha256(bytes);
    if (got !== f.sha256) throw new Error(`${f.url}: sha256 ${got} != recorded ${f.sha256} (upstream changed? review, then update SOURCES.json)`);
    const p = join(xsdDir(), f.path);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, bytes);
    console.log(`fetched ${f.path}`);
  }
}

// ------------------------------------------------------------------------------------------------
// CLI
// ------------------------------------------------------------------------------------------------

function* walk(dir) {
  if (!existsSync(dir)) return;
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p); else yield p;
  }
}

const tree = (files) => [...files.map((f) => ({ path: f.path, bytes: f.bytes })), { path: "MANIFEST.json", bytes: manifestBytes(files) }];

function check() {
  const a = tree(generate()), b = tree(generate());
  const problems = [];
  if (a.length !== b.length || a.some((f, i) => f.path !== b[i].path || sha256(f.bytes) !== sha256(b[i].bytes))) problems.push("generator is not deterministic: two runs differ");
  const expected = new Map(a.map((f) => [f.path, f.bytes]));
  for (const [path, bytes] of expected) {
    const p = join(FIXTURES_DIR, path);
    if (!existsSync(p)) problems.push(`missing on disk: ${path}`);
    else if (sha256(readFileSync(p)) !== sha256(bytes)) problems.push(`differs from generator output: ${path}`);
  }
  const keep = new Set(["README.md", "fixtures.test.ts"]);
  for (const p of walk(FIXTURES_DIR)) {
    const rel = relative(FIXTURES_DIR, p).split(sep).join("/");
    if (rel.startsWith("xsd/") || keep.has(rel)) continue;
    if (!expected.has(rel)) problems.push(`no generator for: ${rel}`);
  }
  problems.push(...verifyXsd());
  return problems;
}

function write(outDir) {
  const files = tree(generate());
  for (const dir of ["payloads", "zip"]) rmSync(join(outDir, dir), { recursive: true, force: true });
  for (const f of files) {
    const p = join(outDir, f.path);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, f.bytes);
  }
  return files.length;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.includes("--fetch-xsd")) {
    await fetchXsd();
  } else if (args.includes("--verify-xsd")) {
    const p = verifyXsd();
    if (p.length) { console.error(p.join("\n")); process.exit(1); }
    console.log("xsd: ok");
  } else if (args.includes("--check")) {
    const p = check();
    if (p.length) { console.error(`fixtures check FAILED:\n  ${p.join("\n  ")}`); process.exit(1); }
    console.log("fixtures check: ok");
  } else {
    const i = args.indexOf("--out");
    const out = i >= 0 ? resolve(args[i + 1]) : FIXTURES_DIR;
    console.log(`wrote ${write(out)} files to ${out}`);
  }
}
