/**
 * Package Q — container unpacking with limits.
 * Contract: {@link CreateUnpacker} in `src/internal/contracts.ts`.
 *
 * A ZIP reader written for one job: unpack a container a bank sent, and refuse anything that is
 * not plainly a flat set of files. Written from the ZIP application note (PKWARE APPNOTE.TXT,
 * § 4.3 "General format of a .ZIP file", § 4.4 field descriptions) and RFC 1951 via `node:zlib`.
 *
 * What is refused (`VerificationError` `container_rejected`, the whole archive, never part of it):
 *
 * - not a ZIP when a ZIP was declared; a missing, truncated or contradictory end record; bytes
 *   after the end record that its comment length does not account for; multi-disk and ZIP64;
 * - a central-directory entry whose local header disagrees with it (name, method, sizes), entries
 *   whose data overlap or run into the central directory (overlapping entries are a bomb technique);
 * - encryption (general purpose bit 0 or 6), a method other than stored (0) or DEFLATE (8);
 * - a name that is empty, absolute (`/x`, `\x`, `C:`, UNC), has a `..` segment (with `/` or `\`
 *   as separator), a NUL or another control character, or is not valid UTF-8 when flagged UTF-8;
 * - two entries with the same name; a symlink or any other non-regular Unix file type; a directory
 *   entry with content;
 * - more members than `maxMembers`; a member larger than `maxMemberBytes` or than its declared size;
 *   a total beyond `maxTotalBytes`; a member whose unpacked / packed ratio exceeds
 *   `maxCompressionRatio` — every limit counts the bytes **actually** inflated, never the header's
 *   claim (inflation stops one byte past the tightest limit);
 * - a CRC-32 that does not match.
 *
 * What is not done: no recursion into a ZIP inside the ZIP (it is returned as a member's bytes),
 * nothing is written anywhere, names are returned as stored (dot segments such as `./a` cannot
 * escape and are kept), directory entries are checked and then left out of the members.
 */
import { createHash } from "node:crypto";
import { inflateRawSync } from "node:zlib";
import { VerificationError } from "./errors.js";
import type { CreateUnpacker, ResolvedUnpackLimits } from "./internal/contracts.js";
import type { ContainerType, FileMember } from "./types.js";

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_END = 0x06054b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const END_MIN = 22;
const CENTRAL_MIN = 46;
const LOCAL_MIN = 30;
const MAX_COMMENT = 0xffff;

/** General purpose bits: 0 encrypted, 3 data descriptor, 6 strong encryption, 11 UTF-8 names. */
const FLAG_ENCRYPTED = 1 << 0;
const FLAG_DESCRIPTOR = 1 << 3;
const FLAG_STRONG = 1 << 6;
const FLAG_UTF8 = 1 << 11;

/** Unix file types (upper bits of `st_mode`) a member may carry. */
const S_IFMT = 0o170000;
const S_IFREG = 0o100000;
const S_IFDIR = 0o040000;
/** "Version made by" host 3 = Unix: external attributes carry `st_mode << 16`. */
const HOST_UNIX = 3;

/** The upper half of code page 437 (bytes 0x80–0xFF), for names without the UTF-8 flag. */
const CP437_HIGH =
  "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ ";

const reject = (why: string): never => {
  throw new VerificationError("container_rejected", `container refused: ${why}`);
};

const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

let crcTable: Uint32Array | undefined;
/** CRC-32 (the ZIP polynomial, reflected 0xEDB88320). */
function crc32(data: Uint8Array): number {
  const table = (crcTable ??= (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })());
  let crc = 0xffffffff;
  for (const b of data) crc = (table[(crc ^ b) & 0xff] ?? 0) ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/** Little-endian reads with bounds checks: reading past the end is a truncated archive. */
class Reader {
  private readonly view: DataView;
  constructor(readonly bytes: Uint8Array) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  private need(at: number, n: number): void {
    if (at < 0 || n < 0 || at + n > this.bytes.length) reject("the archive is truncated");
  }
  u16(at: number): number {
    this.need(at, 2);
    return this.view.getUint16(at, true);
  }
  u32(at: number): number {
    this.need(at, 4);
    return this.view.getUint32(at, true);
  }
  slice(at: number, n: number): Uint8Array {
    this.need(at, n);
    return this.bytes.subarray(at, at + n);
  }
}

interface CentralEntry {
  readonly name: string;
  readonly rawName: Uint8Array;
  readonly flags: number;
  readonly method: number;
  readonly crc: number;
  readonly compressedSize: number;
  readonly uncompressedSize: number;
  readonly localOffset: number;
  readonly directory: boolean;
}

function decodeName(raw: Uint8Array, utf8: boolean): string {
  if (raw.includes(0)) reject("a member name contains a NUL byte");
  if (utf8) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(raw);
    } catch {
      return reject("a member name flagged UTF-8 is not valid UTF-8");
    }
  }
  let s = "";
  for (const b of raw) s += b < 0x80 ? String.fromCharCode(b) : (CP437_HIGH[b - 0x80] ?? "?");
  return s;
}

/** Refuses a name that could address anything outside the directory it is unpacked into. */
function checkName(name: string): void {
  if (name.length === 0) reject("a member has an empty name");
  // eslint-disable-next-line no-control-regex -- control characters are exactly what is refused
  if (/[\u0000-\u001f\u007f]/.test(name)) reject("a member name contains a control character");
  const n = name.replace(/\\/g, "/");
  if (n.startsWith("/")) reject("a member name is an absolute path");
  if (/^[A-Za-z]:/.test(n)) reject("a member name starts with a drive letter");
  if (n.split("/").some((seg) => seg === "..")) reject("a member name has a parent-directory segment");
}

/** Finds the end record: the one whose comment ends exactly at the end of the data. */
function findEnd(r: Reader): number {
  const len = r.bytes.length;
  if (len < END_MIN) reject("too short for a ZIP archive");
  const lowest = Math.max(0, len - END_MIN - MAX_COMMENT);
  for (let at = len - END_MIN; at >= lowest; at--) {
    if (r.u32(at) !== SIG_END) continue;
    if (at + END_MIN + r.u16(at + 20) === len) return at;
  }
  return reject("no end-of-central-directory record ends the data (truncated, or bytes after it)");
}

function readCentral(r: Reader, limits: ResolvedUnpackLimits): { entries: CentralEntry[]; centralStart: number } {
  const end = findEnd(r);
  if (end >= 20 && r.u32(end - 20) === SIG_ZIP64_LOCATOR) reject("ZIP64 archives are not supported");
  const disk = r.u16(end + 4);
  const cdDisk = r.u16(end + 6);
  const onDisk = r.u16(end + 8);
  const total = r.u16(end + 10);
  const cdSize = r.u32(end + 12);
  const cdStart = r.u32(end + 16);
  if (disk !== 0 || cdDisk !== 0 || onDisk !== total) reject("multi-disk archives are not supported");
  if (total === 0xffff || cdSize === 0xffffffff || cdStart === 0xffffffff) reject("ZIP64 archives are not supported");
  if (cdStart + cdSize !== end) reject("the central directory does not end where the end record begins");
  // A count far over the cap is refused before a single entry is read.
  if (total > limits.maxMembers * 2 + 16) reject(`${total} entries is more than the ${limits.maxMembers}-member limit allows`);

  const entries: CentralEntry[] = [];
  let at = cdStart;
  for (let i = 0; i < total; i++) {
    if (r.u32(at) !== SIG_CENTRAL) reject("a central-directory entry is missing or damaged");
    const madeBy = r.u16(at + 4);
    const flags = r.u16(at + 8);
    const method = r.u16(at + 10);
    const crc = r.u32(at + 16);
    const compressedSize = r.u32(at + 20);
    const uncompressedSize = r.u32(at + 24);
    const nameLen = r.u16(at + 28);
    const extraLen = r.u16(at + 30);
    const commentLen = r.u16(at + 32);
    const diskStart = r.u16(at + 34);
    const external = r.u32(at + 38);
    const localOffset = r.u32(at + 42);
    const rawName = r.slice(at + CENTRAL_MIN, nameLen);
    at += CENTRAL_MIN + nameLen + extraLen + commentLen;
    if (at > end) reject("the central directory runs past its declared size");

    if (diskStart !== 0) reject("multi-disk archives are not supported");
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) {
      reject("ZIP64 archives are not supported");
    }
    if (flags & (FLAG_ENCRYPTED | FLAG_STRONG)) reject("a member is encrypted");
    if (method !== 0 && method !== 8) reject(`a member uses compression method ${method} (only stored and DEFLATE are supported)`);

    const name = decodeName(rawName, (flags & FLAG_UTF8) !== 0);
    checkName(name);
    const directory = name.endsWith("/") || name.endsWith("\\");
    if (madeBy >>> 8 === HOST_UNIX) {
      const type = (external >>> 16) & S_IFMT;
      if (type !== 0 && type !== S_IFREG && type !== S_IFDIR) reject("a member is a symlink or another special file");
      if (type === S_IFDIR && !directory) reject("a directory is named without a trailing slash");
      if (type === S_IFREG && directory) reject("a directory entry is marked as a regular file");
    }
    if (directory && (compressedSize > (method === 8 ? 2 : 0) || uncompressedSize !== 0)) reject("a directory entry has content");
    entries.push({ name, rawName, flags, method, crc, compressedSize, uncompressedSize, localOffset, directory });
  }
  if (at !== end) reject("the central directory size does not match its entries");
  return { entries, centralStart: cdStart };
}

function inflateMember(stream: Uint8Array, cap: number): Uint8Array {
  let out: Buffer;
  try {
    out = inflateRawSync(stream, { maxOutputLength: cap + 1 });
  } catch (err) {
    if (err instanceof RangeError || (err as { code?: unknown }).code === "ERR_BUFFER_TOO_LARGE") {
      return reject("a member inflates beyond the limits");
    }
    return reject("a member's DEFLATE stream is corrupt or truncated");
  }
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function unzip(data: Uint8Array, limits: ResolvedUnpackLimits): FileMember[] {
  const r = new Reader(data);
  if (data.length < 4 || (r.u32(0) !== SIG_LOCAL && r.u32(0) !== SIG_END)) reject("the data is not a ZIP archive");
  const { entries, centralStart } = readCentral(r, limits);

  const files = entries.filter((e) => !e.directory);
  if (files.length > limits.maxMembers) reject(`${files.length} members is more than the limit of ${limits.maxMembers}`);

  const seen = new Set<string>();
  for (const e of entries) {
    const key = e.name.replace(/\\/g, "/").replace(/\/+$/, "");
    if (seen.has(key)) reject(`two members are named ${JSON.stringify(e.name)}`);
    seen.add(key);
  }

  // Local headers agree with the central directory; data ranges are in order, disjoint, and end
  // before the central directory.
  const start = new Map<CentralEntry, number>();
  let floor = 0;
  for (const e of [...entries].sort((a, b) => a.localOffset - b.localOffset)) {
    const at = e.localOffset;
    if (at < floor) reject("two members overlap");
    if (r.u32(at) !== SIG_LOCAL) reject("a local file header is missing or damaged");
    const flags = r.u16(at + 6);
    const method = r.u16(at + 8);
    const lCrc = r.u32(at + 14);
    const lCompressed = r.u32(at + 18);
    const lUncompressed = r.u32(at + 22);
    const nameLen = r.u16(at + 26);
    const extraLen = r.u16(at + 28);
    const lName = r.slice(at + LOCAL_MIN, nameLen);
    if (method !== e.method || (flags & (FLAG_ENCRYPTED | FLAG_STRONG)) !== 0) reject("a local header disagrees with the central directory");
    if (!sameBytes(lName, e.rawName)) reject("a local header names a different member than the central directory");
    if (!(flags & FLAG_DESCRIPTOR) && (lCrc !== e.crc || lCompressed !== e.compressedSize || lUncompressed !== e.uncompressedSize)) {
      reject("a local header's sizes or CRC disagree with the central directory");
    }
    const dataStart = at + LOCAL_MIN + nameLen + extraLen;
    const dataEnd = dataStart + e.compressedSize;
    if (dataEnd > centralStart) reject("a member's data runs into the central directory (truncated?)");
    floor = dataEnd;
    start.set(e, dataStart);
  }

  // Members in the central directory's order.
  const members: FileMember[] = [];
  let total = 0;
  for (const e of entries) {
    if (e.directory) continue;
    const packed = r.slice(start.get(e) ?? -1, e.compressedSize);
    const remaining = limits.maxTotalBytes - total;
    const byRatio = Math.floor(Math.max(e.compressedSize, 1) * limits.maxCompressionRatio);
    let out: Uint8Array;
    if (e.method === 0) {
      if (e.compressedSize !== e.uncompressedSize) reject("a stored member's sizes differ");
      out = packed;
    } else {
      // Inflation stops one byte past the tightest limit, the declared size included: a lying
      // header cannot make it run on.
      out = inflateMember(packed, Math.min(limits.maxMemberBytes, remaining, byRatio, e.uncompressedSize));
    }
    if (out.length > limits.maxMemberBytes) reject(`a member is larger than ${limits.maxMemberBytes} bytes`);
    if (out.length > remaining) reject(`the members together are larger than ${limits.maxTotalBytes} bytes`);
    if (out.length > byRatio) reject(`a member's compression ratio is over ${limits.maxCompressionRatio}`);
    if (out.length !== e.uncompressedSize) reject("a member's size differs from its declared size");
    if (crc32(out) !== e.crc) reject("a member's CRC-32 does not match");
    total += out.length;
    const copy = new Uint8Array(out); // never a view into the caller's buffer
    members.push(Object.freeze({ name: e.name, data: copy, sha256: sha256Hex(copy) }));
  }
  return members;
}

function isZipStart(data: Uint8Array): boolean {
  return data.length >= 4 && data[0] === 0x50 && data[1] === 0x4b && data[2] === 0x03 && data[3] === 0x04;
}

function checkLimits(limits: ResolvedUnpackLimits): void {
  for (const k of ["maxMembers", "maxMemberBytes", "maxTotalBytes", "maxCompressionRatio"] as const) {
    const v = limits[k];
    if (typeof v !== "number" || !Number.isFinite(v) || !(v > 0)) throw new TypeError(`unpack limit ${k} must be a positive finite number`);
  }
}

/** Creates the unpacker (ZIP within limits; path traversal refused). */
export const createUnpacker: CreateUnpacker = () =>
  Object.freeze({
    unpack(data: Uint8Array, container: ContainerType | "auto", limits: ResolvedUnpackLimits, fallbackName: string): FileMember[] {
      checkLimits(limits);
      const zip = container === "ZIP" || (container === "auto" && isZipStart(data));
      if (!zip) return [Object.freeze({ name: fallbackName, data, sha256: sha256Hex(data) })];
      return unzip(data, limits);
    },
  });
