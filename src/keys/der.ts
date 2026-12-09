/**
 * A minimal DER encoder (ITU-T X.690) — just what a self-signed X.509 v3 certificate needs.
 * Written from X.690 and RFC 5280; no parser: reading certificates is node's `X509Certificate`.
 */

/** Tag numbers used here (universal class). */
const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8_STRING: 0x0c,
  PRINTABLE_STRING: 0x13,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

function concat(parts: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function length(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

/** Tag-length-value with an already-encoded tag byte. */
export function tlv(tag: number, ...content: readonly Uint8Array[]): Uint8Array {
  const body = concat(content);
  return concat([Uint8Array.of(tag), length(body.length), body]);
}

export const sequence = (...items: readonly Uint8Array[]): Uint8Array => tlv(TAG.SEQUENCE, ...items);
export const set = (...items: readonly Uint8Array[]): Uint8Array => tlv(TAG.SET, ...items);
export const nullValue = (): Uint8Array => Uint8Array.of(TAG.NULL, 0);
export const boolean = (v: boolean): Uint8Array => Uint8Array.of(TAG.BOOLEAN, 1, v ? 0xff : 0x00);
export const octetString = (bytes: Uint8Array): Uint8Array => tlv(TAG.OCTET_STRING, bytes);
/** `[n] EXPLICIT` — context-specific, constructed. */
export const explicit = (n: number, inner: Uint8Array): Uint8Array => tlv(0xa0 | n, inner);
/** `[n] IMPLICIT` of a primitive type — context-specific, primitive. */
export const implicitPrimitive = (n: number, content: Uint8Array): Uint8Array => tlv(0x80 | n, content);

/** A non-negative INTEGER from big-endian magnitude bytes, minimally encoded. */
export function unsignedInteger(magnitude: Uint8Array): Uint8Array {
  let i = 0;
  while (i < magnitude.length - 1 && magnitude[i] === 0) i++;
  let body = magnitude.subarray(i);
  if (body.length === 0) body = Uint8Array.of(0);
  if ((body[0] ?? 0) & 0x80) body = concat([Uint8Array.of(0), body]);
  return tlv(TAG.INTEGER, body);
}

/** A small non-negative INTEGER. */
export function smallInteger(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffff) throw new RangeError(`smallInteger: ${n}`);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return unsignedInteger(Uint8Array.from(bytes.length ? bytes : [0]));
}

/** An OBJECT IDENTIFIER from its dotted form. */
export function oid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map((s) => {
    if (!/^\d+$/.test(s)) throw new RangeError(`oid: ${dotted}`);
    return Number(s);
  });
  const [a, b, ...rest] = arcs;
  if (a === undefined || b === undefined || a > 2 || (a < 2 && b > 39)) throw new RangeError(`oid: ${dotted}`);
  const out: number[] = [];
  for (const arc of [a * 40 + b, ...rest]) {
    const groups: number[] = [arc & 0x7f];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) groups.unshift((v & 0x7f) | 0x80);
    out.push(...groups);
  }
  return tlv(TAG.OID, Uint8Array.from(out));
}

/** A BIT STRING whose content is whole bytes (no unused bits). */
export const bitStringBytes = (bytes: Uint8Array): Uint8Array => tlv(TAG.BIT_STRING, Uint8Array.of(0), bytes);

/**
 * A named-bit-list BIT STRING (e.g. `KeyUsage`), DER: trailing zero bits removed (X.690 11.2.2).
 * `bits` are bit numbers, 0 = the most significant bit of the first byte.
 */
export function namedBits(bits: readonly number[]): Uint8Array {
  if (bits.length === 0) return tlv(TAG.BIT_STRING, Uint8Array.of(0));
  const highest = Math.max(...bits);
  const bytes = new Uint8Array(Math.floor(highest / 8) + 1);
  for (const b of bits) bytes[Math.floor(b / 8)] = (bytes[Math.floor(b / 8)] ?? 0) | (0x80 >> b % 8);
  const unused = 7 - (highest % 8);
  return tlv(TAG.BIT_STRING, Uint8Array.of(unused), bytes);
}

const PRINTABLE = /^[A-Za-z0-9 '()+,\-./:=?]*$/;

/** PrintableString when the text fits its alphabet, UTF8String otherwise. */
export function directoryString(text: string): Uint8Array {
  const bytes = new TextEncoder().encode(text);
  return tlv(PRINTABLE.test(text) ? TAG.PRINTABLE_STRING : TAG.UTF8_STRING, bytes);
}

export const printableString = (text: string): Uint8Array => {
  if (!PRINTABLE.test(text)) throw new RangeError("printableString: character outside PrintableString");
  return tlv(TAG.PRINTABLE_STRING, new TextEncoder().encode(text));
};

const pad = (n: number, w = 2): string => String(n).padStart(w, "0");

/**
 * An X.509 `Time` (RFC 5280 4.1.2.5): UTCTime through 2049, GeneralizedTime from 2050, always in
 * UTC with seconds and no fraction.
 */
export function x509Time(date: Date): Uint8Array {
  const y = date.getUTCFullYear();
  const rest = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  if (y >= 1950 && y <= 2049) return tlv(TAG.UTC_TIME, new TextEncoder().encode(`${pad(y % 100)}${rest}`));
  if (y < 0 || y > 9999) throw new RangeError("x509Time: year out of range");
  return tlv(TAG.GENERALIZED_TIME, new TextEncoder().encode(`${pad(y, 4)}${rest}`));
}

// ---------------------------------------------------------------------------------------------
// Reading — only what is needed to take apart a TBSCertificate this module wrote (F2). Definite
// lengths only (DER, X.690 10.1); every length is checked against what is left, so hostile input
// throws a RangeError and never reads out of bounds. The caller re-encodes what it read and
// compares bytes, which is what makes the result trustworthy, not this reader.
// ---------------------------------------------------------------------------------------------

/** One TLV as read: its tag byte, its content, and where the whole TLV ends in the input. */
export interface Tlv {
  readonly tag: number;
  readonly content: Uint8Array;
  /** The whole TLV: tag, length and content. */
  readonly raw: Uint8Array;
  readonly end: number;
}

/** Reads the TLV starting at `offset` of `bytes`. */
export function readTlv(bytes: Uint8Array, offset: number): Tlv {
  const tag = bytes[offset];
  if (tag === undefined) throw new RangeError("der: truncated (tag)");
  if ((tag & 0x1f) === 0x1f) throw new RangeError("der: high tag numbers are not used here");
  const first = bytes[offset + 1];
  if (first === undefined) throw new RangeError("der: truncated (length)");
  let len: number;
  let start: number;
  if (first < 0x80) {
    len = first;
    start = offset + 2;
  } else {
    const n = first & 0x7f;
    if (n === 0 || n > 4) throw new RangeError("der: indefinite or oversized length");
    len = 0;
    for (let i = 0; i < n; i++) {
      const b = bytes[offset + 2 + i];
      if (b === undefined) throw new RangeError("der: truncated (length)");
      len = len * 256 + b;
    }
    start = offset + 2 + n;
  }
  const end = start + len;
  if (end > bytes.length) throw new RangeError("der: length beyond the input");
  return { tag, content: bytes.subarray(start, end), raw: bytes.subarray(offset, end), end };
}

/** The TLVs that make up `content` exactly (children of a constructed value). */
export function readChildren(content: Uint8Array, max = 64): Tlv[] {
  const out: Tlv[] = [];
  let at = 0;
  while (at < content.length) {
    if (out.length >= max) throw new RangeError("der: too many elements");
    const t = readTlv(content, at);
    out.push(t);
    at = t.end;
  }
  return out;
}

/** The single TLV that is the whole of `bytes`; trailing bytes are refused. */
export function readWhole(bytes: Uint8Array): Tlv {
  const t = readTlv(bytes, 0);
  if (t.end !== bytes.length) throw new RangeError("der: trailing bytes");
  return t;
}

/** Tag bytes, for readers. */
export const DER_TAG = TAG;

/** Parses an X.509 `Time` as {@link x509Time} writes it (UTCTime or GeneralizedTime, `Z`, seconds). */
export function readX509Time(t: Tlv): Date {
  const s = new TextDecoder("latin1").decode(t.content);
  let m: RegExpExecArray | null;
  let year: number;
  if (t.tag === TAG.UTC_TIME && (m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s))) {
    const yy = Number(m[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
  } else if (t.tag === TAG.GENERALIZED_TIME && (m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s))) {
    year = Number(m[1]);
  } else {
    throw new RangeError("der: not a Time as written here");
  }
  const d = new Date(Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])));
  d.setUTCFullYear(year);
  if (Number.isNaN(d.getTime())) throw new RangeError("der: invalid time");
  return d;
}
