/**
 * The bank side of the EBICS crypto, on `node:crypto`, written for the mock bank only and
 * independently of `src/crypto` (never import it: a shared bug must not let both sides agree).
 *
 * Sources: RFC 8017 (RSASSA-PKCS1-v1_5, RSASSA-PSS, RSAES-PKCS1-v1_5 / EME-PKCS1-v1_5), the EBICS
 * specification (X002, E002 and A006 processes, key hashes), ITU-T X.690 (DER) and RFC 5280 for
 * the self-signed certificates.
 */
import {
  X509Certificate,
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  privateDecrypt,
  publicEncrypt,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { deflateSync, inflateSync } from "node:zlib";

export const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

/** X002: RSASSA-PKCS1-v1_5 with SHA-256. */
export function signX002(privateKey: KeyObject, data: Uint8Array): Buffer {
  return sign("sha256", data, { key: privateKey, padding: constants.RSA_PKCS1_PADDING });
}

export function verifyX002(publicKey: KeyObject, data: Uint8Array, signature: Uint8Array): boolean {
  try {
    return verify("sha256", data, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, signature);
  } catch {
    return false;
  }
}

/**
 * The bytes an A005/A006 ES hash is taken over. EBICS 3.0 §14 (requirements of the ES, before
 * §14.1): "The characters restricted to the operating system (CR, LF and Ctrl-Z) are not included
 * in the calculation of hash values of the A005/A006 ES." So 0x0D, 0x0A and 0x1A are left out.
 */
export function esHashBytes(orderData: Uint8Array): Buffer {
  return Buffer.from(Buffer.from(orderData).filter((x) => x !== 0x0d && x !== 0x0a && x !== 0x1a));
}

/** The A005/A006 ES hash of the order data: SHA-256 without CR, LF, Ctrl-Z — what `DataDigest` carries. */
export const esDigest = (orderData: Uint8Array): Buffer => sha256(esHashBytes(orderData));

/**
 * A006 user signature: RSASSA-PSS (SHA-256, MGF1-SHA-256, salt 32) whose message is the ES hash
 * of the order data ({@link esDigest}) — the hash EBICS also sends as `DataDigest`.
 */
export function verifyA006(publicKey: KeyObject, orderData: Uint8Array, signature: Uint8Array): boolean {
  try {
    return verify(
      "sha256",
      esDigest(orderData),
      { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 },
      signature,
    );
  } catch {
    return false;
  }
}

/** Signs like a client would (for the mock bank's own tests): A006 over the ES hash of the order data. */
export function signA006(privateKey: KeyObject, orderData: Uint8Array): Buffer {
  return sign("sha256", esDigest(orderData), { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
}

// ---------------------------------------------------------------------------------------------
// E002
// ---------------------------------------------------------------------------------------------

const ZERO_IV = Buffer.alloc(16);

/** AES-128-CBC with a zero IV and EBICS padding (zero bytes, the last one = pad length 1..16). */
export function aesEncrypt(transactionKey: Uint8Array, data: Uint8Array): Buffer {
  const pad = 16 - (data.length % 16);
  const padded = Buffer.concat([data, Buffer.alloc(pad - 1), Buffer.from([pad])]);
  const c = createCipheriv("aes-128-cbc", transactionKey, ZERO_IV);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(padded), c.final()]);
}

export function aesDecrypt(transactionKey: Uint8Array, data: Uint8Array): Buffer {
  if (data.length === 0 || data.length % 16 !== 0) throw new Error("ciphertext is not a whole number of blocks");
  const d = createDecipheriv("aes-128-cbc", transactionKey, ZERO_IV);
  d.setAutoPadding(false);
  const plain = Buffer.concat([d.update(data), d.final()]);
  const pad = plain[plain.length - 1] ?? 0;
  if (pad < 1 || pad > 16) throw new Error("bad padding");
  return plain.subarray(0, plain.length - pad);
}

function modulusBytes(key: KeyObject): number {
  const bits = key.asymmetricKeyDetails?.modulusLength;
  if (bits === undefined) throw new Error("not an RSA key");
  return Math.ceil(bits / 8);
}

/**
 * RSAES-PKCS1-v1_5 encryption of a transaction key, with the EME block built here (RFC 8017
 * § 7.2.1) and only the raw RSA operation from `node:crypto`. `broken: true` builds a block a
 * correct decryptor must refuse (block type 01 and no zero separator).
 */
export function rsaEncryptKey(publicKey: KeyObject, message: Uint8Array, broken = false): Buffer {
  const k = modulusBytes(publicKey);
  const psLen = k - 3 - message.length;
  if (psLen < 8) throw new Error("message too long");
  const ps = Buffer.alloc(psLen);
  let filled = 0;
  while (filled < psLen) {
    for (const b of randomBytes(psLen)) {
      if (b !== 0 && filled < psLen) ps[filled++] = b;
    }
  }
  const em = broken
    ? Buffer.concat([Buffer.from([0x00, 0x01]), ps, Buffer.from([0x01]), message])
    : Buffer.concat([Buffer.from([0x00, 0x02]), ps, Buffer.from([0x00]), message]);
  return publicEncrypt({ key: publicKey, padding: constants.RSA_NO_PADDING }, em);
}

/** RSAES-PKCS1-v1_5 decryption: the raw RSA operation from `node:crypto`, the EME check here. */
export function rsaDecryptKey(privateKey: KeyObject, ciphertext: Uint8Array): Buffer {
  const k = modulusBytes(privateKey);
  if (ciphertext.length !== k) throw new Error("ciphertext length differs from the modulus length");
  const em = privateDecrypt({ key: privateKey, padding: constants.RSA_NO_PADDING }, ciphertext);
  if (em[0] !== 0x00 || em[1] !== 0x02) throw new Error("bad PKCS#1 v1.5 block type");
  const sep = em.indexOf(0x00, 2);
  if (sep < 10) throw new Error("bad PKCS#1 v1.5 padding");
  return em.subarray(sep + 1);
}

/** E002 wrap of order data: zlib, AES with a transaction key, the key RSA-encrypted. */
export function wrapE002(
  publicKey: KeyObject,
  transactionKey: Uint8Array,
  data: Uint8Array,
  opts: { brokenKeyPadding?: boolean } = {},
): { encryptedKey: Buffer; encryptedData: Buffer } {
  return {
    encryptedKey: rsaEncryptKey(publicKey, transactionKey, opts.brokenKeyPadding === true),
    encryptedData: aesEncrypt(transactionKey, deflateSync(data)),
  };
}

export function unwrapE002(privateKey: KeyObject, encryptedKey: Uint8Array, encryptedData: Uint8Array): { transactionKey: Buffer; data: Buffer } {
  const transactionKey = rsaDecryptKey(privateKey, encryptedKey);
  return { transactionKey, data: inflateSync(aesDecrypt(transactionKey, encryptedData)) };
}

// ---------------------------------------------------------------------------------------------
// Keys and hashes
// ---------------------------------------------------------------------------------------------

const b64url = (s: string): Buffer => Buffer.from(s, "base64url");

/** Modulus and public exponent, big-endian, without leading zero bytes. */
export function rsaComponents(key: KeyObject): { modulus: Buffer; exponent: Buffer } {
  const jwk = key.export({ format: "jwk" });
  if (typeof jwk.n !== "string" || typeof jwk.e !== "string") throw new Error("not an RSA key");
  const strip = (b: Buffer): Buffer => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    return b.subarray(i);
  };
  return { modulus: strip(b64url(jwk.n)), exponent: strip(b64url(jwk.e)) };
}

export function publicKeyFromComponents(modulus: Uint8Array, exponent: Uint8Array): KeyObject {
  return createPublicKey({
    key: { kty: "RSA", n: Buffer.from(modulus).toString("base64url"), e: Buffer.from(exponent).toString("base64url") },
    format: "jwk",
  });
}

/**
 * The EBICS public-key hash: SHA-256 over `"<exponent hex> <modulus hex>"`, lower-case hex
 * without leading zeros.
 */
export function publicKeyHash(key: KeyObject): Buffer {
  const { modulus, exponent } = rsaComponents(key);
  const hex = (b: Buffer): string => b.toString("hex").replace(/^0+(?=.)/, "");
  return sha256(Buffer.from(`${hex(exponent)} ${hex(modulus)}`, "ascii"));
}

export function certificateHash(certificateDer: Uint8Array): Buffer {
  return sha256(certificateDer);
}

export const pemToDer = (pem: string): Buffer =>
  Buffer.from(pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, ""), "base64");

export const derToPem = (der: Uint8Array, label: string): string =>
  `-----BEGIN ${label}-----\n${(Buffer.from(der).toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END ${label}-----\n`;

export function loadPrivateKey(pem: string): KeyObject {
  return createPrivateKey(pem);
}

export function certificatePublicKey(der: Uint8Array): KeyObject {
  return new X509Certificate(Buffer.from(der)).publicKey;
}

// ---------------------------------------------------------------------------------------------
// A minimal DER writer and a deterministic self-signed certificate
// ---------------------------------------------------------------------------------------------

function derLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, ...content: Buffer[]): Buffer => {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
};
const seq = (...c: Buffer[]): Buffer => tlv(0x30, ...c);
function oid(dotted: string): Buffer {
  const parts = dotted.split(".").map(Number);
  const out: number[] = [(parts[0] ?? 0) * 40 + (parts[1] ?? 0)];
  for (const p of parts.slice(2)) {
    const stack: number[] = [p & 0x7f];
    for (let v = Math.floor(p / 128); v > 0; v = Math.floor(v / 128)) stack.unshift((v & 0x7f) | 0x80);
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}
function derInt(value: Buffer): Buffer {
  let v = value;
  while (v.length > 1 && v[0] === 0 && ((v[1] ?? 0) & 0x80) === 0) v = v.subarray(1);
  if (((v[0] ?? 0) & 0x80) !== 0) v = Buffer.concat([Buffer.from([0]), v]);
  return tlv(0x02, v);
}
const utcTime = (s: string): Buffer => tlv(0x17, Buffer.from(s, "ascii"));
const name = (cn: string): Buffer => seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0c, Buffer.from(cn, "utf8")))));

/**
 * A self-signed X.509 v3 certificate for an RSA key, deterministic (fixed validity, serial from
 * the key hash; PKCS#1 v1.5 signatures are deterministic), DER.
 */
export function selfSignedCertificate(privateKey: KeyObject, commonName: string): Buffer {
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: "der", type: "spki" });
  const serial = Buffer.concat([Buffer.from([0x01]), publicKeyHash(publicKey).subarray(0, 8)]);
  const algo = seq(oid("1.2.840.113549.1.1.11"), tlv(0x05));
  const tbs = seq(
    tlv(0xa0, derInt(Buffer.from([2]))),
    derInt(serial),
    algo,
    name(commonName),
    seq(utcTime("260101000000Z"), utcTime("361231235959Z")),
    name(commonName),
    spki,
  );
  const signature = sign("sha256", tbs, { key: privateKey, padding: constants.RSA_PKCS1_PADDING });
  return seq(tbs, algo, tlv(0x03, Buffer.from([0]), signature));
}
