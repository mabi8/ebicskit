/**
 * Deterministic test inputs made with `node:crypto`, for the golden vectors.
 *
 * Some vector INPUTS are signatures or ciphertexts made on the Node side (so that the oracle is
 * asked to accept something PHP did not make). `node:crypto` draws the PSS salt and the PKCS#1
 * v1.5 padding itself, so to keep the committed files reproducible these helpers build them with
 * fixed salt / padding bytes and use only the raw RSA operation of `node:crypto`
 * (`RSA_NO_PADDING`). Every result is checked against `node:crypto`'s own verify / decrypt before
 * it is used. Test tooling only — never library code.
 *
 * Encodings follow RFC 8017: EMSA-PSS (§ 9.1.1) with MGF1-SHA-256, and EME-PKCS1-v1_5 (§ 7.2.1).
 */
import {
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  privateDecrypt,
  publicEncrypt,
  verify,
  type KeyObject,
} from "node:crypto";

/** `n` deterministic bytes: SHA-256(label || counter) blocks. */
export function stream(label: string, n: number): Buffer {
  const out: Buffer[] = [];
  let len = 0;
  for (let i = 0; len < n; i++) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(i);
    const block = createHash("sha256").update(label).update(c).digest();
    out.push(block);
    len += block.length;
  }
  return Buffer.concat(out).subarray(0, n);
}

const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

function mgf1(seed: Buffer, len: number): Buffer {
  const out: Buffer[] = [];
  for (let i = 0; out.length * 32 < len; i++) {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(i);
    out.push(sha256(seed, c));
  }
  return Buffer.concat(out).subarray(0, len);
}

function modulusBits(key: KeyObject): number {
  const bits = key.asymmetricKeyDetails?.modulusLength;
  if (bits === undefined) throw new Error("not an RSA key");
  return bits;
}

/** RSASSA-PSS-SIGN with SHA-256 / MGF1-SHA-256 and a GIVEN salt (RFC 8017 § 8.1.1). */
export function pssSignWithSalt(privateKey: KeyObject, message: Uint8Array, salt: Uint8Array): Buffer {
  const modBits = modulusBits(privateKey);
  const emBits = modBits - 1;
  const emLen = Math.ceil(emBits / 8);
  const k = Math.ceil(modBits / 8);
  const mHash = sha256(message);
  if (emLen < 32 + salt.length + 2) throw new Error("encoding error");
  const h = sha256(Buffer.alloc(8), mHash, salt);
  const db = Buffer.concat([Buffer.alloc(emLen - salt.length - 32 - 2), Buffer.from([1]), salt]);
  const mask = mgf1(h, emLen - 32 - 1);
  for (let i = 0; i < db.length; i++) db[i] = (db[i]!) ^ (mask[i]!);
  db[0] = (db[0]!) & (0xff >> (8 * emLen - emBits));
  const em = Buffer.concat([db, h, Buffer.from([0xbc])]);
  const padded = Buffer.concat([Buffer.alloc(k - em.length), em]);
  const sig = privateDecrypt({ key: privateKey, padding: constants.RSA_NO_PADDING }, padded);
  return sig;
}

/** A PSS signature with a fixed salt that `node:crypto` verifies (salt length = `salt.length`). */
export function pssSignChecked(privateKey: KeyObject, publicKey: KeyObject, message: Uint8Array, salt: Uint8Array): Buffer {
  const sig = pssSignWithSalt(privateKey, message, salt);
  const ok = verify(
    "sha256",
    message,
    { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: salt.length },
    sig,
  );
  if (!ok) throw new Error("fixed-salt PSS signature does not verify with node:crypto");
  return sig;
}

/** RSAES-PKCS1-v1_5-ENCRYPT with padding bytes taken from `stream(label)` (non-zero). */
export function pkcs1EncryptDeterministic(publicKey: KeyObject, message: Uint8Array, label: string): Buffer {
  const k = Math.ceil(modulusBits(publicKey) / 8);
  const psLen = k - message.length - 3;
  if (psLen < 8) throw new Error("message too long");
  const ps: number[] = [];
  for (let round = 0; ps.length < psLen; round++) {
    for (const b of stream(`${label}/${round}`, psLen)) if (b !== 0 && ps.length < psLen) ps.push(b);
  }
  const em = Buffer.concat([Buffer.from([0, 2]), Buffer.from(ps), Buffer.from([0]), message]);
  return publicEncrypt({ key: publicKey, padding: constants.RSA_NO_PADDING }, em);
}

/** Strict PKCS#1 v1.5 type-2 decryption via the raw RSA operation (test-side check). */
export function pkcs1Decrypt(privateKey: KeyObject, ciphertext: Uint8Array): Buffer {
  const em = privateDecrypt({ key: privateKey, padding: constants.RSA_NO_PADDING }, ciphertext);
  if (em[0] !== 0 || em[1] !== 2) throw new Error("bad PKCS#1 v1.5 block");
  const sep = em.indexOf(0, 2);
  if (sep < 10) throw new Error("bad PKCS#1 v1.5 padding");
  return em.subarray(sep + 1);
}

/** AES-128-CBC, zero IV, EBICS padding (ANSI X9.23: zero bytes, last byte = pad length 1..16). */
export function aesEncrypt(key: Uint8Array, plaintext: Uint8Array): Buffer {
  const pad = 16 - (plaintext.length % 16);
  const padded = Buffer.concat([plaintext, Buffer.alloc(pad - 1), Buffer.from([pad])]);
  const c = createCipheriv("aes-128-cbc", key, Buffer.alloc(16));
  c.setAutoPadding(false);
  return Buffer.concat([c.update(padded), c.final()]);
}

/** Reverse of {@link aesEncrypt}. */
export function aesDecrypt(key: Uint8Array, ciphertext: Uint8Array): Buffer {
  const d = createDecipheriv("aes-128-cbc", key, Buffer.alloc(16));
  d.setAutoPadding(false);
  const p = Buffer.concat([d.update(ciphertext), d.final()]);
  const pad = p[p.length - 1]!;
  if (pad < 1 || pad > 16) throw new Error("bad EBICS padding");
  return p.subarray(0, p.length - pad);
}
