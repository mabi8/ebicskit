/**
 * RSA for EBICS: A006 (RSASSA-PSS), X002 (RSASSA-PKCS1-v1_5), the RSA part of E002
 * (RSAES-PKCS1-v1_5), key generation and public-key components.
 *
 * Sources: RFC 8017 (PKCS #1 v2.2) §§ 7.2, 8.1, 8.2, 9.1, 9.2; the EBICS specification's
 * annexes on A006 / X002 / E002. Written from those documents; not adapted from any other
 * implementation.
 *
 * Every operation on a private key is a `node:crypto` call. There is no bignum arithmetic in
 * this file: the only byte-level work is the strict check of a PKCS#1 v1.5 type-2 block after
 * `node:crypto` has done the raw RSA decryption (`RSA_NO_PADDING`), and the normalisation of a
 * signature's or ciphertext's length (left-padding with zero bytes, which keeps the integer).
 */
import {
  constants,
  createPublicKey,
  generateKeyPair,
  privateDecrypt,
  publicEncrypt,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { VerificationError } from "../errors.js";
import { TRANSACTION_KEY_BYTES, type RsaKeyPair, type RsaPublicComponents } from "../internal/contracts.js";

/** A006 salt length in bytes (EBICS: 32, the SHA-256 output length). */
export const A006_SALT_BYTES = 32;
/** Bounds of {@link generateRsaKeyPair}. */
export const MIN_GENERATED_BITS = 2048;
export const MAX_GENERATED_BITS = 4096;
/** Minimum number of non-zero padding bytes of a PKCS#1 v1.5 type-2 block (RFC 8017 § 7.2.2). */
const MIN_PS_BYTES = 8;

/** One message for every decryption failure: the cause must not be observable. */
const DECRYPTION_FAILED = "the transaction key could not be decrypted";

/** Modulus length in bits of an RSA key; `undefined` for anything that is not an RSA key. */
function rsaBits(key: KeyObject): number | undefined {
  if (key.asymmetricKeyType !== "rsa") return undefined;
  return key.asymmetricKeyDetails?.modulusLength;
}

/** Modulus length in bits; throws a `TypeError` for a key that is not RSA (a caller bug). */
export function modulusBits(key: KeyObject): number {
  const bits = rsaBits(key);
  if (bits === undefined) throw new TypeError(`expected an RSA key, got ${key.asymmetricKeyType ?? key.type}`);
  return bits;
}

function requirePrivateRsa(key: KeyObject): number {
  if (key.type !== "private") throw new TypeError("expected an RSA private key");
  return modulusBits(key);
}

const byteLength = (bits: number): number => Math.ceil(bits / 8);

/**
 * Brings a big-endian integer to exactly `k` bytes without changing its value: left-pads a short
 * one with zero bytes (some implementations drop leading zero bytes) and drops ONE leading zero
 * byte from a `k + 1`-byte one (a signed two's-complement encoding). Anything else is returned as
 * is, and the RSA operation refuses it.
 */
function toModulusLength(value: Uint8Array, k: number): Uint8Array {
  if (value.length === k || value.length === 0) return value;
  if (value.length < k) {
    const out = new Uint8Array(k);
    out.set(value, k - value.length);
    return out;
  }
  if (value.length === k + 1 && value[0] === 0) return value.subarray(1);
  return value;
}

/** Generates an RSA key pair, public exponent 65537. */
export function generateRsaKeyPair(bits: number): Promise<RsaKeyPair> {
  if (!Number.isInteger(bits) || bits < MIN_GENERATED_BITS || bits > MAX_GENERATED_BITS) {
    return Promise.reject(new RangeError(`RSA key size must be an integer from ${MIN_GENERATED_BITS} to ${MAX_GENERATED_BITS} bits, got ${String(bits)}`));
  }
  return new Promise((resolve, reject) => {
    generateKeyPair("rsa", { modulusLength: bits, publicExponent: 0x10001 }, (err, publicKey, privateKey) => {
      if (err) reject(err);
      else resolve({ privateKey, publicKey });
    });
  });
}

// ---------------------------------------------------------------------------------------------
// A006 — RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32
// ---------------------------------------------------------------------------------------------

/** A006 signature over `message` (SHA-256 is applied inside, per RFC 8017 EMSA-PSS). */
export function signA006(privateKey: KeyObject, message: Uint8Array): Uint8Array {
  requirePrivateRsa(privateKey);
  return sign("sha256", message, {
    key: privateKey,
    padding: constants.RSA_PKCS1_PSS_PADDING,
    saltLength: A006_SALT_BYTES,
  });
}

/**
 * An A006 signature value as exactly `k = ceil(modulusBits / 8)` bytes — the RFC 8017 § 8.1.1
 * length, and the length the signature is sent in — or `null` if it cannot be brought there
 * without changing its value. Same normalisation {@link verifyA006} verifies under: a short value
 * (leading zero bytes dropped, e.g. by a BigInteger encoding) is left-padded, a `k + 1`-byte value
 * with one leading zero byte (a signed / DER INTEGER encoding) loses that byte. Always a fresh
 * copy. Whoever verifies a signature and then forwards it must forward THIS value, never the
 * caller's bytes: a 513-byte value at 4096 bits verifies but is no RFC 8017 signature.
 */
export function a006SignatureBytes(publicKey: KeyObject, signature: Uint8Array): Uint8Array | null {
  const bits = rsaBits(publicKey);
  if (bits === undefined || !(signature instanceof Uint8Array) || signature.length === 0) return null;
  const k = byteLength(bits);
  const sig = toModulusLength(signature, k);
  return sig.length === k ? new Uint8Array(sig) : null;
}

/** Verifies an A006 signature; salt length exactly 32. `false` on any failure. */
export function verifyA006(publicKey: KeyObject, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    const sig = a006SignatureBytes(publicKey, signature);
    if (sig === null) return false;
    return verify(
      "sha256",
      message,
      { key: publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: A006_SALT_BYTES },
      sig,
    );
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// X002 — RSASSA-PKCS1-v1_5, SHA-256
// ---------------------------------------------------------------------------------------------

/** X002 signature over `data` (SHA-256 and the DigestInfo are applied inside). Deterministic. */
export function signX002(privateKey: KeyObject, data: Uint8Array): Uint8Array {
  requirePrivateRsa(privateKey);
  return sign("sha256", data, { key: privateKey, padding: constants.RSA_PKCS1_PADDING });
}

/** Verifies an X002 signature. `false` on any failure. */
export function verifyX002(publicKey: KeyObject, data: Uint8Array, signature: Uint8Array): boolean {
  try {
    const bits = rsaBits(publicKey);
    if (bits === undefined) return false;
    const sig = toModulusLength(signature, byteLength(bits));
    if (sig.length !== byteLength(bits)) return false;
    return verify("sha256", data, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, sig);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------
// E002, RSA part — RSAES-PKCS1-v1_5 of the 16-byte transaction key
// ---------------------------------------------------------------------------------------------

/** Encrypts the transaction key for `publicKey`. The padding is random (drawn by node:crypto). */
export function encryptTransactionKey(publicKey: KeyObject, transactionKey: Uint8Array): Uint8Array {
  modulusBits(publicKey);
  if (transactionKey.length !== TRANSACTION_KEY_BYTES) {
    throw new RangeError(`a transaction key is ${TRANSACTION_KEY_BYTES} bytes, got ${transactionKey.length}`);
  }
  return publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_PADDING }, transactionKey);
}

/**
 * Decrypts with `RSA_NO_PADDING` and removes the PKCS#1 v1.5 type-2 padding strictly:
 * `0x00 0x02 PS 0x00 K` with PS ≥ 8 non-zero bytes and K exactly 16 bytes. Because K's length
 * is fixed, the separator's position is fixed (`k − 17`), so the check is: byte 0 is 0x00, byte 1
 * is 0x02, every byte from 2 to `k − 18` is non-zero, byte `k − 17` is zero. It runs over the
 * whole block without an early exit, and every failure — including a ciphertext the RSA operation
 * itself refuses — is the same error with the same message.
 */
export function decryptTransactionKey(privateKey: KeyObject, encrypted: Uint8Array): Uint8Array {
  const k = byteLength(requirePrivateRsa(privateKey));
  const sep = k - 1 - TRANSACTION_KEY_BYTES;
  const fail = (): VerificationError => new VerificationError("decryption_failed", DECRYPTION_FAILED);
  if (sep - 2 < MIN_PS_BYTES) throw fail();

  const input = toModulusLength(encrypted, k);
  if (input.length !== k) throw fail();
  let em: Buffer;
  try {
    em = privateDecrypt({ key: privateKey, padding: constants.RSA_NO_PADDING }, input);
  } catch {
    throw fail();
  }
  try {
    if (em.length !== k) throw fail();
    // bad != 0 ⇔ malformed. Bitwise accumulation, no data-dependent branch until the end.
    let bad = (em[0] ?? 1) | ((em[1] ?? 0) ^ 0x02) | (em[sep] ?? 1);
    for (let i = 2; i < sep; i++) {
      const b = em[i] ?? 0;
      // (b - 1) >> 8 is -1 (all bits set) exactly when b === 0, else 0.
      bad |= ((b - 1) >> 8) & 1;
    }
    if (bad !== 0) throw fail();
    return Uint8Array.prototype.slice.call(em, sep + 1);
  } finally {
    em.fill(0);
  }
}

// ---------------------------------------------------------------------------------------------
// Public components
// ---------------------------------------------------------------------------------------------

function stripLeadingZeros(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  return b.subarray(i);
}

/** Modulus and exponent of an RSA key (public, or the public half of a private one). */
export function publicComponents(key: KeyObject): RsaPublicComponents {
  modulusBits(key);
  const pub = key.type === "private" ? createPublicKey(key) : key;
  const jwk = pub.export({ format: "jwk" });
  if (typeof jwk.n !== "string" || typeof jwk.e !== "string") throw new TypeError("RSA public key without n / e");
  return {
    modulus: Uint8Array.from(stripLeadingZeros(Buffer.from(jwk.n, "base64url"))),
    exponent: Uint8Array.from(stripLeadingZeros(Buffer.from(jwk.e, "base64url"))),
  };
}

/**
 * An RSA public key from modulus and exponent as read from the bank (`RSAKeyValue`). Leading zero
 * bytes are ignored. A value that is not an RSA public key — empty, even modulus, exponent that
 * is even or 1 — is a `VerificationError` `order_data_invalid`. Key-size policy is not decided here.
 */
export function publicKeyFromComponents(components: RsaPublicComponents): KeyObject {
  const invalid = (why: string): VerificationError => new VerificationError("order_data_invalid", `RSA public key: ${why}`);
  const n = stripLeadingZeros(components.modulus);
  const e = stripLeadingZeros(components.exponent);
  if (n.length === 0) throw invalid("modulus is empty or zero");
  if (e.length === 0) throw invalid("exponent is empty or zero");
  if (((n[n.length - 1] ?? 0) & 1) === 0) throw invalid("modulus is even");
  if (((e[e.length - 1] ?? 0) & 1) === 0) throw invalid("exponent is even");
  if (e.length === 1 && e[0] === 1) throw invalid("exponent is 1");
  if (e.length > n.length) throw invalid("exponent is longer than the modulus");
  try {
    return createPublicKey({
      key: { kty: "RSA", n: Buffer.from(n).toString("base64url"), e: Buffer.from(e).toString("base64url") },
      format: "jwk",
    });
  } catch (cause) {
    throw new VerificationError("order_data_invalid", "RSA public key: not accepted by node:crypto", { cause });
  }
}
