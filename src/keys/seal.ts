/**
 * The sealed keyring format, version 1.
 *
 * ```
 * offset  size  field
 * 0       4     magic "EBKR"
 * 4       1     format version (1)
 * 5       1     KDF id (1 = scrypt, RFC 7914)
 * 6       1     log2(N)
 * 7       1     r
 * 8       1     p
 * 9       1     salt length S (16..64)
 * 10      S     salt
 * 10+S    12    AES-256-GCM IV (fresh for every seal)
 * 22+S    …     ciphertext
 * end-16  16    GCM tag
 * ```
 *
 * The 32-byte AES key is scrypt(passphrase, salt, N, r, p). Everything before the ciphertext is
 * the GCM additional data, so the tag authenticates header, KDF parameters, salt and IV as well
 * as the content. A keyring keeps its derived key (not the passphrase) while open, so `seal()`
 * costs no key derivation; every seal draws a new IV.
 *
 * Errors: bytes that are not a sealed keyring of a known version, or whose KDF parameters are
 * outside the bounds below (refused before any work), are `keyring_format`; anything that fails
 * authentication — wrong passphrase, any changed byte — is `keyring_unlock_failed`, one message
 * for both.
 */
import { createCipheriv, createDecipheriv, scrypt } from "node:crypto";
import { ClientError } from "../errors.js";
import type { Passphrase } from "../types.js";

export const SEAL_MAGIC = "EBKR";
export const SEAL_FORMAT_VERSION = 1;
const KDF_SCRYPT = 1;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

/** scrypt parameters. */
export interface ScryptParams {
  readonly log2N: number;
  readonly r: number;
  readonly p: number;
}

/** Defaults for new keyrings: N = 2^17, r = 8, p = 1 (128 MiB, a few hundred ms). */
export const DEFAULT_SCRYPT: ScryptParams = Object.freeze({ log2N: 17, r: 8, p: 1 });
/** Salt length for new keyrings. */
export const SALT_BYTES = 16;

/** Accepted when opening: bounds keep a hostile header from costing unbounded memory or time. */
const BOUNDS = { log2N: [14, 20], r: [1, 16], p: [1, 4], salt: [16, 64] } as const;
/** Memory ceiling for scrypt (128 · N · r, plus slack). */
const MAX_MEM = 288 * 1024 * 1024;

const UNLOCK_FAILED = "the keyring could not be unlocked: wrong passphrase or modified data";

/** A derived sealing key with the salt and parameters it came from. */
export interface SealKey {
  readonly params: ScryptParams;
  readonly salt: Uint8Array;
  readonly key: Uint8Array;
}

const formatError = (why: string): ClientError => new ClientError("keyring_format", `not a sealed keyring: ${why}`, { sent: false });

/** Passphrase bytes; refuses an empty or non-text passphrase with `invalid_options`. */
export function passphraseBytes(passphrase: Passphrase): Uint8Array {
  let bytes: Uint8Array;
  if (typeof passphrase === "string") bytes = new TextEncoder().encode(passphrase);
  else if (passphrase instanceof Uint8Array) bytes = Uint8Array.from(passphrase);
  else throw new ClientError("invalid_options", "passphrase must be a string or a Uint8Array", { sent: false });
  if (bytes.length === 0) throw new ClientError("invalid_options", "passphrase must not be empty", { sent: false });
  return bytes;
}

function scryptAsync(password: Uint8Array, salt: Uint8Array, params: ScryptParams): Promise<Uint8Array> {
  const N = 2 ** params.log2N;
  return new Promise((resolve, reject) => {
    scrypt(password, salt, KEY_BYTES, { N, r: params.r, p: params.p, maxmem: MAX_MEM }, (err, key) => {
      if (err) reject(err);
      else resolve(new Uint8Array(key));
    });
  });
}

/** Derives a sealing key from a passphrase and a salt. */
export async function deriveSealKey(passphrase: Passphrase, salt: Uint8Array, params: ScryptParams = DEFAULT_SCRYPT): Promise<SealKey> {
  const pw = passphraseBytes(passphrase);
  try {
    const key = await scryptAsync(pw, salt, params);
    return { params, salt: Uint8Array.from(salt), key };
  } finally {
    pw.fill(0);
  }
}

function header(k: SealKey, iv: Uint8Array): Uint8Array {
  const h = new Uint8Array(10 + k.salt.length + IV_BYTES);
  h.set(new TextEncoder().encode(SEAL_MAGIC), 0);
  h[4] = SEAL_FORMAT_VERSION;
  h[5] = KDF_SCRYPT;
  h[6] = k.params.log2N;
  h[7] = k.params.r;
  h[8] = k.params.p;
  h[9] = k.salt.length;
  h.set(k.salt, 10);
  h.set(iv, 10 + k.salt.length);
  return h;
}

/** Seals `plaintext` under `key` with a fresh 12-byte `iv`. */
export function seal(plaintext: Uint8Array, key: SealKey, iv: Uint8Array): Uint8Array {
  if (iv.length !== IV_BYTES) throw new RangeError("seal: IV must be 12 bytes");
  const aad = header(key, iv);
  const cipher = createCipheriv("aes-256-gcm", key.key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(aad);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const out = new Uint8Array(aad.length + body.length);
  out.set(aad, 0);
  out.set(body, aad.length);
  return out;
}

const inRange = (v: number, [lo, hi]: readonly [number, number]): boolean => v >= lo && v <= hi;

/**
 * Opens a sealed keyring. Returns the plaintext and the derived key (so the keyring can seal
 * again without the passphrase).
 */
export async function open(sealed: Uint8Array, passphrase: Passphrase): Promise<{ plaintext: Uint8Array; key: SealKey }> {
  if (!(sealed instanceof Uint8Array)) throw formatError("expected bytes");
  if (sealed.length < 10) throw formatError("too short");
  if (new TextDecoder().decode(sealed.subarray(0, 4)) !== SEAL_MAGIC) throw formatError("unknown magic");
  if (sealed[4] !== SEAL_FORMAT_VERSION) throw formatError(`unknown format version ${String(sealed[4])}`);
  if (sealed[5] !== KDF_SCRYPT) throw formatError(`unknown KDF ${String(sealed[5])}`);
  const params: ScryptParams = { log2N: sealed[6] ?? 0, r: sealed[7] ?? 0, p: sealed[8] ?? 0 };
  const saltLen = sealed[9] ?? 0;
  if (!inRange(params.log2N, BOUNDS.log2N) || !inRange(params.r, BOUNDS.r) || !inRange(params.p, BOUNDS.p) || !inRange(saltLen, BOUNDS.salt)) {
    throw formatError("KDF parameters out of bounds");
  }
  if (128 * 2 ** params.log2N * params.r > MAX_MEM - 32 * 1024 * 1024) throw formatError("KDF parameters out of bounds");
  const headerLen = 10 + saltLen + IV_BYTES;
  if (sealed.length < headerLen + TAG_BYTES) throw formatError("too short");

  const salt = sealed.subarray(10, 10 + saltLen);
  const iv = sealed.subarray(10 + saltLen, headerLen);
  const aad = sealed.subarray(0, headerLen);
  const ciphertext = sealed.subarray(headerLen, sealed.length - TAG_BYTES);
  const tag = sealed.subarray(sealed.length - TAG_BYTES);

  const key = await deriveSealKey(passphrase, salt, params);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key.key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plaintext = new Uint8Array(Buffer.concat([decipher.update(ciphertext), decipher.final()]));
    return { plaintext, key };
  } catch {
    throw new ClientError("keyring_unlock_failed", UNLOCK_FAILED, { sent: false });
  }
}
