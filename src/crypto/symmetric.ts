/**
 * E002, symmetric part: AES-128-CBC with a zero IV and EBICS padding, plus the zlib (RFC 1950)
 * compression EBICS applies to order data before encryption.
 *
 * Sources: the EBICS specification's E002 annex (AES-128-CBC, IV of zero bytes, padding with the
 * pad length in the last byte — ANSI X9.23); RFC 1950 / RFC 1951. Written from those documents;
 * not adapted from any other implementation.
 *
 * Padding, both directions:
 * - **Encrypt** writes ANSI X9.23: zero bytes, then one byte holding the pad length 1..16. A
 *   block-aligned input gets a full block of padding.
 * - **Decrypt** reads only the last byte: it must be 1..16 and not longer than the plaintext. The
 *   filler bytes are not checked, because banks are known to send PKCS#7 (filler = count) and
 *   ISO 10126 (random filler), both of which X9.23 decoding accepts. CBC here carries no integrity
 *   either way; integrity comes from the bank's signature over the response and the order data's
 *   own structure.
 */
import { constants as bufferConstants } from "node:buffer";
import { createCipheriv, createDecipheriv } from "node:crypto";
import { constants as zlibConstants, deflateSync, inflateSync } from "node:zlib";
import { VerificationError } from "../errors.js";
import { TRANSACTION_KEY_BYTES } from "../internal/contracts.js";

const BLOCK = 16;
const ZERO_IV = new Uint8Array(BLOCK);
const AES_FAILED = "the order data could not be decrypted";
const INFLATE_FAILED = "the order data could not be decompressed";

/** AES-128-CBC, zero IV, X9.23 padding. A key that is not 16 bytes is a caller bug (`RangeError`). */
export function encryptOrderData(transactionKey: Uint8Array, plaintext: Uint8Array): Uint8Array {
  if (transactionKey.length !== TRANSACTION_KEY_BYTES) {
    throw new RangeError(`a transaction key is ${TRANSACTION_KEY_BYTES} bytes, got ${transactionKey.length}`);
  }
  const pad = BLOCK - (plaintext.length % BLOCK);
  const padded = new Uint8Array(plaintext.length + pad);
  padded.set(plaintext);
  padded[padded.length - 1] = pad;
  const cipher = createCipheriv("aes-128-cbc", transactionKey, ZERO_IV);
  cipher.setAutoPadding(false);
  const out = Buffer.concat([cipher.update(padded), cipher.final()]);
  padded.fill(0);
  return out;
}

/** Reverse of {@link encryptOrderData}. Any failure: `VerificationError` `decryption_failed`. */
export function decryptOrderData(transactionKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const fail = (): VerificationError => new VerificationError("decryption_failed", AES_FAILED);
  if (transactionKey.length !== TRANSACTION_KEY_BYTES) throw fail();
  if (ciphertext.length === 0 || ciphertext.length % BLOCK !== 0) throw fail();
  let plain: Buffer;
  try {
    const decipher = createDecipheriv("aes-128-cbc", transactionKey, ZERO_IV);
    decipher.setAutoPadding(false);
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw fail();
  }
  const pad = plain[plain.length - 1] ?? 0;
  if (pad < 1 || pad > BLOCK) {
    plain.fill(0);
    throw fail();
  }
  return plain.subarray(0, plain.length - pad);
}

/** zlib (RFC 1950) compression, default level. */
export function deflate(data: Uint8Array): Uint8Array {
  return deflateSync(data);
}

/**
 * zlib decompression with a hard output limit. Output beyond `maxBytes`, a truncated or corrupt
 * stream, a wrong Adler-32, or data after the end of the stream: `VerificationError`
 * `decompression_failed`.
 */
export function inflate(data: Uint8Array, maxBytes: number): Uint8Array {
  const fail = (cause?: unknown): VerificationError =>
    new VerificationError("decompression_failed", INFLATE_FAILED, cause === undefined ? {} : { cause });
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError(`maxBytes must be a non-negative integer, got ${String(maxBytes)}`);
  if (data.length === 0) throw fail();
  let out: Buffer;
  let consumed: number;
  try {
    // maxOutputLength must be ≥ 1; one byte over the limit is enough to tell "too large".
    const r = inflateSync(data, {
      info: true,
      maxOutputLength: Math.min(maxBytes + 1, bufferConstants.MAX_LENGTH),
      finishFlush: zlibConstants.Z_FINISH,
    }) as unknown as { buffer: Buffer; engine: { bytesWritten: number } };
    out = r.buffer;
    consumed = r.engine.bytesWritten;
  } catch (cause) {
    throw fail(cause);
  }
  // node stops at the end of the first stream and ignores the rest; a second stream or junk
  // after it would be silently dropped order data, so it is refused.
  if (consumed !== data.length) throw fail();
  if (out.length > maxBytes) throw fail();
  return out;
}
