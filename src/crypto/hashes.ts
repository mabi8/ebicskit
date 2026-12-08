/**
 * The hashes EBICS uses: SHA-256, the public-key hash and the certificate hash.
 *
 * Source: the EBICS specification (hash of a public key: SHA-256 over the ASCII string
 * "<exponent> <modulus>", each in lower-case hexadecimal without leading zeros, one space between;
 * certificate hash: SHA-256 over the DER encoding). Not adapted from another implementation.
 */
import { createHash } from "node:crypto";
import type { RsaPublicComponents } from "../internal/contracts.js";

/** SHA-256. */
export function sha256(data: Uint8Array): Uint8Array {
  return createHash("sha256").update(data).digest();
}

/** Lower-case hex of a big-endian integer, without leading zero digits ("0" for zero). */
function hexNoLeadingZeros(b: Uint8Array): string {
  const h = Buffer.from(b).toString("hex").replace(/^0+/, "");
  return h === "" ? "0" : h;
}

/** EBICS public-key hash: SHA-256 over `"<exponent hex> <modulus hex>"`. */
export function publicKeyHash(components: RsaPublicComponents): Uint8Array {
  const text = `${hexNoLeadingZeros(components.exponent)} ${hexNoLeadingZeros(components.modulus)}`;
  return createHash("sha256").update(text, "ascii").digest();
}

/** SHA-256 over the DER of an X.509 certificate. */
export function certificateHash(certificateDer: Uint8Array): Uint8Array {
  return createHash("sha256").update(certificateDer).digest();
}
