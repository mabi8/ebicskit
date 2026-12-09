/**
 * Package VA — F2: the certificate of an external A006 key in two steps, so that no private key
 * enters the library (veu-plan § 3; contract: {@link SignatureCertificateTbs} and
 * {@link AssembleSignatureCertificate} in `src/internal/contracts.ts`, documented on
 * `EbicskitApi` in `src/types.ts`).
 *
 * 1. {@link signatureCertificateTbs} builds the `TBSCertificate` with the same encoder as every
 *    certificate the library makes (`certificate.ts` `certificateTbs`; key usage nonRepudiation for
 *    A006).
 * 2. The external signer signs those bytes, RSASSA-PKCS1-v1_5 with SHA-256 — the algorithm the
 *    certificate names (`sha256WithRSAEncryption`, RFC 5280 4.1.1.2), not the PSS of A006 order
 *    signatures.
 * 3. {@link assembleSignatureCertificate} first checks that the TBS is one step 1 could have made
 *    (taken apart, re-encoded, compared byte for byte; anything else is `invalid_options`), then
 *    verifies the signature under the public key **inside the TBS** (`invalid_signature`
 *    otherwise), then assembles the DER and reads it back through node's `X509Certificate`.
 *
 * That a bank accepts a self-signed A006 certificate in H005 INI (`ds:X509Data`) is **[code]** in
 * this repository (`src/orders/keymgmt.ts`, same encoder as before VEU). That it accepts one whose
 * signature was made outside the library is the same bytes by construction (the encoder test
 * compares them with `selfSignedCertificate`), and **[bank]** only through the consumer's T1 test.
 */
import { randomBytes, verify, X509Certificate, type KeyObject } from "node:crypto";
import { ClientError } from "../errors.js";
import type { AssembleSignatureCertificate, SignatureCertificateTbs } from "../internal/contracts.js";
import type { SignatureCertificateInput } from "../types.js";
import { assembleCertificate, certificateTbs, readTbs, subjectProblem } from "./certificate.js";
import { importPublicKey, samePublicKey, subscriberKeyProblem } from "./material.js";

const DEFAULT_VALIDITY_DAYS = 1826;
const MAX_VALIDITY_DAYS = 36_500;
const DEFAULT_SERIAL_BYTES = 16;

const invalid = (message: string): ClientError => new ClientError("invalid_options", message, { sent: false });
const badSignature = (message: string): ClientError => new ClientError("invalid_signature", message, { sent: false });

/** F2 step 1: the TBSCertificate DER for the external key. */
export const signatureCertificateTbs: SignatureCertificateTbs = (input: SignatureCertificateInput) => {
  if (typeof input !== "object" || (input as unknown) === null) throw invalid("input must be an object");
  let publicKey: KeyObject;
  try {
    publicKey = importPublicKey(input.publicKey, "publicKey");
  } catch (e) {
    throw invalid(e instanceof Error ? e.message : "publicKey: unusable");
  }
  const sizeProblem = subscriberKeyProblem(publicKey);
  if (sizeProblem) throw invalid(`publicKey: ${sizeProblem}`);

  const problem = subjectProblem(input.subject);
  if (problem) throw invalid(problem);

  const notBefore: unknown = input.notBefore ?? new Date();
  if (!(notBefore instanceof Date) || Number.isNaN(notBefore.getTime())) throw invalid("notBefore must be a valid Date");
  const validityDays: unknown = input.validityDays ?? DEFAULT_VALIDITY_DAYS;
  if (typeof validityDays !== "number" || !Number.isInteger(validityDays) || validityDays < 1 || validityDays > MAX_VALIDITY_DAYS) {
    throw invalid(`validityDays must be an integer from 1 to ${MAX_VALIDITY_DAYS}`);
  }
  const serial: unknown = input.serial ?? new Uint8Array(randomBytes(DEFAULT_SERIAL_BYTES));
  if (!(serial instanceof Uint8Array) || serial.length < 1 || serial.length > 20) throw invalid("serial must be 1 to 20 bytes");

  try {
    return certificateTbs({ version: "A006", publicKey, subject: input.subject, notBefore, validityDays, serial });
  } catch (e) {
    throw invalid(e instanceof Error ? e.message : "certificate input not usable");
  }
};

/** F2 step 2: verifies the signer's signature over the TBS, then assembles the certificate DER. */
export const assembleSignatureCertificate: AssembleSignatureCertificate = (tbs: Uint8Array, signature: Uint8Array) => {
  if (!((tbs as unknown) instanceof Uint8Array)) throw invalid("tbs must be bytes");
  if (!((signature as unknown) instanceof Uint8Array)) throw invalid("signature must be bytes");

  // 1. The TBS must be one signatureCertificateTbs could have made: the same bytes when re-encoded.
  let publicKey: KeyObject;
  try {
    const parsed = readTbs(tbs);
    if (subscriberKeyProblem(parsed.publicKey)) throw new RangeError("key size");
    const again = certificateTbs({ version: "A006", ...parsed });
    if (!Buffer.from(again).equals(Buffer.from(tbs))) throw new RangeError("not canonical");
    publicKey = parsed.publicKey;
  } catch {
    throw invalid("tbs is not a certificate body made by signatureCertificateTbs");
  }

  // 2. The signature must verify under the key the TBS carries (RSASSA-PKCS1-v1_5, SHA-256).
  const length = Math.ceil((publicKey.asymmetricKeyDetails?.modulusLength ?? 0) / 8);
  let ok = false;
  if (signature.length === length) {
    try {
      ok = verify("sha256", tbs, publicKey, signature);
    } catch {
      ok = false;
    }
  }
  if (!ok) throw badSignature("the signature does not verify under the public key in the certificate body (RSASSA-PKCS1-v1_5, SHA-256)");

  // 3. Assemble, and read it back the way every later user of the certificate will.
  const der = assembleCertificate(tbs, Uint8Array.from(signature));
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(Buffer.from(der));
  } catch {
    throw badSignature("the assembled certificate does not parse");
  }
  if (!samePublicKey(cert.publicKey, publicKey) || !cert.verify(publicKey)) throw badSignature("the assembled certificate does not verify");
  return der;
};
