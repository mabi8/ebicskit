/**
 * Package VA (stub written by V0) — F2: the certificate of an external A006 key in two steps, so
 * that no private key enters the library. Contract: {@link SignatureCertificateTbs} and
 * {@link AssembleSignatureCertificate} in `src/internal/contracts.ts`, documented on
 * `EbicskitApi` in `src/types.ts`. VA replaces this file (and rebuilds `selfSignedCertificate` on
 * the same encoder).
 */
import { notImplemented, type AssembleSignatureCertificate, type SignatureCertificateTbs } from "../internal/contracts.js";

/** F2 step 1: the TBSCertificate DER for the external key. */
export const signatureCertificateTbs: SignatureCertificateTbs = () => notImplemented("VA keys", "signatureCertificateTbs");

/** F2 step 2: verifies the signer's signature over the TBS, then assembles the certificate DER. */
export const assembleSignatureCertificate: AssembleSignatureCertificate = () => notImplemented("VA keys", "assembleSignatureCertificate");
