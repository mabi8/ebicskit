/**
 * Package VB (stub written by V0) — the EBICS 3.0 VEU requests: HVZ / HVU / HVD / HVT download
 * initialisations, the HVE initialisation that carries a signature made outside the library, and
 * the S002 `UserSignatureData` around such a signature. Contract: {@link CreateVeuRequestBuilder}
 * in `src/internal/contracts.ts`. **No parameter of this module is a signature key** (§ 1 of the
 * VEU plan; `test/contracts/veu-rule.test.ts`).
 */
import { notImplemented, type CreateVeuRequestBuilder } from "../../internal/contracts.js";

/** Creates the H005 VEU request builder. */
export const createVeuRequestBuilder: CreateVeuRequestBuilder = () => notImplemented("VB requests", "createVeuRequestBuilder");
