/**
 * Package P — EBICS 2.5 (H004): requests, user signature (S001), responses. STUB from P0.
 * Contracts: {@link CreateRequestBuilder}, {@link CreateUserSignatureBuilder},
 * {@link CreateResponseReader} in `src/internal/contracts.ts`.
 */
import {
  notImplemented,
  type CreateRequestBuilder,
  type CreateResponseReader,
  type CreateUserSignatureBuilder,
} from "../../internal/contracts.js";

/** Creates the EBICS 2.5 request builder. */
export const createH004RequestBuilder: CreateRequestBuilder = () => notImplemented("P h004", "createH004RequestBuilder");
/** Creates the EBICS 2.5 user-signature builder. */
export const createH004UserSignature: CreateUserSignatureBuilder = () => notImplemented("P h004", "createH004UserSignature");
/** Creates the EBICS 2.5 response reader. It always verifies the bank's signature. */
export const createH004ResponseReader: CreateResponseReader = () => notImplemented("P h004", "createH004ResponseReader");
