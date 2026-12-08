/**
 * Package P — EBICS 2.5 (H004): requests, user signature (S001), responses.
 * Contracts: {@link CreateRequestBuilder}, {@link CreateUserSignatureBuilder},
 * {@link CreateResponseReader} in `src/internal/contracts.ts`.
 *
 * - `./request.ts` — request documents (INI / HIA / HPB, order-type and admin downloads, uploads,
 *   transfers, receipts), order types and attributes.
 * - `./user-signature.ts` — `UserSignatureData` (S001, A006).
 * - `./response.ts` — the reader; it always verifies the bank's signature.
 *
 * Key management with key-value keys: the INI / HIA order data (`PubKeyValue` / `RSAKeyValue`) is
 * package L's (`src/orders/keymgmt.ts`, form `rsa-key-value`); this package puts it in its EBICS 2.5
 * envelope and reads the bank's answers.
 */
import type { CreateRequestBuilder, CreateResponseReader, CreateUserSignatureBuilder } from "../../internal/contracts.js";
import { createH004RequestBuilder as requestBuilder } from "./request.js";
import { createH004ResponseReader as responseReader } from "./response.js";
import { createH004UserSignature as userSignature } from "./user-signature.js";

/** Creates the EBICS 2.5 request builder. */
export const createH004RequestBuilder: CreateRequestBuilder = requestBuilder;
/** Creates the EBICS 2.5 user-signature builder. */
export const createH004UserSignature: CreateUserSignatureBuilder = userSignature;
/** Creates the EBICS 2.5 response reader. It always verifies the bank's signature. */
export const createH004ResponseReader: CreateResponseReader = responseReader;
