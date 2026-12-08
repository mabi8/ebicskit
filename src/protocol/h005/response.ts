/**
 * Package K — H005 responses, return codes, bank-signature verification. STUB from P0.
 * Contract: {@link CreateResponseReader} in `src/internal/contracts.ts`.
 */
import { notImplemented, type CreateResponseReader } from "../../internal/contracts.js";

/** Creates the EBICS 3.0 response reader. It always verifies the bank's signature. */
export const createH005ResponseReader: CreateResponseReader = () =>
  notImplemented("K response h005", "createH005ResponseReader");
