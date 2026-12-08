/**
 * Package M — HTTPS transport and the `sent` flag.
 * Contract: {@link CreateHttpsTransport} in `src/internal/contracts.ts`; the implementation and
 * the rules of the `sent` line are in `./https.ts`.
 */
import type { CreateHttpsTransport } from "../internal/contracts.js";
import { createHttpsTransportWith } from "./https.js";

/** Creates the library's HTTPS transport. */
export const createHttpsTransport: CreateHttpsTransport = (options) => createHttpsTransportWith(options);
