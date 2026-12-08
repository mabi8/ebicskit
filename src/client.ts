/**
 * Package Q — the public client facade. STUB from P0.
 * Contract: {@link CreateClientFactory} in `src/internal/contracts.ts`; the public shape is
 * {@link EbicsClient} in `src/types.ts` — no additions without a contracts change.
 */
import { notImplemented, type CreateClientFactory } from "./internal/contracts.js";

/** Builds the public `createClient` from real dependencies (called by `src/internal/wire.ts`). */
export const createClientFactory: CreateClientFactory = () => () => notImplemented("Q client", "createClient");
