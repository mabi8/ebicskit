/**
 * Package VQ (stub written by V0) — the VEU client facade: `list`, `prepareSignature`,
 * `submitSignature` (verify before send), `status`, `details`, `originalFile`; the refusal of a
 * keyring that holds a private A006 key. Contract: {@link CreateVeuClientFactory} in
 * `src/internal/contracts.ts`; public types in `./types.ts`.
 */
import { notImplemented, type CreateVeuClientFactory } from "../internal/contracts.js";

/** Builds `createVeuClient` from real dependencies (wired in `src/internal/wire.ts`). */
export const createVeuClientFactory: CreateVeuClientFactory = () => notImplemented("VQ client", "createVeuClientFactory");
