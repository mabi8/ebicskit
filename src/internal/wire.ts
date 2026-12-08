/**
 * The wiring: the ONLY module that imports every package and assembles real objects
 * ({@link ClientDeps}). Owned by the integration step (Int-n), not by any package.
 *
 * STUB from P0 so that `src/index.ts` compiles: each function throws until Int-1..3 wire the
 * packages in.
 */
import { notImplemented, type WiredApi } from "./contracts.js";

/** `createClient` with real dependencies. */
export const createClient: WiredApi["createClient"] = () => notImplemented("Int", "wire createClient");
/** `createKeyring` with real dependencies. */
export const createKeyring: WiredApi["createKeyring"] = () => notImplemented("Int", "wire createKeyring");
/** `openKeyring` with real dependencies. */
export const openKeyring: WiredApi["openKeyring"] = () => notImplemented("Int", "wire openKeyring");
/** `importKeyring` with real dependencies. */
export const importKeyring: WiredApi["importKeyring"] = () => notImplemented("Int", "wire importKeyring");
