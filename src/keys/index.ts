/**
 * Package C — keys. STUB from P0: replace the body, keep the exported signature.
 * Contract: {@link CreateKeyStore} in `src/internal/contracts.ts`.
 */
import { notImplemented, type CreateKeyStore } from "../internal/contracts.js";

/** Creates the key store (sealed keyring, PKCS#8 / X.509 import, self-signed certificates). */
export const createKeyStore: CreateKeyStore = () => notImplemented("C keys", "createKeyStore");
