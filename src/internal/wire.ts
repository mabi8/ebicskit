/**
 * The wiring: the ONLY module that imports every package and assembles real objects
 * ({@link ClientDeps}). Owned by the integration step (Int-n), not by any package.
 *
 * Int-1 (wave 1): crypto (A), xml (B) and the key store (C) are real; the keyring entry points
 * are wired to them. Profiles (F) are plain data and reach the public API through
 * `src/index.ts` directly. `createClient` still throws until Int-3 wires the client (Q) together
 * with the protocol, order, transport and transaction packages of waves 2 and 3.
 */
import { randomBytes } from "node:crypto";
import { createCrypto } from "../crypto/index.js";
import { createKeyStore } from "../keys/index.js";
import { createXmlCodec } from "../xml/index.js";
import type { Clock, Rng } from "../types.js";
import { notImplemented, type Crypto, type KeyStore, type WiredApi, type XmlCodec } from "./contracts.js";

/** The production randomness source: `node:crypto.randomBytes`. */
const defaultRng: Rng = { randomBytes: (length) => new Uint8Array(randomBytes(length)) };
/** The production clock: the system time. */
const defaultClock: Clock = { now: () => new Date() };

let crypto: Crypto | undefined;
let xml: XmlCodec | undefined;
let keyStore: KeyStore | undefined;

/** The real crypto package (A), built once on first use. */
export function realCrypto(): Crypto {
  return (crypto ??= createCrypto({ rng: defaultRng }));
}

/** The real XML codec (B), built once on first use. Consumed by the wave-2/3 wiring. */
export function realXml(): XmlCodec {
  return (xml ??= createXmlCodec());
}

/** The real key store (C), built once on first use. */
export function realKeyStore(): KeyStore {
  return (keyStore ??= createKeyStore({ crypto: realCrypto(), rng: defaultRng, clock: defaultClock }));
}

/** `createClient` with real dependencies. */
export const createClient: WiredApi["createClient"] = () => notImplemented("Int", "wire createClient");
/** `createKeyring` with real dependencies. */
export const createKeyring: WiredApi["createKeyring"] = (options) => realKeyStore().createKeyring(options);
/** `openKeyring` with real dependencies. */
export const openKeyring: WiredApi["openKeyring"] = (sealed, options) => realKeyStore().openKeyring(sealed, options);
/** `importKeyring` with real dependencies. */
export const importKeyring: WiredApi["importKeyring"] = (options) => realKeyStore().importKeyring(options);
