/**
 * The wiring: the ONLY module that imports every package and assembles real objects
 * ({@link ClientDeps}). Owned by the integration step (Int-n), not by any package.
 *
 * Int-1 (wave 1): crypto (A), xml (B) and the key store (C) are real; the keyring entry points
 * are wired to them. Profiles (F) are plain data and reach the public API through
 * `src/index.ts` directly.
 *
 * Int-2 (wave 2): the H005 protocol kit (J request + user signature, K response), the
 * key-management and admin-order tables (L), the HTTPS transport (M) as the default transport
 * and the letter renderer (G) are real and built from the same crypto and xml objects.
 * `createClient` still throws until Int-3 wires the client (Q) together with the transaction
 * runner (O) and the H004 kit (P) of wave 3.
 */
import { randomBytes } from "node:crypto";
import { createCrypto } from "../crypto/index.js";
import { createKeyStore } from "../keys/index.js";
import { createLetterRenderer } from "../letter/index.js";
import { createAdminOrders } from "../orders/admin.js";
import { createKeyManagementOrders } from "../orders/keymgmt.js";
import { createH005RequestBuilder } from "../protocol/h005/request.js";
import { createH005ResponseReader } from "../protocol/h005/response.js";
import { createH005UserSignature } from "../protocol/h005/user-signature.js";
import { createHttpsTransport } from "../transport/index.js";
import { createXmlCodec } from "../xml/index.js";
import type { Clock, Rng, Transport } from "../types.js";
import {
  notImplemented,
  type AdminOrders,
  type Crypto,
  type KeyManagementOrders,
  type KeyStore,
  type LetterRenderer,
  type ProtocolKit,
  type WiredApi,
  type XmlCodec,
} from "./contracts.js";

/** The production randomness source: `node:crypto.randomBytes`. */
const defaultRng: Rng = { randomBytes: (length) => new Uint8Array(randomBytes(length)) };
/** The production clock: the system time. */
const defaultClock: Clock = { now: () => new Date() };

let crypto: Crypto | undefined;
let xml: XmlCodec | undefined;
let keyStore: KeyStore | undefined;
let h005: ProtocolKit | undefined;
let keyManagement: KeyManagementOrders | undefined;
let adminOrders: AdminOrders | undefined;
let letter: LetterRenderer | undefined;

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

/** The real H005 protocol kit: request builder (J), user signature (J), response reader (K). */
export function realH005Kit(): ProtocolKit {
  if (h005) return h005;
  const deps = { crypto: realCrypto(), xml: realXml() };
  h005 = Object.freeze({
    request: createH005RequestBuilder(deps),
    response: createH005ResponseReader(deps),
    userSignature: createH005UserSignature(deps),
  });
  return h005;
}

/** The real key-management order data (L): HEV, INI, HIA, HPB. */
export function realKeyManagement(): KeyManagementOrders {
  return (keyManagement ??= createKeyManagementOrders({ crypto: realCrypto(), xml: realXml(), keys: realKeyStore() }));
}

/** The real admin-order table (L): HAA, HTD, HKD, HPD, HAC. */
export function realAdminOrders(): AdminOrders {
  return (adminOrders ??= createAdminOrders({ xml: realXml() }));
}

/** The real INI / HIA letter renderer (G). */
export function realLetter(): LetterRenderer {
  return (letter ??= createLetterRenderer());
}

/** The client's default transport when none is given: the library's HTTPS transport (M), default options. */
export const createDefaultTransport = (): Transport => createHttpsTransport();

/** `createClient` with real dependencies. */
export const createClient: WiredApi["createClient"] = () => notImplemented("Int", "wire createClient");
/** `createKeyring` with real dependencies. */
export const createKeyring: WiredApi["createKeyring"] = (options) => realKeyStore().createKeyring(options);
/** `openKeyring` with real dependencies. */
export const openKeyring: WiredApi["openKeyring"] = (sealed, options) => realKeyStore().openKeyring(sealed, options);
/** `importKeyring` with real dependencies. */
export const importKeyring: WiredApi["importKeyring"] = (options) => realKeyStore().importKeyring(options);
