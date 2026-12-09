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
 *
 * Int-3 (wave 3): the H004 protocol kit (P), the transaction runner (O), the container unpacker
 * (Q) and the client facade (Q) are real; `createClient` builds a client from every real object
 * above. {@link LIBRARY_VERSION} is the default `Product` version and is kept equal to
 * `package.json`'s `version` (a test in `test/integration/` pins it).
 *
 * VEU (V0, ahead of Int): `realVeuClientDeps` and `createVeuClient` are wired over the VB / VC / VF
 * / VQ factories from the start, so VQ's contract tests can turn green in wave 2 without VQ
 * importing VB / VC / VF. Both are lazy: nothing VEU is built until the first `createVeuClient`.
 * The VEU objects get {@link VeuCrypto} / {@link VeuProtocolKit} built WITHOUT `signA006` and
 * `userSignature` (runtime, not only the type).
 */
import { randomBytes } from "node:crypto";
import { createClientFactory } from "../client.js";
import { createCrypto } from "../crypto/index.js";
import { createKeyStore } from "../keys/index.js";
import { createLetterRenderer } from "../letter/index.js";
import { createAdminOrders } from "../orders/admin.js";
import { createKeyManagementOrders } from "../orders/keymgmt.js";
import { createH004RequestBuilder, createH004ResponseReader, createH004UserSignature } from "../protocol/h004/index.js";
import { createH005RequestBuilder } from "../protocol/h005/request.js";
import { createH005ResponseReader } from "../protocol/h005/response.js";
import { createH005UserSignature } from "../protocol/h005/user-signature.js";
import { createTransactionRunner } from "../transaction/index.js";
import { createVeuTransactionRunner } from "../transaction/veu.js";
import { createVeuOrderDataReader } from "../orders/veu.js";
import { createVeuRequestBuilder } from "../protocol/h005/veu-request.js";
import { createVeuClientFactory } from "../veu/client.js";
import { createHttpsTransport } from "../transport/index.js";
import { createUnpacker } from "../unpack.js";
import { createXmlCodec } from "../xml/index.js";
import type { Clock, Rng, Transport } from "../types.js";
import type {
  AdminOrders,
  ClientDeps,
  Crypto,
  KeyManagementOrders,
  KeyStore,
  LetterRenderer,
  ProtocolKit,
  Unpacker,
  VeuClientDeps,
  VeuCrypto,
  VeuProtocolKit,
  WiredApi,
  XmlCodec,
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
let h004: ProtocolKit | undefined;
let unpacker: Unpacker | undefined;
let clientDeps: ClientDeps | undefined;
let veuClientDeps: VeuClientDeps | undefined;

/** The library's version: the default `Product` is `ebicskit <version>`. Equal to `package.json`'s. */
export const LIBRARY_VERSION = "0.1.0";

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

/** The real H004 protocol kit (P): EBICS 2.5 request builder, S001 user signature, response reader. */
export function realH004Kit(): ProtocolKit {
  if (h004) return h004;
  const deps = { crypto: realCrypto(), xml: realXml() };
  h004 = Object.freeze({
    request: createH004RequestBuilder(deps),
    response: createH004ResponseReader(deps),
    userSignature: createH004UserSignature(deps),
  });
  return h004;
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

/** The real container unpacker (Q). */
export function realUnpacker(): Unpacker {
  return (unpacker ??= createUnpacker());
}

/** Every real object the client facade (Q) needs, built once on first use. */
export function realClientDeps(): ClientDeps {
  return (clientDeps ??= Object.freeze({
    crypto: realCrypto(),
    xml: realXml(),
    keyStore: realKeyStore(),
    protocols: Object.freeze({ H005: realH005Kit(), H004: realH004Kit() }),
    keyManagement: realKeyManagement(),
    adminOrders: realAdminOrders(),
    letter: realLetter(),
    unpacker: realUnpacker(),
    createTransactionRunner,
    createDefaultTransport,
    defaultRng,
    defaultClock,
    version: LIBRARY_VERSION,
  }));
}

/** `createClient` with real dependencies (Q's facade over O's runner and the J/K and P kits). */
export const createClient: WiredApi["createClient"] = (options) => createClientFactory(realClientDeps())(options);
/** `createKeyring` with real dependencies. */
export const createKeyring: WiredApi["createKeyring"] = (options) => realKeyStore().createKeyring(options);
/** `openKeyring` with real dependencies. */
export const openKeyring: WiredApi["openKeyring"] = (sealed, options) => realKeyStore().openKeyring(sealed, options);
/** `importKeyring` with real dependencies. */
export const importKeyring: WiredApi["importKeyring"] = (options) => realKeyStore().importKeyring(options);

/**
 * The crypto object VEU code gets: the real one minus `signA006`. A new frozen object without the
 * member, so even a cast cannot reach the signing function through it.
 */
export function veuCrypto(crypto: Crypto): VeuCrypto {
  const rest: Partial<Crypto> = { ...crypto };
  delete rest.signA006;
  return Object.freeze(rest as VeuCrypto);
}

/** The protocol kit VEU code gets: request builder and response reader, no user-signature builder. */
export function veuProtocolKit(kit: ProtocolKit): VeuProtocolKit {
  return Object.freeze({ request: kit.request, response: kit.response });
}

/**
 * Every real object the VEU client (VQ) needs, built once on first use. Lazy on purpose: the VB /
 * VC factories are called here, not at import, and VF's runner factory is handed over uncalled
 * (VQ calls it lazily, see `VeuClientDeps`).
 */
export function realVeuClientDeps(): VeuClientDeps {
  if (veuClientDeps) return veuClientDeps;
  const crypto = veuCrypto(realCrypto());
  const xml = realXml();
  veuClientDeps = Object.freeze({
    crypto,
    xml,
    protocols: Object.freeze({ H005: veuProtocolKit(realH005Kit()) }),
    unpacker: realUnpacker(),
    createDefaultTransport,
    defaultRng,
    defaultClock,
    version: LIBRARY_VERSION,
    veuRequest: createVeuRequestBuilder({ crypto, xml }),
    veuOrderData: createVeuOrderDataReader({ xml }),
    createVeuTransactionRunner,
  });
  return veuClientDeps;
}

/** `createVeuClient` with real dependencies (VQ's facade over VB, VC and VF). Re-exported by `src/veu/index.ts`. */
export const createVeuClient: WiredApi["createVeuClient"] = (options) => createVeuClientFactory(realVeuClientDeps())(options);
