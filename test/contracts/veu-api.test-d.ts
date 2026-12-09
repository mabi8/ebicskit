/**
 * Type-level tests of the VEU public surface (V0 acceptance; veu-plan § 4). Run by `vitest` in
 * typecheck mode and by `npm run typecheck`. They pin the shapes so that VA–VQ cannot drift, and
 * they pin the type half of § 1: no VEU input that carries a signature has a key in it.
 */
import type { KeyObject } from "node:crypto";
import { describe, expectTypeOf, test } from "vitest";
import type * as Veu from "../../src/veu/index.js";
import type {
  A006Parameters,
  EbicskitVeuApi,
  PrepareSignatureInput,
  SignatureRequest,
  VeuClient,
  VeuClientOptions,
  VeuDetails,
  VeuOrder,
  VeuOrderRef,
  VeuSignResult,
  VeuStatus,
} from "../../src/veu/index.js";
import type {
  CreateKeyringOptions,
  EbicskitApi,
  ExternalSignatureKey,
  HtdInfo,
  Profile,
  SignatureClass,
  SubscriberKeysState,
  VeuOrderType,
} from "../../src/index.js";
import type { ClientErrorCode } from "../../src/errors.js";
import type {
  CreateVeuClientFactory,
  ExternalSignatureKeyRecord,
  ExternalUserSignatureInput,
  KeyringInternals,
  RunVeuSignParams,
  VeuRequestBuilder,
  VeuSignatureInitParams,
} from "../../src/internal/contracts.js";

/** `true` if a `KeyObject` is reachable anywhere in `T`'s properties (two levels deep is enough here). */
type HasKey<T> = T extends KeyObject
  ? true
  : T extends Uint8Array | string | number | boolean | null | undefined
    ? false
    : T extends object
      ? true extends { [K in keyof T]-?: T[K] extends KeyObject ? true : T[K] extends object ? (true extends { [J in keyof T[K]]-?: T[K][J] extends KeyObject ? true : false }[keyof T[K]] ? true : false) : false }[keyof T]
        ? true
        : false
      : false;

describe("ebicskit/veu module surface", () => {
  test("src/veu/index.ts exports exactly EbicskitVeuApi's runtime members", () => {
    expectTypeOf<keyof typeof Veu>().toEqualTypeOf<keyof EbicskitVeuApi>();
    expectTypeOf<typeof Veu>().toExtend<EbicskitVeuApi>();
  });

  test("createVeuClient takes H005 client options and returns a VeuClient", () => {
    expectTypeOf<EbicskitVeuApi["createVeuClient"]>().returns.toEqualTypeOf<VeuClient>();
    expectTypeOf<VeuClientOptions["protocol"]>().toEqualTypeOf<"H005">();
    expectTypeOf<VeuClientOptions>().toHaveProperty("onKeyringChange");
    expectTypeOf<VeuClientOptions>().toHaveProperty("keyring");
  });

  test("the VeuClient methods of § 4", () => {
    expectTypeOf<keyof VeuClient>().toEqualTypeOf<
      "protocol" | "list" | "prepareSignature" | "submitSignature" | "status" | "details" | "originalFile"
    >();
    expectTypeOf<VeuClient["list"]>().returns.resolves.toEqualTypeOf<readonly VeuOrder[]>();
    expectTypeOf<VeuClient["prepareSignature"]>().parameters.toEqualTypeOf<[order: PrepareSignatureInput]>();
    expectTypeOf<VeuClient["prepareSignature"]>().returns.toEqualTypeOf<SignatureRequest>();
    expectTypeOf<VeuClient["submitSignature"]>().returns.resolves.toEqualTypeOf<VeuSignResult>();
    expectTypeOf<VeuClient["status"]>().returns.resolves.toEqualTypeOf<VeuStatus>();
    expectTypeOf<VeuClient["details"]>().returns.resolves.toEqualTypeOf<VeuDetails>();
    expectTypeOf<VeuClient["originalFile"]>().returns.resolves.toEqualTypeOf<Uint8Array>();
  });

  test("prepareSignature is synchronous (pure: no I/O)", () => {
    expectTypeOf<ReturnType<VeuClient["prepareSignature"]>>().not.toExtend<Promise<unknown>>();
  });

  test("an HVU order has no digest until narrowed: a VeuOrder is not a PrepareSignatureInput", () => {
    expectTypeOf<VeuOrder>().not.toExtend<PrepareSignatureInput>();
    expectTypeOf<VeuOrder & { readonly dataDigest: Uint8Array }>().toExtend<PrepareSignatureInput>();
    expectTypeOf<VeuOrder>().toExtend<VeuOrderRef>();
  });

  test("the A006 parameters are fixed literals", () => {
    expectTypeOf<A006Parameters>().toEqualTypeOf<{
      readonly version: "A006";
      readonly scheme: "RSASSA-PSS";
      readonly hash: "SHA-256";
      readonly mgf: "MGF1-SHA-256";
      readonly saltLength: 32;
      readonly message: "toBeSigned";
    }>();
    expectTypeOf<SignatureRequest["purpose"]>().toEqualTypeOf<"HVE">();
    expectTypeOf<VeuSignResult["sent"]>().toEqualTypeOf<true>();
  });
});

describe("§ 1: nothing that carries or forwards a signature carries a key", () => {
  test("submitSignature takes a request and bytes", () => {
    expectTypeOf<Parameters<VeuClient["submitSignature"]>[1]>().toEqualTypeOf<Uint8Array>();
    expectTypeOf<HasKey<SignatureRequest>>().toEqualTypeOf<false>();
  });

  test("the HVE request builder takes the signature as bytes and has no key parameter", () => {
    expectTypeOf<HasKey<ExternalUserSignatureInput>>().toEqualTypeOf<false>();
    expectTypeOf<HasKey<VeuSignatureInitParams>>().toEqualTypeOf<false>();
    expectTypeOf<VeuRequestBuilder["userSignatureData"]>().parameters.toEqualTypeOf<[input: ExternalUserSignatureInput]>();
    expectTypeOf<Parameters<VeuRequestBuilder["signatureInit"]>["length"]>().toEqualTypeOf<2>();
    expectTypeOf<HasKey<RunVeuSignParams>>().toEqualTypeOf<false>();
  });

  test("an external key record has no private key field", () => {
    expectTypeOf<ExternalSignatureKeyRecord>().not.toHaveProperty("privateKey");
    expectTypeOf<ExternalSignatureKeyRecord["external"]>().toEqualTypeOf<true>();
    expectTypeOf<ExternalSignatureKey>().not.toHaveProperty("privateKey");
    expectTypeOf<keyof ExternalSignatureKey>().toEqualTypeOf<"publicKey" | "certificate">();
  });

  test("the HasKey probe itself detects a key (so the checks above are not vacuous)", () => {
    expectTypeOf<HasKey<{ readonly k: KeyObject }>>().toEqualTypeOf<true>();
    expectTypeOf<HasKey<{ readonly a: { readonly k: KeyObject } }>>().toEqualTypeOf<true>();
  });
});

describe("core additions (ebicskit)", () => {
  test("createKeyring takes an external signature key", () => {
    expectTypeOf<CreateKeyringOptions["externalSignatureKey"]>().toEqualTypeOf<ExternalSignatureKey | undefined>();
  });

  test("the certificate of an external key is made in two steps", () => {
    expectTypeOf<EbicskitApi["signatureCertificateTbs"]>().returns.toEqualTypeOf<Uint8Array>();
    expectTypeOf<EbicskitApi["assembleSignatureCertificate"]>().parameters.toEqualTypeOf<[tbs: Uint8Array, signature: Uint8Array]>();
  });

  test("the keyring state says when the signature key is external; v1 state unchanged", () => {
    expectTypeOf<SubscriberKeysState["signatureExternal"]>().toEqualTypeOf<true | undefined>();
  });

  test("HTD reports VEU orders (F9)", () => {
    expectTypeOf<NonNullable<HtdInfo["veuOrders"]>[number]["type"]>().toEqualTypeOf<VeuOrderType>();
    expectTypeOf<VeuOrderType>().toEqualTypeOf<"HVU" | "HVZ" | "HVD" | "HVT" | "HVE" | "HVS">();
  });

  test("the library still knows only the transport signature class: it never makes a releasing signature", () => {
    expectTypeOf<SignatureClass>().toEqualTypeOf<"transport">();
  });

  test("the four new client error codes", () => {
    expectTypeOf<"veu_needs_external_signer" | "external_signature_key" | "invalid_signature" | "unknown_signature_request">().toExtend<ClientErrorCode>();
  });
});

describe("internal contracts", () => {
  test("keyring internals: the VEU members (optional until integration)", () => {
    expectTypeOf<NonNullable<KeyringInternals["signatureKeyKind"]>>().returns.toEqualTypeOf<"none" | "private" | "external">();
    expectTypeOf<NonNullable<KeyringInternals["externalSignatureKey"]>>().returns.toEqualTypeOf<ExternalSignatureKeyRecord | null>();
  });

  test("the VEU client factory returns createVeuClient", () => {
    expectTypeOf<ReturnType<CreateVeuClientFactory>>().toEqualTypeOf<EbicskitVeuApi["createVeuClient"]>();
  });
});
