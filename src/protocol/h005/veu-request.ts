/**
 * Package VB — the EBICS 3.0 (H005) VEU requests: HVZ / HVU / HVD / HVT download
 * initialisations, the HVE initialisation that carries a signature made outside the library, and
 * the S002 `UserSignatureData` around such a signature. Contract: {@link CreateVeuRequestBuilder}
 * in `src/internal/contracts.ts`.
 *
 * **No parameter of this module is a signature key, and nothing here makes an A006 signature**
 * (veu-plan § 1; `test/contracts/veu-rule.test.ts`, `veu-api.test-d.ts`). The builder is given a
 * {@link VeuCrypto}, which has no A006 signing member; the only key it uses is the request
 * context's X002 key, for `AuthSignature`, exactly as every authenticated request does. The HVE
 * signature arrives as bytes and is written as given.
 *
 * Sources, all read for this file:
 *
 * - `ebics_request_H005.xsd` (`ebicsRequest`, `StaticHeaderOrderDetailsType` l. 323–348:
 *   `AdminOrderType`, optional `OrderID`, then exactly one `OrderParams`).
 * - `ebics_orders_H005.xsd`: `HVRequestStructure` l. 201–230 (`PartnerID`, `Service`
 *   = `RestrictedServiceType`, `OrderID`); `HVDOrderParamsType` l. 937, `HVEOrderParamsType` l. 947,
 *   `HVTOrderFlagsType` l. 1102–1136 (`completeOrderData`, `fetchLimit`, `fetchOffset`, all
 *   required; the two counts `nonNegativeInteger`, `totalDigits` 10), `HVTOrderParamsType` l. 1137,
 *   `HVUOrderParamsType` l. 1232 / `HVZOrderParamsType` l. 1246 (`ServiceFilter*` of `ServiceType`,
 *   every field optional), `ServiceType` / `RestrictedServiceType` l. 1976–2060.
 * - `ebics_types_H005.xsd`: `OrderIDType` l. 971 (`[A-Z][A-Z0-9]{3}`), `UserIDType` l. 1047,
 *   `PartnerIDType` l. 1056 (`[a-zA-Z0-9,=]{1,35}`), `NumSegmentsType` (nonNegativeInteger).
 * - `ebics_signature_S002.xsd` for `UserSignatureData`.
 *
 * Copies in `test/fixtures/xsd/H005`. No code is adapted from another implementation (the oracle,
 * ebics-client-php, has no VEU order at all: veu-plan § 2).
 *
 * **The frame is the core builder's.** The header, `BankPubKeyDigests`, `AuthSignature`, root
 * namespaces and the upload body (`DataEncryptionInfo`, `SignatureData`, `DataDigest`) are written
 * here the same way `request.ts` writes them, and `request.ts` is checked differentially against
 * ebics-client-php. The two cannot share a module inside VB's ownership without changing either
 * file's export list (pinned by `test/contracts/stubs.test.ts`), so the shared frame is written
 * twice; `veu-request.test.ts` pins that a VEU request equals the core HTD download / BTU upload
 * initialisation from the same context once `OrderDetails` and the signature values are blanked.
 * Any drift between the two turns that test red.
 *
 * **What is NOT verified here** (veu-plan § 2, PROVENANCE.md "VEU facts"): for HVE, whether
 * `NumSegments` is 0, whether a transfer phase follows, and which digest `DataDigest` holds in the
 * initialisation are [spec] rows nobody has cited yet. This builder takes all three from its caller
 * (VF) and checks only what the schema says (`NumSegments` ≥ 0, `DataDigest` 32 bytes, A006). HVS
 * (P2) is not built: what its signature covers is unverified, and the contract's
 * {@link VeuSignatureInitParams} admits `"HVE"` only.
 *
 * Errors: a caller field outside the schema (order ID, originator partner ID, service, filter,
 * HVT flags, signer IDs) is `ClientError` `invalid_options` (`sent: false`). A bug inside the
 * library (missing X002 key or bank keys, a bad nonce, a digest that is not 32 bytes, a negative
 * segment count, an order this builder does not make, a signature value that cannot be A006) is a
 * plain `Error`.
 */
import { ClientError } from "../../errors.js";
import {
  ALGORITHMS,
  NONCE_BYTES,
  NS,
  VEU_DIGEST_BYTES,
  veuOrderLabel,
  type ActivatedBankKeySet,
  type BankKeyRecord,
  type CreateVeuRequestBuilder,
  type ExternalUserSignatureInput,
  type RequestContext,
  type SubscriberKeyRecord,
  type VeuDownloadInitParams,
  type VeuRequestBuilder,
  type VeuSignatureInitParams,
  type XmlElement,
  type XmlNode,
} from "../../internal/contracts.js";
import type { VeuOrderType } from "../../types.js";
import type { VeuOrderRef, VeuService, VeuServiceFilter } from "../../veu/types.js";

const XSI = "http://www.w3.org/2001/XMLSchema-instance";
const SECURITY_MEDIUM = "0000";
const A006 = "A006";
/** RSA 2048–4096 bits: the A006 value is as long as the modulus (the bank's key-length range). */
const MIN_SIGNATURE_BYTES = 256;
const MAX_SIGNATURE_BYTES = 512;
/** `HVTOrderFlagsType` counts: nonNegativeInteger, totalDigits 10. */
const MAX_FLAG_COUNT = 9_999_999_999;

const ORDER_ID = /^[A-Z][A-Z0-9]{3}$/;
const ID = /^[a-zA-Z0-9,=]{1,35}$/;

type Child = XmlNode | string | null | undefined | false;

/** Patterns of the service fields, from `ebics_types_H005.xsd` (as `request.ts` reads them). */
const SERVICE_RULES: readonly { readonly field: keyof VeuServiceFilter; readonly re: RegExp; readonly what: string }[] = [
  { field: "service", re: /^[A-Z0-9]{3}$/, what: "three upper-case letters or digits" },
  { field: "scope", re: /^[A-Z0-9]{2,3}$/, what: "two or three upper-case letters or digits" },
  { field: "option", re: /^[A-Z0-9]{3,10}$/, what: "3-10 upper-case letters or digits" },
  { field: "msgName", re: /^[a-z0-9.]{1,10}$/, what: "1-10 characters of a-z, 0-9 and '.'" },
  { field: "msgVersion", re: /^[0-9]{2,3}$/, what: "two or three digits" },
  { field: "msgVariant", re: /^[0-9]{2,3}$/, what: "two or three digits" },
  { field: "msgFormat", re: /^[A-Z0-9]{1,4}$/, what: "1-4 upper-case letters or digits" },
  { field: "container", re: /^(ZIP|XML|SVC)$/, what: "ZIP, XML or SVC" },
];

const DOWNLOADS: ReadonlySet<string> = new Set<VeuOrderType>(["HVZ", "HVU", "HVD", "HVT"]);

function invalid(message: string, label: string): never {
  throw new ClientError("invalid_options", message, { sent: false, order: label, issues: [message] });
}

/** Every field present matches its pattern; `required` fields must be present. */
function checkService(given: unknown, what: string, label: string, required: readonly (keyof VeuServiceFilter)[]): void {
  if (typeof given !== "object" || given === null) invalid(`${what} must be an object`, label);
  const s = given as VeuServiceFilter;
  for (const field of required) if (s[field] === undefined) invalid(`${what} needs ${field}`, label);
  for (const rule of SERVICE_RULES) {
    const value: unknown = s[rule.field];
    if (value === undefined) continue;
    if (typeof value !== "string" || !rule.re.test(value)) invalid(`${what} ${rule.field} must be ${rule.what}`, label);
  }
  if (s.msgName === undefined && (s.msgVersion !== undefined || s.msgVariant !== undefined || s.msgFormat !== undefined)) {
    invalid(`${what}: msgVersion, msgVariant and msgFormat are attributes of MsgName and need msgName`, label);
  }
}

function checkRef(given: unknown, label: string): void {
  if (typeof given !== "object" || given === null) invalid("the order reference must be an object", label);
  const ref = given as VeuOrderRef;
  if (typeof ref.orderId !== "string" || !ORDER_ID.test(ref.orderId)) invalid("orderId must be four characters, [A-Z][A-Z0-9]{3}", label);
  if (typeof ref.partnerId !== "string" || !ID.test(ref.partnerId)) invalid("partnerId must be 1-35 characters of a-z, A-Z, 0-9, ',' and '='", label);
  checkService(ref.service, "service", label, ["service", "msgName"]);
}

function checkCount(value: unknown, name: string, label: string): void {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > MAX_FLAG_COUNT) {
    invalid(`${name} must be an integer from 0 to ${MAX_FLAG_COUNT}`, label);
  }
}

const buf = (bytes: Uint8Array): Buffer => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const hex = (bytes: Uint8Array): string => buf(bytes).toString("hex").toUpperCase();
const base64 = (bytes: Uint8Array): string => buf(bytes).toString("base64");
const nonEmptyBytes = (v: unknown): v is Uint8Array => v instanceof Uint8Array && v.length > 0;

/** Creates the H005 VEU request builder. */
export const createVeuRequestBuilder: CreateVeuRequestBuilder = ({ crypto, xml }) => {
  const e = (name: string, attributes?: Readonly<Record<string, string>>, children?: readonly Child[]): XmlElement =>
    xml.element(name, { namespaceUri: NS.H005, ...(attributes ? { attributes } : {}), ...(children ? { children } : {}) });
  const ds = (name: string, attributes?: Readonly<Record<string, string>>, children?: readonly Child[]): XmlElement =>
    xml.element(`ds:${name}`, { namespaceUri: NS.DS, ...(attributes ? { attributes } : {}), ...(children ? { children } : {}) });
  const s = (name: string, children: readonly string[] = []): XmlElement => xml.element(name, { namespaceUri: NS.S002, children });

  // --- the frame (same as request.ts; pinned by veu-request.test.ts) ---------------------------

  const root = (children: readonly Child[]): XmlElement =>
    xml.element("ebicsRequest", {
      namespaceUri: NS.H005,
      namespaces: [
        { prefix: null, uri: NS.H005 },
        { prefix: "ds", uri: NS.DS },
        { prefix: "xsi", uri: XSI },
      ],
      attributes: { Version: "H005", Revision: "1" },
      children,
    });

  const authenticated = (el: XmlElement): boolean => xml.attribute(el, null, "authenticate") === "true";
  const isSignedInfo = (el: XmlElement): boolean => el.namespaceUri === NS.DS && el.localName === "SignedInfo";

  /** X002 `AuthSignature` over the authenticated subtrees; the only signature this module makes. */
  function signed(key: SubscriberKeyRecord, assemble: (authSignature: XmlElement | null) => XmlElement): Uint8Array {
    const digest = crypto.sha256(xml.canonicalize(xml.document(assemble(null)), { subtrees: authenticated }));
    const signedInfo = ds("SignedInfo", undefined, [
      ds("CanonicalizationMethod", { Algorithm: ALGORITHMS.c14n }),
      ds("SignatureMethod", { Algorithm: ALGORITHMS.rsaSha256 }),
      ds("Reference", { URI: ALGORITHMS.authenticateRef }, [
        ds("Transforms", undefined, [ds("Transform", { Algorithm: ALGORITHMS.c14n })]),
        ds("DigestMethod", { Algorithm: ALGORITHMS.sha256 }),
        ds("DigestValue", undefined, [base64(digest)]),
      ]),
    ]);
    const withSignedInfo = xml.document(assemble(e("AuthSignature", undefined, [signedInfo])));
    const value = crypto.signX002(key.privateKey, xml.canonicalize(withSignedInfo, { subtrees: isSignedInfo }));
    const final = assemble(e("AuthSignature", undefined, [signedInfo, ds("SignatureValue", undefined, [base64(value)])]));
    return xml.serialize(xml.document(final));
  }

  function authKey(ctx: RequestContext): SubscriberKeyRecord {
    if (!ctx.authenticationKey) throw new Error("H005 VEU request: a signed request needs the subscriber's authentication key (X002)");
    return ctx.authenticationKey;
  }

  function bankKeys(ctx: RequestContext): ActivatedBankKeySet {
    if (!ctx.bankKeys) throw new Error("H005 VEU request: an ebicsRequest needs the activated bank keys");
    return ctx.bankKeys;
  }

  function nonce(ctx: RequestContext): string {
    if (!(ctx.nonce instanceof Uint8Array) || ctx.nonce.length !== NONCE_BYTES) throw new Error(`H005 VEU request: the nonce must be ${NONCE_BYTES} bytes`);
    return hex(ctx.nonce);
  }

  function timestamp(ctx: RequestContext): string {
    if (!(ctx.timestamp instanceof Date) || Number.isNaN(ctx.timestamp.getTime())) throw new Error("H005 VEU request: invalid timestamp");
    return ctx.timestamp.toISOString();
  }

  const bankKeyDigest = (key: BankKeyRecord): string =>
    base64(key.certificate ? crypto.certificateHash(key.certificate) : crypto.publicKeyHash(key.publicKey));

  function initialisationHeader(ctx: RequestContext, orderDetails: XmlElement, numSegments?: number): XmlElement {
    const keys = bankKeys(ctx);
    return e("header", { authenticate: "true" }, [
      e("static", undefined, [
        e("HostID", undefined, [ctx.hostId]),
        e("Nonce", undefined, [nonce(ctx)]),
        e("Timestamp", undefined, [timestamp(ctx)]),
        e("PartnerID", undefined, [ctx.partnerId]),
        e("UserID", undefined, [ctx.userId]),
        ...(ctx.systemId !== undefined ? [e("SystemID", undefined, [ctx.systemId])] : []),
        e("Product", { Language: ctx.product.language }, [ctx.product.name]),
        orderDetails,
        e("BankPubKeyDigests", undefined, [
          e("Authentication", { Version: "X002", Algorithm: ALGORITHMS.sha256 }, [bankKeyDigest(keys.authentication)]),
          e("Encryption", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, [bankKeyDigest(keys.encryption)]),
        ]),
        e("SecurityMedium", undefined, [SECURITY_MEDIUM]),
        numSegments !== undefined && e("NumSegments", undefined, [String(numSegments)]),
      ]),
      e("mutable", undefined, [e("TransactionPhase", undefined, ["Initialisation"])]),
    ]);
  }

  const ebicsRequest = (ctx: RequestContext, header: XmlElement, body: readonly Child[]): Uint8Array => {
    const key = authKey(ctx);
    return signed(key, (authSignature) => root([header, authSignature, e("body", undefined, body)]));
  };

  // --- VEU order details -----------------------------------------------------------------------

  /** `ServiceType` (filter) or `RestrictedServiceType` (an order's service): same element order. */
  function service(name: "Service" | "ServiceFilter", spec: VeuServiceFilter | VeuService): XmlElement {
    const msgAttributes = {
      ...(spec.msgVersion !== undefined ? { version: spec.msgVersion } : {}),
      ...(spec.msgVariant !== undefined ? { variant: spec.msgVariant } : {}),
      ...(spec.msgFormat !== undefined ? { format: spec.msgFormat } : {}),
    };
    return e(name, undefined, [
      spec.service !== undefined && e("ServiceName", undefined, [spec.service]),
      spec.scope !== undefined && e("Scope", undefined, [spec.scope]),
      spec.option !== undefined && e("ServiceOption", undefined, [spec.option]),
      spec.container !== undefined && e("Container", { containerType: spec.container }),
      spec.msgName !== undefined && e("MsgName", msgAttributes, [spec.msgName]),
    ]);
  }

  /** `HVRequestStructure`: the originator's `PartnerID`, the order's `Service`, its `OrderID`. */
  const requestStructure = (ref: VeuOrderRef): XmlElement[] => [
    e("PartnerID", undefined, [ref.partnerId]),
    service("Service", ref.service),
    e("OrderID", undefined, [ref.orderId]),
  ];

  const orderDetails = (order: VeuOrderType, params: XmlElement): XmlElement =>
    e("OrderDetails", undefined, [e("AdminOrderType", undefined, [order]), params]);

  function downloadDetails(params: VeuDownloadInitParams): XmlElement {
    const order: unknown = (params as { readonly order?: unknown } | null)?.order;
    if (typeof order !== "string" || !DOWNLOADS.has(order)) {
      throw new Error(`H005 VEU request: ${String(order)} is not a VEU download order of this library`);
    }
    switch (params.order) {
      case "HVZ":
      case "HVU": {
        const label = veuOrderLabel(params.order);
        const filters: unknown = params.serviceFilter;
        if (!Array.isArray(filters)) invalid("serviceFilter must be an array (empty: every order the subscriber may sign)", label);
        (filters as readonly VeuServiceFilter[]).forEach((f, i) => checkService(f, `serviceFilter[${i}]`, label, []));
        return orderDetails(
          params.order,
          e(`${params.order}OrderParams`, undefined, params.serviceFilter.map((f) => service("ServiceFilter", f))),
        );
      }
      case "HVD": {
        checkRef(params.ref, veuOrderLabel("HVD", params.ref));
        return orderDetails("HVD", e("HVDOrderParams", undefined, requestStructure(params.ref)));
      }
      case "HVT": {
        const label = veuOrderLabel("HVT", params.ref);
        checkRef(params.ref, label);
        if (typeof params.completeOrderData !== "boolean") invalid("completeOrderData must be true or false", label);
        checkCount(params.fetchLimit, "fetchLimit", label);
        checkCount(params.fetchOffset, "fetchOffset", label);
        return orderDetails(
          "HVT",
          e("HVTOrderParams", undefined, [
            ...requestStructure(params.ref),
            e("OrderFlags", {
              completeOrderData: params.completeOrderData ? "true" : "false",
              fetchLimit: String(params.fetchLimit),
              fetchOffset: String(params.fetchOffset),
            }),
          ]),
        );
      }
    }
  }

  const builder: VeuRequestBuilder = {
    protocol: "H005",

    downloadInit(ctx, params) {
      return ebicsRequest(ctx, initialisationHeader(ctx, downloadDetails(params)), []);
    },

    signatureInit(ctx, params: VeuSignatureInitParams) {
      const order: unknown = params.order;
      if (order !== "HVE") throw new Error(`H005 VEU request: signatureInit builds HVE only, got ${String(order)}`);
      checkRef(params.ref, veuOrderLabel("HVE", params.ref));
      if (!(params.dataDigest instanceof Uint8Array) || params.dataDigest.length !== VEU_DIGEST_BYTES) {
        throw new Error(`H005 VEU request: dataDigest must be ${VEU_DIGEST_BYTES} bytes`);
      }
      if (!Number.isInteger(params.numSegments) || params.numSegments < 0) {
        throw new Error("H005 VEU request: numSegments must be a non-negative integer (NumSegmentsType)");
      }
      if (!nonEmptyBytes(params.encryptedUserSignature)) throw new Error("H005 VEU request: the encrypted user signature is empty");
      if (!nonEmptyBytes(params.encryptedTransactionKey)) throw new Error("H005 VEU request: the encrypted transaction key is empty");
      const details = orderDetails("HVE", e("HVEOrderParams", undefined, requestStructure(params.ref)));
      const header = initialisationHeader(ctx, details, params.numSegments);
      const body = e("DataTransfer", undefined, [
        e("DataEncryptionInfo", { authenticate: "true" }, [
          e("EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, [bankKeyDigest(bankKeys(ctx).encryption)]),
          e("TransactionKey", undefined, [base64(params.encryptedTransactionKey)]),
        ]),
        e("SignatureData", { authenticate: "true" }, [base64(params.encryptedUserSignature)]),
        e("DataDigest", { SignatureVersion: A006 }, [base64(params.dataDigest)]),
      ]);
      return ebicsRequest(ctx, header, [body]);
    },

    userSignatureData(input: ExternalUserSignatureInput) {
      const value: unknown = input.signature;
      if (!(value instanceof Uint8Array) || value.length < MIN_SIGNATURE_BYTES || value.length > MAX_SIGNATURE_BYTES) {
        throw new Error(`H005 VEU request: an A006 signature value is ${MIN_SIGNATURE_BYTES}-${MAX_SIGNATURE_BYTES} bytes (RSA 2048-4096)`);
      }
      if (typeof input.partnerId !== "string" || !ID.test(input.partnerId)) invalid("partnerId must be 1-35 characters of a-z, A-Z, 0-9, ',' and '='", "HVE");
      if (typeof input.userId !== "string" || !ID.test(input.userId)) invalid("userId must be 1-35 characters of a-z, A-Z, 0-9, ',' and '='", "HVE");
      const doc = xml.element("UserSignatureData", {
        namespaceUri: NS.S002,
        namespaces: [{ prefix: null, uri: NS.S002 }],
        children: [
          xml.element("OrderSignatureData", {
            namespaceUri: NS.S002,
            children: [s("SignatureVersion", [A006]), s("SignatureValue", [base64(value)]), s("PartnerID", [input.partnerId]), s("UserID", [input.userId])],
          }),
        ],
      });
      return xml.serialize(xml.document(doc));
    },
  };
  return Object.freeze(builder);
};
