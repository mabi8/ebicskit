/**
 * Package J — EBICS 3.0 (H005) request documents.
 * Contract: {@link CreateRequestBuilder} in `src/internal/contracts.ts`.
 *
 * Sources: the EBICS 3.0 specification and its schema (`ebics_request_H005.xsd`,
 * `ebics_keymgmt_request_H005.xsd`, `ebics_types_H005.xsd`, `ebics_orders_H005.xsd`; copies in
 * `test/fixtures/xsd/H005`), W3C XML-DSig and Canonical XML 1.0. Written from those; the output is
 * checked differentially against ebics-client-php's requests (golden vectors under
 * `test/vectors/build-request/h005.json`): structurally equal after C14N, `DigestValue` and
 * `SignatureValue` byte-equal for a fixed nonce and timestamp. No code is adapted from it.
 *
 * What each method builds (element order is the schema's sequence):
 *
 * | Method | Root | Static header | Body |
 * |---|---|---|---|
 * | `keyManagement` (INI / HIA) | `ebicsUnsecuredRequest` | HostID PartnerID UserID [SystemID] Product OrderDetails SecurityMedium | DataTransfer/OrderData (zlib, base64) |
 * | `hpb` | `ebicsNoPubKeyDigestsRequest` | HostID Nonce Timestamp PartnerID UserID [SystemID] Product OrderDetails SecurityMedium | empty |
 * | `downloadInit` | `ebicsRequest` | … OrderDetails BankPubKeyDigests SecurityMedium | empty |
 * | `uploadInit` | `ebicsRequest` | … OrderDetails BankPubKeyDigests SecurityMedium NumSegments | DataEncryptionInfo SignatureData DataDigest |
 * | `transfer` | `ebicsRequest` | HostID TransactionID | upload: DataTransfer/OrderData |
 * | `receipt` | `ebicsRequest` | HostID TransactionID | TransferReceipt/ReceiptCode |
 *
 * Choices worth knowing:
 *
 * - **Signing.** `AuthSignature` is X002 (RSASSA-PKCS1-v1_5, SHA-256) over the inclusive C14N of
 *   `SignedInfo`, whose one `Reference` digests the inclusive C14N of every element carrying
 *   `authenticate="true"` (XPointer `//*[@authenticate='true']`), each in its document context.
 * - **Root namespaces.** The root declares the EBICS namespace as default, `ds` on signed
 *   requests, and `xsi`. Inclusive C14N carries every in-scope declaration into the signed bytes,
 *   so these declarations are part of what is digested; declaring `xsi` (unused here) keeps the
 *   digest identical to the widely deployed form the oracle produces. No `xsi:schemaLocation` is
 *   written: it is not EBICS and is not authenticated.
 * - **Bank key digests** (`BankPubKeyDigests`, `EncryptionPubKeyDigest`): EBICS 3.0 exchanges
 *   bank keys as X.509 certificates, and the digest is SHA-256 over the certificate's DER. A bank
 *   key held without a certificate (key-value form) falls back to the EBICS public-key hash.
 * - **SecurityMedium** is `0000` (no particular medium).
 * - **Upload defaults.** `SignatureFlag` is written only when the spec asks for it (`"present"` →
 *   `<SignatureFlag/>`, `"request-eds"` → `requestEDS="true"`); absent means "authorised outside
 *   EBICS" (`SignatureFlag` in `types.ts`).
 * - **Transaction IDs** are written as upper-case hex (the canonical form of `hexBinary`).
 *
 * Errors: an order-type spec is `ClientError` `spec_protocol_mismatch`; a BTF field, date range or
 * file name outside the schema is `ClientError` `invalid_options` (both `sent: false`). Anything a
 * caller inside the library got wrong (missing key, bad nonce, transaction ID or segment number)
 * is a plain `Error`: a bug, never a runtime condition.
 */
import { ClientError } from "../../errors.js";
import {
  ALGORITHMS,
  NONCE_BYTES,
  NS,
  orderLabel,
  type ActivatedBankKeySet,
  type BankKeyRecord,
  type CreateRequestBuilder,
  type DownloadInitParams,
  type RequestBuilder,
  type RequestContext,
  type SubscriberKeyRecord,
  type TransactionOrder,
  type XmlElement,
  type XmlNode,
} from "../../internal/contracts.js";
import type { AdminDownloadOrder, BtfSpec, IsoDate } from "../../types.js";

const XSI = "http://www.w3.org/2001/XMLSchema-instance";
const SECURITY_MEDIUM = "0000";
const ADMIN_ORDERS: ReadonlySet<string> = new Set<AdminDownloadOrder>(["HAA", "HTD", "HKD", "HPD", "HAC"]);
const TRANSACTION_ID = /^[0-9A-Fa-f]{32}$/;
const SHA256_BYTES = 32;

type Child = XmlNode | string | null | undefined | false;

/** Patterns of the BTF fields, from `ebics_types_H005.xsd` (CodeStringType and its restrictions). */
const BTF_RULES: readonly { readonly field: keyof BtfSpec; readonly re: RegExp; readonly what: string }[] = [
  { field: "service", re: /^[A-Z0-9]{3}$/, what: "three upper-case letters or digits" },
  { field: "scope", re: /^[A-Z0-9]{2,3}$/, what: "two or three upper-case letters or digits" },
  { field: "option", re: /^[A-Z0-9]{3,10}$/, what: "3-10 upper-case letters or digits" },
  { field: "msgName", re: /^[a-z0-9.]{1,10}$/, what: "1-10 characters of a-z, 0-9 and '.'" },
  { field: "msgVersion", re: /^[0-9]{2,3}$/, what: "two or three digits" },
  { field: "msgVariant", re: /^[0-9]{2,3}$/, what: "two or three digits" },
  { field: "msgFormat", re: /^[A-Z0-9]{1,4}$/, what: "1-4 upper-case letters or digits" },
  { field: "container", re: /^(ZIP|XML|SVC)$/, what: "ZIP, XML or SVC" },
];

function invalid(message: string, order: string): never {
  throw new ClientError("invalid_options", message, { sent: false, order, issues: [message] });
}

function checkBtf(spec: BtfSpec, label: string): void {
  for (const rule of BTF_RULES) {
    const value: unknown = spec[rule.field];
    if (value === undefined) continue;
    if (typeof value !== "string" || !rule.re.test(value)) invalid(`BTF ${rule.field} must be ${rule.what}`, label);
  }
  const flag: unknown = spec.signatureFlag;
  if (flag !== undefined && flag !== "absent" && flag !== "present" && flag !== "request-eds") {
    invalid("BTF signatureFlag must be absent, present or request-eds", label);
  }
}

function isIsoDate(value: unknown): value is IsoDate {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(value);
}

function checkRange(range: DownloadInitParams["range"], label: string): void {
  if (range === undefined) return;
  if (!isIsoDate(range.from) || !isIsoDate(range.to)) invalid("date range: from and to must be calendar dates YYYY-MM-DD", label);
  if (range.from > range.to) invalid("date range: from is after to", label);
}

function mismatch(order: TransactionOrder): never {
  throw new ClientError("spec_protocol_mismatch", "an order-type spec (EBICS 2.5) cannot be sent with protocol H005; use a BTF spec", {
    sent: false,
    order: orderLabel(order),
  });
}

const buf = (bytes: Uint8Array): Buffer => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const hex = (bytes: Uint8Array): string => buf(bytes).toString("hex").toUpperCase();
const base64 = (bytes: Uint8Array): string => buf(bytes).toString("base64");

/** Creates the EBICS 3.0 request builder (header, OrderDetails, AuthSignature). */
export const createH005RequestBuilder: CreateRequestBuilder = ({ crypto, xml }) => {
  /** An element in the EBICS namespace (declared as default on the root). */
  const e = (name: string, attributes?: Readonly<Record<string, string>>, children?: readonly Child[]): XmlElement =>
    xml.element(name, { namespaceUri: NS.H005, ...(attributes ? { attributes } : {}), ...(children ? { children } : {}) });
  /** An element in the XML-DSig namespace, prefix `ds` (declared on the root). */
  const ds = (name: string, attributes?: Readonly<Record<string, string>>, children?: readonly Child[]): XmlElement =>
    xml.element(`ds:${name}`, { namespaceUri: NS.DS, ...(attributes ? { attributes } : {}), ...(children ? { children } : {}) });

  const root = (name: string, signed: boolean, children: readonly Child[]): XmlElement =>
    xml.element(name, {
      namespaceUri: NS.H005,
      namespaces: [{ prefix: null, uri: NS.H005 }, ...(signed ? [{ prefix: "ds", uri: NS.DS }] : []), { prefix: "xsi", uri: XSI }],
      attributes: { Version: "H005", Revision: "1" },
      children,
    });

  const authenticated = (el: XmlElement): boolean => xml.attribute(el, null, "authenticate") === "true";
  const isSignedInfo = (el: XmlElement): boolean => el.namespaceUri === NS.DS && el.localName === "SignedInfo";

  /**
   * Builds and signs: `assemble(authSignature)` returns the root with `authSignature` in its place
   * (`null` while the digest is computed: `AuthSignature` is not itself authenticated).
   */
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
    // SignedInfo is canonicalised in its document context (it inherits the root's declarations).
    const withSignedInfo = xml.document(assemble(e("AuthSignature", undefined, [signedInfo])));
    const signature = crypto.signX002(key.privateKey, xml.canonicalize(withSignedInfo, { subtrees: isSignedInfo }));
    const final = assemble(e("AuthSignature", undefined, [signedInfo, ds("SignatureValue", undefined, [base64(signature)])]));
    return xml.serialize(xml.document(final));
  }

  function authKey(ctx: RequestContext): SubscriberKeyRecord {
    if (!ctx.authenticationKey) throw new Error("H005 request: a signed request needs the subscriber's authentication key (X002)");
    return ctx.authenticationKey;
  }

  function bankKeys(ctx: RequestContext): ActivatedBankKeySet {
    if (!ctx.bankKeys) throw new Error("H005 request: an ebicsRequest needs the activated bank keys");
    return ctx.bankKeys;
  }

  function nonce(ctx: RequestContext): string {
    if (!(ctx.nonce instanceof Uint8Array) || ctx.nonce.length !== NONCE_BYTES) throw new Error(`H005 request: the nonce must be ${NONCE_BYTES} bytes`);
    return hex(ctx.nonce);
  }

  function timestamp(ctx: RequestContext): string {
    if (!(ctx.timestamp instanceof Date) || Number.isNaN(ctx.timestamp.getTime())) throw new Error("H005 request: invalid timestamp");
    return ctx.timestamp.toISOString();
  }

  function transactionId(id: string): string {
    if (typeof id !== "string" || !TRANSACTION_ID.test(id)) throw new Error("H005 request: the transaction ID must be 16 bytes of hex");
    return id.toUpperCase();
  }

  /** The digest EBICS 3.0 uses for a bank key: SHA-256 of the certificate, else the public-key hash. */
  const bankKeyDigest = (key: BankKeyRecord): string =>
    base64(key.certificate ? crypto.certificateHash(key.certificate) : crypto.publicKeyHash(key.publicKey));

  /** HostID [Nonce Timestamp] PartnerID UserID [SystemID] Product OrderDetails. */
  function subscriberHeader(ctx: RequestContext, withNonce: boolean, orderDetails: XmlElement): XmlElement[] {
    return [
      e("HostID", undefined, [ctx.hostId]),
      ...(withNonce ? [e("Nonce", undefined, [nonce(ctx)]), e("Timestamp", undefined, [timestamp(ctx)])] : []),
      e("PartnerID", undefined, [ctx.partnerId]),
      e("UserID", undefined, [ctx.userId]),
      ...(ctx.systemId !== undefined ? [e("SystemID", undefined, [ctx.systemId])] : []),
      e("Product", { Language: ctx.product.language }, [ctx.product.name]),
      orderDetails,
    ];
  }

  function initialisationHeader(ctx: RequestContext, orderDetails: XmlElement, numSegments?: number): XmlElement {
    const keys = bankKeys(ctx);
    return e("header", { authenticate: "true" }, [
      e("static", undefined, [
        ...subscriberHeader(ctx, true, orderDetails),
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

  function service(spec: BtfSpec): XmlElement {
    const msgAttributes = {
      ...(spec.msgVersion !== undefined ? { version: spec.msgVersion } : {}),
      ...(spec.msgVariant !== undefined ? { variant: spec.msgVariant } : {}),
      ...(spec.msgFormat !== undefined ? { format: spec.msgFormat } : {}),
    };
    return e("Service", undefined, [
      e("ServiceName", undefined, [spec.service]),
      spec.scope !== undefined && e("Scope", undefined, [spec.scope]),
      spec.option !== undefined && e("ServiceOption", undefined, [spec.option]),
      spec.container !== undefined && e("Container", { containerType: spec.container }),
      e("MsgName", msgAttributes, [spec.msgName]),
    ]);
  }

  const dateRange = (range: DownloadInitParams["range"]): XmlElement | null =>
    range ? e("DateRange", undefined, [e("Start", undefined, [range.from]), e("End", undefined, [range.to])]) : null;

  const ebicsRequest = (ctx: RequestContext, header: XmlElement, body: readonly Child[]): Uint8Array => {
    const key = authKey(ctx);
    return signed(key, (authSignature) => root("ebicsRequest", true, [header, authSignature, e("body", undefined, body)]));
  };

  const builder: RequestBuilder = {
    protocol: "H005",

    keyManagement(ctx, order, orderData) {
      const header = e("header", { authenticate: "true" }, [
        e("static", undefined, [
          ...subscriberHeader(ctx, false, e("OrderDetails", undefined, [e("AdminOrderType", undefined, [order])])),
          e("SecurityMedium", undefined, [SECURITY_MEDIUM]),
        ]),
        e("mutable"),
      ]);
      const body = e("body", undefined, [e("DataTransfer", undefined, [e("OrderData", undefined, [base64(crypto.deflate(orderData))])])]);
      return xml.serialize(xml.document(root("ebicsUnsecuredRequest", false, [header, body])));
    },

    hpb(ctx) {
      const key = authKey(ctx);
      const header = e("header", { authenticate: "true" }, [
        e("static", undefined, [
          ...subscriberHeader(ctx, true, e("OrderDetails", undefined, [e("AdminOrderType", undefined, ["HPB"])])),
          e("SecurityMedium", undefined, [SECURITY_MEDIUM]),
        ]),
        e("mutable"),
      ]);
      return signed(key, (authSignature) => root("ebicsNoPubKeyDigestsRequest", true, [header, authSignature, e("body")]));
    },

    downloadInit(ctx, params) {
      const order = params.order;
      if (order.kind === "orderType") mismatch(order);
      const label = orderLabel(order, "download");
      checkRange(params.range, label);
      let details: XmlElement;
      if (order.kind === "admin") {
        if (!ADMIN_ORDERS.has(order.type)) throw new Error(`H005 request: ${order.type} is not an admin download order of this library`);
        details = e("OrderDetails", undefined, [
          e("AdminOrderType", undefined, [order.type]),
          e("StandardOrderParams", undefined, [dateRange(params.range)]),
        ]);
      } else {
        checkBtf(order, label);
        details = e("OrderDetails", undefined, [
          e("AdminOrderType", undefined, ["BTD"]),
          e("BTDOrderParams", undefined, [service(order), dateRange(params.range)]),
        ]);
      }
      return ebicsRequest(ctx, initialisationHeader(ctx, details), []);
    },

    uploadInit(ctx, params) {
      const order = params.order;
      if (order.kind !== "btf") mismatch(order);
      const label = orderLabel(order, "upload");
      checkBtf(order, label);
      const fileName: unknown = params.fileName;
      if (fileName !== undefined && (typeof fileName !== "string" || fileName.length < 1 || fileName.length > 256)) {
        invalid("file name must be 1-256 characters", label);
      }
      if (!Number.isInteger(params.numSegments) || params.numSegments < 1) throw new Error("H005 request: numSegments must be a positive integer (segment count)");
      if (params.dataDigest.length !== SHA256_BYTES) throw new Error("H005 request: dataDigest must be a SHA-256 digest (32 bytes)");
      const flag = order.signatureFlag ?? "absent";
      const details = e("OrderDetails", undefined, [
        e("AdminOrderType", undefined, ["BTU"]),
        e("BTUOrderParams", params.fileName !== undefined ? { fileName: params.fileName } : undefined, [
          service(order),
          flag === "present" && e("SignatureFlag"),
          flag === "request-eds" && e("SignatureFlag", { requestEDS: "true" }),
        ]),
      ]);
      const header = initialisationHeader(ctx, details, params.numSegments);
      const body = e("DataTransfer", undefined, [
        e("DataEncryptionInfo", { authenticate: "true" }, [
          e("EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, [bankKeyDigest(bankKeys(ctx).encryption)]),
          e("TransactionKey", undefined, [base64(params.encryptedTransactionKey)]),
        ]),
        e("SignatureData", { authenticate: "true" }, [base64(params.encryptedUserSignature)]),
        e("DataDigest", { SignatureVersion: "A006" }, [base64(params.dataDigest)]),
      ]);
      return ebicsRequest(ctx, header, [body]);
    },

    transfer(ctx, direction, params) {
      if (!Number.isInteger(params.segmentNumber) || params.segmentNumber < 1) throw new Error("H005 request: segmentNumber must be a positive integer");
      const segment = params.segment;
      if (direction === "upload" && !(segment instanceof Uint8Array)) throw new Error("H005 request: an upload transfer needs its segment");
      if (direction === "download" && segment !== undefined) throw new Error("H005 request: a download transfer carries no segment");
      const header = e("header", { authenticate: "true" }, [
        e("static", undefined, [e("HostID", undefined, [ctx.hostId]), e("TransactionID", undefined, [transactionId(params.transactionId)])]),
        e("mutable", undefined, [
          e("TransactionPhase", undefined, ["Transfer"]),
          e("SegmentNumber", { lastSegment: params.lastSegment ? "true" : "false" }, [String(params.segmentNumber)]),
        ]),
      ]);
      const body = segment ? [e("DataTransfer", undefined, [e("OrderData", undefined, [base64(segment)])])] : [];
      return ebicsRequest(ctx, header, body);
    },

    receipt(ctx, id, positive) {
      const header = e("header", { authenticate: "true" }, [
        e("static", undefined, [e("HostID", undefined, [ctx.hostId]), e("TransactionID", undefined, [transactionId(id)])]),
        e("mutable", undefined, [e("TransactionPhase", undefined, ["Receipt"])]),
      ]);
      const body = e("TransferReceipt", { authenticate: "true" }, [e("ReceiptCode", undefined, [positive ? "0" : "1"])]);
      return ebicsRequest(ctx, header, [body]);
    },
  };
  return Object.freeze(builder);
};
