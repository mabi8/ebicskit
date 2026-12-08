/**
 * Package P — EBICS 2.5 (H004) request documents.
 * Contract: {@link CreateRequestBuilder} in `src/internal/contracts.ts`.
 *
 * Sources: the EBICS 2.5 specification and its schema (`ebics_request_H004.xsd`,
 * `ebics_keymgmt_request_H004.xsd`, `ebics_types_H004.xsd`, `ebics_orders_H004.xsd`; copies in
 * `test/fixtures/xsd/H004`), W3C XML-DSig and Canonical XML 1.0. Written from those; the output is
 * checked differentially against ebics-client-php's requests (golden vectors under
 * `test/vectors/build-request/h004.json`): structurally equal after C14N, `DigestValue` and
 * `SignatureValue` byte-equal for a fixed nonce and timestamp. No code is adapted from it. The
 * construction mirrors this library's H005 builder (package J), with EBICS 2.5's header.
 *
 * What each method builds (element order is the schema's sequence):
 *
 * | Method | Root | Static header | Body |
 * |---|---|---|---|
 * | `keyManagement` (INI / HIA) | `ebicsUnsecuredRequest` | HostID PartnerID UserID [SystemID] Product OrderDetails SecurityMedium | DataTransfer/OrderData (zlib, base64) |
 * | `hpb` | `ebicsNoPubKeyDigestsRequest` | HostID Nonce Timestamp PartnerID UserID [SystemID] Product OrderDetails SecurityMedium | empty |
 * | `downloadInit` | `ebicsRequest` | … OrderDetails BankPubKeyDigests SecurityMedium | empty |
 * | `uploadInit` | `ebicsRequest` | … OrderDetails BankPubKeyDigests SecurityMedium NumSegments | DataEncryptionInfo SignatureData |
 * | `transfer` | `ebicsRequest` | HostID TransactionID | upload: DataTransfer/OrderData |
 * | `receipt` | `ebicsRequest` | HostID TransactionID | TransferReceipt/ReceiptCode |
 *
 * `OrderDetails` in EBICS 2.5 is `OrderType`, `OrderAttribute` and, for transactions, one
 * `OrderParams` element (always `StandardOrderParams` here, with an optional `DateRange`).
 *
 * Order types and attributes:
 *
 * | Request | `OrderAttribute` |
 * |---|---|
 * | INI, HIA | `DZNNN` (order data, unsigned, unencrypted: the keys themselves) |
 * | HPB, every download (admin orders and order types) | `DZHNN` |
 * | upload | the spec's `attribute`, default `DZHNN`: the order is authorised outside EBICS. `OZHNN` (the user signature authorises) only when the spec asks for it |
 *
 * An order type is three characters `[A-Z0-9]`. Refused as a business order (`ClientError`
 * `invalid_options`): the key-management order types (INI HIA H3K HSA HPB HCA HCS PUB SPR HEV,
 * which have their own requests or are out of scope), every distributed-signature (VEU) order type
 * (HVE HVS HVU HVZ HVD HVT — none exists in this version, see `types.ts`), and FUL / FDL, which
 * need `FULOrderParams` / `FDLOrderParams` this version does not build.
 *
 * Choices worth knowing:
 *
 * - **Signing.** `AuthSignature` is X002 (RSASSA-PKCS1-v1_5, SHA-256) over the inclusive C14N of
 *   `SignedInfo`, whose one `Reference` digests the inclusive C14N of every element carrying
 *   `authenticate="true"` (XPointer `//*[@authenticate='true']`), each in its document context.
 * - **Root namespaces.** The root declares the EBICS namespace as default, `ds` on signed requests,
 *   and `xsi`. Inclusive C14N carries every in-scope declaration into the signed bytes, so these
 *   declarations are part of what is digested; declaring `xsi` (unused here) keeps the digest
 *   identical to the widely deployed form the oracle produces. No `xsi:schemaLocation` is written.
 * - **Bank key digests** (`BankPubKeyDigests`, `EncryptionPubKeyDigest`): EBICS 2.5 identifies a
 *   key by the EBICS public-key hash (SHA-256 over `"<exponent hex> <modulus hex>"`), whether or
 *   not the bank also delivered a certificate.
 * - **SecurityMedium** is `0000` (no particular medium).
 * - **No `DataDigest`, no file name.** EBICS 2.5 has neither; `UploadInitParams.dataDigest` and
 *   `fileName` are ignored (contracts.ts says so). The transport signature is always sent in
 *   `SignatureData`, whatever the attribute.
 * - **Transaction IDs** are written as upper-case hex (the canonical form of `hexBinary`).
 *
 * Errors: a BTF spec is `ClientError` `spec_protocol_mismatch`; an order type, attribute or date
 * range outside the rules above is `ClientError` `invalid_options` (both `sent: false`). Anything a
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
import type { AdminDownloadOrder, IsoDate, OrderTypeSpec } from "../../types.js";

const XSI = "http://www.w3.org/2001/XMLSchema-instance";
const SECURITY_MEDIUM = "0000";
const ADMIN_ORDERS: ReadonlySet<string> = new Set<AdminDownloadOrder>(["HAA", "HTD", "HKD", "HPD", "HAC"]);
const TRANSACTION_ID = /^[0-9A-Fa-f]{32}$/;
/** `OrderTBaseType` of `ebics_types_H004.xsd`. */
const ORDER_TYPE = /^[A-Z0-9]{3}$/;
/** Attribute of INI / HIA: order data, no signature, no encryption (`DZNNN`). */
const KEY_MANAGEMENT_ATTRIBUTE = "DZNNN";
/** Attribute of HPB and of every download, and the upload default: no authorising signature (`DZHNN`). */
const DEFAULT_ATTRIBUTE = "DZHNN";
const UPLOAD_ATTRIBUTES: ReadonlySet<string> = new Set(["DZHNN", "OZHNN"]);
/**
 * Order types that are not business orders of this library: key management (their own requests,
 * or out of scope), distributed signature (VEU: none in this version), FUL / FDL (other params).
 */
const REFUSED_ORDER_TYPES: Readonly<Record<string, string>> = Object.freeze({
  INI: "a key-management order (sent by keyManagement)",
  HIA: "a key-management order (sent by keyManagement)",
  HPB: "a key-management order (sent by hpb)",
  H3K: "a key-management order this library does not send",
  HSA: "a key-management order this library does not send",
  HCA: "a key-management order this library does not send",
  HCS: "a key-management order this library does not send",
  PUB: "a key-management order this library does not send",
  SPR: "a key-management order this library does not send",
  HEV: "the version query, which is not a transaction",
  HVE: "a distributed-signature (VEU) order, which this version does not send",
  HVS: "a distributed-signature (VEU) order, which this version does not send",
  HVU: "a distributed-signature (VEU) order, which this version does not send",
  HVZ: "a distributed-signature (VEU) order, which this version does not send",
  HVD: "a distributed-signature (VEU) order, which this version does not send",
  HVT: "a distributed-signature (VEU) order, which this version does not send",
  FUL: "an order that needs FULOrderParams, which this version does not build",
  FDL: "an order that needs FDLOrderParams, which this version does not build",
});

type Child = XmlNode | string | null | undefined | false;

function invalid(message: string, order: string): never {
  throw new ClientError("invalid_options", message, { sent: false, order, issues: [message] });
}

function mismatch(order: TransactionOrder): never {
  throw new ClientError("spec_protocol_mismatch", "a BTF spec (EBICS 3.0) cannot be sent with protocol H004; use an order-type spec", {
    sent: false,
    order: orderLabel(order),
  });
}

/** Checks an order-type spec and returns its attribute for `direction`. */
function checkOrderType(spec: OrderTypeSpec, direction: "download" | "upload"): string {
  const orderType: unknown = spec.orderType;
  const label = typeof orderType === "string" && orderType !== "" ? orderType : "orderType";
  if (typeof orderType !== "string" || !ORDER_TYPE.test(orderType)) invalid("order type must be three upper-case letters or digits", label);
  const refused = REFUSED_ORDER_TYPES[orderType];
  if (refused !== undefined) invalid(`order type ${orderType} is ${refused}`, label);
  const attribute: unknown = spec.attribute ?? DEFAULT_ATTRIBUTE;
  if (typeof attribute !== "string" || !UPLOAD_ATTRIBUTES.has(attribute)) invalid("order attribute must be DZHNN or OZHNN", label);
  if (direction === "download" && attribute !== DEFAULT_ATTRIBUTE) {
    invalid("a download is always sent with order attribute DZHNN (OZHNN asks for an authorising signature, which only an upload carries)", label);
  }
  return attribute;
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

const buf = (bytes: Uint8Array): Buffer => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const hex = (bytes: Uint8Array): string => buf(bytes).toString("hex").toUpperCase();
const base64 = (bytes: Uint8Array): string => buf(bytes).toString("base64");

/** Creates the EBICS 2.5 request builder (header, OrderDetails, AuthSignature). */
export const createH004RequestBuilder: CreateRequestBuilder = ({ crypto, xml }) => {
  /** An element in the EBICS namespace (declared as default on the root). */
  const e = (name: string, attributes?: Readonly<Record<string, string>>, children?: readonly Child[]): XmlElement =>
    xml.element(name, { namespaceUri: NS.H004, ...(attributes ? { attributes } : {}), ...(children ? { children } : {}) });
  /** An element in the XML-DSig namespace, prefix `ds` (declared on the root). */
  const ds = (name: string, attributes?: Readonly<Record<string, string>>, children?: readonly Child[]): XmlElement =>
    xml.element(`ds:${name}`, { namespaceUri: NS.DS, ...(attributes ? { attributes } : {}), ...(children ? { children } : {}) });

  const root = (name: string, signed: boolean, children: readonly Child[]): XmlElement =>
    xml.element(name, {
      namespaceUri: NS.H004,
      namespaces: [{ prefix: null, uri: NS.H004 }, ...(signed ? [{ prefix: "ds", uri: NS.DS }] : []), { prefix: "xsi", uri: XSI }],
      attributes: { Version: "H004", Revision: "1" },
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
    if (!ctx.authenticationKey) throw new Error("H004 request: a signed request needs the subscriber's authentication key (X002)");
    return ctx.authenticationKey;
  }

  function bankKeys(ctx: RequestContext): ActivatedBankKeySet {
    if (!ctx.bankKeys) throw new Error("H004 request: an ebicsRequest needs the activated bank keys");
    return ctx.bankKeys;
  }

  function nonce(ctx: RequestContext): string {
    if (!(ctx.nonce instanceof Uint8Array) || ctx.nonce.length !== NONCE_BYTES) throw new Error(`H004 request: the nonce must be ${NONCE_BYTES} bytes`);
    return hex(ctx.nonce);
  }

  function timestamp(ctx: RequestContext): string {
    if (!(ctx.timestamp instanceof Date) || Number.isNaN(ctx.timestamp.getTime())) throw new Error("H004 request: invalid timestamp");
    return ctx.timestamp.toISOString();
  }

  function transactionId(id: string): string {
    if (typeof id !== "string" || !TRANSACTION_ID.test(id)) throw new Error("H004 request: the transaction ID must be 16 bytes of hex");
    return id.toUpperCase();
  }

  /** The digest EBICS 2.5 uses for a bank key: the EBICS public-key hash, certificate or not. */
  const bankKeyDigest = (key: BankKeyRecord): string => base64(crypto.publicKeyHash(key.publicKey));

  /** `OrderDetails`: OrderType OrderAttribute [StandardOrderParams]. */
  const orderDetails = (orderType: string, attribute: string, params: XmlElement | null): XmlElement =>
    e("OrderDetails", undefined, [e("OrderType", undefined, [orderType]), e("OrderAttribute", undefined, [attribute]), params]);

  const standardOrderParams = (range: DownloadInitParams["range"]): XmlElement =>
    e("StandardOrderParams", undefined, [
      range ? e("DateRange", undefined, [e("Start", undefined, [range.from]), e("End", undefined, [range.to])]) : null,
    ]);

  /** HostID [Nonce Timestamp] PartnerID UserID [SystemID] Product OrderDetails. */
  function subscriberHeader(ctx: RequestContext, withNonce: boolean, details: XmlElement): XmlElement[] {
    return [
      e("HostID", undefined, [ctx.hostId]),
      ...(withNonce ? [e("Nonce", undefined, [nonce(ctx)]), e("Timestamp", undefined, [timestamp(ctx)])] : []),
      e("PartnerID", undefined, [ctx.partnerId]),
      e("UserID", undefined, [ctx.userId]),
      ...(ctx.systemId !== undefined ? [e("SystemID", undefined, [ctx.systemId])] : []),
      e("Product", { Language: ctx.product.language }, [ctx.product.name]),
      details,
    ];
  }

  function initialisationHeader(ctx: RequestContext, details: XmlElement, numSegments?: number): XmlElement {
    const keys = bankKeys(ctx);
    return e("header", { authenticate: "true" }, [
      e("static", undefined, [
        ...subscriberHeader(ctx, true, details),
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
    return signed(key, (authSignature) => root("ebicsRequest", true, [header, authSignature, e("body", undefined, body)]));
  };

  const builder: RequestBuilder = {
    protocol: "H004",

    keyManagement(ctx, order, orderData) {
      const name: unknown = order;
      if (name !== "INI" && name !== "HIA") throw new Error("H004 request: keyManagement sends INI or HIA only");
      const header = e("header", { authenticate: "true" }, [
        e("static", undefined, [
          ...subscriberHeader(ctx, false, orderDetails(order, KEY_MANAGEMENT_ATTRIBUTE, null)),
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
        e("static", undefined, [...subscriberHeader(ctx, true, orderDetails("HPB", DEFAULT_ATTRIBUTE, null)), e("SecurityMedium", undefined, [SECURITY_MEDIUM])]),
        e("mutable"),
      ]);
      return signed(key, (authSignature) => root("ebicsNoPubKeyDigestsRequest", true, [header, authSignature, e("body")]));
    },

    downloadInit(ctx, params) {
      const order = params.order;
      if (order.kind === "btf") mismatch(order);
      const label = orderLabel(order, "download");
      let orderType: string;
      if (order.kind === "admin") {
        if (!ADMIN_ORDERS.has(order.type)) throw new Error(`H004 request: ${order.type} is not an admin download order of this library`);
        orderType = order.type;
      } else {
        checkOrderType(order, "download");
        orderType = order.orderType;
      }
      checkRange(params.range, label);
      return ebicsRequest(ctx, initialisationHeader(ctx, orderDetails(orderType, DEFAULT_ATTRIBUTE, standardOrderParams(params.range))), []);
    },

    uploadInit(ctx, params) {
      const order = params.order as TransactionOrder;
      if (order.kind === "btf") mismatch(order);
      if (order.kind !== "orderType") invalid("only an order-type spec can be uploaded with H004", orderLabel(order, "upload"));
      const attribute = checkOrderType(order, "upload");
      if (!Number.isInteger(params.numSegments) || params.numSegments < 1) throw new Error("H004 request: numSegments must be a positive integer (segment count)");
      const header = initialisationHeader(ctx, orderDetails(order.orderType, attribute, standardOrderParams(undefined)), params.numSegments);
      const body = e("DataTransfer", undefined, [
        e("DataEncryptionInfo", { authenticate: "true" }, [
          e("EncryptionPubKeyDigest", { Version: "E002", Algorithm: ALGORITHMS.sha256 }, [bankKeyDigest(bankKeys(ctx).encryption)]),
          e("TransactionKey", undefined, [base64(params.encryptedTransactionKey)]),
        ]),
        e("SignatureData", { authenticate: "true" }, [base64(params.encryptedUserSignature)]),
      ]);
      return ebicsRequest(ctx, header, [body]);
    },

    transfer(ctx, direction, params) {
      if (!Number.isInteger(params.segmentNumber) || params.segmentNumber < 1) throw new Error("H004 request: segmentNumber must be a positive integer");
      const segment = params.segment;
      if (direction === "upload" && !(segment instanceof Uint8Array)) throw new Error("H004 request: an upload transfer needs its segment");
      if (direction === "download" && segment !== undefined) throw new Error("H004 request: a download transfer carries no segment");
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
