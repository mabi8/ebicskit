/**
 * Package VC — VEU order data: the HVZ / HVU / HVD / HVT readers and the HVS request order data.
 * Contract: {@link CreateVeuOrderDataReader} in `src/internal/contracts.ts`.
 *
 * Written from the EBICS 3.0 schemas only (`test/fixtures/xsd/H005/ebics_orders_H005.xsd`,
 * `ebics_types_H005.xsd`; line numbers of those copies; PROVENANCE.md "VEU facts" rows 5–9). The
 * reference implementation has no VEU order (PROVENANCE.md), so nothing here is differential; no
 * file here is adapted from another implementation.
 *
 * | Reader | Root | Types (orders XSD unless noted) |
 * |---|---|---|
 * | HVZ | `HVZResponseOrderData` | `HVZResponseOrderDataType` l. 1309, `HVZOrderDetailsType` l. 1327–1399, `HVZPaymentOrderDetailsStructure` l. 1400– |
 * | HVU | `HVUResponseOrderData` | `HVUResponseOrderDataType`, `HVUOrderDetailsType` l. 1181–1231 (no `DataDigest`) |
 * | HVD | `HVDResponseOrderData` | `HVDResponseOrderDataType` l. 886–936 |
 * | HVT | `HVTResponseOrderData` | `HVTResponseOrderDataType` l. 982, `HVTOrderInfoType` l. 1012–1101, types XSD `AttributedAccountType` l. 1315 |
 * | shared | | `RestrictedServiceType` l. 2012, `HVUSigningInfoType` l. 1261, `HVUOriginatorInfoType` l. 1281, `SignerInfoType` l. 1545, types XSD `DataDigestType` l. 1546 |
 *
 * ## Reading rules
 *
 * - **Refused whole, never partly returned.** Any fault anywhere is one `VerificationError`
 *   `order_data_invalid` (`sent: true`: the data came from the bank). Messages name the element,
 *   never its content.
 * - **Bounded** by {@link VEU_LIMITS}: the input size is checked before parsing (and given to the
 *   XML reader, whose depth limit applies too); the number of orders / signers / order infos is
 *   counted before any of them is read; a display file's encoded length is checked before it is
 *   decoded. A list longer than its limit is refused, not cut.
 * - **The schema's simple types are checked** where a value reaches a typed field: `OrderID`
 *   `[A-Z][A-Z0-9]{3}`, partner / user IDs `[a-zA-Z0-9,=]{1,35}`, `positiveInteger` /
 *   `nonNegativeInteger` (and `NumOrderInfos`' 10 digits), XSD booleans (`true` `false` `1` `0`),
 *   `AmountValueType` (decimal, 24 digits, 4 fraction digits), currency `[A-Z]{3}`, `dateTime` /
 *   `date` lexical forms, `AuthorisationLevel` `E A B T`, the role and description enumerations,
 *   `String255Type`, and the service fields of `RestrictedServiceType`. A number that is not a safe
 *   JavaScript integer is refused rather than rounded.
 * - **`DataDigest`**: strict base64 (XML whitespace allowed), `SignatureVersion` required
 *   (`A\d{3}`, types XSD l. 34). For **A006 the digest must be exactly 32 bytes**
 *   ({@link VEU_DIGEST_BYTES}); a digest of another signature version is reported as is (1–64
 *   bytes) — the HVE path signs A006 only and checks the length again.
 * - **Element sets are closed in the EBICS namespace.** A child in `urn:org:ebics:H005` that the
 *   type does not declare (an HVZ field inside an HVU answer, `BankSignature` in HVD, which has
 *   `maxOccurs="0"`) is refused, and so is an element in no namespace. Elements in other namespaces
 *   (the types' `##other` wildcards) are ignored; `OriginatorInfo` also admits further EBICS
 *   elements (its wildcard is `##targetNamespace`). A required element missing, or a single element
 *   given twice, is refused. Sequence order is not checked.
 * - **Nothing is defaulted.** Absent optional values are `null` (`isCredit` absent is "not stated",
 *   `Currency` of an HVT amount has no schema default and stays `null`).
 * - **HVT accounts**: the account number is the `AccountNumber` marked `international`, else the
 *   first `AccountNumber`, else the `NationalAccountNumber`; `role` is that element's `Role`. The
 *   bank code is chosen the same way. An `ExecutionDate` with a time zone is reported as its date.
 * - **HVT page**: an answer with more order infos than `NumOrderInfos`, or (for `fetchLimit` > 0)
 *   more than the page's limit, is refused. The offset is not checked against `NumOrderInfos`: the
 *   schema documents it as a sequence number without saying where it starts — **[spec]
 *   unverified**.
 *
 * ## HVS (P2)
 *
 * {@link VeuOrderDataReader.hvsRequestOrderData} writes `HVSRequestOrderData` /
 * `CancelledDataDigest SignatureVersion="A006"` (orders XSD l. 109, 967–981). What an HVS
 * signature covers is **[spec] unverified** (PROVENANCE.md "VEU facts" row 12): nothing calls this
 * builder until that is cited.
 */
import { ClientError, VerificationError } from "../errors.js";
import {
  NS,
  VEU_DIGEST_BYTES,
  VEU_LIMITS,
  XmlSyntaxError,
  veuOrderLabel,
  type CreateVeuOrderDataReader,
  type VeuOrderDataReader,
  type XmlCodec,
  type XmlElement,
} from "../internal/contracts.js";
import type { ContainerType } from "../types.js";
import type {
  VeuAccount,
  VeuAmount,
  VeuDetails,
  VeuOrder,
  VeuOrderInfo,
  VeuOrderRef,
  VeuPage,
  VeuParty,
  VeuService,
  VeuSigner,
  VeuSigningInfo,
  VeuStatus,
} from "../veu/types.js";

const NS_EBICS = NS.H005;

type Mutable<T> = { -readonly [K in keyof T]: T[K] };

/** Deep-freezes plain data. Typed arrays are left as they are (freezing a non-empty one throws). */
function freeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !ArrayBuffer.isView(value) && !Object.isFrozen(value)) {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}

// ---------------------------------------------------------------------------------------------
// Simple types (types XSD unless noted)
// ---------------------------------------------------------------------------------------------

const ORDER_ID_RE = /^[A-Z][A-Z0-9]{3}$/; // OrderIDType l. 971
const ID_RE = /^[a-zA-Z0-9,=]{1,35}$/; // PartnerIDType l. 1056, UserIDType l. 1047
const SIGNATURE_VERSION_RE = /^A\d{3}$/; // SignatureVersionType l. 34
const CURRENCY_RE = /^[A-Z]{3}$/; // CurrencyBaseType l. 58
const UNSIGNED_RE = /^\+?\d+$/; // nonNegativeInteger / positiveInteger lexical form
const DECIMAL_RE = /^[+-]?(?:(\d+)(?:\.(\d*))?|\.(\d+))$/; // xs:decimal lexical form
const DATE_TIME_RE = /^-?(\d{4,})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?$/; // TimestampType l. 1035
const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})(?:Z|[+-]\d{2}:\d{2})?$/; // xs:date
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const XML_WS_RE = /[\t\n\r ]+/g;
const SERVICE_NAME_RE = /^[A-Z0-9]{3}$/; // ServiceNameStringType l. 1856
const SCOPE_RE = /^[A-Z0-9]{2,3}$/; // ScopeStringType l. 1865
const SERVICE_OPTION_RE = /^[A-Z0-9]{3,}$/; // ServiceOptionStringType l. 1871
const MSG_NAME_RE = /^[a-z.0-9]{1,10}$/; // MessageNameStringType l. 1846
const NUM_STRING_RE = /^[0-9]{2,3}$/; // NumStringType l. 1827
const MSG_FORMAT_RE = /^[A-Z0-9]{1,4}$/; // MessageType@format (orders XSD l. 1963)
const ACCOUNT_NUMBER_RE = /^(?:\d{3,10}|[A-Z]{2}\d{2}[A-Za-z0-9]{3,30})$/; // AccountNumberType l. 1073
const BANK_CODE_RE = /^(?:\d{8}|[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)$/; // BankCodeType l. 1082
const CONTAINERS: readonly ContainerType[] = ["SVC", "XML", "ZIP"]; // ContainerStringType l. 1876
const LEVELS: ReadonlySet<string> = new Set(["E", "A", "B", "T"]); // AuthorisationLevelType l. 1500
const ACCOUNT_ROLES: ReadonlySet<string> = new Set(["Originator", "Recipient", "Charges", "Other"]); // AccountNumberRoleType l. 1234
const BANK_CODE_ROLES: ReadonlySet<string> = new Set(["Originator", "Recipient", "Correspondent", "Other"]); // BankCodeRoleType l. 1261
const HOLDER_ROLES: ReadonlySet<string> = new Set(["Originator", "Recipient", "Presenter", "Other"]); // AccountHolderRoleType l. 1288
const DESCRIPTION_TYPES: ReadonlySet<string> = new Set(["Purpose", "Details", "Comment"]); // HVTOrderInfoType (orders XSD l. 1054–)
/** Largest digest accepted for a signature version other than A006 (bytes). */
const MAX_OTHER_DIGEST_BYTES = 64;

// ---------------------------------------------------------------------------------------------
// Element sets (closed in the EBICS namespace)
// ---------------------------------------------------------------------------------------------

const set = (...names: string[]): ReadonlySet<string> => new Set(names);
const SERVICE_CHILDREN = set("ServiceName", "Scope", "ServiceOption", "Container", "MsgName");
const HVU_DETAILS = set("Service", "OrderID", "OrderDataSize", "SigningInfo", "SignerInfo", "OriginatorInfo", "AdditionalOrderInfo");
const HVZ_DETAILS = set(
  ...HVU_DETAILS,
  "DataDigest",
  "OrderDataAvailable",
  "OrderDetailsAvailable",
  "TotalOrders",
  "TotalAmount",
  "Currency",
  "FirstOrderInfo",
);
const SIGNER_CHILDREN = set("PartnerID", "UserID", "Name", "Timestamp", "Permission");
const ORIGINATOR_CHILDREN = set("PartnerID", "UserID", "Name", "Timestamp");
const HVD_CHILDREN = set("DataDigest", "DisplayFile", "OrderDataAvailable", "OrderDataSize", "OrderDetailsAvailable", "SignerInfo");
const HVT_CHILDREN = set("NumOrderInfos", "OrderInfo");
const ORDER_INFO_CHILDREN = set("MsgName", "AccountInfo", "ExecutionDate", "Amount", "Description");
const ACCOUNT_CHILDREN = set("AccountNumber", "NationalAccountNumber", "BankCode", "NationalBankCode", "AccountHolder");

// ---------------------------------------------------------------------------------------------
// The reader
// ---------------------------------------------------------------------------------------------

/** Reads one VEU answer: every check throws `order_data_invalid` labelled with the exchange. */
class Reader {
  constructor(
    readonly xml: XmlCodec,
    readonly label: string,
  ) {}

  fail(message: string, cause?: unknown): never {
    throw new VerificationError("order_data_invalid", `${this.label} order data: ${message}`, {
      order: this.label,
      ...(cause !== undefined && { cause }),
    });
  }

  root(data: Uint8Array, rootName: string): XmlElement {
    if (!(data instanceof Uint8Array)) this.fail("not bytes");
    if (data.byteLength > VEU_LIMITS.maxOrderDataBytes) this.fail(`larger than ${VEU_LIMITS.maxOrderDataBytes} bytes`);
    let root: XmlElement;
    try {
      root = this.xml.parse(data, { maxBytes: VEU_LIMITS.maxOrderDataBytes }).root;
    } catch (cause) {
      if (cause instanceof XmlSyntaxError) this.fail("not well-formed XML or beyond the XML limits", cause);
      throw cause;
    }
    if (root.namespaceUri !== NS_EBICS || root.localName !== rootName) this.fail(`root element is not {${NS_EBICS}}${rootName}`);
    return root;
  }

  /**
   * Refuses a child element in the EBICS namespace outside `allowed` (unless `openEbics`), and any
   * child element in no namespace. Elements of other namespaces are ignored.
   */
  closed(el: XmlElement, allowed: ReadonlySet<string>, openEbics = false): void {
    for (const c of el.children) {
      if (c.type !== "element") continue;
      if (c.namespaceUri === null) this.fail(`${el.localName} has an element in no namespace`);
      if (c.namespaceUri === NS_EBICS && !openEbics && !allowed.has(c.localName)) this.fail(`${el.localName} has an undeclared element ${c.localName}`);
    }
  }

  all(el: XmlElement, name: string): XmlElement[] {
    return this.xml.children(el, NS_EBICS, name);
  }

  opt(el: XmlElement, name: string): XmlElement | null {
    const found = this.all(el, name);
    if (found.length > 1) this.fail(`more than one ${name} in ${el.localName}`);
    return found[0] ?? null;
  }

  req(el: XmlElement, name: string): XmlElement {
    const found = this.opt(el, name);
    if (found === null) this.fail(`${el.localName} has no ${name}`);
    return found;
  }

  /** Text of a simple-content element; an element child (in any namespace) is refused. */
  text(el: XmlElement): string {
    if (el.children.some((c) => c.type === "element")) this.fail(`${el.localName} has element content`);
    return this.xml.text(el);
  }

  /** Whitespace-collapsed text (the `token` / numeric / boolean types collapse whitespace). */
  token(el: XmlElement): string {
    return this.text(el).replace(XML_WS_RE, " ").trim();
  }

  reqToken(el: XmlElement, name: string): string {
    return this.token(this.req(el, name));
  }

  optToken(el: XmlElement, name: string): string | null {
    const c = this.opt(el, name);
    if (c === null) return null;
    const t = this.token(c);
    return t === "" ? null : t;
  }

  attr(el: XmlElement, name: string): string | null {
    const v = this.xml.attribute(el, null, name);
    return v === null ? null : v.replace(XML_WS_RE, " ").trim();
  }

  reqAttr(el: XmlElement, name: string): string {
    const v = this.attr(el, name);
    if (v === null) this.fail(`${el.localName} has no ${name}`);
    return v;
  }

  // --- simple types ---------------------------------------------------------------------------

  match(value: string, re: RegExp, what: string): string {
    if (!re.test(value)) this.fail(`${what} is not of its schema type`);
    return value;
  }

  bool(value: string, what: string): boolean {
    if (value === "true" || value === "1") return true;
    if (value === "false" || value === "0") return false;
    return this.fail(`${what} is not a boolean`);
  }

  /** `nonNegativeInteger` (min 0) or `positiveInteger` (min 1), as a safe integer; optional digit cap. */
  integer(value: string, what: string, min: 0 | 1, maxDigits?: number): number {
    if (!UNSIGNED_RE.test(value)) this.fail(`${what} is not an unsigned integer`);
    const digits = value.replace(/^\+/, "").replace(/^0+(?=\d)/, "");
    if (maxDigits !== undefined && digits.length > maxDigits) this.fail(`${what} has more than ${maxDigits} digits`);
    const n = Number(digits);
    if (!Number.isSafeInteger(n)) this.fail(`${what} is too large`);
    if (n < min) this.fail(`${what} is below ${min}`);
    return n;
  }

  /** `AmountValueType`: decimal, totalDigits 24, fractionDigits 4. Returns the text as written. */
  amount(value: string, what: string): string {
    const m = DECIMAL_RE.exec(value);
    if (!m) this.fail(`${what} is not a decimal`);
    const int = (m[1] ?? "").replace(/^0+/, "");
    const frac = (m[2] ?? m[3] ?? "").replace(/0+$/, "");
    if (frac.length > 4) this.fail(`${what} has more than 4 fraction digits`);
    if (int.length + frac.length > 24) this.fail(`${what} has more than 24 digits`);
    return value;
  }

  dateTime(value: string, what: string): string {
    const m = DATE_TIME_RE.exec(value);
    if (!m || !validDay(m[2], m[3]) || Number(m[4]) > 24 || Number(m[5]) > 59 || Number(m[6]) > 60) this.fail(`${what} is not an xs:dateTime`);
    return value;
  }

  date(value: string, what: string): string {
    const m = DATE_RE.exec(value);
    if (!m || !validDay(m[2], m[3])) this.fail(`${what} is not an xs:date`);
    return `${m[1]}-${m[2]}-${m[3]}`;
  }

  /** Strict base64 (XML whitespace allowed), at most `maxBytes` decoded. A fresh, unshared array. */
  base64(el: XmlElement, what: string, maxBytes: number): Uint8Array {
    const encodedMax = Math.ceil(maxBytes / 3) * 4;
    const raw = this.text(el);
    // Whitespace allowance (line breaks every 64+ characters) before the whitespace is stripped.
    if (raw.length > encodedMax * 2 + 1024) this.fail(`${what} is longer than ${maxBytes} bytes`);
    const s = raw.replace(XML_WS_RE, "");
    if (s.length > encodedMax) this.fail(`${what} is longer than ${maxBytes} bytes`);
    if (s.length % 4 !== 0 || !BASE64_RE.test(s)) this.fail(`${what} is not base64`);
    const decoded = Buffer.from(s, "base64");
    if (decoded.byteLength > maxBytes) this.fail(`${what} is longer than ${maxBytes} bytes`);
    return new Uint8Array(decoded);
  }

  // --- shared structures ----------------------------------------------------------------------

  /** `DataDigestType`: digest + `SignatureVersion`; A006 is exactly 32 bytes. */
  dataDigest(el: XmlElement): { readonly digest: Uint8Array; readonly version: string } {
    const version = this.match(this.reqAttr(el, "SignatureVersion"), SIGNATURE_VERSION_RE, `${el.localName}@SignatureVersion`);
    const digest = this.base64(el, el.localName, MAX_OTHER_DIGEST_BYTES);
    if (digest.byteLength === 0) this.fail(`${el.localName} is empty`);
    if (version === "A006" && digest.byteLength !== VEU_DIGEST_BYTES) this.fail(`${el.localName} for A006 is not ${VEU_DIGEST_BYTES} bytes`);
    return { digest, version };
  }

  /** `RestrictedServiceType` → a VEU service. */
  service(el: XmlElement): VeuService {
    this.closed(el, SERVICE_CHILDREN);
    const spec: Mutable<VeuService> = {
      kind: "btf",
      service: this.match(this.reqToken(el, "ServiceName"), SERVICE_NAME_RE, "ServiceName"),
      msgName: "",
    };
    const scope = this.optToken(el, "Scope");
    if (scope !== null) spec.scope = this.match(scope, SCOPE_RE, "Scope");
    const option = this.optToken(el, "ServiceOption");
    if (option !== null) spec.option = this.match(option, SERVICE_OPTION_RE, "ServiceOption");
    const container = this.opt(el, "Container");
    if (container !== null) {
      const t = this.reqAttr(container, "containerType");
      if (!(CONTAINERS as readonly string[]).includes(t)) this.fail("Container@containerType is not SVC, XML or ZIP");
      spec.container = t as ContainerType;
    }
    const msg = this.req(el, "MsgName");
    spec.msgName = this.msgName(msg);
    const version = this.attr(msg, "version");
    if (version !== null && version !== "") spec.msgVersion = this.match(version, NUM_STRING_RE, "MsgName@version");
    const variant = this.attr(msg, "variant");
    if (variant !== null && variant !== "") spec.msgVariant = this.match(variant, NUM_STRING_RE, "MsgName@variant");
    const format = this.attr(msg, "format");
    if (format !== null && format !== "") spec.msgFormat = this.match(format, MSG_FORMAT_RE, "MsgName@format");
    return spec;
  }

  msgName(el: XmlElement): string {
    return this.match(this.token(el), MSG_NAME_RE, "MsgName");
  }

  /** The common part of `HVUOriginatorInfoType` and `SignerInfoType`. */
  party(el: XmlElement): VeuParty {
    const name = this.opt(el, "Name");
    const nameText = name === null ? "" : this.text(name).trim();
    return {
      partnerId: this.match(this.reqToken(el, "PartnerID"), ID_RE, `${el.localName}/PartnerID`),
      userId: this.match(this.reqToken(el, "UserID"), ID_RE, `${el.localName}/UserID`),
      name: nameText === "" ? null : nameText,
      timestamp: this.dateTime(this.reqToken(el, "Timestamp"), `${el.localName}/Timestamp`),
    };
  }

  originator(el: XmlElement): VeuParty {
    this.closed(el, ORIGINATOR_CHILDREN, true); // wildcard ##targetNamespace (orders XSD l. 1281–)
    return this.party(el);
  }

  signers(parent: XmlElement): VeuSigner[] {
    const list = this.all(parent, "SignerInfo");
    if (list.length > VEU_LIMITS.maxSigners) this.fail(`more than ${VEU_LIMITS.maxSigners} SignerInfo in ${parent.localName}`);
    return list.map((s) => {
      this.closed(s, SIGNER_CHILDREN);
      const level = this.reqAttr(this.req(s, "Permission"), "AuthorisationLevel");
      if (!LEVELS.has(level)) this.fail("Permission@AuthorisationLevel is not E, A, B or T");
      return { ...this.party(s), authorisationLevel: level };
    });
  }

  signing(el: XmlElement): VeuSigningInfo {
    return {
      ready: this.bool(this.reqAttr(el, "readyToBeSigned"), "SigningInfo@readyToBeSigned"),
      required: this.integer(this.reqAttr(el, "NumSigRequired"), "SigningInfo@NumSigRequired", 1),
      done: this.integer(this.reqAttr(el, "NumSigDone"), "SigningInfo@NumSigDone", 0),
    };
  }

  /** A required XSD boolean element (`OrderDataAvailable`, `OrderDetailsAvailable`). */
  reqBool(el: XmlElement, name: string): boolean {
    return this.bool(this.reqToken(el, name), name);
  }

  /** `OrderDataSize` (`positiveInteger`). */
  dataSize(el: XmlElement): number {
    return this.integer(this.reqToken(el, "OrderDataSize"), "OrderDataSize", 1);
  }
}

function validDay(month: string | undefined, day: string | undefined): boolean {
  const mo = Number(month);
  const d = Number(day);
  return mo >= 1 && mo <= 12 && d >= 1 && d <= 31;
}

// ---------------------------------------------------------------------------------------------
// HVZ / HVU
// ---------------------------------------------------------------------------------------------

function parseOrder(r: Reader, source: "HVZ" | "HVU", el: XmlElement): VeuOrder {
  r.closed(el, source === "HVZ" ? HVZ_DETAILS : HVU_DETAILS);
  const service = r.service(r.req(el, "Service"));
  const orderId = r.match(r.reqToken(el, "OrderID"), ORDER_ID_RE, "OrderID");
  const dataSize = r.dataSize(el);
  const signing = r.signing(r.req(el, "SigningInfo"));
  const signers = r.signers(el);
  const originator = r.originator(r.req(el, "OriginatorInfo"));
  const additional = r.opt(el, "AdditionalOrderInfo");
  let additionalInfo: string | null = null;
  if (additional !== null) {
    const raw = r.text(additional);
    if (raw.length > 255) r.fail("AdditionalOrderInfo is longer than 255 characters");
    additionalInfo = raw.trim() === "" ? null : raw.trim();
  }

  let dataDigest: Uint8Array | null = null;
  let signatureVersion: string | null = null;
  let dataAvailable: boolean | null = null;
  let detailsAvailable: boolean | null = null;
  let totalOrders: number | null = null;
  let totalAmount: VeuAmount | null = null;
  let currency: string | null = null;
  if (source === "HVZ") {
    const d = r.dataDigest(r.req(el, "DataDigest"));
    dataDigest = d.digest;
    signatureVersion = d.version;
    dataAvailable = r.reqBool(el, "OrderDataAvailable");
    detailsAvailable = r.reqBool(el, "OrderDetailsAvailable");
    const total = r.optToken(el, "TotalOrders");
    if (total !== null) totalOrders = r.integer(total, "TotalOrders", 0);
    const amount = r.opt(el, "TotalAmount");
    if (amount !== null) {
      const isCredit = r.attr(amount, "isCredit");
      totalAmount = {
        value: r.amount(r.token(amount), "TotalAmount"),
        isCredit: isCredit === null ? null : r.bool(isCredit, "TotalAmount@isCredit"),
      };
    }
    const cur = r.optToken(el, "Currency");
    if (cur !== null) currency = r.match(cur, CURRENCY_RE, "Currency");
    // FirstOrderInfo (orders XSD l. 1430–) is allowed and not reported: VeuOrder has no field for it.
  }

  return {
    source,
    orderId,
    partnerId: originator.partnerId,
    service,
    dataDigest,
    signatureVersion,
    dataSize,
    dataAvailable,
    detailsAvailable,
    signing,
    signers,
    originator,
    additionalInfo,
    totalOrders,
    totalAmount,
    currency,
  };
}

function parseOverview(xml: XmlCodec, source: "HVZ" | "HVU", data: Uint8Array): readonly VeuOrder[] {
  const r = new Reader(xml, veuOrderLabel(source));
  const root = r.root(data, `${source}ResponseOrderData`);
  r.closed(root, set("OrderDetails"));
  const details = r.all(root, "OrderDetails");
  if (details.length === 0) r.fail("no OrderDetails");
  if (details.length > VEU_LIMITS.maxOrders) r.fail(`more than ${VEU_LIMITS.maxOrders} OrderDetails`);
  return freeze(details.map((d) => parseOrder(r, source, d)));
}

// ---------------------------------------------------------------------------------------------
// HVD
// ---------------------------------------------------------------------------------------------

function copyRef(ref: VeuOrderRef): VeuOrderRef {
  return { orderId: ref.orderId, partnerId: ref.partnerId, service: { ...ref.service } };
}

function parseStatus(xml: XmlCodec, ref: VeuOrderRef, data: Uint8Array): VeuStatus {
  const r = new Reader(xml, veuOrderLabel("HVD", ref));
  const root = r.root(data, "HVDResponseOrderData");
  if (r.all(root, "BankSignature").length > 0) r.fail("BankSignature is present (maxOccurs 0)");
  r.closed(root, HVD_CHILDREN);
  const d = r.dataDigest(r.req(root, "DataDigest"));
  const displayFile = r.base64(r.req(root, "DisplayFile"), "DisplayFile", VEU_LIMITS.maxDisplayFileBytes);
  return freeze({
    order: copyRef(ref),
    dataDigest: d.digest,
    signatureVersion: d.version,
    displayFile,
    dataAvailable: r.reqBool(root, "OrderDataAvailable"),
    dataSize: r.dataSize(root),
    detailsAvailable: r.reqBool(root, "OrderDetailsAvailable"),
    signers: r.signers(root),
  });
}

// ---------------------------------------------------------------------------------------------
// HVT
// ---------------------------------------------------------------------------------------------

/** The element marked `international="true"` among `primary`, else the first of `primary`, else the first of `fallback`. */
function pick(r: Reader, primary: XmlElement[], fallback: XmlElement[]): XmlElement | null {
  const intl = primary.find((e) => {
    const v = r.attr(e, "international");
    return v !== null && r.bool(v, `${e.localName}@international`);
  });
  return intl ?? primary[0] ?? fallback[0] ?? null;
}

function checkRole(r: Reader, el: XmlElement, roles: ReadonlySet<string>): string {
  const role = r.reqAttr(el, "Role");
  if (!roles.has(role)) r.fail(`${el.localName}@Role is outside its enumeration`);
  return role;
}

function parseAccount(r: Reader, el: XmlElement): VeuAccount {
  r.closed(el, ACCOUNT_CHILDREN);
  const numbers = r.all(el, "AccountNumber");
  const national = r.all(el, "NationalAccountNumber");
  if (numbers.length + national.length === 0) r.fail("AccountInfo has no account number");
  if (numbers.length + national.length > 2) r.fail("AccountInfo has more than 2 account numbers");
  for (const n of numbers) {
    r.match(r.token(n), ACCOUNT_NUMBER_RE, "AccountNumber");
    checkRole(r, n, ACCOUNT_ROLES);
  }
  for (const n of national) {
    const t = r.text(n).trim();
    if (t === "" || t.length > 40) r.fail("NationalAccountNumber is not of its schema type");
    r.reqAttr(n, "format");
    checkRole(r, n, ACCOUNT_ROLES);
  }
  const codes = r.all(el, "BankCode");
  const nationalCodes = r.all(el, "NationalBankCode");
  if (codes.length + nationalCodes.length > 2) r.fail("AccountInfo has more than 2 bank codes");
  for (const c of codes) {
    r.match(r.token(c), BANK_CODE_RE, "BankCode");
    checkRole(r, c, BANK_CODE_ROLES);
  }
  for (const c of nationalCodes) {
    const t = r.text(c).trim();
    if (t === "" || t.length > 30) r.fail("NationalBankCode is not of its schema type");
    r.reqAttr(c, "format");
    checkRole(r, c, BANK_CODE_ROLES);
  }
  const holder = r.opt(el, "AccountHolder");
  if (holder !== null) checkRole(r, holder, HOLDER_ROLES);

  const number = pick(r, numbers, national);
  const code = pick(r, codes, nationalCodes);
  const holderText = holder === null ? "" : r.text(holder).trim();
  return {
    role: number === null ? null : r.reqAttr(number, "Role"),
    accountNumber: number === null ? null : r.text(number).trim(),
    bankCode: code === null ? null : r.text(code).trim(),
    holder: holderText === "" ? null : holderText,
  };
}

function parseOrderInfo(r: Reader, el: XmlElement): VeuOrderInfo {
  r.closed(el, ORDER_INFO_CHILDREN);
  const msg = r.opt(el, "MsgName");
  const accounts = r.all(el, "AccountInfo");
  if (accounts.length < 2 || accounts.length > 3) r.fail("OrderInfo does not have 2 or 3 AccountInfo");
  const date = r.optToken(el, "ExecutionDate");
  const amountEl = r.req(el, "Amount");
  const isCredit = r.attr(amountEl, "isCredit");
  const cur = r.attr(amountEl, "Currency");
  const descriptions = r.all(el, "Description");
  if (descriptions.length > 4) r.fail("OrderInfo has more than 4 Description");
  return {
    msgName: msg === null ? null : r.msgName(msg),
    accounts: accounts.map((a) => parseAccount(r, a)),
    executionDate: date === null ? null : r.date(date, "ExecutionDate"),
    amount: {
      value: r.amount(r.token(amountEl), "Amount"),
      isCredit: isCredit === null ? null : r.bool(isCredit, "Amount@isCredit"),
      currency: cur === null ? null : r.match(cur, CURRENCY_RE, "Amount@Currency"),
    },
    descriptions: descriptions.map((d) => {
      const type = r.reqAttr(d, "Type");
      if (!DESCRIPTION_TYPES.has(type)) r.fail("Description@Type is not Purpose, Details or Comment");
      return { type: type as "Purpose" | "Details" | "Comment", text: r.text(d) };
    }),
  };
}

function parseDetails(xml: XmlCodec, ref: VeuOrderRef, page: VeuPage, data: Uint8Array): VeuDetails {
  const r = new Reader(xml, veuOrderLabel("HVT", ref));
  const root = r.root(data, "HVTResponseOrderData");
  r.closed(root, HVT_CHILDREN);
  const total = r.integer(r.reqToken(root, "NumOrderInfos"), "NumOrderInfos", 0, 10);
  const infos = r.all(root, "OrderInfo");
  if (infos.length === 0) r.fail("no OrderInfo");
  if (infos.length > VEU_LIMITS.maxOrderInfos) r.fail(`more than ${VEU_LIMITS.maxOrderInfos} OrderInfo`);
  if (infos.length > total) r.fail("more OrderInfo than NumOrderInfos");
  if (page.limit > 0 && infos.length > page.limit) r.fail("more OrderInfo than the page's fetchLimit");
  return freeze({
    order: copyRef(ref),
    total,
    page: { offset: page.offset, limit: page.limit },
    items: infos.map((i) => parseOrderInfo(r, i)),
  });
}

// ---------------------------------------------------------------------------------------------
// HVS request order data (P2)
// ---------------------------------------------------------------------------------------------

function hvsRequestOrderData(xml: XmlCodec, cancelledDigest: Uint8Array): Uint8Array {
  if (!(cancelledDigest instanceof Uint8Array) || cancelledDigest.byteLength !== VEU_DIGEST_BYTES) {
    throw new ClientError("invalid_options", `HVS: the cancelled digest must be ${VEU_DIGEST_BYTES} bytes`, { sent: false, order: "HVS" });
  }
  const root = xml.element("HVSRequestOrderData", {
    namespaceUri: NS_EBICS,
    namespaces: [{ prefix: null, uri: NS_EBICS }],
    children: [
      xml.element("CancelledDataDigest", {
        namespaceUri: NS_EBICS,
        attributes: { SignatureVersion: "A006" },
        children: [Buffer.from(cancelledDigest).toString("base64")],
      }),
    ],
  });
  return xml.serialize(xml.document(root));
}

// ---------------------------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------------------------

/** Creates the VEU order-data reader. */
export const createVeuOrderDataReader: CreateVeuOrderDataReader = ({ xml }) =>
  Object.freeze({
    parseOverview: (order, data) => parseOverview(xml, order, data),
    parseStatus: (ref, data) => parseStatus(xml, ref, data),
    parseDetails: (ref, page, data) => parseDetails(xml, ref, page, data),
    hvsRequestOrderData: (cancelledDigest) => hvsRequestOrderData(xml, cancelledDigest),
  } satisfies VeuOrderDataReader);
