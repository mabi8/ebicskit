/**
 * Package L — key-management orders: the HEV exchange, INI / HIA order data, HPB order data.
 * Contract: {@link CreateKeyManagementOrders} in `src/internal/contracts.ts`.
 *
 * Sources: the EBICS specification and XSDs (H000 `ebics_hev.xsd`; H005 `ebics_orders_H005.xsd`,
 * `ebics_signature_S002.xsd`; H004 `ebics_orders_H004.xsd`, `ebics_signature_S001.xsd`), XML-DSig
 * for `ds:X509Data` / `ds:RSAKeyValue`. Layout adapted from ebics-client-php (MIT, pinned commit
 * 6f6d430): `src/Orders/INI.php`, `src/Orders/HIA.php`, `src/Handlers/OrderDataHandler.php`,
 * `src/Handlers/OrderDataHandlerV2.php` — element order, the lower-case `encoding="utf-8"`
 * declaration and trailing newline libxml2 writes, the issuer's common name in `X509IssuerName`
 * and the decimal `X509SerialNumber`. The INI / HIA order data is checked byte for byte against
 * that library through the oracle's golden vectors.
 *
 * The forms (profile `keyManagement`):
 *
 * | protocol | form | each `…PubKeyInfo` holds |
 * |---|---|---|
 * | H005 | `x509-self-signed`, `x509-ca` | `ds:X509Data` (issuer serial + certificate) |
 * | H004 | `rsa-key-value` | `PubKeyValue` (`ds:RSAKeyValue` + `TimeStamp`) |
 * | H004 | `x509` | `ds:X509Data`, then `PubKeyValue` |
 *
 * HPB is read in either form, in both protocols: a certificate, a key value, or both — and when
 * both are present they must be the same key. Which key is *trusted* is not decided here: HPB is
 * unsigned, so its keys only ever become pending, and a person activates them against the letter.
 */
import { X509Certificate, type KeyObject } from "node:crypto";
import { ClientError, describeReturnCode, TechnicalError, VerificationError } from "../errors.js";
import {
  NS,
  XmlSyntaxError,
  type CreateKeyManagementOrders,
  type Crypto,
  type HpbKeys,
  type KeyManagementOrders,
  type KeyOrderDataInput,
  type KeyStore,
  type SignaturePublicKey,
  type SubscriberKeyRecord,
  type XmlCodec,
  type XmlElement,
} from "../internal/contracts.js";
import type { KeyManagementForm } from "../profiles/schema.js";
import type { ProtocolVersion, SupportedVersion } from "../types.js";

/** The declaration libxml2 (and so the reference) writes; part of the byte-equal order data. */
const ORDER_DATA_DECLARATION = '<?xml version="1.0" encoding="utf-8"?>\n';

/** Namespace of the INI order data (`SignaturePubKeyOrderData`) per protocol. */
const SIGNATURE_NS: Readonly<Record<ProtocolVersion, string>> = { H005: NS.S002, H004: NS.S001 };
/** Namespace of HIA / HPB order data per protocol. */
const ORDER_NS: Readonly<Record<ProtocolVersion, string>> = { H005: NS.H005, H004: NS.H004 };

/** Which forms each protocol has (mirrors the profile schema). */
const FORMS: Readonly<Record<ProtocolVersion, readonly KeyManagementForm[]>> = {
  H005: ["x509-self-signed", "x509-ca"],
  H004: ["rsa-key-value", "x509"],
};

const hpbError = (message: string, cause?: unknown): VerificationError =>
  new VerificationError("order_data_invalid", `HPB order data: ${message}`, {
    phase: "key-management",
    order: "HPB",
    ...(cause !== undefined && { cause }),
  });

const hevError = (code: "order_data_invalid" | "not_ebics_response", message: string, cause?: unknown): VerificationError =>
  new VerificationError(code, `HEV response: ${message}`, { phase: "key-management", order: "HEV", ...(cause !== undefined && { cause }) });

/** XML whitespace, as it may appear inside `base64Binary` content. */
const XML_WS = /[\t\n\r ]+/g;

/** Strict base64 (standard alphabet, padded); `null` if the text is not that, or empty. */
function strictBase64(text: string): Uint8Array | null {
  const s = text.replace(XML_WS, "");
  if (s.length === 0 || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  const out = Buffer.from(s, "base64");
  // Round trip: refuses non-canonical trailing bits.
  return out.toString("base64") === s ? new Uint8Array(out) : null;
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");

/** Creates the key-management order-data builders and readers. */
export const createKeyManagementOrders: CreateKeyManagementOrders = ({ crypto, xml, keys }) => {
  const orders: KeyManagementOrders = {
    hevRequest(hostId) {
      const root = xml.element("ebicsHEVRequest", {
        namespaceUri: NS.H000,
        namespaces: [{ prefix: null, uri: NS.H000 }],
        children: [xml.element("HostID", { namespaceUri: NS.H000, children: [hostId] })],
      });
      return xml.serialize(xml.document(root));
    },

    parseHevResponse(body) {
      return parseHev(xml, body);
    },

    iniOrderData(input, signatureKey) {
      return iniDocument(input, signatureKey);
    },

    // VEU F3 (VQ): INI never needed the private half, so a key held as public facts only goes
    // through the same function and yields the same bytes for the same public key + certificate.
    iniOrderDataFromPublicKey(input, signatureKey) {
      return iniDocument(input, signatureKey);
    },

    hiaOrderData(input, pair) {
      return hiaDocument(input, pair);
    },

    parseHpbOrderData(protocol, data) {
      return parseHpb(xml, crypto, keys, protocol, data);
    },
  };

  /** `SignaturePubKeyOrderData` for the A006 key; reads its `version`, `publicKey` and `certificate` only. */
  function iniDocument(input: KeyOrderDataInput, signatureKey: PublicKeyFacts): Uint8Array {
    checkForm(input);
    expectVersion(signatureKey, "A006", "INI signature key");
    const ns = SIGNATURE_NS[input.protocol];
    const el = (name: string, children: (XmlElement | string)[]) => xml.element(name, { namespaceUri: ns, children });
    const root = xml.element("SignaturePubKeyOrderData", {
      namespaceUri: ns,
      namespaces: [
        { prefix: null, uri: ns },
        { prefix: "ds", uri: NS.DS },
      ],
      children: [
        el("SignaturePubKeyInfo", [...keyParts(xml, crypto, input, ns, signatureKey), el("SignatureVersion", ["A006"])]),
        el("PartnerID", [input.partnerId]),
        el("UserID", [input.userId]),
      ],
    });
    return orderDataBytes(xml, root);
  }

  /** `HIARequestOrderData` for the X002 and E002 keys. */
  function hiaDocument(input: KeyOrderDataInput, pair: { readonly authentication: SubscriberKeyRecord; readonly encryption: SubscriberKeyRecord }): Uint8Array {
    checkForm(input);
    expectVersion(pair.authentication, "X002", "HIA authentication key");
    expectVersion(pair.encryption, "E002", "HIA encryption key");
    const ns = ORDER_NS[input.protocol];
    const el = (name: string, children: (XmlElement | string)[]) => xml.element(name, { namespaceUri: ns, children });
    const root = xml.element("HIARequestOrderData", {
      namespaceUri: ns,
      namespaces: [
        { prefix: null, uri: ns },
        { prefix: "ds", uri: NS.DS },
      ],
      children: [
        el("AuthenticationPubKeyInfo", [...keyParts(xml, crypto, input, ns, pair.authentication), el("AuthenticationVersion", ["X002"])]),
        el("EncryptionPubKeyInfo", [...keyParts(xml, crypto, input, ns, pair.encryption), el("EncryptionVersion", ["E002"])]),
        el("PartnerID", [input.partnerId]),
        el("UserID", [input.userId]),
      ],
    });
    return orderDataBytes(xml, root);
  }

  return Object.freeze(orders);
};

// =============================================================================================
// INI / HIA
// =============================================================================================

function checkForm(input: KeyOrderDataInput): void {
  if (!FORMS[input.protocol].includes(input.form)) {
    throw new ClientError(
      "invalid_profile",
      `key-management form ${input.form} does not exist for ${input.protocol} (allowed: ${FORMS[input.protocol].join(", ")})`,
      { sent: false },
    );
  }
}

/**
 * What INI / HIA read of a key — never its private half. A {@link SubscriberKeyRecord} and an
 * external {@link SignaturePublicKey} are both one.
 */
type PublicKeyFacts = Pick<SubscriberKeyRecord, "version" | "publicKey" | "certificate"> | SignaturePublicKey;

/** A key in the wrong slot is a bug of the caller, not a condition: a plain Error. */
function expectVersion(key: PublicKeyFacts, version: SubscriberKeyRecord["version"], what: string): void {
  if (key.version !== version) throw new Error(`${what} must be an ${version} key, got ${key.version}`);
}

/** The key's presentation inside its `…PubKeyInfo`, per form. */
function keyParts(xml: XmlCodec, crypto: Crypto, input: KeyOrderDataInput, ns: string, key: PublicKeyFacts): XmlElement[] {
  const parts: XmlElement[] = [];
  if (input.form !== "rsa-key-value") {
    if (key.certificate === null) {
      throw new ClientError("keys_missing", `key-management form ${input.form} needs a certificate for the ${key.version} key; the keyring holds none`, {
        sent: false,
      });
    }
    parts.push(x509Data(xml, key.certificate));
  }
  if (input.form === "rsa-key-value" || input.form === "x509") {
    const c = crypto.publicComponents(key.publicKey);
    const ds = (name: string, children: (XmlElement | string)[]) => xml.element(`ds:${name}`, { namespaceUri: NS.DS, children });
    parts.push(
      xml.element("PubKeyValue", {
        namespaceUri: ns,
        children: [
          ds("RSAKeyValue", [ds("Modulus", [b64(c.modulus)]), ds("Exponent", [b64(c.exponent)])]),
          xml.element("TimeStamp", { namespaceUri: ns, children: [utcSeconds(input.timestamp)] }),
        ],
      }),
    );
  }
  return parts;
}

/**
 * `ds:X509Data` as the reference writes it: `X509IssuerSerial` (issuer common name, decimal serial)
 * and the certificate's DER in base64 on one line.
 */
function x509Data(xml: XmlCodec, der: Uint8Array): XmlElement {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(der);
  } catch (cause) {
    throw new ClientError("keys_missing", "the keyring's certificate is not a readable X.509 certificate", { sent: false, cause });
  }
  const ds = (name: string, children: (XmlElement | string)[]) => xml.element(`ds:${name}`, { namespaceUri: NS.DS, children });
  return ds("X509Data", [
    ds("X509IssuerSerial", [ds("X509IssuerName", [issuerName(cert)]), ds("X509SerialNumber", [BigInt(`0x${cert.serialNumber}`).toString(10)])]),
    ds("X509Certificate", [b64(der)]),
  ]);
}

/**
 * The issuer's first common name, as ebics-client-php writes `X509IssuerName` (XML-DSig would have
 * the whole distinguished name; the reference, and so the byte-equal test, has the CN). An issuer
 * without a CN falls back to its whole name, attributes joined by ", ".
 */
function issuerName(cert: X509Certificate): string {
  const lines = cert.issuer.split("\n").filter((l) => l.length > 0);
  const cn = lines.find((l) => l.startsWith("CN="));
  return cn !== undefined ? cn.slice(3) : lines.join(", ");
}

/** `YYYY-MM-DDTHH:MM:SSZ`, UTC, no fraction (the reference's `TimeStamp`). */
function utcSeconds(d: Date): string {
  return `${d.toISOString().slice(0, 19)}Z`;
}

function orderDataBytes(xml: XmlCodec, root: XmlElement): Uint8Array {
  const body = Buffer.from(xml.serialize(root, { declaration: false }));
  return new Uint8Array(Buffer.concat([Buffer.from(ORDER_DATA_DECLARATION, "utf8"), body, Buffer.from("\n", "utf8")]));
}

// =============================================================================================
// HEV
// =============================================================================================

function parseHev(xml: XmlCodec, body: Uint8Array): readonly SupportedVersion[] {
  let root: XmlElement;
  try {
    root = xml.parse(body).root;
  } catch (cause) {
    if (cause instanceof XmlSyntaxError) throw hevError("not_ebics_response", "not well-formed XML", cause);
    throw cause;
  }
  if (root.namespaceUri !== NS.H000 || root.localName !== "ebicsHEVResponse") {
    throw hevError("not_ebics_response", `root element is not {${NS.H000}}ebicsHEVResponse`);
  }
  const rcEl = xml.path(root, NS.H000, ["SystemReturnCode", "ReturnCode"]);
  if (rcEl === null) throw hevError("order_data_invalid", "SystemReturnCode/ReturnCode is missing");
  const code = xml.text(rcEl).trim();
  if (!/^\d{6}$/.test(code)) throw hevError("order_data_invalid", "ReturnCode is not six digits");
  if (describeReturnCode(code, "header").severity === "error") {
    const rt = xml.path(root, NS.H000, ["SystemReturnCode", "ReportText"]);
    throw new TechnicalError(code, rt === null ? "" : xml.text(rt), { phase: "key-management", order: "HEV" });
  }
  return Object.freeze(
    xml.children(root, NS.H000, "VersionNumber").map((v) => {
      const protocol = (xml.attribute(v, null, "ProtocolVersion") ?? "").trim();
      const version = xml.text(v).trim();
      if (protocol === "" || version === "") throw hevError("order_data_invalid", "VersionNumber without ProtocolVersion or version");
      return Object.freeze({ protocol, version });
    }),
  );
}

// =============================================================================================
// HPB
// =============================================================================================

function parseHpb(
  xml: XmlCodec,
  crypto: Crypto,
  keys: Pick<KeyStore, "publicKeyFromCertificate">,
  protocol: ProtocolVersion,
  data: Uint8Array,
): HpbKeys {
  const ns = ORDER_NS[protocol];
  let root: XmlElement;
  try {
    root = xml.parse(data).root;
  } catch (cause) {
    if (cause instanceof XmlSyntaxError) throw hpbError("not well-formed XML", cause);
    throw cause;
  }
  if (root.namespaceUri !== ns || root.localName !== "HPBResponseOrderData") {
    throw hpbError(`root element is not {${ns}}HPBResponseOrderData`);
  }
  const one = (name: string): XmlElement => {
    const found = xml.children(root, ns, name);
    const [first] = found;
    if (found.length !== 1 || first === undefined) throw hpbError(`expected exactly one ${name}, found ${found.length}`);
    return first;
  };
  const authentication = readBankKey(xml, crypto, keys, ns, one("AuthenticationPubKeyInfo"), "AuthenticationVersion", "X002");
  const encryption = readBankKey(xml, crypto, keys, ns, one("EncryptionPubKeyInfo"), "EncryptionVersion", "E002");
  return Object.freeze({ authentication, encryption });
}

/** The single child `name` of `el`, `null` if absent; more than one is an error. */
function single(xml: XmlCodec, el: XmlElement, ns: string, name: string, what: string): XmlElement | null {
  const found = xml.children(el, ns, name);
  if (found.length > 1) throw hpbError(`${what}: more than one ${name}`);
  return found[0] ?? null;
}

function readBankKey(
  xml: XmlCodec,
  crypto: Crypto,
  keys: Pick<KeyStore, "publicKeyFromCertificate">,
  ns: string,
  info: XmlElement,
  versionName: string,
  expected: "X002" | "E002",
): HpbKeys["authentication"] {
  const what = info.localName;
  const versionEl = single(xml, info, ns, versionName, what);
  const version = versionEl === null ? "" : xml.text(versionEl).trim();
  if (version !== expected) throw hpbError(`${what}: ${versionName} must be ${expected}`);

  // Certificate form.
  let certificate: Uint8Array | null = null;
  let fromCertificate: KeyObject | null = null;
  const x509 = single(xml, info, NS.DS, "X509Data", what);
  if (x509 !== null) {
    const certEl = single(xml, x509, NS.DS, "X509Certificate", what);
    if (certEl === null) throw hpbError(`${what}: ds:X509Data without ds:X509Certificate`);
    certificate = strictBase64(xml.text(certEl));
    if (certificate === null) throw hpbError(`${what}: ds:X509Certificate is not base64`);
    try {
      fromCertificate = keys.publicKeyFromCertificate(certificate);
    } catch (cause) {
      if (cause instanceof VerificationError) throw hpbError(`${what}: the certificate is not a usable RSA certificate`, cause);
      throw cause;
    }
  }

  // Key-value form. `PubKeyValue` is in the order namespace (H004 always; H005 only from a bank
  // that departs from the H005 schema, which requires X509Data — read the same way).
  let fromKeyValue: KeyObject | null = null;
  const pkv = single(xml, info, ns, "PubKeyValue", what);
  if (pkv !== null) {
    const kv = single(xml, pkv, NS.DS, "RSAKeyValue", what);
    if (kv === null) throw hpbError(`${what}: PubKeyValue without ds:RSAKeyValue`);
    const component = (name: string): Uint8Array => {
      const el = single(xml, kv, NS.DS, name, what);
      const bytes = el === null ? null : strictBase64(xml.text(el));
      if (bytes === null) throw hpbError(`${what}: ds:${name} is missing or not base64`);
      return bytes;
    };
    const modulus = component("Modulus");
    const exponent = component("Exponent");
    try {
      fromKeyValue = crypto.publicKeyFromComponents({ modulus, exponent });
    } catch (cause) {
      throw hpbError(`${what}: ds:RSAKeyValue is not a usable RSA key`, cause);
    }
  }

  const publicKey = fromCertificate ?? fromKeyValue;
  if (publicKey === null) throw hpbError(`${what}: neither a certificate nor a key value`);
  if (fromCertificate !== null && fromKeyValue !== null && !sameKey(fromCertificate, fromKeyValue)) {
    throw hpbError(`${what}: the certificate and the key value are different keys`);
  }
  return Object.freeze({ publicKey, certificate, version });
}

function sameKey(a: KeyObject, b: KeyObject): boolean {
  return a.export({ format: "der", type: "spki" }).equals(b.export({ format: "der", type: "spki" }));
}
