/**
 * Package VB acceptance: the H005 VEU requests (veu-plan § 6 row VB).
 *
 * - Every HVZ / HVU / HVD / HVT download initialisation and every HVE initialisation is XSD-valid
 *   against the EBICS 3.0 schema (`test/fixtures/xsd/H005`, xmllint-wasm); the S002 document
 *   around an external signature is valid against `ebics_signature_S002.xsd`.
 * - The frame is the core builder's (`request.ts`, which is checked differentially against
 *   ebics-client-php): a VEU download initialisation is structurally equal to an HTD download
 *   initialisation from the same context once `OrderDetails`, `DigestValue` and `SignatureValue`
 *   are blanked; an HVE initialisation likewise to a BTU upload initialisation. So VEU adds
 *   `OrderDetails` and nothing else to the frame the oracle checks.
 * - `AuthSignature` verifies independently (node:crypto, RSASSA-PKCS1-v1_5 SHA-256 over the
 *   canonical `SignedInfo`; `DigestValue` = SHA-256 of the authenticated subtrees).
 * - § 1 of the plan: the HVE path takes the signature as bytes — `userSignatureData` writes the
 *   given bytes and computes nothing (byte-equal to the core S002 builder fed the same value), and
 *   the builder works with a crypto object that has no `signA006` at all.
 * - Input outside the schema is refused before anything is built: caller fields are `ClientError`
 *   `invalid_options` (`sent: false`); a bug inside the library (digest length, segment count,
 *   an order this builder does not make) is a plain `Error`.
 */
import { createPrivateKey, createPublicKey, constants, verify as nodeVerify, type KeyObject } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { validateXML } from "xmllint-wasm";
import { beforeAll, describe, expect, test } from "vitest";
import { ClientError } from "../../errors.js";
import {
  keyringInternals,
  NS,
  type ActivatedBankKeySet,
  type RequestContext,
  type SubscriberKeyRecord,
  type VeuDownloadInitParams,
  type VeuSignatureInitParams,
  type XmlDocument,
  type XmlElement,
  type XmlNode,
} from "../../internal/contracts.js";
import { realCrypto, realKeyStore, realXml, veuCrypto } from "../../internal/wire.js";
import type { VeuOrderRef } from "../../veu/types.js";
import { loadKeyIndex, loadKeyPem } from "../../../test/oracle/vectors.js";
import { createH005RequestBuilder } from "./request.js";
import { createH005UserSignature } from "./user-signature.js";
import { createVeuRequestBuilder } from "./veu-request.js";

const crypto = realCrypto();
const xml = realXml();
/** The VEU builder gets crypto WITHOUT signA006, as the wiring builds it (§ 1). */
const veu = createVeuRequestBuilder({ crypto: veuCrypto(crypto), xml });
const core = createH005RequestBuilder({ crypto, xml });
const T = 120_000;

// ---------------------------------------------------------------------------------------------
// Fixtures (synthetic: the repository's test keys, made-up IDs)
// ---------------------------------------------------------------------------------------------

interface Keys {
  readonly authentication: SubscriberKeyRecord;
  readonly authenticationPublic: KeyObject;
  readonly bank: ActivatedBankKeySet;
}

const pemToDer = (pem: string): Uint8Array => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
let keys: Keys;
let ctx: RequestContext;

beforeAll(async () => {
  const idx = await loadKeyIndex();
  const info = (l: string) => {
    const k = idx.keys.find((x) => x.name === `rsa-2048-${l}`);
    if (!k) throw new Error(`no test key rsa-2048-${l}`);
    return k;
  };
  const priv = async (l: string) => createPrivateKey(await loadKeyPem(`rsa-2048-${l}`));
  const authPriv = await priv("b");
  const ring = await realKeyStore().createKeyring({ passphrase: "veu-request-test" });
  const internals = keyringInternals(ring);
  internals.setPendingBankKeys(
    {
      authentication: { version: "X002", publicKey: createPublicKey(await priv("d")), certificate: pemToDer(info("d").certificate) },
      encryption: { version: "E002", publicKey: createPublicKey(await priv("e")), certificate: pemToDer(info("e").certificate) },
    },
    new Date("2026-03-01T00:00:00Z"),
  );
  internals.activateBankKeys(
    { authentication: info("d").certificateHash, encryption: info("e").certificateHash },
    "certificate",
    new Date("2026-03-02T00:00:00Z"),
  );
  keys = {
    authentication: { version: "X002", privateKey: authPriv, publicKey: createPublicKey(authPriv), certificate: pemToDer(info("b").certificate) },
    authenticationPublic: createPublicKey(authPriv),
    bank: internals.activatedBankKeys(),
  };
  ctx = {
    hostId: "SYNTHHOST",
    partnerId: "PARTNER1",
    userId: "USER0001",
    product: { name: "ebicskit test", language: "en" },
    nonce: new Uint8Array(16).map((_, i) => 0xa0 + i),
    timestamp: new Date("2026-12-09T10:00:00.000Z"),
    authenticationKey: keys.authentication,
    bankKeys: keys.bank,
  };
}, T);

const XSD_DIR = new URL("../../../test/fixtures/xsd/H005/", import.meta.url);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((f) => f.endsWith(".xsd"))
  .map((f) => ({ fileName: f, contents: readFileSync(new URL(f, XSD_DIR), "utf8") }));

async function xsdErrors(doc: Uint8Array, schemaFile = "ebics_H005.xsd"): Promise<string[]> {
  const main = xsdFiles.find((f) => f.fileName === schemaFile);
  if (!main) throw new Error(`no schema ${schemaFile}`);
  const r = await validateXML({
    xml: [{ fileName: "request.xml", contents: Buffer.from(doc).toString("utf8") }],
    schema: [main],
    preload: xsdFiles.filter((f) => f !== main),
  });
  return r.valid ? [] : r.errors.map((e) => e.message);
}

// ---------------------------------------------------------------------------------------------
// Tree helpers (test-side only)
// ---------------------------------------------------------------------------------------------

function must<V>(v: V | null | undefined): V {
  if (v === null || v === undefined) throw new Error("expected a value");
  return v;
}
const asText = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");

function findAll(el: XmlElement, pred: (e: XmlElement) => boolean, out: XmlElement[] = []): XmlElement[] {
  if (pred(el)) out.push(el);
  for (const c of el.children) if (c.type === "element") findAll(c, pred, out);
  return out;
}
function find(doc: XmlDocument, local: string, ns: string = NS.H005): XmlElement {
  const e = findAll(doc.root, (x) => x.namespaceUri === ns && x.localName === local)[0];
  if (!e) throw new Error(`no ${local}`);
  return e;
}
const childNames = (el: XmlElement): string[] => el.children.flatMap((c) => (c.type === "element" ? [c.localName] : []));
const attr = (el: XmlElement, name: string): string | null => xml.attribute(el, null, name);

function blanked(el: XmlElement, blank: readonly string[]): XmlElement {
  const children: XmlNode[] = blank.includes(el.localName) ? [] : el.children.map((c) => (c.type === "element" ? blanked(c, blank) : c));
  return { ...el, children };
}
const canonicalBlanked = (doc: Uint8Array, blank: readonly string[]): string =>
  asText(xml.canonicalize(xml.document(blanked(xml.parse(doc).root, blank))));

/** Verifies `AuthSignature` with node:crypto and the X002 public key, independently of the builder. */
function authSignatureVerifies(bytes: Uint8Array): boolean {
  const doc = xml.parse(bytes);
  const digest = crypto.sha256(xml.canonicalize(doc, { subtrees: (e) => attr(e, "authenticate") === "true" }));
  if (xml.text(find(doc, "DigestValue", NS.DS)) !== b64(digest)) return false;
  const signedInfo = xml.canonicalize(doc, { subtrees: (e) => e.namespaceUri === NS.DS && e.localName === "SignedInfo" });
  const value = Buffer.from(xml.text(find(doc, "SignatureValue", NS.DS)), "base64");
  return nodeVerify("sha256", signedInfo, { key: keys.authenticationPublic, padding: constants.RSA_PKCS1_PADDING }, value);
}

const REF: VeuOrderRef = {
  orderId: "A0B1",
  partnerId: "PARTNER2",
  service: { kind: "btf", service: "SCT", scope: "DE", msgName: "pain.001", msgVersion: "09", container: "ZIP" },
};

const DIGEST = new Uint8Array(32).map((_, i) => i * 7);

function hveParams(over: Partial<VeuSignatureInitParams> = {}): VeuSignatureInitParams {
  return {
    order: "HVE",
    ref: REF,
    encryptedUserSignature: new Uint8Array(64).fill(0x5a),
    encryptedTransactionKey: new Uint8Array(256).fill(0x3c),
    dataDigest: DIGEST,
    numSegments: 0,
    ...over,
  };
}

function refusal(fn: () => unknown): ClientError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(ClientError);
    return e as ClientError;
  }
  throw new Error("expected a refusal");
}

// ---------------------------------------------------------------------------------------------
// Download initialisations: HVZ / HVU / HVD / HVT
// ---------------------------------------------------------------------------------------------

describe("VEU download initialisations", { timeout: T }, () => {
  const cases: [string, VeuDownloadInitParams][] = [
    ["HVZ, no filter", { order: "HVZ", serviceFilter: [] }],
    ["HVU, no filter", { order: "HVU", serviceFilter: [] }],
    [
      "HVZ, two filters",
      {
        order: "HVZ",
        serviceFilter: [
          { service: "SCT", scope: "DE", option: "URG", container: "ZIP", msgName: "pain.001", msgVersion: "09", msgVariant: "001", msgFormat: "XML" },
          { msgName: "pain.008" },
        ],
      },
    ],
    ["HVU, one empty filter entry (matches anything)", { order: "HVU", serviceFilter: [{}] }],
    ["HVD", { order: "HVD", ref: REF }],
    ["HVT, single transactions", { order: "HVT", ref: REF, completeOrderData: false, fetchLimit: 100, fetchOffset: 0 }],
    ["HVT, complete order data", { order: "HVT", ref: { ...REF, service: { kind: "btf", service: "SDD", msgName: "pain.008" } }, completeOrderData: true, fetchLimit: 0, fetchOffset: 9999999999 }],
  ];

  test.each(cases)("%s is XSD-valid and its AuthSignature verifies", async (_name, params) => {
    const bytes = veu.downloadInit(ctx, params);
    expect(await xsdErrors(bytes)).toEqual([]);
    expect(authSignatureVerifies(bytes)).toBe(true);
    const doc = xml.parse(bytes);
    expect(doc.root.localName).toBe("ebicsRequest");
    expect(xml.text(find(doc, "AdminOrderType"))).toBe(params.order);
    expect(xml.text(find(doc, "TransactionPhase"))).toBe("Initialisation");
    expect(findAll(doc.root, (e) => e.localName === "NumSegments")).toEqual([]);
    expect(childNames(find(doc, "body"))).toEqual([]);
  });

  test("HVZ / HVU write their filters in the schema's ServiceType order", () => {
    const doc = xml.parse(veu.downloadInit(ctx, must(cases[2])[1]));
    const params = find(doc, "HVZOrderParams");
    expect(childNames(params)).toEqual(["ServiceFilter", "ServiceFilter"]);
    const [f, g] = params.children.filter((c): c is XmlElement => c.type === "element");
    const first = must(f);
    expect(childNames(first)).toEqual(["ServiceName", "Scope", "ServiceOption", "Container", "MsgName"]);
    const msg = find(xml.document(first), "MsgName");
    expect([xml.text(msg), attr(msg, "version"), attr(msg, "variant"), attr(msg, "format")]).toEqual(["pain.001", "09", "001", "XML"]);
    expect(attr(find(xml.document(first), "Container"), "containerType")).toBe("ZIP");
    expect(childNames(must(g))).toEqual(["MsgName"]);
  });

  test("HVZ with no filter writes an empty HVZOrderParams (the element is required)", () => {
    const doc = xml.parse(veu.downloadInit(ctx, { order: "HVZ", serviceFilter: [] }));
    expect(childNames(find(doc, "OrderDetails"))).toEqual(["AdminOrderType", "HVZOrderParams"]);
    expect(childNames(find(doc, "HVZOrderParams"))).toEqual([]);
  });

  test("HVD / HVT carry HVRequestStructure: PartnerID, Service, OrderID", () => {
    const hvd = xml.parse(veu.downloadInit(ctx, { order: "HVD", ref: REF }));
    const p = find(hvd, "HVDOrderParams");
    expect(childNames(p)).toEqual(["PartnerID", "Service", "OrderID"]);
    expect(xml.text(find(hvd, "PartnerID"))).toBe(ctx.partnerId); // the header's own
    expect(xml.text(find(xml.document(p), "PartnerID"))).toBe("PARTNER2"); // the originator's
    expect(xml.text(find(hvd, "OrderID"))).toBe("A0B1");
    expect(childNames(find(xml.document(p), "Service"))).toEqual(["ServiceName", "Scope", "Container", "MsgName"]);

    const hvt = xml.parse(veu.downloadInit(ctx, { order: "HVT", ref: REF, completeOrderData: true, fetchLimit: 5, fetchOffset: 10 }));
    const t = find(hvt, "HVTOrderParams");
    expect(childNames(t)).toEqual(["PartnerID", "Service", "OrderID", "OrderFlags"]);
    const flags = find(xml.document(t), "OrderFlags");
    expect([attr(flags, "completeOrderData"), attr(flags, "fetchLimit"), attr(flags, "fetchOffset")]).toEqual(["true", "5", "10"]);
  });

  test("the frame is the core download initialisation's: equal to HTD once OrderDetails and the signature are blanked", () => {
    const blank = ["OrderDetails", "DigestValue", "SignatureValue"];
    const htd = core.downloadInit(ctx, { order: { kind: "admin", type: "HTD" } });
    for (const [, params] of cases) {
      expect(canonicalBlanked(veu.downloadInit(ctx, params), blank)).toBe(canonicalBlanked(htd, blank));
    }
  });

  test("deterministic for a fixed nonce and timestamp", () => {
    const p: VeuDownloadInitParams = { order: "HVD", ref: REF };
    expect(Buffer.from(veu.downloadInit(ctx, p)).equals(Buffer.from(veu.downloadInit(ctx, p)))).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------
// HVE initialisation
// ---------------------------------------------------------------------------------------------

describe("HVE initialisation (signature only)", { timeout: T }, () => {
  test.each([0, 1])("NumSegments %i: XSD-valid, AuthSignature verifies", async (numSegments) => {
    const bytes = veu.signatureInit(ctx, hveParams({ numSegments }));
    expect(await xsdErrors(bytes)).toEqual([]);
    expect(authSignatureVerifies(bytes)).toBe(true);
    const doc = xml.parse(bytes);
    expect(xml.text(find(doc, "NumSegments"))).toBe(String(numSegments));
  });

  test("carries the given bytes: HVEOrderParams, DataEncryptionInfo, SignatureData, DataDigest A006", () => {
    const p = hveParams();
    const doc = xml.parse(veu.signatureInit(ctx, p));
    expect(xml.text(find(doc, "AdminOrderType"))).toBe("HVE");
    expect(childNames(find(doc, "OrderDetails"))).toEqual(["AdminOrderType", "HVEOrderParams"]);
    expect(childNames(find(doc, "HVEOrderParams"))).toEqual(["PartnerID", "Service", "OrderID"]);
    expect(childNames(find(doc, "DataTransfer"))).toEqual(["DataEncryptionInfo", "SignatureData", "DataDigest"]);
    expect(xml.text(find(doc, "TransactionKey"))).toBe(b64(p.encryptedTransactionKey));
    expect(xml.text(find(doc, "SignatureData"))).toBe(b64(p.encryptedUserSignature));
    expect(attr(find(doc, "SignatureData"), "authenticate")).toBe("true");
    expect(attr(find(doc, "DataEncryptionInfo"), "authenticate")).toBe("true");
    const dd = find(doc, "DataDigest");
    expect([xml.text(dd), attr(dd, "SignatureVersion")]).toEqual([b64(DIGEST), "A006"]);
    expect(findAll(doc.root, (e) => e.localName === "OrderData")).toEqual([]);
  });

  test("the frame is the core upload initialisation's: equal to BTU once OrderDetails and the signature are blanked", () => {
    const p = hveParams({ numSegments: 1 });
    const btu = core.uploadInit(ctx, {
      order: { kind: "btf", service: "SCT", msgName: "pain.001" },
      encryptedTransactionKey: p.encryptedTransactionKey,
      encryptedUserSignature: p.encryptedUserSignature,
      numSegments: 1,
      dataDigest: p.dataDigest,
    });
    const blank = ["OrderDetails", "DigestValue", "SignatureValue"];
    expect(canonicalBlanked(veu.signatureInit(ctx, p), blank)).toBe(canonicalBlanked(btu, blank));
  });

  test("refuses what is not an HVE, a digest that is not 32 bytes, a bad segment count, empty payloads", () => {
    expect(() => veu.signatureInit(ctx, hveParams({ order: "HVS" as "HVE" }))).toThrow(/HVE/);
    expect(() => veu.signatureInit(ctx, hveParams({ dataDigest: new Uint8Array(31) }))).toThrow(/32 bytes/);
    expect(() => veu.signatureInit(ctx, hveParams({ dataDigest: new Uint8Array(33) }))).toThrow(/32 bytes/);
    expect(() => veu.signatureInit(ctx, hveParams({ numSegments: -1 }))).toThrow(/numSegments/);
    expect(() => veu.signatureInit(ctx, hveParams({ numSegments: 1.5 }))).toThrow(/numSegments/);
    expect(() => veu.signatureInit(ctx, hveParams({ encryptedUserSignature: new Uint8Array(0) }))).toThrow(/signature/);
    expect(() => veu.signatureInit(ctx, hveParams({ encryptedTransactionKey: new Uint8Array(0) }))).toThrow(/transaction key/);
    for (const thrown of [
      () => veu.signatureInit(ctx, hveParams({ dataDigest: new Uint8Array(31) })),
      () => veu.signatureInit(ctx, hveParams({ order: "HVS" as "HVE" })),
    ]) {
      expect(thrown).not.toThrow(ClientError);
    }
  });

  test("needs the X002 key and the activated bank keys, like every ebicsRequest", () => {
    const { authenticationKey: _a, ...noAuth } = ctx;
    expect(() => veu.signatureInit(noAuth, hveParams())).toThrow(/X002/);
    const { bankKeys: _b, ...noBank } = ctx;
    expect(() => veu.downloadInit(noBank, { order: "HVZ", serviceFilter: [] })).toThrow(/bank keys/);
  });
});

// ---------------------------------------------------------------------------------------------
// § 1: the user signature is built from bytes
// ---------------------------------------------------------------------------------------------

describe("userSignatureData: S002 around a signature made elsewhere", { timeout: T }, () => {
  test("XSD-valid, the given bytes as SignatureValue, nothing computed", async () => {
    const signature = new Uint8Array(256).map((_, i) => 255 - i);
    const bytes = veu.userSignatureData({ signature, partnerId: "PARTNER1", userId: "USER0001" });
    expect(await xsdErrors(bytes, "ebics_signature_S002.xsd")).toEqual([]);
    const doc = xml.parse(bytes);
    expect(doc.root.namespaceUri).toBe(NS.S002);
    expect(childNames(find(doc, "OrderSignatureData", NS.S002))).toEqual(["SignatureVersion", "SignatureValue", "PartnerID", "UserID"]);
    expect(xml.text(find(doc, "SignatureValue", NS.S002))).toBe(b64(signature));
  });

  test("byte-equal to the core S002 builder's document carrying the same signature value", async () => {
    const pair = await crypto.generateRsaKeyPair(2048);
    const coreDoc = createH005UserSignature({ crypto, xml }).build({
      orderData: new TextEncoder().encode("<synthetic/>"),
      signatureKey: { version: "A006", privateKey: pair.privateKey, publicKey: pair.publicKey, certificate: null },
      signatureClass: "transport",
      partnerId: "PARTNER1",
      userId: "USER0001",
    });
    const value = new Uint8Array(Buffer.from(xml.text(find(xml.parse(coreDoc), "SignatureValue", NS.S002)), "base64"));
    const ours = veu.userSignatureData({ signature: value, partnerId: "PARTNER1", userId: "USER0001" });
    expect(asText(ours)).toBe(asText(coreDoc));
  });

  test("works with a crypto object that has no signA006 and never reaches for one", () => {
    const touched: string[] = [];
    const spy = new Proxy(veuCrypto(crypto), {
      get(target, prop, receiver) {
        touched.push(String(prop));
        return Reflect.get(target, prop, receiver) as unknown;
      },
    });
    const b = createVeuRequestBuilder({ crypto: spy, xml });
    expect("signA006" in veuCrypto(crypto)).toBe(false);
    b.userSignatureData({ signature: new Uint8Array(256), partnerId: "PARTNER1", userId: "USER0001" });
    expect(touched).toEqual([]);
    b.signatureInit(ctx, hveParams());
    expect(touched).not.toContain("signA006");
    expect(touched).not.toContain("generateRsaKeyPair");
  });

  test("refuses a signature that cannot be an A006 value and IDs outside the schema", () => {
    expect(() => veu.userSignatureData({ signature: new Uint8Array(0), partnerId: "PARTNER1", userId: "USER0001" })).toThrow(/signature/);
    expect(() => veu.userSignatureData({ signature: new Uint8Array(100), partnerId: "PARTNER1", userId: "USER0001" })).toThrow(/signature/);
    expect(() => veu.userSignatureData({ signature: new Uint8Array(513), partnerId: "PARTNER1", userId: "USER0001" })).toThrow(/signature/);
    expect(() => veu.userSignatureData({ signature: "AAAA" as unknown as Uint8Array, partnerId: "PARTNER1", userId: "USER0001" })).toThrow(/signature/);
    const e = refusal(() => veu.userSignatureData({ signature: new Uint8Array(256), partnerId: "BAD ID", userId: "USER0001" }));
    expect([e.code, e.sent]).toEqual(["invalid_options", false]);
    const u = refusal(() => veu.userSignatureData({ signature: new Uint8Array(256), partnerId: "PARTNER1", userId: "" }));
    expect([u.code, u.sent]).toEqual(["invalid_options", false]);
  });

  test("the builder is frozen and its HVE methods take exactly the documented parameters", () => {
    expect(Object.isFrozen(veu)).toBe(true);
    expect(veu.protocol).toBe("H005");
    expect(veu.signatureInit.length).toBe(2);
    expect(veu.userSignatureData.length).toBe(1);
  });
});

// ---------------------------------------------------------------------------------------------
// Caller input outside the schema
// ---------------------------------------------------------------------------------------------

describe("refusals before anything is built", () => {
  const bad: [string, () => unknown][] = [
    ["order ID too short", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, orderId: "A01" } })],
    ["order ID starting with a digit", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, orderId: "1ABC" } })],
    ["order ID lower case", () => veu.signatureInit(ctx, hveParams({ ref: { ...REF, orderId: "a0b1" } }))],
    ["originator partner ID with a space", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, partnerId: "PART NER" } })],
    ["originator partner ID too long", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, partnerId: "P".repeat(36) } })],
    ["service without msgName", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, service: { kind: "btf", service: "SCT" } as never } })],
    ["service without service name", () => veu.signatureInit(ctx, hveParams({ ref: { ...REF, service: { kind: "btf", msgName: "pain.001" } as never } }))],
    ["service name lower case", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, service: { kind: "btf", service: "sct", msgName: "pain.001" } } })],
    ["container not ZIP/XML/SVC", () => veu.downloadInit(ctx, { order: "HVD", ref: { ...REF, service: { ...REF.service, container: "TAR" as "ZIP" } } })],
    ["filter msgName upper case", () => veu.downloadInit(ctx, { order: "HVZ", serviceFilter: [{ msgName: "PAIN.001" }] })],
    ["filter msgVersion without msgName", () => veu.downloadInit(ctx, { order: "HVU", serviceFilter: [{ service: "SCT", msgVersion: "09" }] })],
    ["filter not an array", () => veu.downloadInit(ctx, { order: "HVZ", serviceFilter: undefined as never })],
    ["fetchLimit negative", () => veu.downloadInit(ctx, { order: "HVT", ref: REF, completeOrderData: false, fetchLimit: -1, fetchOffset: 0 })],
    ["fetchOffset not an integer", () => veu.downloadInit(ctx, { order: "HVT", ref: REF, completeOrderData: false, fetchLimit: 1, fetchOffset: 0.5 })],
    ["fetchLimit over ten digits", () => veu.downloadInit(ctx, { order: "HVT", ref: REF, completeOrderData: false, fetchLimit: 1e10, fetchOffset: 0 })],
    ["completeOrderData not a boolean", () => veu.downloadInit(ctx, { order: "HVT", ref: REF, completeOrderData: "yes" as never, fetchLimit: 1, fetchOffset: 0 })],
  ];

  test.each(bad)("%s → invalid_options, sent: false", (_name, fn) => {
    const e = refusal(fn);
    expect(e.code).toBe("invalid_options");
    expect(e.sent).toBe(false);
    expect(e.issues.length).toBeGreaterThan(0);
  });

  test("an order this builder does not make is a bug, not a caller error", () => {
    for (const order of ["HVE", "HVS", "BTD", "HTD"]) {
      const fn = () => veu.downloadInit(ctx, { order, serviceFilter: [] } as never);
      expect(fn).toThrow(/not a VEU download/);
      expect(fn).not.toThrow(ClientError);
    }
  });
});
