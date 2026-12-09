/**
 * Package P acceptance, requests: H004 (EBICS 2.5) requests and the S001 user signature — the
 * same differential set as package J's, against the oracle's H004 vectors.
 *
 * - Every request is XSD-valid against the EBICS 2.5 schema (`test/fixtures/xsd/H004`, xmllint-wasm).
 * - For every H004 `build-request` golden vector (`test/vectors/build-request/h004.json`) the
 *   request built from the same inputs is structurally equal (inclusive C14N of both documents) to
 *   ebics-client-php's, and `DigestValue`, `SignatureValue` and the canonical `SignedInfo` are
 *   byte-equal. The parts of an upload that are random by design (RSA-encrypted transaction key,
 *   PSS user signature) are taken from the oracle's request and fed in, so the authenticated bytes
 *   are the same.
 * - The S001 user signature has the oracle's structure; its A006 signature is PSS over
 *   SHA-256(order data) (contracts.ts pins it), and so is the oracle's.
 * - Order types and attributes: DZHNN by default in both directions, OZHNN only when asked for and
 *   only on uploads; key-management and VEU order types are refused, nothing sent.
 *
 * Normalisation for the structural comparison, and nothing else: ebics-client-php adds an
 * `xsi:schemaLocation` attribute (not EBICS, not authenticated) to the root; it is removed from the
 * oracle's document before both are canonicalised. Compressed order data (INI / HIA) is compared
 * after inflating: Node's zlib and PHP's produce different (equally valid) deflate streams.
 */
import { createHash, createPrivateKey, createPublicKey, constants, verify as nodeVerify, type KeyObject } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { validateXML } from "xmllint-wasm";
import { beforeAll, describe, expect, test } from "vitest";
import { ClientError } from "../../errors.js";
import {
  keyringInternals,
  NS,
  type ActivatedBankKeySet,
  type RequestContext,
  type SubscriberKeyRecord,
  type UploadInitParams,
  type XmlDocument,
  type XmlElement,
  type XmlNode,
} from "../../internal/contracts.js";
import { realCrypto, realKeyStore, realXml } from "../../internal/wire.js";
import type { OrderSpec, OrderTypeSpec } from "../../types.js";
import type { BuildRequestInput } from "../../../test/harness/oracle.js";
import type { VectorCase } from "../../../test/harness/vectors.js";
import { loadKeyIndex, loadKeyPem, loadVectors } from "../../../test/oracle/vectors.js";
import { createH004RequestBuilder, createH004UserSignature } from "./index.js";

const crypto = realCrypto();
const xml = realXml();
const builder = createH004RequestBuilder({ crypto, xml });
const userSignature = createH004UserSignature({ crypto, xml });
const XSI = "http://www.w3.org/2001/XMLSchema-instance";
/** What ebics-client-php calls itself when a vector gives no product. */
const PHP_PRODUCT = { name: "Ebics client PHP", language: "en" } as const;
const T = 120_000;

// ---------------------------------------------------------------------------------------------
// Fixtures: keys, bank keys activated through the real key store (key-value form), the schemas
// ---------------------------------------------------------------------------------------------

type Bits = 2048 | 3072 | 4096;
interface KeySet {
  readonly signature: SubscriberKeyRecord;
  readonly authentication: SubscriberKeyRecord;
  readonly encryption: SubscriberKeyRecord;
  readonly bank: ActivatedBankKeySet;
  /** The same bank keys, activated with their certificates attached (x509 form). */
  readonly bankWithCertificates: ActivatedBankKeySet;
}

const pemToDer = (pem: string): Uint8Array => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
const keySets = new Map<Bits, KeySet>();

async function keysFor(bits: Bits): Promise<KeySet> {
  const have = keySets.get(bits);
  if (have) return have;
  const idx = await loadKeyIndex();
  const info = (l: string) => {
    const k = idx.keys.find((x) => x.name === `rsa-${bits}-${l}`);
    if (!k) throw new Error(`no test key rsa-${bits}-${l}`);
    return k;
  };
  const priv = async (l: string) => createPrivateKey(await loadKeyPem(`rsa-${bits}-${l}`));
  // H004 key-value form: no certificates on the subscriber's keys.
  const sub = async (l: string, version: "A006" | "X002" | "E002"): Promise<SubscriberKeyRecord> => {
    const p = await priv(l);
    return { version, privateKey: p, publicKey: createPublicKey(p), certificate: null };
  };
  const bankAuth = createPublicKey(await priv("d"));
  const bankEnc = createPublicKey(await priv("e"));
  const activate = async (withCertificates: boolean) => {
    // ActivatedBankKeySet only through the key store (test/contracts/bank-keys.test.ts).
    const ring = await realKeyStore().createKeyring({ passphrase: "h004-request-test" });
    const internals = keyringInternals(ring);
    internals.setPendingBankKeys(
      {
        authentication: { version: "X002", publicKey: bankAuth, certificate: withCertificates ? pemToDer(info("d").certificate) : null },
        encryption: { version: "E002", publicKey: bankEnc, certificate: withCertificates ? pemToDer(info("e").certificate) : null },
      },
      new Date("2026-03-01T00:00:00Z"),
    );
    internals.activateBankKeys(
      { authentication: info("d").publicKeyHash, encryption: info("e").publicKeyHash },
      "public-key",
      new Date("2026-03-02T00:00:00Z"),
    );
    return internals.activatedBankKeys();
  };
  const set: KeySet = {
    signature: await sub("a", "A006"),
    authentication: await sub("b", "X002"),
    encryption: await sub("c", "E002"),
    bank: await activate(false),
    bankWithCertificates: await activate(true),
  };
  keySets.set(bits, set);
  return set;
}

const XSD_DIR = new URL("../../../test/fixtures/xsd/H004/", import.meta.url);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((f) => f.endsWith(".xsd"))
  .map((f) => ({ fileName: f, contents: readFileSync(new URL(f, XSD_DIR), "utf8") }));

async function xsdErrors(doc: Uint8Array | string, schemaFile = "ebics_H004.xsd"): Promise<string[]> {
  const main = xsdFiles.find((f) => f.fileName === schemaFile);
  if (!main) throw new Error(`no schema ${schemaFile}`);
  const contents = typeof doc === "string" ? doc : Buffer.from(doc).toString("utf8");
  const r = await validateXML({ xml: [{ fileName: "request.xml", contents }], schema: [main], preload: xsdFiles.filter((f) => f !== main) });
  return r.valid ? [] : r.errors.map((e) => e.message);
}

// ---------------------------------------------------------------------------------------------
// Tree helpers for the comparison (test-side only)
// ---------------------------------------------------------------------------------------------

function must<V>(v: V | null | undefined): V {
  if (v === null || v === undefined) throw new Error("expected a value");
  return v;
}
const asText = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
const unb64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64"));

function findAll(el: XmlElement, pred: (e: XmlElement) => boolean, out: XmlElement[] = []): XmlElement[] {
  if (pred(el)) out.push(el);
  for (const c of el.children) if (c.type === "element") findAll(c, pred, out);
  return out;
}
function find(doc: XmlDocument, ns: string, local: string): XmlElement | null {
  return findAll(doc.root, (e) => e.namespaceUri === ns && e.localName === local)[0] ?? null;
}
function textOf(doc: XmlDocument, ns: string, local: string): string | null {
  const e = find(doc, ns, local);
  return e ? xml.text(e) : null;
}
const elementNames = (el: XmlElement | null): string[] =>
  (el?.children ?? []).filter((n): n is XmlElement => n.type === "element").map((n) => n.localName);

interface Normalise {
  /** Also drop the `xmlns:xsi` declaration (S001 documents, where it serves only schemaLocation). */
  readonly dropXsiDeclaration?: boolean;
  /** Elements (by local name) whose text is emptied before comparing. */
  readonly blank?: readonly string[];
}

function normalised(el: XmlElement, n: Normalise, isRoot: boolean): XmlElement {
  const attributes = isRoot ? el.attributes.filter((a) => !(a.namespaceUri === XSI && a.localName === "schemaLocation")) : el.attributes;
  const namespaces = isRoot && n.dropXsiDeclaration ? el.namespaces.filter((d) => d.prefix !== "xsi") : el.namespaces;
  const children: XmlNode[] = n.blank?.includes(el.localName)
    ? []
    : el.children.map((c) => (c.type === "element" ? normalised(c, n, false) : c));
  return { ...el, attributes, namespaces, children };
}

/** Inclusive C14N of the whole document after {@link Normalise}. */
function canonical(input: Uint8Array | string, n: Normalise = {}): string {
  const doc = xml.parse(input);
  return asText(xml.canonicalize(xml.document(normalised(doc.root, n, true))));
}

function signedInfoC14n(doc: XmlDocument): Uint8Array {
  return xml.canonicalize(doc, { subtrees: (e) => e.namespaceUri === NS.DS && e.localName === "SignedInfo" });
}

// ---------------------------------------------------------------------------------------------
// From a vector to the builder call
// ---------------------------------------------------------------------------------------------

type Case = VectorCase<"build-request">;

function ctxFor(input: BuildRequestInput, keys: KeySet): RequestContext {
  return {
    hostId: input.host.hostId,
    partnerId: input.subscriber.partnerId,
    userId: input.subscriber.userId,
    product: input.product ?? PHP_PRODUCT,
    nonce: new Uint8Array(Buffer.from(input.nonce, "hex")),
    timestamp: new Date(input.timestamp),
    authenticationKey: keys.authentication,
    bankKeys: keys.bank,
  };
}

const bitsOf = (input: BuildRequestInput): Bits =>
  Number(/rsa-(\d+)-/.exec(String(input.keys.authentication?.privateKey ?? input.keys.signature?.privateKey))?.[1]) as Bits;

function orderTypeOf(input: BuildRequestInput): OrderTypeSpec {
  const p = input.params;
  if (!p?.orderType) throw new Error("vector without orderType");
  return { kind: "orderType", orderType: p.orderType, ...(p.orderAttribute ? { attribute: p.orderAttribute } : {}) };
}

interface Built {
  readonly bytes: Uint8Array;
  readonly orderData?: Uint8Array;
}
const built = new Map<string, Promise<Built>>();

/** Builds the request the vector describes (once per case: the builder is deterministic here). */
function buildFor(c: Case): Promise<Built> {
  let b = built.get(c.name);
  if (!b) {
    b = buildFresh(c);
    built.set(c.name, b);
  }
  return b;
}

/** Builds the request the vector describes; returns it with the order data it carries, if any. */
async function buildFresh(c: Case): Promise<Built> {
  const input = c.input;
  const keys = await keysFor(bitsOf(input));
  const ctx = ctxFor(input, keys);
  const php = xml.parse(c.output.xml);
  const p = input.params ?? {};
  const range = p.range ? { range: { from: p.range.from, to: p.range.to } } : {};
  switch (input.order) {
    case "INI":
    case "HIA": {
      const orderData = new Uint8Array(inflateSync(unb64(textOf(php, NS.H004, "OrderData") ?? "")));
      return { bytes: builder.keyManagement(ctx, input.order, orderData), orderData };
    }
    case "HPB":
      return { bytes: builder.hpb(ctx) };
    case "HAA":
    case "HTD":
    case "HKD":
    case "HPD":
    case "HAC":
      return { bytes: builder.downloadInit(ctx, { order: { kind: "admin", type: input.order }, ...range }) };
    case "BTD":
      return { bytes: builder.downloadInit(ctx, { order: orderTypeOf(input), ...range }) };
    case "BTU": {
      const data = unb64(p.data ?? "");
      return {
        bytes: builder.uploadInit(ctx, {
          order: orderTypeOf(input),
          // Random by design in the oracle (PKCS#1 v1.5 padding, PSS salt): taken from its request.
          encryptedTransactionKey: unb64(textOf(php, NS.H004, "TransactionKey") ?? ""),
          encryptedUserSignature: unb64(textOf(php, NS.H004, "SignatureData") ?? ""),
          numSegments: 1,
          dataDigest: crypto.sha256(data),
        }),
      };
    }
    case "TRANSFER_DOWNLOAD":
      return { bytes: builder.transfer(ctx, "download", { transactionId: p.transactionId ?? "", segmentNumber: p.segmentNumber ?? 0, lastSegment: p.lastSegment ?? false }) };
    case "TRANSFER_UPLOAD":
      return {
        bytes: builder.transfer(ctx, "upload", {
          transactionId: p.transactionId ?? "",
          segmentNumber: p.segmentNumber ?? 0,
          lastSegment: p.lastSegment ?? false,
          segment: unb64(textOf(php, NS.H004, "OrderData") ?? ""),
        }),
      };
    case "RECEIPT":
      return { bytes: builder.receipt(ctx, p.transactionId ?? "", p.receiptPositive ?? true) };
    default:
      throw new Error(`vector order ${input.order} is not package P's`);
  }
}

// ---------------------------------------------------------------------------------------------
// Differential against the oracle
// ---------------------------------------------------------------------------------------------

const vectors = await loadVectors("build-request", "h004");
const pCases = vectors.cases.filter((c) => c.input.order !== "HEV");

describe("H004 requests against the ebics-client-php oracle", { timeout: T }, () => {
  beforeAll(async () => {
    for (const bits of [2048, 3072, 4096] as const) await keysFor(bits);
  }, T);

  test("the vectors cover at least 12 orders, all of them H004", () => {
    expect(pCases.every((c) => c.input.protocol === "H004")).toBe(true);
    const orders = new Set(pCases.map((c) => c.input.order));
    expect([...orders].sort()).toEqual(
      ["BTD", "BTU", "HAA", "HAC", "HIA", "HKD", "HPB", "HPD", "HTD", "INI", "RECEIPT", "TRANSFER_DOWNLOAD", "TRANSFER_UPLOAD"].sort(),
    );
    expect(orders.size).toBeGreaterThanOrEqual(12);
  });

  test("deterministic: the same inputs give the same bytes", async () => {
    for (const c of pCases.filter((x) => ["HPB", "BTD", "BTU"].includes(x.input.order))) {
      expect(Buffer.from((await buildFresh(c)).bytes)).toEqual(Buffer.from((await buildFresh(c)).bytes));
    }
  });

  for (const c of pCases) {
    describe(c.name, () => {
      test("XSD-valid", async () => {
        const { bytes } = await buildFor(c);
        expect(await xsdErrors(bytes)).toEqual([]);
      });

      test("structurally equal to the oracle after C14N", async () => {
        const { bytes, orderData } = await buildFor(c);
        const keyMgmt = c.input.order === "INI" || c.input.order === "HIA";
        const n: Normalise = keyMgmt ? { blank: ["OrderData"] } : {};
        expect(canonical(bytes, n)).toBe(canonical(c.output.xml, n));
        if (keyMgmt) {
          const mine = textOf(xml.parse(bytes), NS.H004, "OrderData") ?? "";
          expect(new Uint8Array(inflateSync(unb64(mine)))).toEqual(orderData);
        }
      });

      if (c.output.signatureValue !== undefined) {
        test("DigestValue, SignatureValue and canonical SignedInfo byte-equal", async () => {
          const doc = xml.parse((await buildFor(c)).bytes);
          expect(textOf(doc, NS.DS, "DigestValue")).toBe(c.output.digestValue);
          expect(textOf(doc, NS.DS, "SignatureValue")).toBe(c.output.signatureValue);
          expect(b64(signedInfoC14n(doc))).toBe(c.output.signedInfoC14n);
        });

        test("self-consistent: digest over the authenticated nodes, signature verifies in node:crypto", async () => {
          const doc = xml.parse((await buildFor(c)).bytes);
          const auth = xml.canonicalize(doc, { subtrees: (e) => xml.attribute(e, null, "authenticate") === "true" });
          expect(textOf(doc, NS.DS, "DigestValue")).toBe(createHash("sha256").update(auth).digest("base64"));
          const pub = (await keysFor(bitsOf(c.input))).authentication.publicKey;
          const sig = Buffer.from(textOf(doc, NS.DS, "SignatureValue") ?? "", "base64");
          expect(nodeVerify("sha256", signedInfoC14n(doc), { key: pub, padding: constants.RSA_PKCS1_PADDING }, sig)).toBe(true);
        });
      } else {
        test("unsigned: no AuthSignature, ebicsUnsecuredRequest, OrderAttribute DZNNN", async () => {
          const doc = xml.parse((await buildFor(c)).bytes);
          expect(find(doc, NS.H004, "AuthSignature")).toBeNull();
          expect(doc.root.localName).toBe("ebicsUnsecuredRequest");
          expect(textOf(doc, NS.H004, "OrderAttribute")).toBe("DZNNN");
        });
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------
// User signature (S001)
// ---------------------------------------------------------------------------------------------

/** AES-128-CBC zero IV with EBICS padding, then zlib: the oracle's SignatureData, opened independently. */
function openSignatureData(encrypted: Uint8Array, transactionKey: Uint8Array): Uint8Array {
  return crypto.inflate(crypto.decryptOrderData(transactionKey, encrypted), 1 << 20);
}

const pssVerify = (pub: KeyObject, message: Uint8Array, sig: Uint8Array): boolean =>
  nodeVerify("sha256", message, { key: pub, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);

describe("H004 user signature (S001)", { timeout: T }, () => {
  const btus = vectors.cases.filter((c) => c.input.order === "BTU");

  test("the vectors hold BTU cases with a fixed transaction key", () => {
    expect(btus.length).toBeGreaterThanOrEqual(2);
    expect(btus.every((c) => typeof c.input.params?.transactionKey === "string")).toBe(true);
  });

  for (const c of btus) {
    describe(c.name, () => {
      const data = () => unb64(c.input.params?.data ?? "");
      const phpUserSignature = () => {
        const php = xml.parse(c.output.xml);
        return openSignatureData(unb64(textOf(php, NS.H004, "SignatureData") ?? ""), unb64(c.input.params?.transactionKey ?? ""));
      };
      const mine = async () => {
        const keys = await keysFor(bitsOf(c.input));
        return userSignature.build({
          orderData: data(),
          signatureKey: keys.signature,
          partnerId: c.input.subscriber.partnerId,
          userId: c.input.subscriber.userId,
          signatureClass: "transport",
        });
      };

      test("XSD-valid against ebics_signature_S001.xsd", async () => {
        expect(await xsdErrors(await mine(), "ebics_signature_S001.xsd")).toEqual([]);
      });

      test("structurally equal to the oracle's UserSignatureData (SignatureValue aside)", async () => {
        const n: Normalise = { dropXsiDeclaration: true, blank: ["SignatureValue"] };
        expect(canonical(await mine(), n)).toBe(canonical(phpUserSignature(), n));
      });

      test("A006 reading pinned by contracts.ts: PSS over SHA-256(order data), in node:crypto", async () => {
        const pub = (await keysFor(bitsOf(c.input))).signature.publicKey;
        const sig = unb64(textOf(xml.parse(await mine()), NS.S001, "SignatureValue") ?? "");
        expect(pssVerify(pub, crypto.sha256(data()), sig)).toBe(true);
        expect(pssVerify(pub, data(), sig)).toBe(false);
      });

      test("both readings against the oracle: its signature is PSS over SHA-256(order data), not over the data", async () => {
        const pub = (await keysFor(bitsOf(c.input))).signature.publicKey;
        const sig = unb64(textOf(xml.parse(phpUserSignature()), NS.S001, "SignatureValue") ?? "");
        expect(pssVerify(pub, crypto.sha256(data()), sig)).toBe(true);
        expect(pssVerify(pub, data(), sig)).toBe(false);
      });
    });
  }

  // EBICS 3.0 §14 (requirements of the A005/A006 ES): "The characters restricted to the operating
  // system (CR, LF and Ctrl-Z) are not included in the calculation of hash values of the A005/A006 ES."
  test("A006 hash leaves out CR, LF and Ctrl-Z (EBICS §14): signs SHA-256 of the data without them", async () => {
    const keys = await keysFor(2048);
    const pub = keys.signature.publicKey;
    const raw = Buffer.from('<?xml version="1.0" encoding="UTF-8"?>\r\n<Document>\n  <a>1</a>\r\n</Document>\x1a');
    const stripped = Buffer.from('<?xml version="1.0" encoding="UTF-8"?><Document>  <a>1</a></Document>');
    const sig = unb64(textOf(xml.parse(userSignature.build({ orderData: raw, signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" })), NS.S001, "SignatureValue") ?? "");
    expect(crypto.verifyA006(pub, crypto.sha256(stripped), sig)).toBe(true);
    expect(crypto.verifyA006(pub, crypto.sha256(raw), sig)).toBe(false);
  });

  test("A006 hash of data without CR, LF or Ctrl-Z is SHA-256 of the data unchanged", async () => {
    const keys = await keysFor(2048);
    const pub = keys.signature.publicKey;
    const data = Buffer.from("<Document>\t<a>1</a> \u00e4 \x0b\x0c\x1b</Document>");
    const sig = unb64(textOf(xml.parse(userSignature.build({ orderData: data, signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" })), NS.S001, "SignatureValue") ?? "");
    expect(crypto.verifyA006(pub, crypto.sha256(data), sig)).toBe(true);
  });

  test("protocol is H004 and only the transport class is accepted", async () => {
    const keys = await keysFor(2048);
    expect(userSignature.protocol).toBe("H004");
    const input = { orderData: new Uint8Array([1, 2, 3]), signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001" };
    expect(() => userSignature.build({ ...input, signatureClass: "E" as unknown as "transport" })).toThrow(/transport/);
  });

  test("refuses a key that is not the A006 signature key", async () => {
    const keys = await keysFor(2048);
    expect(() =>
      userSignature.build({ orderData: new Uint8Array([1]), signatureKey: keys.authentication, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" }),
    ).toThrow(/A006/);
  });

  test("emits nothing beyond OrderSignatureData's four elements: no class, no certificate", async () => {
    const keys = await keysFor(2048);
    const doc = xml.parse(
      userSignature.build({ orderData: new Uint8Array([1]), signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" }),
    );
    expect(doc.root.namespaceUri).toBe(NS.S001);
    expect(elementNames(find(doc, NS.S001, "OrderSignatureData"))).toEqual(["SignatureVersion", "SignatureValue", "PartnerID", "UserID"]);
  });
});

// ---------------------------------------------------------------------------------------------
// Shapes the vectors do not cover, order types and attributes, refusals
// ---------------------------------------------------------------------------------------------

function thrown(f: () => unknown): unknown {
  try {
    f();
  } catch (e) {
    return e;
  }
  return undefined;
}

function expectClientError(f: () => unknown, code: string, label: string): void {
  const err = thrown(f);
  expect(err, label).toBeInstanceOf(ClientError);
  expect((err as ClientError).code, label).toBe(code);
  expect((err as ClientError).sent, label).toBe(false);
}

describe("H004 requests: shapes beyond the vectors", { timeout: T }, () => {
  const base = async (): Promise<RequestContext> => {
    const keys = await keysFor(2048);
    return {
      hostId: "HOSTID01",
      partnerId: "PARTNER1",
      userId: "USER0001",
      product: { name: "ebicskit test", language: "en" },
      nonce: new Uint8Array(16).fill(0xab),
      timestamp: new Date("2026-03-04T05:06:07.089Z"),
      authenticationKey: keys.authentication,
      bankKeys: keys.bank,
    };
  };
  const upload = (order: OrderSpec, extra: Partial<{ numSegments: number }> = {}): UploadInitParams => ({
    order: order as UploadInitParams["order"],
    encryptedTransactionKey: new Uint8Array(256).fill(7),
    encryptedUserSignature: new Uint8Array(64).fill(9),
    numSegments: extra.numSegments ?? 1,
    dataDigest: new Uint8Array(32).fill(1),
  });
  const cct: OrderTypeSpec = { kind: "orderType", orderType: "CCT" };
  const sta: OrderTypeSpec = { kind: "orderType", orderType: "STA" };

  test("protocol is H004; the root is version H004 in urn:org:ebics:H004", async () => {
    expect(builder.protocol).toBe("H004");
    const doc = xml.parse(builder.hpb(await base()));
    expect(doc.root.namespaceUri).toBe(NS.H004);
    expect(xml.attribute(doc.root, null, "Version")).toBe("H004");
    expect(xml.attribute(doc.root, null, "Revision")).toBe("1");
  });

  test("Nonce upper-case hex, Timestamp UTC with milliseconds", async () => {
    const ctx = { ...(await base()), nonce: new Uint8Array(Buffer.from("00ff10a0b1c2d3e4f5061728394a5b6c", "hex")), timestamp: new Date(Date.UTC(2026, 0, 2, 3, 4, 5, 6)) };
    const doc = xml.parse(builder.hpb(ctx));
    expect(textOf(doc, NS.H004, "Nonce")).toBe("00FF10A0B1C2D3E4F5061728394A5B6C");
    expect(textOf(doc, NS.H004, "Timestamp")).toBe("2026-01-02T03:04:05.006Z");
  });

  test("SystemID goes after UserID and stays XSD-valid", async () => {
    const ctx = { ...(await base()), systemId: "SYS001" };
    for (const bytes of [
      builder.keyManagement(ctx, "INI", Buffer.from("<x/>")),
      builder.hpb(ctx),
      builder.downloadInit(ctx, { order: { kind: "admin", type: "HTD" } }),
      builder.uploadInit(ctx, upload(cct)),
    ]) {
      expect(await xsdErrors(bytes)).toEqual([]);
      const names = elementNames(find(xml.parse(bytes), NS.H004, "static"));
      expect(names[names.indexOf("UserID") + 1]).toBe("SystemID");
    }
  });

  test("OrderAttribute: DZNNN for INI / HIA, DZHNN for HPB and every download", async () => {
    const ctx = await base();
    const attr = (b: Uint8Array) => textOf(xml.parse(b), NS.H004, "OrderAttribute");
    expect(attr(builder.keyManagement(ctx, "INI", Buffer.from("<x/>")))).toBe("DZNNN");
    expect(attr(builder.keyManagement(ctx, "HIA", Buffer.from("<x/>")))).toBe("DZNNN");
    expect(attr(builder.hpb(ctx))).toBe("DZHNN");
    expect(attr(builder.downloadInit(ctx, { order: sta }))).toBe("DZHNN");
    expect(attr(builder.downloadInit(ctx, { order: { ...sta, attribute: "DZHNN" } }))).toBe("DZHNN");
    expect(attr(builder.downloadInit(ctx, { order: { kind: "admin", type: "HAC" } }))).toBe("DZHNN");
  });

  test("upload attribute: DZHNN by default (authorised outside EBICS), OZHNN only when asked for", async () => {
    const ctx = await base();
    const attr = (b: Uint8Array) => textOf(xml.parse(b), NS.H004, "OrderAttribute");
    const def = builder.uploadInit(ctx, upload(cct));
    expect(attr(def)).toBe("DZHNN");
    const oz = builder.uploadInit(ctx, upload({ ...cct, attribute: "OZHNN" }));
    expect(attr(oz)).toBe("OZHNN");
    for (const b of [def, oz]) {
      expect(await xsdErrors(b)).toEqual([]);
      // Both carry the transport signature: SignatureData is always sent.
      expect(find(xml.parse(b), NS.H004, "SignatureData")).not.toBeNull();
    }
  });

  test("an upload carries NumSegments, StandardOrderParams, DataEncryptionInfo + SignatureData and nothing of H005", async () => {
    const doc = xml.parse(builder.uploadInit(await base(), upload(cct, { numSegments: 3 })));
    expect(textOf(doc, NS.H004, "NumSegments")).toBe("3");
    expect(elementNames(find(doc, NS.H004, "OrderDetails"))).toEqual(["OrderType", "OrderAttribute", "StandardOrderParams"]);
    expect(elementNames(find(doc, NS.H004, "DataTransfer"))).toEqual(["DataEncryptionInfo", "SignatureData"]);
    expect(find(doc, NS.H004, "DataDigest")).toBeNull();
    expect(find(doc, NS.H004, "AdminOrderType")).toBeNull();
    expect(await xsdErrors(xml.serialize(doc))).toEqual([]);
  });

  test("a date range on an admin order and on an order type; none gives an empty StandardOrderParams", async () => {
    const ctx = await base();
    const range = { from: "2026-02-01", to: "2026-02-28" };
    for (const order of [{ kind: "admin", type: "HAA" }, { kind: "orderType", orderType: "C53" }] as const) {
      const b = builder.downloadInit(ctx, { order, range });
      expect(textOf(xml.parse(b), NS.H004, "Start")).toBe("2026-02-01");
      expect(textOf(xml.parse(b), NS.H004, "End")).toBe("2026-02-28");
      expect(await xsdErrors(b)).toEqual([]);
      const none = xml.parse(builder.downloadInit(ctx, { order }));
      expect(elementNames(find(none, NS.H004, "StandardOrderParams"))).toEqual([]);
    }
  });

  test("bank key digests are the EBICS public-key hash, also when the bank keys carry certificates", async () => {
    const keys = await keysFor(2048);
    for (const bank of [keys.bank, keys.bankWithCertificates]) {
      const doc = xml.parse(builder.downloadInit({ ...(await base()), bankKeys: bank }, { order: { kind: "admin", type: "HTD" } }));
      const values = findAll(must(find(doc, NS.H004, "BankPubKeyDigests")), () => true)
        .slice(1)
        .map((e) => xml.text(e));
      expect(values).toEqual([b64(crypto.publicKeyHash(bank.authentication.publicKey)), b64(crypto.publicKeyHash(bank.encryption.publicKey))]);
      const up = xml.parse(builder.uploadInit({ ...(await base()), bankKeys: bank }, upload(cct)));
      expect(textOf(up, NS.H004, "EncryptionPubKeyDigest")).toBe(b64(crypto.publicKeyHash(bank.encryption.publicKey)));
    }
  });

  test("a BTF spec is refused with spec_protocol_mismatch, nothing sent", async () => {
    const ctx = await base();
    const btf = { kind: "btf", service: "EOP", msgName: "camt.053" } as const;
    expectClientError(() => builder.downloadInit(ctx, { order: btf }), "spec_protocol_mismatch", "download");
    expectClientError(() => builder.uploadInit(ctx, upload(btf)), "spec_protocol_mismatch", "upload");
  });

  test("an admin spec cannot be uploaded", async () => {
    const ctx = await base();
    expectClientError(() => builder.uploadInit(ctx, upload({ kind: "admin", type: "HTD" })), "invalid_options", "admin upload");
  });

  test("an invalid order type, attribute or date range is refused with invalid_options, nothing sent", async () => {
    const ctx = await base();
    for (const orderType of ["sta", "STAX", "ST", "S-A", "", " STA"]) {
      expectClientError(() => builder.downloadInit(ctx, { order: { kind: "orderType", orderType } }), "invalid_options", `download ${orderType}`);
      expectClientError(() => builder.uploadInit(ctx, upload({ kind: "orderType", orderType })), "invalid_options", `upload ${orderType}`);
    }
    for (const attribute of ["UZHNN", "DZNNN", "ozhnn", ""]) {
      expectClientError(
        () => builder.uploadInit(ctx, upload({ kind: "orderType", orderType: "CCT", attribute: attribute as "OZHNN" })),
        "invalid_options",
        `attribute ${attribute}`,
      );
    }
    // OZHNN asks the bank to treat the user signature as authorising: meaningless on a download.
    expectClientError(() => builder.downloadInit(ctx, { order: { ...sta, attribute: "OZHNN" } }), "invalid_options", "download OZHNN");
    for (const range of [
      { from: "2026-02-30", to: "2026-03-01" },
      { from: "2026-03-01", to: "2026-02-01" },
      { from: "20260201", to: "2026-02-28" },
    ]) {
      expectClientError(() => builder.downloadInit(ctx, { order: { kind: "admin", type: "HAC" }, range }), "invalid_options", JSON.stringify(range));
    }
  });

  test("key-management, VEU and FUL / FDL order types are refused as business orders", async () => {
    const ctx = await base();
    for (const orderType of ["INI", "HIA", "HPB", "H3K", "HSA", "HCA", "HCS", "PUB", "SPR", "HEV", "HVE", "HVS", "HVU", "HVZ", "HVD", "HVT", "FUL", "FDL"]) {
      expectClientError(() => builder.downloadInit(ctx, { order: { kind: "orderType", orderType } }), "invalid_options", `download ${orderType}`);
      expectClientError(() => builder.uploadInit(ctx, upload({ kind: "orderType", orderType })), "invalid_options", `upload ${orderType}`);
    }
  });

  test("internal misuse is a bug (plain Error), not a bank or client error", async () => {
    const ctx = await base();
    const { authenticationKey: _a, bankKeys: _b, ...bare } = ctx;
    expect(() => builder.hpb(bare)).toThrow(/authentication key/);
    const { bankKeys: _nb, ...noBank } = ctx;
    expect(() => builder.downloadInit(noBank, { order: { kind: "admin", type: "HTD" } })).toThrow(/bank keys/);
    expect(() => builder.hpb({ ...ctx, nonce: new Uint8Array(8) })).toThrow(/nonce/);
    expect(() => builder.hpb({ ...ctx, timestamp: new Date(Number.NaN) })).toThrow(/timestamp/);
    expect(() => builder.transfer(ctx, "download", { transactionId: "XYZ", segmentNumber: 1, lastSegment: true })).toThrow(/transaction/);
    expect(() => builder.receipt(ctx, "XYZ", true)).toThrow(/transaction/);
    expect(() => builder.transfer(ctx, "download", { transactionId: "00".repeat(16), segmentNumber: 0, lastSegment: true })).toThrow(/segment/);
    expect(() => builder.transfer(ctx, "upload", { transactionId: "00".repeat(16), segmentNumber: 1, lastSegment: true })).toThrow(/segment/);
    expect(() => builder.transfer(ctx, "download", { transactionId: "00".repeat(16), segmentNumber: 1, lastSegment: true, segment: new Uint8Array(1) })).toThrow(/segment/);
    expect(() => builder.uploadInit(ctx, upload(cct, { numSegments: 0 }))).toThrow(/segment/);
    expect(() => builder.downloadInit(ctx, { order: { kind: "admin", type: "HVE" as "HTD" } })).toThrow(/admin/);
    expect(() => builder.keyManagement(ctx, "HPB" as "INI", new Uint8Array(1))).toThrow(/INI or HIA/);
    for (const f of [
      () => builder.hpb(bare),
      () => builder.transfer(ctx, "upload", { transactionId: "00".repeat(16), segmentNumber: 1, lastSegment: true }),
    ]) {
      expect(thrown(f)).not.toBeInstanceOf(ClientError);
    }
  });

  test("text is escaped by the XML codec, never spliced", async () => {
    const ctx = { ...(await base()), product: { name: 'a<b>&"c\'', language: "en" } };
    const b = builder.hpb(ctx);
    expect(textOf(xml.parse(b), NS.H004, "Product")).toBe('a<b>&"c\'');
    expect(await xsdErrors(b)).toEqual([]);
  });

  test("transfer and receipt: TransactionID upper-case, segment flags, receipt codes 0 / 1", async () => {
    const ctx = await base();
    const tx = "0123456789abcdef0123456789abcdef";
    const d = xml.parse(builder.transfer(ctx, "download", { transactionId: tx, segmentNumber: 2, lastSegment: true }));
    expect(textOf(d, NS.H004, "TransactionID")).toBe(tx.toUpperCase());
    expect(xml.attribute(must(find(d, NS.H004, "SegmentNumber")), null, "lastSegment")).toBe("true");
    expect(find(d, NS.H004, "DataTransfer")).toBeNull();
    const u = xml.parse(builder.transfer(ctx, "upload", { transactionId: tx, segmentNumber: 1, lastSegment: false, segment: new Uint8Array([1, 2, 3]) }));
    expect(textOf(u, NS.H004, "OrderData")).toBe("AQID");
    expect(textOf(xml.parse(builder.receipt(ctx, tx, true)), NS.H004, "ReceiptCode")).toBe("0");
    expect(textOf(xml.parse(builder.receipt(ctx, tx, false)), NS.H004, "ReceiptCode")).toBe("1");
  });
});
