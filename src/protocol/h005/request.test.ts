/**
 * Package J acceptance: H005 requests and the S002 user signature.
 *
 * - Every request is XSD-valid against the EBICS 3.0 schema (`test/fixtures/xsd/H005`, xmllint-wasm).
 * - For every H005 `build-request` golden vector except HEV (package L's), the request built from
 *   the same inputs is structurally equal (inclusive C14N of both documents) to ebics-client-php's,
 *   and `DigestValue`, `SignatureValue` and the canonical `SignedInfo` are byte-equal. The parts of
 *   an upload that are random by design (RSA-encrypted transaction key, PSS user signature) are
 *   taken from the oracle's request and fed in, so the authenticated bytes are the same.
 * - The A006 order signature signs SHA-256(order data) as the PSS message (contracts.ts pins it);
 *   both readings are checked against the oracle's own BTU user signature.
 * - End to end against the mock bank (its own crypto): HPB, a download with receipt and uploads
 *   are accepted, client signatures verify, the upload's user signature verifies.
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
  type XmlDocument,
  type XmlElement,
  type XmlNode,
} from "../../internal/contracts.js";
import { realCrypto, realKeyStore, realXml } from "../../internal/wire.js";
import type { BtfSpec, OrderSpec } from "../../types.js";
import type { BuildRequestInput } from "../../../test/harness/oracle.js";
import type { VectorCase } from "../../../test/harness/vectors.js";
import { createMockBank } from "../../../test/mock-bank/index.js";
import { read } from "../../../test/mock-bank/test-client.js";
import { loadKeyIndex, loadKeyPem, loadVectors } from "../../../test/oracle/vectors.js";
import { createH005RequestBuilder } from "./request.js";
import { createH005UserSignature } from "./user-signature.js";

const crypto = realCrypto();
const xml = realXml();
const builder = createH005RequestBuilder({ crypto, xml });
const userSignature = createH005UserSignature({ crypto, xml });
const XSI = "http://www.w3.org/2001/XMLSchema-instance";
/** What ebics-client-php calls itself when a vector gives no product. */
const PHP_PRODUCT = { name: "Ebics client PHP", language: "en" } as const;
const T = 120_000;

// ---------------------------------------------------------------------------------------------
// Fixtures: keys, bank keys activated through the real key store, the schemas
// ---------------------------------------------------------------------------------------------

type Bits = 2048 | 3072 | 4096;
interface KeySet {
  readonly signature: SubscriberKeyRecord;
  readonly authentication: SubscriberKeyRecord;
  readonly encryption: SubscriberKeyRecord;
  readonly bank: ActivatedBankKeySet;
  readonly bankEncryption: KeyObject;
  readonly bankAuthentication: KeyObject;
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
  const sub = async (l: string, version: "A006" | "X002" | "E002"): Promise<SubscriberKeyRecord> => {
    const p = await priv(l);
    return { version, privateKey: p, publicKey: createPublicKey(p), certificate: pemToDer(info(l).certificate) };
  };
  const bankAuth = createPublicKey(await priv("d"));
  const bankEnc = createPublicKey(await priv("e"));
  // ActivatedBankKeySet only through the key store (test/contracts/bank-keys.test.ts).
  const ring = await realKeyStore().createKeyring({ passphrase: "request-test" });
  const internals = keyringInternals(ring);
  internals.setPendingBankKeys(
    {
      authentication: { version: "X002", publicKey: bankAuth, certificate: pemToDer(info("d").certificate) },
      encryption: { version: "E002", publicKey: bankEnc, certificate: pemToDer(info("e").certificate) },
    },
    new Date("2026-03-01T00:00:00Z"),
  );
  internals.activateBankKeys(
    { authentication: info("d").certificateHash, encryption: info("e").certificateHash },
    "certificate",
    new Date("2026-03-02T00:00:00Z"),
  );
  const set: KeySet = {
    signature: await sub("a", "A006"),
    authentication: await sub("b", "X002"),
    encryption: await sub("c", "E002"),
    bank: internals.activatedBankKeys(),
    bankEncryption: bankEnc,
    bankAuthentication: bankAuth,
  };
  keySets.set(bits, set);
  return set;
}

const XSD_DIR = new URL("../../../test/fixtures/xsd/H005/", import.meta.url);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((f) => f.endsWith(".xsd"))
  .map((f) => ({ fileName: f, contents: readFileSync(new URL(f, XSD_DIR), "utf8") }));

async function xsdErrors(doc: Uint8Array | string, schemaFile = "ebics_H005.xsd"): Promise<string[]> {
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

interface Normalise {
  /** Also drop the `xmlns:xsi` declaration (S002 documents, where it serves only schemaLocation). */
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

const bitsOf = (input: BuildRequestInput): Bits => Number(/rsa-(\d+)-/.exec(String(input.keys.authentication?.privateKey))?.[1]) as Bits;

function btfOf(input: BuildRequestInput): BtfSpec {
  const b = input.params?.btf;
  if (!b) throw new Error("vector without btf");
  return { kind: "btf", ...b };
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
      const orderData = new Uint8Array(inflateSync(unb64(textOf(php, NS.H005, "OrderData") ?? "")));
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
      return { bytes: builder.downloadInit(ctx, { order: btfOf(input), ...range }) };
    case "BTU": {
      const data = unb64(p.data ?? "");
      return {
        bytes: builder.uploadInit(ctx, {
          order: btfOf(input),
          // Random by design in the oracle (PKCS#1 v1.5 padding, PSS salt): taken from its request.
          encryptedTransactionKey: unb64(textOf(php, NS.H005, "TransactionKey") ?? ""),
          encryptedUserSignature: unb64(textOf(php, NS.H005, "SignatureData") ?? ""),
          numSegments: 1,
          dataDigest: crypto.sha256(data),
          // ebics-client-php writes "order.xml" when no file name is given.
          fileName: p.fileName ?? "order.xml",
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
          segment: unb64(textOf(php, NS.H005, "OrderData") ?? ""),
        }),
      };
    case "RECEIPT":
      return { bytes: builder.receipt(ctx, p.transactionId ?? "", p.receiptPositive ?? true) };
    default:
      throw new Error(`vector order ${input.order} is not package J's`);
  }
}

// ---------------------------------------------------------------------------------------------
// Differential against the oracle
// ---------------------------------------------------------------------------------------------

const vectors = await loadVectors("build-request", "h005");
const jCases = vectors.cases.filter((c) => c.input.order !== "HEV");

describe("H005 requests against the ebics-client-php oracle", { timeout: T }, () => {
  beforeAll(async () => {
    for (const bits of [2048, 3072, 4096] as const) await keysFor(bits);
  }, T);

  test("the vectors cover at least 12 orders of package J", () => {
    const orders = new Set(jCases.map((c) => c.input.order));
    expect([...orders].sort()).toEqual(
      ["BTD", "BTU", "HAA", "HAC", "HIA", "HKD", "HPB", "HPD", "HTD", "INI", "RECEIPT", "TRANSFER_DOWNLOAD", "TRANSFER_UPLOAD"].sort(),
    );
    expect(orders.size).toBeGreaterThanOrEqual(12);
  });

  test("deterministic: the same inputs give the same bytes", async () => {
    for (const c of jCases.filter((x) => ["HPB", "BTD", "BTU"].includes(x.input.order))) {
      expect(Buffer.from((await buildFresh(c)).bytes)).toEqual(Buffer.from((await buildFresh(c)).bytes));
    }
  });

  for (const c of jCases) {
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
          const mine = textOf(xml.parse(bytes), NS.H005, "OrderData") ?? "";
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
        test("unsigned: no AuthSignature", async () => {
          const doc = xml.parse((await buildFor(c)).bytes);
          expect(find(doc, NS.H005, "AuthSignature")).toBeNull();
          expect(doc.root.localName).toBe("ebicsUnsecuredRequest");
        });
      }
    });
  }
});

// ---------------------------------------------------------------------------------------------
// User signature (S002)
// ---------------------------------------------------------------------------------------------

/** AES-128-CBC zero IV with EBICS padding, then zlib: the oracle's SignatureData, opened independently. */
function openSignatureData(encrypted: Uint8Array, transactionKey: Uint8Array): Uint8Array {
  return crypto.inflate(crypto.decryptOrderData(transactionKey, encrypted), 1 << 20);
}

const pssVerify = (pub: KeyObject, message: Uint8Array, sig: Uint8Array): boolean =>
  nodeVerify("sha256", message, { key: pub, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);

describe("H005 user signature (S002)", { timeout: T }, () => {
  const btus = vectors.cases.filter((c) => c.input.order === "BTU");

  test("the vectors hold BTU cases", () => {
    expect(btus.length).toBeGreaterThanOrEqual(2);
  });

  for (const c of btus) {
    describe(c.name, () => {
      const data = () => unb64(c.input.params?.data ?? "");
      const phpUserSignature = () => {
        const php = xml.parse(c.output.xml);
        return openSignatureData(unb64(textOf(php, NS.H005, "SignatureData") ?? ""), unb64(c.input.params?.transactionKey ?? ""));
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

      test("XSD-valid against ebics_signature_S002.xsd", async () => {
        expect(await xsdErrors(await mine(), "ebics_signature_S002.xsd")).toEqual([]);
      });

      test("structurally equal to the oracle's UserSignatureData (SignatureValue aside)", async () => {
        const n: Normalise = { dropXsiDeclaration: true, blank: ["SignatureValue"] };
        expect(canonical(await mine(), n)).toBe(canonical(phpUserSignature(), n));
      });

      test("A006 reading pinned by contracts.ts: PSS over SHA-256(order data), in node:crypto", async () => {
        const pub = (await keysFor(bitsOf(c.input))).signature.publicKey;
        const sig = unb64(textOf(xml.parse(await mine()), NS.S002, "SignatureValue") ?? "");
        expect(pssVerify(pub, crypto.sha256(data()), sig)).toBe(true);
        expect(pssVerify(pub, data(), sig)).toBe(false);
      });

      test("both readings against the oracle: its BTU signature is PSS over SHA-256(order data), not over the data", async () => {
        const pub = (await keysFor(bitsOf(c.input))).signature.publicKey;
        const sig = unb64(textOf(xml.parse(phpUserSignature()), NS.S002, "SignatureValue") ?? "");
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
    const sig = unb64(textOf(xml.parse(userSignature.build({ orderData: raw, signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" })), NS.S002, "SignatureValue") ?? "");
    expect(crypto.verifyA006(pub, crypto.sha256(stripped), sig)).toBe(true);
    expect(crypto.verifyA006(pub, crypto.sha256(raw), sig)).toBe(false);
  });

  test("A006 hash of data without CR, LF or Ctrl-Z is SHA-256 of the data unchanged", async () => {
    const keys = await keysFor(2048);
    const pub = keys.signature.publicKey;
    const data = Buffer.from("<Document>\t<a>1</a> \u00e4 \x0b\x0c\x1b</Document>");
    const sig = unb64(textOf(xml.parse(userSignature.build({ orderData: data, signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" })), NS.S002, "SignatureValue") ?? "");
    expect(crypto.verifyA006(pub, crypto.sha256(data), sig)).toBe(true);
  });

  test("protocol is H005 and only the transport class is accepted", async () => {
    const keys = await keysFor(2048);
    expect(userSignature.protocol).toBe("H005");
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
    const osd = find(doc, NS.S002, "OrderSignatureData");
    expect(osd?.children.filter((n) => n.type === "element").map((n) => (n).localName)).toEqual([
      "SignatureVersion",
      "SignatureValue",
      "PartnerID",
      "UserID",
    ]);
  });
});

// ---------------------------------------------------------------------------------------------
// Shapes the vectors do not cover, and refusals
// ---------------------------------------------------------------------------------------------

describe("H005 requests: shapes beyond the vectors", { timeout: T }, () => {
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
  const upload = (order: BtfSpec, extra: Partial<{ numSegments: number; fileName: string }> = {}) => ({
    order,
    encryptedTransactionKey: new Uint8Array(256).fill(7),
    encryptedUserSignature: new Uint8Array(64).fill(9),
    numSegments: extra.numSegments ?? 1,
    dataDigest: new Uint8Array(32).fill(1),
    ...(extra.fileName === undefined ? {} : { fileName: extra.fileName }),
  });
  const sct: BtfSpec = { kind: "btf", service: "SCT", msgName: "pain.001" };

  test("protocol is H005", () => {
    expect(builder.protocol).toBe("H005");
  });

  test("Nonce upper-case hex, Timestamp UTC with milliseconds", async () => {
    const ctx = { ...(await base()), nonce: new Uint8Array(Buffer.from("00ff10a0b1c2d3e4f5061728394a5b6c", "hex")), timestamp: new Date(Date.UTC(2026, 0, 2, 3, 4, 5, 6)) };
    const doc = xml.parse(builder.hpb(ctx));
    expect(textOf(doc, NS.H005, "Nonce")).toBe("00FF10A0B1C2D3E4F5061728394A5B6C");
    expect(textOf(doc, NS.H005, "Timestamp")).toBe("2026-01-02T03:04:05.006Z");
  });

  test("SystemID goes after UserID and stays XSD-valid", async () => {
    const ctx = { ...(await base()), systemId: "SYS001" };
    for (const bytes of [
      builder.keyManagement(ctx, "INI", Buffer.from("<x/>")),
      builder.hpb(ctx),
      builder.downloadInit(ctx, { order: { kind: "admin", type: "HTD" } }),
      builder.uploadInit(ctx, upload(sct)),
    ]) {
      expect(await xsdErrors(bytes)).toEqual([]);
      const st = find(xml.parse(bytes), NS.H005, "static");
      const names = st?.children.filter((n) => n.type === "element").map((n) => (n).localName) ?? [];
      expect(names[names.indexOf("UserID") + 1]).toBe("SystemID");
    }
  });

  test("SignatureFlag: absent by default, <SignatureFlag/> for present, requestEDS for request-eds", async () => {
    const ctx = await base();
    const flag = (b: Uint8Array) => find(xml.parse(b), NS.H005, "SignatureFlag");
    const absent = builder.uploadInit(ctx, upload(sct));
    expect(flag(absent)).toBeNull();
    const present = builder.uploadInit(ctx, upload({ ...sct, signatureFlag: "present" }));
    expect(flag(present)?.attributes).toEqual([]);
    const eds = builder.uploadInit(ctx, upload({ ...sct, signatureFlag: "request-eds" }));
    expect(xml.attribute(must(flag(eds)), null, "requestEDS")).toBe("true");
    for (const b of [absent, present, eds]) expect(await xsdErrors(b)).toEqual([]);
  });

  test("a download ignores signatureFlag; a container is written for downloads and uploads", async () => {
    const ctx = await base();
    const d = builder.downloadInit(ctx, { order: { kind: "btf", service: "EOP", scope: "CH", msgName: "camt.053", container: "ZIP", signatureFlag: "present" } });
    expect(find(xml.parse(d), NS.H005, "SignatureFlag")).toBeNull();
    const u = builder.uploadInit(ctx, upload({ ...sct, scope: "CH", container: "XML", msgVersion: "09" }));
    expect(xml.attribute(must(find(xml.parse(u), NS.H005, "Container")), null, "containerType")).toBe("XML");
    for (const b of [d, u]) expect(await xsdErrors(b)).toEqual([]);
  });

  test("an upload without a file name omits the attribute; NumSegments carries the count", async () => {
    const ctx = await base();
    const doc = xml.parse(builder.uploadInit(ctx, upload(sct, { numSegments: 3 })));
    expect(xml.attribute(must(find(doc, NS.H005, "BTUOrderParams")), null, "fileName")).toBeNull();
    expect(textOf(doc, NS.H005, "NumSegments")).toBe("3");
    expect(await xsdErrors(xml.serialize(doc))).toEqual([]);
  });

  test("a date range on an admin order and on a BTD", async () => {
    const ctx = await base();
    const range = { from: "2026-02-01", to: "2026-02-28" };
    for (const order of [{ kind: "admin", type: "HAA" }, { kind: "btf", service: "STM", msgName: "mt940" }] as const) {
      const b = builder.downloadInit(ctx, { order, range });
      expect(textOf(xml.parse(b), NS.H005, "Start")).toBe("2026-02-01");
      expect(textOf(xml.parse(b), NS.H005, "End")).toBe("2026-02-28");
      expect(await xsdErrors(b)).toEqual([]);
    }
  });

  test("bank key digests: certificate hash when the bank key has a certificate (H005)", async () => {
    const keys = await keysFor(2048);
    const doc = xml.parse(builder.downloadInit(await base(), { order: { kind: "admin", type: "HTD" } }));
    const auth = find(doc, NS.H005, "BankPubKeyDigests");
    const values = auth?.children.filter((n) => n.type === "element").map((n) => xml.text(n));
    expect(values).toEqual([
      b64(crypto.certificateHash(must(keys.bank.authentication.certificate))),
      b64(crypto.certificateHash(must(keys.bank.encryption.certificate))),
    ]);
  });

  test("an order-type spec is refused with spec_protocol_mismatch, nothing sent", async () => {
    const ctx = await base();
    const cct: OrderSpec = { kind: "orderType", orderType: "CCT" };
    for (const f of [
      () => builder.downloadInit(ctx, { order: cct }),
      () => builder.uploadInit(ctx, { ...upload(sct), order: { kind: "orderType", orderType: "CCT" } }),
    ]) {
      let err: unknown;
      try {
        f();
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(ClientError);
      expect((err as ClientError).code).toBe("spec_protocol_mismatch");
      expect((err as ClientError).sent).toBe(false);
    }
  });

  test("an invalid BTF field or date range is refused with invalid_options, nothing sent", async () => {
    const ctx = await base();
    const bad: BtfSpec[] = [
      { kind: "btf", service: "eop", msgName: "camt.053" },
      { kind: "btf", service: "EOPX", msgName: "camt.053" },
      { kind: "btf", service: "EOP", scope: "D", msgName: "camt.053" },
      { kind: "btf", service: "EOP", option: "AB", msgName: "camt.053" },
      { kind: "btf", service: "EOP", msgName: "CAMT.053" },
      { kind: "btf", service: "EOP", msgName: "camt.053.001.08" },
      { kind: "btf", service: "EOP", msgName: "camt.053", msgVersion: "8" },
      { kind: "btf", service: "EOP", msgName: "camt.053", msgVariant: "1x" },
      { kind: "btf", service: "EOP", msgName: "camt.053", msgFormat: "xml" },
      { kind: "btf", service: "EOP", msgName: "camt.053", container: "TAR" as "ZIP" },
    ];
    for (const order of bad) {
      expect(() => builder.downloadInit(ctx, { order }), JSON.stringify(order)).toThrow(ClientError);
    }
    for (const range of [
      { from: "2026-02-30", to: "2026-03-01" },
      { from: "2026-03-01", to: "2026-02-01" },
      { from: "20260201", to: "2026-02-28" },
    ]) {
      expect(() => builder.downloadInit(ctx, { order: { kind: "admin", type: "HAC" }, range }), JSON.stringify(range)).toThrow(ClientError);
    }
    for (const fileName of ["", "x".repeat(257)]) {
      expect(() => builder.uploadInit(ctx, upload(sct, { fileName }))).toThrow(ClientError);
    }
    try {
      builder.downloadInit(ctx, { order: { kind: "btf", service: "eop", msgName: "camt.053" } });
    } catch (e) {
      expect((e as ClientError).code).toBe("invalid_options");
      expect((e as ClientError).sent).toBe(false);
    }
  });

  test("internal misuse is a bug (plain Error), not a bank or client error", async () => {
    const ctx = await base();
    const { authenticationKey: _a, bankKeys: _b, ...bare } = ctx;
    expect(() => builder.hpb(bare)).toThrow(/authentication key/);
    const { bankKeys: _nb, ...noBank } = ctx;
    expect(() => builder.downloadInit(noBank, { order: { kind: "admin", type: "HTD" } })).toThrow(/bank keys/);
    expect(() => builder.hpb({ ...ctx, nonce: new Uint8Array(8) })).toThrow(/nonce/);
    expect(() => builder.transfer(ctx, "download", { transactionId: "XYZ", segmentNumber: 1, lastSegment: true })).toThrow(/transaction/);
    expect(() => builder.transfer(ctx, "download", { transactionId: "00".repeat(16), segmentNumber: 0, lastSegment: true })).toThrow(/segment/);
    expect(() => builder.transfer(ctx, "upload", { transactionId: "00".repeat(16), segmentNumber: 1, lastSegment: true })).toThrow(/segment/);
    expect(() => builder.transfer(ctx, "download", { transactionId: "00".repeat(16), segmentNumber: 1, lastSegment: true, segment: new Uint8Array(1) })).toThrow(/segment/);
    expect(() => builder.uploadInit(ctx, upload(sct, { numSegments: 0 }))).toThrow(/segment/);
    expect(() => builder.uploadInit(ctx, { ...upload(sct), dataDigest: new Uint8Array(20) })).toThrow(/digest/);
    expect(() => builder.downloadInit(ctx, { order: { kind: "admin", type: "HVE" as "HTD" } })).toThrow(/admin/);
    for (const f of [
      () => builder.hpb(bare),
      () => builder.transfer(ctx, "upload", { transactionId: "00".repeat(16), segmentNumber: 1, lastSegment: true }),
    ]) {
      try {
        f();
      } catch (e) {
        expect(e).not.toBeInstanceOf(ClientError);
      }
    }
  });

  test("text is escaped by the XML codec, never spliced", async () => {
    const ctx = { ...(await base()), product: { name: 'a<b>&"c\'', language: "en" } };
    const b = builder.hpb(ctx);
    expect(textOf(xml.parse(b), NS.H005, "Product")).toBe('a<b>&"c\'');
    expect(await xsdErrors(b)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
// End to end against the mock bank (bank-side crypto written independently of src/crypto)
// ---------------------------------------------------------------------------------------------

describe("H005 requests against the mock bank", { timeout: T }, () => {
  const ready = {
    partnerId: "PARTNER1",
    userId: "USER0001",
    state: "ready" as const,
    keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
  };
  const bankP = createMockBank({
    format: "ebicskit-mock-bank/1",
    name: "package-j",
    description: "package J requests end to end",
    protocols: ["H005"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [ready],
    downloads: [{ order: { btf: { service: "EOP", scope: "DE", msgName: "camt.053" } }, files: [{ payload: { text: "<Document>statement</Document>" } }] }],
    uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } } }],
  });
  let n = 0;
  const ctx = async (): Promise<RequestContext> => {
    const keys = await keysFor(2048);
    n += 1;
    return {
      hostId: "HOSTID01",
      partnerId: "PARTNER1",
      userId: "USER0001",
      product: { name: "ebicskit test", language: "en" },
      nonce: crypto.sha256(Buffer.from(`nonce-${n}`)).subarray(0, 16),
      timestamp: new Date(),
      authenticationKey: keys.authentication,
      bankKeys: keys.bank,
    };
  };
  const send = async (body: Uint8Array) => {
    const bank = await bankP;
    const res = await bank.transport.post({ url: bank.url, body, headers: { "content-type": "text/xml; charset=UTF-8" } });
    return read(res, (await keysFor(2048)).bankAuthentication);
  };
  const lastLog = async () => {
    const bank = await bankP;
    return bank.log[bank.log.length - 1];
  };

  test("HPB is accepted and the client signature verifies", async () => {
    const r = await send(builder.hpb(await ctx()));
    expect(r.technical).toBe("000000");
    expect((await lastLog())?.clientSignatureValid).toBe(true);
  });

  test("BTD initialisation, transfer of segment 1 and a positive receipt", async () => {
    const init = await send(builder.downloadInit(await ctx(), { order: { kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053" } }));
    expect(init.technical).toBe("000000");
    expect((await lastLog())?.clientSignatureValid).toBe(true);
    const tx = init.txId ?? "";
    expect(tx).toMatch(/^[0-9A-Fa-f]{32}$/);
    const rc = await send(builder.receipt(await ctx(), tx, true));
    expect((await lastLog())?.clientSignatureValid).toBe(true);
    expect((await lastLog())?.receiptPositive).toBe(true);
    expect(rc.technical).toMatch(/^0110(00|01)$|^000000$/);
  });

  test("BTU in one and in three segments: accepted, user signature verifies at the bank", async () => {
    const keys = await keysFor(2048);
    for (const segments of [1, 3]) {
      const filler = Array.from({ length: 40 }, (_, i) => Buffer.from(crypto.sha256(Buffer.from(`f${i}`))).toString("hex")).join("");
      const data = Buffer.from(`<Document>pain.001 package J, ${segments} segment(s) ${filler}</Document>`);
      const tk = crypto.sha256(Buffer.from(`tk-${segments}`)).subarray(0, 16);
      const us = userSignature.build({ orderData: data, signatureKey: keys.signature, partnerId: "PARTNER1", userId: "USER0001", signatureClass: "transport" });
      const encrypted = crypto.encryptOrderData(tk, crypto.deflate(data));
      const init = await send(
        builder.uploadInit(await ctx(), {
          order: { kind: "btf", service: "SCT", msgName: "pain.001" },
          encryptedUserSignature: crypto.encryptOrderData(tk, crypto.deflate(us)),
          encryptedTransactionKey: crypto.encryptTransactionKey(keys.bankEncryption, tk),
          numSegments: segments,
          dataDigest: crypto.sha256(data),
          fileName: "payment.xml",
        }),
      );
      expect(init.technical).toBe("000000");
      expect((await lastLog())?.clientSignatureValid).toBe(true);
      // Segments are slices of the encrypted bytes; EBICS segments the base64 text, so a slice
      // boundary must fall on a multiple of 3 bytes for the two to agree (the transaction runner's job).
      const size = Math.ceil(encrypted.length / segments / 3) * 3;
      expect(Math.ceil(encrypted.length / size)).toBe(segments);
      for (let i = 0; i < segments; i++) {
        const r = await send(
          builder.transfer(await ctx(), "upload", {
            transactionId: init.txId ?? "",
            segmentNumber: i + 1,
            lastSegment: i === segments - 1,
            segment: encrypted.subarray(i * size, (i + 1) * size),
          }),
        );
        expect(r.technical).toBe("000000");
        expect((await lastLog())?.clientSignatureValid).toBe(true);
      }
      const done = await lastLog();
      expect(done?.upload?.signatureValid).toBe(true);
      expect(Buffer.from(done?.upload?.data ?? new Uint8Array())).toEqual(data);
      expect(done?.businessCode ?? "000000").toBe("000000");
    }
  });
});
