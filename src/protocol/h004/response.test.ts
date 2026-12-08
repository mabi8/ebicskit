/**
 * Package P acceptance, responses: the H004 (EBICS 2.5) reader — the same differential set as
 * package K's (`src/protocol/h005/response.test.ts`), carried over to EBICS 2.5:
 *
 * - the reader accepts the mock bank's signed H004 responses (order-type download init / transfer
 *   / receipt, upload init / transfer, admin order, "no data") and the AuthSignature of the PHP
 *   oracle's signed H004 documents (`test/vectors/build-request/h004.json`);
 * - it rejects every fault of the mock bank's list (`test/harness/mock-bank.d.ts` `MockFault` plus
 *   the QA-0 extensions) with the right error class, code and `sent: true`, or — for the faults
 *   that are not the reader's to see (transport, decryption, key digest) — shows where they stop;
 * - it verifies the bank signature on every transaction response, before return codes are
 *   believed, and only with the ACTIVATED bank key: pending keys do not compile, a response signed
 *   with the bank's next (pending) key is refused;
 * - signature wrapping: duplicated, unauthenticated or re-ordered content is refused;
 * - an H005 answer is not an H004 answer.
 *
 * Requests are built with the mock bank's own test client (`test/mock-bank/test-client.ts`); the
 * hand-made responses are signed with the mock bank's own XML / crypto helpers, never with
 * `src/xml` or `src/crypto`, so a shared bug cannot make both sides agree. The real crypto, XML
 * codec and key store come through `src/internal/wire.ts`.
 */
import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { describe, expect, test } from "vitest";
import { FunctionalError, TechnicalError, TransportError, VerificationError } from "../../errors.js";
import type { EbicsError } from "../../errors.js";
import { KEYRING_INTERNALS, joinOrderDataSegments, type ActivatedBankKeySet, type BankKeySet, type Crypto, type ResponseExpectation } from "../../internal/contracts.js";
import { realCrypto, realKeyStore, realXml } from "../../internal/wire.js";
import type { MockFaultTrigger } from "../../../test/harness/mock-bank.js";
import { loadKeyPem } from "../../../test/oracle/vectors.js";
import { certificateHash, publicKeyHash, sha256 as mockSha256, signX002 as mockSignX002 } from "../../../test/mock-bank/crypto.js";
import { createMockBank, type MockBankExt, type MockBankScenarioExt, type MockFaultExt } from "../../../test/mock-bank/index.js";
import { seededBytes } from "../../../test/mock-bank/keys.js";
import {
  downloadInit,
  hpb,
  post,
  receipt,
  transfer,
  upload,
  vectorBankKeys,
  vectorParty,
  type Bank,
  type Order,
  type Party,
} from "../../../test/mock-bank/test-client.js";
import {
  build,
  c14nAuthenticated,
  c14nElement,
  child,
  parse as mockParse,
  path as mockPath,
  serialize as mockSerialize,
  setText,
  type Document as MockDocument,
} from "../../../test/mock-bank/xml.js";
import { createH004ResponseReader } from "./index.js";

/** The branded set, only ever obtained from a real keyring by activation (no cast in this file). */
type Activated = ActivatedBankKeySet;

// ---------------------------------------------------------------------------------------------
// Setup
// ---------------------------------------------------------------------------------------------

const crypto: Crypto = realCrypto();
const xml = realXml();
const reader = createH004ResponseReader({ crypto, xml });

const me: Party = await vectorParty();
const vb = await vectorBankKeys();
const BANK: Bank = { auth: vb.auth, enc: vb.enc, authCert: vb.authCert, encCert: vb.encCert };
const bankAuthPrivate = createPrivateKey(await loadKeyPem("rsa-2048-d"));
const STM: Order = { orderType: "STA" };
const SCT: Order = { orderType: "CCT" };
const HTD: Order = { admin: "HTD" };

const ready = {
  partnerId: "PARTNER1",
  userId: "USER0001",
  state: "ready" as const,
  keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
  // C53 is permitted but the bank holds nothing for it: 090005.
  permissions: [
    { order: { orderType: "STA" }, level: "T" as const },
    { order: { orderType: "C53" }, level: "T" as const },
    { order: { orderType: "CCT" }, level: "T" as const },
    { order: { admin: "HTD" as const }, level: "T" as const },
  ],
};
const STM_BYTES = 2000;
const STM_SEED = 7;

function scenario(faults: { when: MockFaultTrigger; fault: MockFaultExt }[] = [], segmentSize = 1000): MockBankScenarioExt {
  return {
    format: "ebicskit-mock-bank/1",
    name: "p-response-h004",
    description: "package P: H004 response reader against the mock bank",
    protocols: ["H004"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [ready],
    downloads: [
      { order: { orderType: "STA" }, files: [{ payload: { random: { bytes: STM_BYTES, seed: STM_SEED } } }], segmentSize },
    ],
    uploads: [{ order: { orderType: "CCT" } }],
    faults,
  };
}

const bankWith = (faults: { when: MockFaultTrigger; fault: MockFaultExt }[] = [], segmentSize?: number): Promise<MockBankExt> =>
  createMockBank(scenario(faults, segmentSize));

/**
 * The bank keys as a person activates them: HPB-delivered keys stored as pending in a real
 * keyring, then activated with the hashes printed on the bank letter. No cast anywhere.
 */
async function activatedKeysOf(bank: MockBankExt): Promise<Activated> {
  const ring = await realKeyStore().createKeyring({ passphrase: "p-response-h004-test" });
  const i = ring[KEYRING_INTERNALS];
  const k = bank.bankKeys;
  const pending: BankKeySet = {
    authentication: { version: "X002", publicKey: createPublicKey(k.authentication.publicKeyPem), certificate: null },
    encryption: { version: "E002", publicKey: createPublicKey(k.encryption.publicKeyPem), certificate: null },
  };
  i.setPendingBankKeys(pending, new Date("2026-03-04T05:06:07Z"));
  i.activateBankKeys({ authentication: k.authentication.publicKeyHash, encryption: k.encryption.publicKeyHash }, "public-key", new Date("2026-03-04T05:06:08Z"));
  return i.activatedBankKeys();
}

/** Activates `authentication` as if it were a bank's X002 key (for the oracle's documents). */
async function activatedFor(authentication: KeyObject): Promise<Activated> {
  const ring = await realKeyStore().createKeyring({ passphrase: "p-response-h004-test" });
  const i = ring[KEYRING_INTERNALS];
  const encryption = vb.enc;
  i.setPendingBankKeys(
    { authentication: { version: "X002", publicKey: authentication, certificate: null }, encryption: { version: "E002", publicKey: encryption, certificate: null } },
    new Date("2026-03-04T05:06:07Z"),
  );
  const hex = (k: KeyObject) => Buffer.from(crypto.publicKeyHash(k)).toString("hex");
  i.activateBankKeys({ authentication: hex(authentication), encryption: hex(encryption) }, "public-key", new Date("2026-03-04T05:06:08Z"));
  return i.activatedBankKeys();
}

const plainBank = await bankWith();
const KEYS = await activatedKeysOf(plainBank);

const send = async (bank: MockBankExt, request: string): Promise<Uint8Array> => (await bank.transport.post(post(request))).body;

const INIT: ResponseExpectation = { phase: "initialisation", order: "STA", quirks: [] };
const transferOf = (transactionId: string, segmentNumber: number): ResponseExpectation => ({
  phase: "transfer",
  order: "STA",
  transactionId,
  segmentNumber,
  quirks: [],
});
const RECEIPT_CODES = ["011000", "011001"];

function must<T>(v: T | undefined): T {
  if (v === undefined) throw new Error("test template: element missing");
  return v;
}

/** Asserts that `fn` throws an EbicsError of `cls` with `code`, `sent: true`, and returns it. */
function rejects<T extends EbicsError>(fn: () => unknown, cls: abstract new (...args: never[]) => T, code: string): T {
  let caught: unknown;
  try {
    fn();
  } catch (e) {
    caught = e;
  }
  expect(caught, `expected ${cls.name} ${code}`).toBeInstanceOf(cls);
  const err = caught as T;
  expect(err.code).toBe(code);
  expect(err.sent).toBe(true);
  return err;
}

// ---------------------------------------------------------------------------------------------
// Hand-made responses, signed by the mock bank's own helpers
// ---------------------------------------------------------------------------------------------

const H004 = "urn:org:ebics:H004";
const H005 = "urn:org:ebics:H005";
const DS = "http://www.w3.org/2000/09/xmldsig#";
const C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const REF = "#xpointer(//*[@authenticate='true'])";
const TXID = "0123456789ABCDEF0123456789ABCDEF";

interface SignOptions {
  readonly key?: KeyObject;
  /** Edits the parsed tree after signing (to tamper with what was signed). */
  readonly after?: (doc: MockDocument) => void;
  /** Edits the parsed tree before signing (to produce a validly signed odd document). */
  readonly before?: (doc: MockDocument) => void;
  readonly signatureMethod?: string;
  readonly c14nMethod?: string;
  readonly digestMethod?: string;
  readonly referenceUri?: string;
  readonly extraReference?: boolean;
}

/** Signs a response document the way a bank does: AuthSignature right after the header. */
function signed(xmlText: string, o: SignOptions = {}): Uint8Array {
  const doc = mockParse(xmlText);
  o.before?.(doc);
  const root = doc.root;
  const ref = (uri: string) =>
    [
      "ds:Reference",
      { URI: uri },
      ["ds:Transforms", {}, ["ds:Transform", { Algorithm: C14N }]],
      ["ds:DigestMethod", { Algorithm: o.digestMethod ?? SHA256 }],
      ["ds:DigestValue", {}, ""],
    ] as const;
  const sig = build(
    [
      "AuthSignature",
      {},
      [
        "ds:SignedInfo",
        {},
        ["ds:CanonicalizationMethod", { Algorithm: o.c14nMethod ?? C14N }],
        ["ds:SignatureMethod", { Algorithm: o.signatureMethod ?? RSA_SHA256 }],
        ref(o.referenceUri ?? REF),
        o.extraReference ? ref("#other") : null,
      ],
      ["ds:SignatureValue", {}, ""],
    ],
    root,
  );
  const header = child(root, "header");
  root.children.splice(header ? root.children.indexOf(header) + 1 : 0, 0, sig);
  const si = child(sig, "SignedInfo");
  if (!si) throw new Error("template");
  for (const r of si.children) {
    if (r.type !== "element" || r.local !== "Reference") continue;
    const dv = mockPath(r, "DigestValue");
    if (dv) setText(dv, mockSha256(c14nAuthenticated(doc)).toString("base64"));
  }
  const sv = child(sig, "SignatureValue");
  if (!sv) throw new Error("template");
  setText(sv, mockSignX002(o.key ?? bankAuthPrivate, c14nElement(si)).toString("base64"));
  o.after?.(doc);
  return Buffer.from(mockSerialize(root), "utf8");
}

interface ResponseParts {
  readonly root?: string;
  readonly rootAttrs?: string;
  readonly staticXml?: string;
  readonly phase?: string;
  readonly segment?: string;
  readonly orderId?: string;
  readonly code?: string;
  readonly text?: string;
  readonly dataTransfer?: string;
  readonly business?: string;
  readonly businessAttrs?: string;
  readonly bodyExtra?: string;
  readonly headerAttrs?: string;
  /** Root namespace; default H004. */
  readonly ns?: string;
}

function responseXml(p: ResponseParts = {}): string {
  const root = p.root ?? "ebicsResponse";
  return (
    `<${root} xmlns="${p.ns ?? H004}" xmlns:ds="${DS}" ${p.rootAttrs ?? 'Version="H004" Revision="1"'}>` +
    `<header ${p.headerAttrs ?? 'authenticate="true"'}><static>${p.staticXml ?? `<TransactionID>${TXID}</TransactionID>`}</static>` +
    `<mutable><TransactionPhase>${p.phase ?? "Receipt"}</TransactionPhase>${p.segment ?? ""}${p.orderId ?? ""}` +
    `<ReturnCode>${p.code ?? "011000"}</ReturnCode><ReportText>${p.text ?? "[EBICS_DOWNLOAD_POSTPROCESS_DONE] ok"}</ReportText></mutable></header>` +
    `<body>${p.dataTransfer ?? ""}<ReturnCode ${p.businessAttrs ?? 'authenticate="true"'}>${p.business ?? "000000"}</ReturnCode>${p.bodyExtra ?? ""}</body></${root}>`
  );
}

const RECEIPT_EXPECT: ResponseExpectation = { phase: "receipt", order: "STA", transactionId: TXID, acceptCodes: RECEIPT_CODES, quirks: [] };

/** A one-segment download initialisation, built by hand. */
function initXml(over: Partial<ResponseParts> & { readonly data?: string; readonly key?: string; readonly digest?: string; readonly dei?: string } = {}): string {
  const dei =
    over.dei ??
    `<DataEncryptionInfo authenticate="true"><EncryptionPubKeyDigest Version="E002" Algorithm="${SHA256}">${over.digest ?? Buffer.alloc(32, 7).toString("base64")}</EncryptionPubKeyDigest>` +
      `<TransactionKey>${over.key ?? Buffer.alloc(256, 9).toString("base64")}</TransactionKey></DataEncryptionInfo>`;
  return responseXml({
    staticXml: `<TransactionID>${TXID}</TransactionID><NumSegments>1</NumSegments>`,
    phase: "Initialisation",
    segment: '<SegmentNumber lastSegment="true">1</SegmentNumber>',
    code: "000000",
    text: "[EBICS_OK] OK",
    dataTransfer: `<DataTransfer>${dei}<OrderData>${over.data ?? Buffer.from("encrypted order data").toString("base64")}</OrderData></DataTransfer>`,
    ...over,
  });
}

// ---------------------------------------------------------------------------------------------
// Accepts
// ---------------------------------------------------------------------------------------------

describe("accepts the mock bank's signed responses", () => {
  test("a segmented download: init, transfers, receipt — and the order data decrypts to the file", async () => {
    const bank = await bankWith();
    const init = reader.readTransaction(await send(bank, downloadInit("H004", me, BANK, STM)), INIT, KEYS);
    expect(init.technical).toEqual({ code: "000000", text: expect.any(String) as string });
    expect(init.business?.code).toBe("000000");
    expect(init.transactionId).toMatch(/^[0-9A-F]{32}$/);
    expect(init.numSegments).toBeGreaterThanOrEqual(3);
    expect(init.segmentNumber).toBe(1);
    expect(init.lastSegment).toBe(false);
    expect(init.encryptedTransactionKey?.length).toBe(256);
    // EBICS 2.5 names the subscriber's E002 key by its public-key hash, not a certificate hash.
    expect(Buffer.from(init.encryptionKeyDigest ?? [])).toEqual(publicKeyHash(createPublicKey(me.encryption)));
    expect(init.segmentBase64).not.toBeNull();
    const tx = init.transactionId ?? "";
    const n = init.numSegments ?? 0;
    const parts = [init.segmentBase64 ?? ""];
    for (let s = 2; s <= n; s++) {
      const r = reader.readTransaction(await send(bank, transfer("H004", me, tx, s, s === n)), transferOf(tx, s), KEYS);
      expect(r.segmentNumber).toBe(s);
      expect(r.lastSegment).toBe(s === n);
      expect(r.encryptedTransactionKey).toBeNull();
      expect(r.transactionId).toBe(tx);
      parts.push(r.segmentBase64 ?? "");
    }
    const key = crypto.decryptTransactionKey(me.encryption, init.encryptedTransactionKey ?? new Uint8Array());
    const joined = joinOrderDataSegments(parts, transferOf(tx, n));
    const plain = crypto.inflate(crypto.decryptOrderData(key, joined), 1 << 20);
    expect(Buffer.from(plain)).toEqual(seededBytes(STM_SEED, STM_BYTES));

    const done = reader.readTransaction(await send(bank, receipt("H004", me, tx, true)), { ...RECEIPT_EXPECT, transactionId: tx }, KEYS);
    expect(done.technical.code).toBe("011000");
    expect(done.segmentBase64).toBeNull();
  });

  test.each([1001, 1002, 1003, 997])(
    "a download cut at %i characters (not a multiple of 4): each segment is returned as text, the joined text is the file (Fix-2)",
    async (size) => {
      const bank = await bankWith([], size);
      const init = reader.readTransaction(await send(bank, downloadInit("H004", me, BANK, STM)), INIT, KEYS);
      const tx = init.transactionId ?? "";
      const n = init.numSegments ?? 0;
      expect(n).toBeGreaterThanOrEqual(3);
      const parts = [init.segmentBase64 ?? ""];
      for (let s = 2; s <= n; s++) {
        parts.push(reader.readTransaction(await send(bank, transfer("H004", me, tx, s, s === n)), transferOf(tx, s), KEYS).segmentBase64 ?? "");
      }
      expect(parts.slice(0, -1).every((p) => p.length === size)).toBe(true);
      expect((parts[0] ?? "").length % 4).not.toBe(0);
      const key = crypto.decryptTransactionKey(me.encryption, init.encryptedTransactionKey ?? new Uint8Array());
      const plain = crypto.inflate(crypto.decryptOrderData(key, joinOrderDataSegments(parts, transferOf(tx, n))), 1 << 20);
      expect(Buffer.from(plain)).toEqual(seededBytes(STM_SEED, STM_BYTES));
    },
  );

  test("an admin download (HTD) initialisation", async () => {
    const r = reader.readTransaction(await send(plainBank, downloadInit("H004", me, BANK, HTD)), { ...INIT, order: "HTD" }, KEYS);
    expect(r.numSegments).toBe(1);
    expect(r.lastSegment).toBe(true);
    expect(r.segmentBase64?.length).toBeGreaterThan(0);
  });

  test("an upload: init gives the order ID, the last transfer the business code", async () => {
    const bank = await bankWith();
    const data = new TextEncoder().encode("<Document>synthetic</Document>");
    const up = upload("H004", me, BANK, SCT, data, 2);
    const init = reader.readTransaction(await send(bank, up.init), { phase: "initialisation", order: "CCT", quirks: [] }, KEYS);
    expect(init.orderId).toMatch(/^[A-Z][A-Z0-9]{3}$/);
    expect(init.segmentBase64).toBeNull();
    expect(init.encryptedTransactionKey).toBeNull();
    const tx = init.transactionId ?? "";
    for (let s = 1; s <= 2; s++) {
      const r = reader.readTransaction(
        await send(bank, transfer("H004", me, tx, s, s === 2, up.segments[s - 1])),
        { phase: "transfer", order: "CCT", transactionId: tx, segmentNumber: s, quirks: [] },
        KEYS,
      );
      expect(r.business?.code).toBe("000000");
      expect(r.orderId).toBe(init.orderId);
    }
  });

  test("090005 (no data) is an outcome when accepted, a FunctionalError otherwise", async () => {
    const eop: Order = { orderType: "C53" };
    const ok = reader.readTransaction(await send(plainBank, downloadInit("H004", me, BANK, eop)), { ...INIT, acceptCodes: ["090005"] }, KEYS);
    expect(ok.business).toEqual({ code: "090005", text: expect.any(String) as string });
    expect(ok.segmentBase64).toBeNull();
    const err = rejects(() => reader.readTransaction(Buffer.from(""), INIT, KEYS), VerificationError, "not_ebics_response");
    expect(err.phase).toBe("initialisation");
    const body = await send(plainBank, downloadInit("H004", me, BANK, eop));
    const fe = rejects(() => reader.readTransaction(body, INIT, KEYS), FunctionalError, "EBICS_NO_DOWNLOAD_DATA_AVAILABLE");
    expect(fe.returnCode).toBe("090005");
    expect(fe.order).toBe(INIT.order);
  });

  test("every successful read verifies exactly once, with the activated bank X002 key", async () => {
    const seen: KeyObject[] = [];
    const spy: Crypto = {
      ...crypto,
      verifyX002: (k, d, s) => {
        seen.push(k);
        return crypto.verifyX002(k, d, s);
      },
    };
    const r = createH004ResponseReader({ crypto: spy, xml });
    r.readTransaction(await send(plainBank, downloadInit("H004", me, BANK, HTD)), { ...INIT, order: "HTD" }, KEYS);
    expect(seen).toEqual([KEYS.authentication.publicKey]);
  });
});

describe("the PHP oracle's signed documents", () => {
  /**
   * The oracle signs requests, not responses, but the AuthSignature is the same construction. A
   * signed request with its root renamed to `ebicsResponse` keeps its signature valid (the root is
   * not in the authenticated node-set), so the reader must get PAST verification with the
   * signer's key — and then refuse the request-shaped header as malformed. Tampered, it must stop
   * at the digest; with another key, at the signature.
   */
  test("the reader verifies the AuthSignature of every signed H004 document the oracle built", async () => {
    const { loadVectors } = await import("../../../test/oracle/vectors.js");
    const file = await loadVectors("build-request", "h004");
    const asResponse = (t: string) => Buffer.from(t.replace(/<(\/?)(ebicsRequest|ebicsNoPubKeyDigestsRequest)\b/g, "<$1ebicsResponse"));
    const keysOf = new Map<string, Activated>();
    let checked = 0;
    for (const c of file.cases) {
      const text = (c.output as { xml: string }).xml;
      if (!text.includes("AuthSignature")) continue;
      const name = (c.input as { keys: { authentication: { privateKey: string } } }).keys.authentication.privateKey;
      let signer = keysOf.get(name);
      if (!signer) {
        signer = await activatedFor(createPublicKey(createPrivateKey(await loadKeyPem(name))));
        keysOf.set(name, signer);
      }
      const passed = rejects(() => reader.readTransaction(asResponse(text), INIT, signer), VerificationError, "malformed_response");
      expect(passed.message, c.name).not.toMatch(/signature|digest/);
      const tampered = text.replace(/<HostID>HOSTID01<\/HostID>/, "<HostID>HOSTID02</HostID>");
      expect(tampered).not.toBe(text);
      rejects(() => reader.readTransaction(asResponse(tampered), INIT, signer), VerificationError, "digest_mismatch");
      // The bank's key does not verify a document the subscriber signed.
      rejects(() => reader.readTransaction(asResponse(text), INIT, KEYS), VerificationError, "bank_signature_invalid");
      checked++;
    }
    expect(checked).toBeGreaterThanOrEqual(12);
  }, 120_000);
});

// ---------------------------------------------------------------------------------------------
// The mock bank's fault list
// ---------------------------------------------------------------------------------------------

describe("rejects every fault of the mock bank", () => {
  const initFault = async (fault: MockFaultExt) => {
    const bank = await bankWith([{ when: { request: 1 }, fault }]);
    return send(bank, downloadInit("H004", me, BANK, STM));
  };

  test.each([
    ["bad-signature", "bank_signature_invalid"],
    ["wrong-digest", "digest_mismatch"],
    ["no-signature", "bank_signature_missing"],
    ["missing-return-code", "malformed_response"],
    ["html-page", "not_ebics_response"],
    ["segment-count-absent", "malformed_response"],
    ["signed-by-pending-key", "bank_signature_invalid"],
  ] as const)("%s → VerificationError %s, sent: true", async (kind, code) => {
    const body = await initFault({ kind });
    const err = rejects(() => reader.readTransaction(body, INIT, KEYS), VerificationError, code);
    expect(err.phase).toBe("initialisation");
    expect(err.order).toBe(INIT.order);
  });

  test("truncated-base64 → invalid_base64: at once for a one-segment answer, when the segments are joined otherwise (Fix-2)", async () => {
    // One segment (HTD) is the whole order data: the reader refuses it.
    const one = await bankWith([{ when: { request: 1 }, fault: { kind: "truncated-base64" } }]);
    const oneBody = await send(one, downloadInit("H004", me, BANK, HTD));
    const err = rejects(() => reader.readTransaction(oneBody, { ...INIT, order: "HTD" }, KEYS), VerificationError, "invalid_base64");
    expect(err.phase).toBe("initialisation");
    // Segment 1 of 3, three characters short: a segment may be any length, so the reader cannot
    // tell; the joined text can (the runner's step), and it is refused there.
    const bank = await bankWith([{ when: { request: 1 }, fault: { kind: "truncated-base64" } }]);
    const init = reader.readTransaction(await send(bank, downloadInit("H004", me, BANK, STM)), INIT, KEYS);
    const tx = init.transactionId ?? "";
    const n = init.numSegments ?? 0;
    expect(n).toBeGreaterThan(1);
    const parts = [init.segmentBase64 ?? ""];
    for (let s = 2; s <= n; s++) {
      parts.push(reader.readTransaction(await send(bank, transfer("H004", me, tx, s, s === n)), transferOf(tx, s), KEYS).segmentBase64 ?? "");
    }
    const joinErr = rejects(() => joinOrderDataSegments(parts, transferOf(tx, n)), VerificationError, "invalid_base64");
    expect([joinErr.phase, joinErr.transactionId]).toEqual(["transfer", tx]);
  });

  test("a segment that is not the last may not carry padding; a foreign character is refused in any segment", () => {
    const notLast = signed(initXml({ data: "QQ==", segment: '<SegmentNumber lastSegment="false">1</SegmentNumber>', staticXml: `<TransactionID>${TXID}</TransactionID><NumSegments>2</NumSegments>` }));
    rejects(() => reader.readTransaction(notLast, INIT, KEYS), VerificationError, "invalid_base64");
    const foreign = signed(initXml({ data: "QUF*Q", segment: '<SegmentNumber lastSegment="false">1</SegmentNumber>', staticXml: `<TransactionID>${TXID}</TransactionID><NumSegments>2</NumSegments>` }));
    rejects(() => reader.readTransaction(foreign, INIT, KEYS), VerificationError, "invalid_base64");
    // Unaligned but clean: returned as text, undecoded.
    const unaligned = signed(initXml({ data: "QUFBQ", segment: '<SegmentNumber lastSegment="false">1</SegmentNumber>', staticXml: `<TransactionID>${TXID}</TransactionID><NumSegments>2</NumSegments>` }));
    expect(reader.readTransaction(unaligned, INIT, KEYS).segmentBase64).toBe("QUFBQ");
  });

  test("segment-count-absent is accepted with the quirk, numSegments null", async () => {
    const body = await initFault({ kind: "segment-count-absent" });
    const r = reader.readTransaction(body, { ...INIT, quirks: ["segment-count-absent"] }, KEYS);
    expect(r.numSegments).toBeNull();
    expect(r.segmentNumber).toBe(1);
  });

  test("segment-count-mismatch → segment_mismatch wherever one answer contradicts itself", async () => {
    // 3 segments announced as 1: segment 1 is not flagged last.
    const fewer = await initFault({ kind: "segment-count-mismatch", numSegments: 1 });
    rejects(() => reader.readTransaction(fewer, INIT, KEYS), VerificationError, "segment_mismatch");
    // 1 segment (HTD) announced as 2: segment 1 is flagged last.
    const bank = await bankWith([{ when: { request: 1 }, fault: { kind: "segment-count-mismatch", numSegments: 2 } }]);
    const one = await send(bank, downloadInit("H004", me, BANK, HTD));
    rejects(() => reader.readTransaction(one, { ...INIT, order: "HTD" }, KEYS), VerificationError, "segment_mismatch");
    // 3 segments announced as 7: no single answer contradicts itself; the reader reports both
    // facts (numSegments 7 here, lastSegment true on segment 3) and the transaction runner (O),
    // which sees the whole exchange, refuses the mismatch.
    const more = await initFault({ kind: "segment-count-mismatch", numSegments: 7 });
    const r = reader.readTransaction(more, INIT, KEYS);
    expect(r.numSegments).toBe(7);
    expect(r.lastSegment).toBe(false);
  });

  test("replayed-segment → segment_replayed", async () => {
    const bank = await bankWith([{ when: { phase: "transfer", segment: 3 }, fault: { kind: "replayed-segment" } }]);
    const init = reader.readTransaction(await send(bank, downloadInit("H004", me, BANK, STM)), INIT, KEYS);
    const tx = init.transactionId ?? "";
    reader.readTransaction(await send(bank, transfer("H004", me, tx, 2, false)), transferOf(tx, 2), KEYS);
    const body = await send(bank, transfer("H004", me, tx, 3, init.numSegments === 3));
    const err = rejects(() => reader.readTransaction(body, transferOf(tx, 3), KEYS), VerificationError, "segment_replayed");
    expect(err.transactionId).toBe(tx);
    expect(err.segment).toBe(3);
  });

  test("wrong-transaction-id → unexpected_transaction", async () => {
    const bank = await bankWith([{ when: { phase: "transfer" }, fault: { kind: "wrong-transaction-id" } }]);
    const init = reader.readTransaction(await send(bank, downloadInit("H004", me, BANK, STM)), INIT, KEYS);
    const tx = init.transactionId ?? "";
    const body = await send(bank, transfer("H004", me, tx, 2, false));
    rejects(() => reader.readTransaction(body, transferOf(tx, 2), KEYS), VerificationError, "unexpected_transaction");
  });

  test("return-code in the header → TechnicalError; in the body → FunctionalError", async () => {
    const h = await initFault({ kind: "return-code", location: "header", code: "061001" });
    const te = rejects(() => reader.readTransaction(h, INIT, KEYS), TechnicalError, "EBICS_AUTHENTICATION_FAILED");
    expect(te.returnCode).toBe("061001");
    const b = await initFault({ kind: "return-code", location: "body", code: "090003", text: "not allowed" });
    const fe = rejects(() => reader.readTransaction(b, INIT, KEYS), FunctionalError, "EBICS_AUTHORISATION_ORDER_TYPE_FAILED");
    expect(fe.reportText).toBe("not allowed");
    // A warning is an error too unless accepted.
    const w = await initFault({ kind: "return-code", location: "header", code: "031001" });
    rejects(() => reader.readTransaction(w, INIT, KEYS), TechnicalError, "EBICS_ORDER_PARAMS_IGNORED");
    expect(reader.readTransaction(w, { ...INIT, acceptCodes: ["031001"] }, KEYS).technical.code).toBe("031001");
  });

  test("bad-key-padding: the reader passes the still-encrypted key on; decrypting it fails as decryption_failed", async () => {
    const r = reader.readTransaction(await initFault({ kind: "bad-key-padding" }), INIT, KEYS);
    expect(() => crypto.decryptTransactionKey(me.encryption, r.encryptedTransactionKey ?? new Uint8Array())).toThrow(
      expect.objectContaining({ code: "decryption_failed" }) as Error,
    );
  });

  test("bank-key-unknown: the reader returns the digest the bank named, which is not the subscriber's key", async () => {
    const r = reader.readTransaction(await initFault({ kind: "bank-key-unknown" }), INIT, KEYS);
    const mine = [certificateHash(me.encryptionCertDer), crypto.publicKeyHash(createPublicKey(me.encryption))];
    expect(mine.some((d) => Buffer.from(d).equals(Buffer.from(r.encryptionKeyDigest ?? [])))).toBe(false);
    const good = reader.readTransaction(await initFault({ kind: "delay", ms: 0 }), INIT, KEYS);
    expect(mine.some((d) => Buffer.from(d).equals(Buffer.from(good.encryptionKeyDigest ?? [])))).toBe(true);
  });

  test("http-status: the body of a non-200 answer is not an EBICS answer", async () => {
    const bank = await bankWith([{ when: { request: 1 }, fault: { kind: "http-status", status: 503 } }]);
    const res = await bank.transport.post(post(downloadInit("H004", me, BANK, STM)));
    expect(res.status).toBe(503);
    rejects(() => reader.readTransaction(res.body, INIT, KEYS), VerificationError, "not_ebics_response");
  });

  test("refuse-connection / drop-after-request never reach the reader; the transport states sent", async () => {
    for (const [kind, sent] of [["refuse-connection", false], ["drop-after-request", true]] as const) {
      const bank = await bankWith([{ when: { request: 1 }, fault: { kind } }]);
      const p = bank.transport.post(post(downloadInit("H004", me, BANK, STM)));
      await expect(p).rejects.toBeInstanceOf(TransportError);
      await expect(p).rejects.toMatchObject({ sent });
    }
  });

  test("after the bank rotates its keys, its answers do not verify with the activated (old) key", async () => {
    const bank = await bankWith();
    await bank.rotateBankKeys();
    const body = await send(bank, hpb("H004", me));
    expect(reader.readKeyManagement(body, "HPB").orderData).not.toBeNull();
    // A transaction request naming the old keys gets 091008, signed with the NEW key: not trusted.
    const tx = await send(bank, downloadInit("H004", me, BANK, STM));
    const e2 = rejects(() => reader.readTransaction(tx, INIT, KEYS), VerificationError, "bank_signature_invalid");
    expect(e2.message).toContain("091008");
  });
});

// ---------------------------------------------------------------------------------------------
// Verification before belief, and signature wrapping
// ---------------------------------------------------------------------------------------------

describe("nothing is believed before the signature verifies", () => {
  test("a hand-made response signed by the bank's key is accepted (the harness itself is sound)", () => {
    const r = reader.readTransaction(signed(responseXml()), RECEIPT_EXPECT, KEYS);
    expect(r.technical.code).toBe("011000");
    const i = reader.readTransaction(signed(initXml()), INIT, KEYS);
    expect(Buffer.from(i.segmentBase64 ?? "", "base64").toString()).toBe("encrypted order data");
  });

  test("an unsigned error response is a verification error, not the bank's error", () => {
    const body = Buffer.from(responseXml({ code: "091008", text: "update" }));
    const err = rejects(() => reader.readTransaction(body, RECEIPT_EXPECT, KEYS), VerificationError, "bank_signature_missing");
    expect(err.message).toContain("unverified");
  });

  test("an unsigned 'no data' answer is not an outcome", () => {
    const body = Buffer.from(responseXml({ phase: "Initialisation", code: "000000", business: "090005" }));
    rejects(() => reader.readTransaction(body, { ...INIT, acceptCodes: ["090005"] }, KEYS), VerificationError, "bank_signature_missing");
  });

  test("signed with another key (e.g. the subscriber's own) → bank_signature_invalid", () => {
    rejects(() => reader.readTransaction(signed(responseXml(), { key: me.authentication }), RECEIPT_EXPECT, KEYS), VerificationError, "bank_signature_invalid");
  });

  test.each([
    ["signature method", { signatureMethod: "http://www.w3.org/2000/09/xmldsig#rsa-sha1" }],
    ["canonicalization method", { c14nMethod: "http://www.w3.org/2001/10/xml-exc-c14n#" }],
    ["digest method", { digestMethod: "http://www.w3.org/2000/09/xmldsig#sha1" }],
    ["reference URI", { referenceUri: "" }],
    ["second reference", { extraReference: true }],
  ] as const)("a validly signed SignedInfo with a different %s is refused", (_n, o) => {
    rejects(() => reader.readTransaction(signed(responseXml(), o), RECEIPT_EXPECT, KEYS), VerificationError, "bank_signature_invalid");
  });

  test("tampering with signed content after signing → digest_mismatch", () => {
    const body = signed(responseXml({ code: "011000" }), {
      after: (d) => {
        const rc = mockPath(d.root, "header", "mutable", "ReturnCode");
        if (rc) setText(rc, "011001");
      },
    });
    rejects(() => reader.readTransaction(body, RECEIPT_EXPECT, KEYS), VerificationError, "digest_mismatch");
  });

  test("a SignatureValue that is not base64 → bank_signature_invalid", () => {
    const sv = signed(responseXml(), { after: (d) => setText(must(mockPath(d.root, "AuthSignature", "SignatureValue")), "@@@") });
    rejects(() => reader.readTransaction(sv, RECEIPT_EXPECT, KEYS), VerificationError, "bank_signature_invalid");
  });

  test("two AuthSignature elements → malformed_response", () => {
    const body = signed(responseXml(), {
      after: (d) => {
        const sig = must(child(d.root, "AuthSignature"));
        d.root.children.push(sig);
      },
    });
    rejects(() => reader.readTransaction(body, RECEIPT_EXPECT, KEYS), VerificationError, "malformed_response");
  });
});

describe("signature wrapping and structure", () => {
  const wrap = (mutate: (d: MockDocument) => void): Uint8Array => signed(responseXml(), { after: mutate });

  test("a second, unauthenticated header → malformed_response", () => {
    const body = wrap((d) => {
      const h = mockParse(`<header xmlns="${H004}"><static/><mutable><TransactionPhase>Receipt</TransactionPhase><ReturnCode>000000</ReturnCode><ReportText/></mutable></header>`).root;
      d.root.children.unshift(h);
    });
    rejects(() => reader.readTransaction(body, RECEIPT_EXPECT, KEYS), VerificationError, "malformed_response");
  });

  test("a second, unauthenticated body ReturnCode → malformed_response", () => {
    const body = wrap((d) => {
      const b = must(child(d.root, "body"));
      b.children.unshift(mockParse(`<ReturnCode xmlns="${H004}">000000</ReturnCode>`).root);
    });
    rejects(() => reader.readTransaction(body, RECEIPT_EXPECT, KEYS), VerificationError, "malformed_response");
  });

  test("a duplicated ReturnCode inside the signed header (signed by the bank) → malformed_response", () => {
    const body = signed(responseXml({ text: "x</ReportText><ReturnCode>000000</ReturnCode><ReportText>y" }));
    rejects(() => reader.readTransaction(body, RECEIPT_EXPECT, KEYS), VerificationError, "malformed_response");
  });

  test.each([
    ["header without authenticate", { headerAttrs: "" }],
    ['header authenticate="1" (outside the signed node-set)', { headerAttrs: 'authenticate="1"' }],
    ["body ReturnCode without authenticate", { businessAttrs: "" }],
    ['body ReturnCode authenticate="1"', { businessAttrs: 'authenticate="1"' }],
    ["no Version attribute", { rootAttrs: 'Revision="1"' }],
    ["Version H005", { rootAttrs: 'Version="H005" Revision="1"' }],
    ["an H005 document (namespace and Version)", { ns: H005, rootAttrs: 'Version="H005" Revision="1"' }],
    ["H004 Version in the H005 namespace", { ns: H005 }],
    ["a return code of five digits", { code: "01100" }],
    ["an unknown phase", { phase: "Done" }],
    ["an unknown element in the body", { bodyExtra: "<Extra/>" }],
    ["a malformed transaction ID", { staticXml: "<TransactionID>XYZ</TransactionID>" }],
  ] as const)("validly signed, but %s → malformed_response", (_n, parts) => {
    const err = rejects(() => reader.readTransaction(signed(responseXml(parts)), RECEIPT_EXPECT, KEYS), VerificationError, "malformed_response");
    expect(err.sent).toBe(true);
  });

  test("ebicsKeyManagementResponse handed to readTransaction → malformed_response", () => {
    rejects(() => reader.readTransaction(signed(responseXml({ root: "ebicsKeyManagementResponse" })), RECEIPT_EXPECT, KEYS), VerificationError, "malformed_response");
  });

  test.each([
    ["empty body", ""],
    ["an HTML page", "<!DOCTYPE html><html><body>Wartung</body></html>"],
    ["other XML", "<?xml version=\"1.0\"?><error><message>maintenance</message></error>"],
    ["plain text", "Service Unavailable"],
    ["a SOAP fault", '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault/></soap:Body></soap:Envelope>'],
  ])("%s → not_ebics_response, sent: true", (_n, text) => {
    const err = rejects(() => reader.readTransaction(Buffer.from(text), INIT, KEYS), VerificationError, "not_ebics_response");
    expect(err.kind).toBe("verification");
  });

  test("EBICS-looking but not well-formed → malformed_response", () => {
    rejects(() => reader.readTransaction(Buffer.from(`<ebicsResponse xmlns="${H004}"><header>`), INIT, KEYS), VerificationError, "malformed_response");
  });

  test("phase mismatch → unexpected_transaction", () => {
    rejects(() => reader.readTransaction(signed(responseXml()), { ...RECEIPT_EXPECT, phase: "transfer" }, KEYS), VerificationError, "unexpected_transaction");
  });

  test("transaction ID missing where one is expected → unexpected_transaction", () => {
    rejects(() => reader.readTransaction(signed(responseXml({ staticXml: "" })), RECEIPT_EXPECT, KEYS), VerificationError, "unexpected_transaction");
  });

  test("segment beyond the expected one → segment_mismatch; last flag inconsistent → segment_mismatch", () => {
    const seg3 = signed(
      responseXml({
        phase: "Transfer",
        segment: '<SegmentNumber lastSegment="false">3</SegmentNumber>',
        code: "000000",
        dataTransfer: "<DataTransfer><OrderData>AAAA</OrderData></DataTransfer>",
      }),
    );
    rejects(() => reader.readTransaction(seg3, transferOf(TXID, 2), KEYS), VerificationError, "segment_mismatch");
    const inconsistent = signed(initXml({ segment: '<SegmentNumber lastSegment="false">1</SegmentNumber>' }));
    rejects(() => reader.readTransaction(inconsistent, INIT, KEYS), VerificationError, "segment_mismatch");
    const notFirst = signed(initXml({ segment: '<SegmentNumber lastSegment="true">2</SegmentNumber>', staticXml: `<TransactionID>${TXID}</TransactionID><NumSegments>2</NumSegments>` }));
    rejects(() => reader.readTransaction(notFirst, INIT, KEYS), VerificationError, "segment_mismatch");
  });

  test("download data without its parts → malformed_response", () => {
    for (const body of [
      signed(initXml({ dei: "" })), // init without DataEncryptionInfo
      signed(initXml({ segment: "" })), // order data without a segment number
      signed(initXml({ dei: '<DataEncryptionInfo><EncryptionPubKeyDigest Version="E002" Algorithm="x">AAAA</EncryptionPubKeyDigest><TransactionKey>AAAA</TransactionKey></DataEncryptionInfo>' })),
    ]) {
      rejects(() => reader.readTransaction(body, INIT, KEYS), VerificationError, "malformed_response");
    }
    const transferWithKey = signed(
      initXml({ phase: "Transfer", staticXml: `<TransactionID>${TXID}</TransactionID>`, segment: '<SegmentNumber lastSegment="true">2</SegmentNumber>' }),
    );
    rejects(() => reader.readTransaction(transferWithKey, transferOf(TXID, 2), KEYS), VerificationError, "malformed_response");
  });

  test("non-canonical or truncated base64 → invalid_base64", () => {
    for (const data of ["AAA", "AAB=", "A===", "AA*A", "QQ==QQ=="]) {
      rejects(() => reader.readTransaction(signed(initXml({ data })), INIT, KEYS), VerificationError, "invalid_base64");
    }
    rejects(() => reader.readTransaction(signed(initXml({ key: "abc" })), INIT, KEYS), VerificationError, "invalid_base64");
    // Line breaks inside base64 are allowed (XML base64Binary).
    const wrapped = Buffer.from("encrypted order data").toString("base64").replace(/(.{8})/g, "$1\n");
    expect(Buffer.from(reader.readTransaction(signed(initXml({ data: wrapped })), INIT, KEYS).segmentBase64 ?? "", "base64").toString()).toBe("encrypted order data");
  });
});

// ---------------------------------------------------------------------------------------------
// Key management responses (not signed by the bank, by the protocol's design)
// ---------------------------------------------------------------------------------------------

describe("readKeyManagement", () => {
  const km = (code: string, business = "000000", dataTransfer = "", root = "ebicsKeyManagementResponse") =>
    Buffer.from(
      `<${root} xmlns="${H004}" xmlns:ds="${DS}" Version="H004" Revision="1"><header authenticate="true"><static/><mutable>` +
        `<ReturnCode>${code}</ReturnCode><ReportText>text</ReportText></mutable></header><body>${dataTransfer}` +
        `<ReturnCode authenticate="true">${business}</ReturnCode></body></${root}>`,
    );

  test("INI / HIA accepted: no order data", () => {
    for (const order of ["INI", "HIA"] as const) {
      const r = reader.readKeyManagement(km("000000"), order);
      expect(r.technical.code).toBe("000000");
      expect(r.business?.code).toBe("000000");
      expect(r.orderData).toBeNull();
    }
  });

  test("HPB from the mock bank: encrypted key and order data, which decrypt to HPBResponseOrderData", async () => {
    const r = reader.readKeyManagement(await send(plainBank, hpb("H004", me)), "HPB");
    const od = r.orderData;
    expect(od).not.toBeNull();
    const key = crypto.decryptTransactionKey(me.encryption, od?.encryptedTransactionKey ?? new Uint8Array());
    const plain = Buffer.from(crypto.inflate(crypto.decryptOrderData(key, od?.data ?? new Uint8Array()), 1 << 20)).toString();
    expect(plain).toContain("HPBResponseOrderData");
  });

  test("errors: header → TechnicalError, body → FunctionalError, phase key-management", () => {
    const te = rejects(() => reader.readKeyManagement(km("091002"), "INI"), TechnicalError, "EBICS_INVALID_USER_OR_USER_STATE");
    expect(te.phase).toBe("key-management");
    expect(te.order).toBe("INI");
    rejects(() => reader.readKeyManagement(km("000000", "091002"), "HIA"), FunctionalError, "EBICS_DOWNLOAD_UNSIGNED_ONLY");
  });

  test("HPB without order data, or with broken base64 → refused", () => {
    rejects(() => reader.readKeyManagement(km("000000"), "HPB"), VerificationError, "malformed_response");
    const dt =
      `<DataTransfer><DataEncryptionInfo authenticate="true"><EncryptionPubKeyDigest Version="E002" Algorithm="${SHA256}">${Buffer.alloc(32).toString("base64")}</EncryptionPubKeyDigest>` +
      `<TransactionKey>AAA</TransactionKey></DataEncryptionInfo><OrderData>AAAA</OrderData></DataTransfer>`;
    rejects(() => reader.readKeyManagement(km("000000", "000000", dt), "HPB"), VerificationError, "invalid_base64");
  });

  test("not EBICS / wrong root", () => {
    rejects(() => reader.readKeyManagement(Buffer.from("<html><body>x</body></html>"), "HPB"), VerificationError, "not_ebics_response");
    rejects(() => reader.readKeyManagement(km("000000", "000000", "", "ebicsResponse"), "INI"), VerificationError, "malformed_response");
    rejects(() => reader.readKeyManagement(km("0000"), "INI"), VerificationError, "malformed_response");
  });
});

// ---------------------------------------------------------------------------------------------
// Static guarantees
// ---------------------------------------------------------------------------------------------

describe("static guarantees", () => {
  test("readTransaction requires ACTIVATED bank keys: a pending BankKeySet does not compile", () => {
    const pending: BankKeySet = { authentication: KEYS.authentication, encryption: KEYS.encryption };
    // @ts-expect-error a plain (pending) BankKeySet is not an ActivatedBankKeySet
    expect(() => reader.readTransaction(signed(responseXml()), RECEIPT_EXPECT, pending)).not.toThrow();
  });

  test("the reader is H004 and has no switch to skip verification", () => {
    expect(reader.protocol).toBe("H004");
    expect(reader.readTransaction.length).toBe(3);
  });
});

// ---------------------------------------------------------------------------------------------
// EBICS 2.5 specifics
// ---------------------------------------------------------------------------------------------

describe("EBICS 2.5 specifics", () => {
  test("a validly signed answer of an H005 bank is not an H004 answer", async () => {
    const h005Bank = await createMockBank({ ...scenario(), name: "p-h005-bank", protocols: ["H005"], uploads: [], downloads: [] });
    const body = await send(h005Bank, downloadInit("H005", me, BANK, HTD));
    const err = rejects(() => reader.readTransaction(body, { ...INIT, order: "HTD" }, KEYS), VerificationError, "malformed_response");
    expect(err.message).toContain("H004");
    const km = await send(h005Bank, hpb("H005", me));
    rejects(() => reader.readKeyManagement(km, "HPB"), VerificationError, "malformed_response");
  });

  test("DataEncryptionInfo has no HostID in EBICS 2.5 (an H005 shape is refused)", () => {
    const dei =
      `<DataEncryptionInfo authenticate="true"><EncryptionPubKeyDigest Version="E002" Algorithm="${SHA256}">${Buffer.alloc(32, 7).toString("base64")}</EncryptionPubKeyDigest>` +
      `<TransactionKey>${Buffer.alloc(256, 9).toString("base64")}</TransactionKey><HostID>HOSTID01</HostID></DataEncryptionInfo>`;
    rejects(() => reader.readTransaction(signed(initXml({ dei })), INIT, KEYS), VerificationError, "malformed_response");
  });

  test("the order ID of an upload is read from the signed header ([A-Z][A-Z0-9]{3})", () => {
    const ok = signed(responseXml({ phase: "Initialisation", code: "000000", orderId: "<OrderID>A001</OrderID>" }));
    expect(reader.readTransaction(ok, { phase: "initialisation", order: "CCT", quirks: [] }, KEYS).orderId).toBe("A001");
    const bad = signed(responseXml({ phase: "Initialisation", code: "000000", orderId: "<OrderID>a01</OrderID>" }));
    rejects(() => reader.readTransaction(bad, { phase: "initialisation", order: "CCT", quirks: [] }, KEYS), VerificationError, "malformed_response");
  });
});
