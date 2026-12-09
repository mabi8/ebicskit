/**
 * Package VD acceptance (veu-plan F7): the mock bank's VEU desk drives a full flow in which every
 * A006 signature is made by `crypto.subtle` outside the bank and outside the library, and every VEU
 * fault ends in its named return code with the bank's state unchanged where it must be.
 *
 * Requests come from `./veu-client.ts` / `./test-client.ts` (the mock bank's own test tooling), never
 * from `src/`: the mock is the offline judge of HVE, so it is tested on its own reading of the wire
 * (`./veu.ts` header — unverified against the specification).
 */
import { createHash, createPrivateKey, webcrypto, type KeyObject } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { validateXML } from "xmllint-wasm";
import { TransportError } from "../../src/errors.js";
import type { MockBankVeuScenario, MockBankWithVeu, MockVeuFault, MockVeuFaultTrigger } from "../harness/mock-bank-veu.js";
import type { MockFault } from "../harness/mock-bank.js";
import { loadKeyPem } from "../oracle/vectors.js";
import { createMockBank } from "./index.js";
import { decrypt, downloadInit, post, read, receipt, transfer, upload, vectorBankKeys, vectorParty, type Bank, type Checked, type Party } from "./test-client.js";
import { hveInit, userSignatureData, veuDownloadInit, type VeuListParams, type VeuRefIn, type VeuRefParams } from "./veu-client.js";
import { attr, child, elements, parse, path, textOf, type Element } from "./xml.js";

const { subtle } = webcrypto;
const me: Party = await vectorParty();
const vb = await vectorBankKeys();
const BANK: Bank = { auth: vb.auth, enc: vb.enc, authCert: vb.authCert, encCert: vb.encCert };
const SCT = { service: "SCT", msgName: "pain.001" } as const;
const sha = (b: Uint8Array): Buffer => createHash("sha256").update(b).digest();

// ---------------------------------------------------------------------------------------------
// External signers: keys that live in WebCrypto only. The bank gets SPKI (or the INI key).
// ---------------------------------------------------------------------------------------------

interface Signer {
  sign(message: Uint8Array): Promise<Buffer>;
  readonly spkiPem: string;
}

async function webcryptoSigner(): Promise<Signer> {
  const pair = await subtle.generateKey({ name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["sign", "verify"]);
  const spki = Buffer.from(await subtle.exportKey("spki", pair.publicKey));
  return {
    spkiPem: `-----BEGIN PUBLIC KEY-----\n${spki.toString("base64").replace(/(.{64})/g, "$1\n").trim()}\n-----END PUBLIC KEY-----\n`,
    sign: async (m) => Buffer.from(await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, pair.privateKey, m)),
  };
}

/** The vector A006 key (what the subscribers' INI registered), imported into WebCrypto and used there only. */
async function iniKeySigner(): Promise<Signer> {
  const pkcs8 = createPrivateKey(await loadKeyPem("rsa-2048-a")).export({ format: "der", type: "pkcs8" });
  const key = await subtle.importKey("pkcs8", pkcs8, { name: "RSA-PSS", hash: "SHA-256" }, false, ["sign"]);
  return { spkiPem: "", sign: async (m) => Buffer.from(await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, key, m)) };
}

const external = await webcryptoSigner();
const ini = await iniKeySigner();
const stranger = await webcryptoSigner();

// ---------------------------------------------------------------------------------------------
// Scenario
// ---------------------------------------------------------------------------------------------

const keys = { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } };
const ready = (userId: string, extra: object = {}) => ({ partnerId: "PARTNER1", userId, state: "ready" as const, keys, ...extra });

/** USER0001 uploads (level T); USER0002 signs with a WebCrypto key; USER0004 with its INI key; USER0003 is no signer. */
function scenario(extra: Partial<MockBankVeuScenario> = {}): MockBankVeuScenario {
  return {
    format: "ebicskit-mock-bank/1",
    name: "veu",
    description: "VEU desk: an originator at level T, two external signers, one stranger",
    protocols: ["H005"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [
      ready("USER0001", { permissions: [{ order: { btf: { service: "SCT", msgName: "pain.001" } }, level: "T" }] }),
      ready("USER0002"),
      ready("USER0003"),
      ready("USER0004"),
      ready("USER0005"),
      ready("USER0006"),
    ],
    uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } } }],
    veu: {
      signers: [
        { partnerId: "PARTNER1", userId: "USER0002", level: "E", key: { publicKeyPem: external.spkiPem } },
        { partnerId: "PARTNER1", userId: "USER0004", level: "A", key: "ini" },
        { partnerId: "PARTNER1", userId: "USER0005", level: "T" },
        { partnerId: "PARTNER1", userId: "USER0006", level: "B", key: { publicKeyPem: external.spkiPem }, orders: ["HVZ", "HVU"] },
      ],
      holdUploads: { required: 2 },
    },
    ...extra,
  };
}

const seed = (orderId: string, text: string, more: object = {}) => ({
  orderId,
  order: { btf: { service: "SCT", msgName: "pain.001" } },
  originator: { partnerId: "PARTNER1", userId: "USER0001" },
  data: { text },
  ...more,
});

const ref = (orderId: string): VeuRefIn => ({ partnerId: "PARTNER1", service: SCT, orderId });

async function bankWith(extra: Partial<MockBankVeuScenario> = {}): Promise<MockBankWithVeu> {
  return createMockBank(scenario(extra));
}

type Answer = Checked & { readonly raw: string };

/** Posts a request; every answer must carry a valid bank X002 signature. */
async function send(bank: MockBankWithVeu, xml: string): Promise<Answer> {
  const res = await bank.transport.post(post(xml));
  const r = read(res, vb.auth);
  expect(r.signature.signatureOk && r.signature.digestOk).toBe(true);
  return { ...r, raw: Buffer.from(res.body).toString("utf8") };
}

/** A VEU download: initialisation (one segment), positive receipt. Returns the order data, or the answer when there is none. */
async function veuDownload(bank: MockBankWithVeu, p: VeuListParams | VeuRefParams, user: string): Promise<{ init: Answer; data: Buffer | null }> {
  const init = await send(bank, veuDownloadInit(me, BANK, p, user));
  if (init.business !== "000000") return { init, data: null };
  expect(init.numSegments).toBe(1);
  const data = decrypt(me, init.encryptedKey ?? "", init.orderData ?? "");
  expect((await send(bank, receipt("H005", me, init.txId ?? "", true))).technical).toBe("011000");
  return { init, data };
}

interface Listed {
  orderId: string;
  digest: Buffer | null;
  ready: boolean;
  required: number;
  done: number;
  signers: string[];
  el: Element;
}

function listed(data: Buffer): Listed[] {
  return elements(parse(data).root)
    .filter((e) => e.local === "OrderDetails")
    .map((e) => {
      const si = child(e, "SigningInfo");
      const dd = textOf(child(e, "DataDigest"));
      return {
        orderId: textOf(child(e, "OrderID")) ?? "",
        digest: dd === undefined ? null : Buffer.from(dd, "base64"),
        ready: attr(si, "readyToBeSigned") === "true",
        required: Number(attr(si, "NumSigRequired")),
        done: Number(attr(si, "NumSigDone")),
        signers: elements(e)
          .filter((x) => x.local === "SignerInfo")
          .map((x) => `${textOf(child(x, "UserID")) ?? ""}:${attr(child(x, "Permission"), "AuthorisationLevel") ?? ""}`),
        el: e,
      };
    });
}

async function hvz(bank: MockBankWithVeu, user: string, filters?: VeuListParams["filters"]): Promise<{ init: Answer; orders: Listed[] }> {
  const r = await veuDownload(bank, { type: "HVZ", ...(filters ? { filters } : {}) }, user);
  return { init: r.init, orders: r.data ? listed(r.data) : [] };
}

async function sign(bank: MockBankWithVeu, user: string, orderId: string, digest: Uint8Array, signer: Signer, shape: Parameters<typeof hveInit>[6] = {}): Promise<Answer> {
  return send(bank, hveInit(me, BANK, ref(orderId), digest, await signer.sign(digest), user, shape));
}

/** Uploads `data` as USER0001 (transport-signed, level T); returns the order ID the bank assigned. */
async function uploadSct(bank: MockBankWithVeu, data: Buffer): Promise<{ orderId: string; business: string }> {
  const u = upload("H005", me, BANK, { btf: SCT }, data, 1);
  const init = await send(bank, u.init);
  const last = await send(bank, transfer("H005", me, init.txId ?? "", 1, true, u.segments[0]));
  return { orderId: textOf(path(last.root, "header", "mutable", "OrderID")) ?? "", business: last.business ?? "" };
}

// ---------------------------------------------------------------------------------------------
// XSD
// ---------------------------------------------------------------------------------------------

const XSD_DIR = new URL("../fixtures/xsd/H005/", import.meta.url);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((f) => f.endsWith(".xsd"))
  .map((f) => ({ fileName: f, contents: readFileSync(new URL(f, XSD_DIR), "utf8") }));

async function xsdErrors(doc: Uint8Array | string, schemaFile = "ebics_H005.xsd"): Promise<string[]> {
  const main = xsdFiles.find((f) => f.fileName === schemaFile);
  if (!main) throw new Error(`no schema ${schemaFile}`);
  const contents = typeof doc === "string" ? doc : Buffer.from(doc).toString("utf8");
  const r = await validateXML({ xml: [{ fileName: "doc.xml", contents }], schema: [main], preload: xsdFiles.filter((f) => f !== main) });
  return r.valid ? [] : r.errors.map((e) => e.message);
}

// =============================================================================================

describe("VEU: the full flow with signatures made by crypto.subtle", { timeout: 120_000 }, () => {
  test("a transport-signed upload is held; two external signers release it; nothing else can", async () => {
    const bank = await bankWith();
    const data = Buffer.from("<Document>synthetic pain.001 for the VEU flow</Document>", "utf8");
    const up = await uploadSct(bank, data);
    expect(up).toEqual({ orderId: "A001", business: "000000" });
    expect(bank.veu.order("A001")).toMatchObject({ dataDigestHex: sha(data).toString("hex"), required: 2, signatures: [], released: false });

    // Signer 1 lists, reads the digest the bank reports, signs it in WebCrypto, submits.
    const l1 = await hvz(bank, "USER0002");
    expect(l1.orders.map((o) => [o.orderId, o.ready, o.required, o.done])).toEqual([["A001", true, 2, 0]]);
    const digest = l1.orders[0]?.digest ?? Buffer.alloc(0);
    expect(digest.equals(sha(data))).toBe(true);
    const r1 = await sign(bank, "USER0002", "A001", digest, external);
    expect([r1.technical, r1.business, r1.numSegments]).toEqual(["000000", "000000", undefined]);
    expect(textOf(path(r1.root, "header", "mutable", "OrderID"))).toBe("A001");
    expect(bank.log.at(-1)?.veu).toEqual({ order: "HVE", orderId: "A001", signer: { partnerId: "PARTNER1", userId: "USER0002" }, signatureValid: true, businessCode: "000000" });
    expect(bank.veu.order("A001")).toMatchObject({ signatures: [{ userId: "USER0002", level: "E", valid: true }], released: false });

    // No transfer phase follows an HVE (the mock's reading).
    expect((await send(bank, transfer("H005", me, r1.txId ?? "", 1, true, "AAAA"))).technical).toBe("091101");

    // Signer 1 is no longer ready; signer 2 sees signer 1 and signs with the key its INI registered.
    expect((await hvz(bank, "USER0002")).orders[0]?.ready).toBe(false);
    const l2 = await hvz(bank, "USER0004");
    expect(l2.orders.map((o) => [o.ready, o.done, o.signers])).toEqual([[true, 1, ["USER0002:E"]]]);
    const r2 = await sign(bank, "USER0004", "A001", l2.orders[0]?.digest ?? Buffer.alloc(0), ini);
    expect(r2.business).toBe("000000");
    expect(bank.veu.order("A001")).toMatchObject({ released: true, cancelled: false });
    expect(bank.veu.order("A001")?.signatures.map((s) => `${s.userId}:${s.level}`)).toEqual(["USER0002:E", "USER0004:A"]);

    // Released: gone from the overview, and HVE / HVD answer "order unknown".
    expect((await hvz(bank, "USER0002")).init.business).toBe("090005");
    expect((await sign(bank, "USER0002", "A001", digest, external)).business).toBe("091114");
    expect((await veuDownload(bank, { type: "HVD", ref: ref("A001") }, "USER0002")).init.business).toBe("091114");
  });

  test("the transport signature of the upload is not a VEU signature; holdUploads false executes as before", async () => {
    const held = await bankWith({ veu: { ...scenario().veu!, holdUploads: { required: 1 } } });
    await uploadSct(held, Buffer.from("x1"));
    expect(held.veu.queue().map((q) => [q.orderId, q.required, q.signatures.length])).toEqual([["A001", 1, 0]]);

    const open = await bankWith({ veu: { ...scenario().veu!, holdUploads: false } });
    expect(await uploadSct(open, Buffer.from("x2"))).toEqual({ orderId: "A001", business: "000000" });
    expect(open.veu.queue()).toEqual([]);
  });

  test("a held upload whose order ID is already queued answers 091115 and leaves the queue alone", async () => {
    const bank = await bankWith({
      uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } }, orderId: "B001" }],
      veu: { ...scenario().veu!, orders: [seed("B001", "seeded")] },
    });
    expect(await uploadSct(bank, Buffer.from("other"))).toEqual({ orderId: "B001", business: "091115" });
    expect(bank.veu.order("B001")?.dataDigestHex).toBe(sha(Buffer.from("seeded")).toString("hex"));
  });

  test("a signature over a 32-byte digest made by a WebCrypto signer verifies with the mock's own node:crypto check", async () => {
    // The judge is independent of the library: veu.ts verifies with node:crypto directly.
    const { verifyA006OverDigest } = await import("./veu.js");
    const { createPublicKey } = await import("node:crypto");
    const d = sha(Buffer.from("anything"));
    const key: KeyObject = createPublicKey(external.spkiPem);
    expect(verifyA006OverDigest(key, d, await external.sign(d))).toBe(true);
    expect(verifyA006OverDigest(key, d, await stranger.sign(d))).toBe(false);
    expect(verifyA006OverDigest(key, d.subarray(0, 31), await external.sign(d))).toBe(false);
  });
});

describe("VEU: faults that arise from state", { timeout: 120_000 }, () => {
  const seeded = () => bankWith({ veu: { ...scenario().veu!, orders: [seed("A001", "order one", { required: 2 })] } });
  const D = sha(Buffer.from("order one"));

  test("already signed: 091306, still one signature", async () => {
    const bank = await seeded();
    expect((await sign(bank, "USER0002", "A001", D, external)).business).toBe("000000");
    const again = await sign(bank, "USER0002", "A001", D, external);
    expect(again.business).toBe("091306");
    expect(bank.veu.order("A001")?.signatures).toHaveLength(1);
  });

  test("wrong signature (another key, another message): 091301, not counted, logged as invalid", async () => {
    const bank = await seeded();
    const byStranger = await sign(bank, "USER0002", "A001", D, stranger);
    expect(byStranger.business).toBe("091301");
    expect(bank.log.at(-1)?.veu?.signatureValid).toBe(false);
    // A valid signature over a different message, sent with the right digest.
    const other = await external.sign(sha(Buffer.from("not the order")));
    expect((await send(bank, hveInit(me, BANK, ref("A001"), D, other, "USER0002"))).business).toBe("091301");
    // Signing the raw order data instead of its digest is a different PSS message: refused.
    expect((await send(bank, hveInit(me, BANK, ref("A001"), D, await external.sign(Buffer.from("order one")), "USER0002"))).business).toBe("091301");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
  });

  test("a DataDigest that is not the stored one: 091301 even when the signature over it is valid", async () => {
    const bank = await seeded();
    const wrong = sha(Buffer.from("tampered"));
    expect((await sign(bank, "USER0002", "A001", wrong, external)).business).toBe("091301");
    // The right signature but the initialisation's DataDigest names another order: refused too.
    const good = await external.sign(D);
    expect((await send(bank, hveInit(me, BANK, ref("A001"), wrong, good, "USER0002"))).business).toBe("091301");
    expect((await send(bank, hveInit(me, BANK, ref("A001"), D, good, "USER0002", { digestVersion: "A005" }))).business).toBe("091301");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
  });

  test("a UserSignatureData naming another user, or not A006, is refused: 091301", async () => {
    const bank = await seeded();
    const good = await external.sign(D);
    const otherUser = userSignatureData(good, "PARTNER1", "USER0004");
    expect((await send(bank, hveInit(me, BANK, ref("A001"), D, good, "USER0002", { userSignature: otherUser }))).business).toBe("091301");
    const a005 = userSignatureData(good, "PARTNER1", "USER0002", "A005");
    expect((await send(bank, hveInit(me, BANK, ref("A001"), D, good, "USER0002", { userSignature: a005 }))).business).toBe("091301");
    const garbage = Buffer.from("<not-a-signature/>");
    expect((await send(bank, hveInit(me, BANK, ref("A001"), D, good, "USER0002", { userSignature: garbage }))).business).toBe("091301");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
  });

  test("order gone: unknown ID, wrong submitter, wrong service, cancelled or released: 091114", async () => {
    const bank = await seeded();
    expect((await sign(bank, "USER0002", "Z999", D, external)).business).toBe("091114");
    const otherPartner = { ...ref("A001"), partnerId: "PARTNER9" };
    expect((await send(bank, hveInit(me, BANK, otherPartner, D, await external.sign(D), "USER0002"))).business).toBe("091114");
    const otherService = { ...ref("A001"), service: { service: "SDD", msgName: "pain.008" } };
    expect((await send(bank, hveInit(me, BANK, otherService, D, await external.sign(D), "USER0002"))).business).toBe("091114");
    expect((await veuDownload(bank, { type: "HVD", ref: ref("Z999") }, "USER0002")).init.business).toBe("091114");
    expect((await veuDownload(bank, { type: "HVT", ref: ref("Z999"), complete: true }, "USER0002")).init.business).toBe("091114");
  });

  test("not ready: a level-T signer sees readyToBeSigned=false and its HVE answers 091007", async () => {
    const bank = await seeded();
    expect((await hvz(bank, "USER0005")).orders.map((o) => o.ready)).toEqual([false]);
    expect((await sign(bank, "USER0005", "A001", D, external)).business).toBe("091007");
  });

  test("not authorised: a subscriber who is no signer gets 091007 for every VEU order; an order outside a signer's list 090003", async () => {
    const bank = await seeded();
    expect((await hvz(bank, "USER0003")).init.business).toBe("091007");
    expect((await veuDownload(bank, { type: "HVU" }, "USER0003")).init.business).toBe("091007");
    expect((await sign(bank, "USER0003", "A001", D, external)).business).toBe("091007");
    expect((await hvz(bank, "USER0006")).orders).toHaveLength(1);
    expect((await sign(bank, "USER0006", "A001", D, external)).business).toBe("090003");
    expect((await veuDownload(bank, { type: "HVD", ref: ref("A001") }, "USER0006")).init.business).toBe("090003");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
  });

  test("an HVE off the mock's reading: NumSegments not 0 or no DataDigest 091113, incomplete params 091112", async () => {
    const bank = await seeded();
    expect(bank.veu.wireReading).toMatchObject({ numSegments: 0, transferPhase: false, dataDigest: "order-digest" });
    expect(bank.veu.wireReading.source).toMatch(/^unverified/);
    expect((await sign(bank, "USER0002", "A001", D, external, { numSegments: 1 })).business).toBe("091113");
    expect((await sign(bank, "USER0002", "A001", D, external, { noDigest: true })).business).toBe("091113");
    expect((await sign(bank, "USER0002", "A001", D, external, { brokenParams: true })).business).toBe("091112");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
  });

  test("HVS is not built (P2, PROVENANCE row 12): 090003, nothing cancelled", async () => {
    const bank = await seeded();
    expect((await sign(bank, "USER0002", "A001", D, external, { order: "HVS" })).business).toBe("090003");
    expect(bank.veu.order("A001")).toMatchObject({ cancelled: false, signatures: [] });
  });
});

describe("VEU: scripted faults", { timeout: 120_000 }, () => {
  const D = sha(Buffer.from("order one"));
  const faulted = (when: MockVeuFaultTrigger, fault: MockVeuFault | MockFault) =>
    bankWith({ veu: { ...scenario().veu!, orders: [seed("A001", "order one", { required: 2 }), seed("A002", "order two")] }, veuFaults: [{ when, fault }] });

  test("veu-duplicate-signature: 091306 for a first signature; nothing counted", async () => {
    const bank = await faulted({ veu: "HVE" }, { kind: "veu-duplicate-signature" });
    expect((await sign(bank, "USER0002", "A001", D, external)).business).toBe("091306");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
    // occurrence 1 only: the next one goes through.
    expect((await sign(bank, "USER0002", "A001", D, external)).business).toBe("000000");
  });

  test("veu-signature-failed: 091301 although the signature verifies; logged as valid, not counted", async () => {
    const bank = await faulted({ veu: "HVE", orderId: "A001" }, { kind: "veu-signature-failed" });
    expect((await sign(bank, "USER0002", "A001", D, external)).business).toBe("091301");
    expect(bank.log.at(-1)?.veu).toMatchObject({ signatureValid: true, businessCode: "091301" });
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
  });

  test("veu-order-unknown: HVE 091114; on HVZ scoped to one order it is left out of the list", async () => {
    const onHve = await faulted({ veu: "HVE" }, { kind: "veu-order-unknown" });
    expect((await sign(onHve, "USER0002", "A001", D, external)).business).toBe("091114");
    const onList = await faulted({ veu: "HVZ", orderId: "A001" }, { kind: "veu-order-unknown" });
    expect((await hvz(onList, "USER0002")).orders.map((o) => o.orderId)).toEqual(["A002"]);
    expect((await hvz(onList, "USER0002")).orders.map((o) => o.orderId)).toEqual(["A001", "A002"]);
  });

  test("veu-not-ready: HVZ and HVU report readyToBeSigned=false", async () => {
    const bank = await faulted({ veu: "HVZ", occurrence: "every" }, { kind: "veu-not-ready" });
    expect((await hvz(bank, "USER0002")).orders.map((o) => o.ready)).toEqual([false, false]);
    const hvu = await faulted({ veu: "HVU", orderId: "A002" }, { kind: "veu-not-ready" });
    const r = await veuDownload(hvu, { type: "HVU" }, "USER0002");
    expect(listed(r.data ?? Buffer.alloc(0)).map((o) => [o.orderId, o.ready])).toEqual([["A001", true], ["A002", false]]);
  });

  test("veu-not-authorised: 091007 for a signer who is authorised", async () => {
    const bank = await faulted({ veu: "HVE" }, { kind: "veu-not-authorised" });
    expect((await sign(bank, "USER0002", "A001", D, external)).business).toBe("091007");
    const list = await faulted({ veu: "HVZ" }, { kind: "veu-not-authorised" });
    expect((await hvz(list, "USER0002")).init.business).toBe("091007");
  });

  test("veu-wrong-digest: HVZ reports another digest; a signature over it fails at HVE", async () => {
    const bank = await faulted({ veu: "HVZ", orderId: "A001" }, { kind: "veu-wrong-digest" });
    const l = await hvz(bank, "USER0002");
    const reported = l.orders.find((o) => o.orderId === "A001")?.digest ?? Buffer.alloc(0);
    expect(reported).toHaveLength(32);
    expect(reported.equals(D)).toBe(false);
    expect(l.orders.find((o) => o.orderId === "A002")?.digest?.equals(sha(Buffer.from("order two")))).toBe(true);
    expect((await sign(bank, "USER0002", "A001", reported, external)).business).toBe("091301");
    expect(bank.veu.order("A001")?.signatures).toEqual([]);
    // HVD under the same fault.
    const hvd = await faulted({ veu: "HVD" }, { kind: "veu-wrong-digest" });
    const s = await veuDownload(hvd, { type: "HVD", ref: ref("A001") }, "USER0002");
    expect(Buffer.from(textOf(child(parse(s.data ?? Buffer.alloc(0)).root, "DataDigest")) ?? "", "base64").equals(D)).toBe(false);
  });

  test("veu-digest-length: HVZ reports a digest of the given length (hostile input for the reader)", async () => {
    for (const bytes of [0, 31, 33, 64]) {
      const bank = await faulted({ veu: "HVZ", orderId: "A001" }, { kind: "veu-digest-length", bytes });
      expect((await hvz(bank, "USER0002")).orders.find((o) => o.orderId === "A001")?.digest).toHaveLength(bytes);
    }
  });

  test("ordinary faults on VEU exchanges: drop-after-request counts the signature (sent), refuse-connection does not", async () => {
    const dropped = await faulted({ veu: "HVE" }, { kind: "drop-after-request" });
    const signature = await external.sign(D);
    await expect(dropped.transport.post(post(hveInit(me, BANK, ref("A001"), D, signature, "USER0002")))).rejects.toBeInstanceOf(TransportError);
    expect(dropped.veu.order("A001")?.signatures.map((s) => s.userId)).toEqual(["USER0002"]);

    const refused = await faulted({ veu: "HVE" }, { kind: "refuse-connection" });
    await expect(refused.transport.post(post(hveInit(me, BANK, ref("A001"), D, signature, "USER0002")))).rejects.toMatchObject({ code: "connect_failed", sent: false });
    expect(refused.veu.order("A001")?.signatures).toEqual([]);

    const rc = await faulted({ veu: "HVZ" }, { kind: "return-code", location: "body", code: "091007" });
    expect((await hvz(rc, "USER0002")).init.business).toBe("091007");
  });

  test("a VEU fault needs a veu scenario; signers must be subscribers; veu needs H005", async () => {
    const { veu: _veu, ...noVeu } = scenario();
    await expect(createMockBank({ ...noVeu, veuFaults: [{ when: {}, fault: { kind: "veu-not-ready" } }] })).rejects.toThrow(/veuFaults/);
    await expect(createMockBank(scenario({ veu: { signers: [{ partnerId: "PARTNER1", userId: "NOBODY", level: "E" }] } }))).rejects.toThrow(/not a subscriber/);
    await expect(createMockBank(scenario({ protocols: ["H004"] }))).rejects.toThrow(/H005/);
  });
});

describe("VEU: HVU, HVZ, HVD, HVT and HTD answers", { timeout: 120_000 }, () => {
  const rich = () =>
    bankWith({
      veu: {
        ...scenario().veu!,
        orders: [
          seed("A001", "first order", {
            required: 3,
            signedBy: [{ partnerId: "PARTNER1", userId: "USER0004", level: "A" }],
            totals: { orders: 2, amount: "1234.56", isCredit: false, currency: "EUR" },
            displayFile: "synthetic display file\n2 orders, 1234.56 EUR\n",
          }),
          { ...seed("A002", "second order"), order: { btf: { service: "SDD", msgName: "pain.008", scope: "DE", container: "ZIP" as const, msgVersion: "02" } }, originator: { partnerId: "PARTNER1", userId: "USER0001", name: "Synthetic Originator" } },
        ],
      },
    });

  test("HVZ: digest, sizes, totals, signers, originator; every answer and order data XSD-valid", async () => {
    const bank = await rich();
    const init = await send(bank, veuDownloadInit(me, BANK, { type: "HVZ" }, "USER0002"));
    expect(await xsdErrors(Buffer.from(veuDownloadInit(me, BANK, { type: "HVZ" }, "USER0002")))).toEqual([]);
    expect(await xsdErrors(init.raw)).toEqual([]);
    const data = decrypt(me, init.encryptedKey ?? "", init.orderData ?? "");
    expect(await xsdErrors(data, "ebics_orders_H005.xsd")).toEqual([]);
    const l = listed(data);
    expect(l.map((o) => [o.orderId, o.required, o.done, o.ready, o.signers])).toEqual([
      ["A001", 3, 1, true, ["USER0004:A"]],
      ["A002", 1, 0, true, []],
    ]);
    const a1 = l[0]?.el;
    expect(textOf(child(a1, "OrderDataSize"))).toBe(String(Buffer.byteLength("first order")));
    expect([textOf(child(a1, "TotalOrders")), textOf(child(a1, "TotalAmount")), attr(child(a1, "TotalAmount"), "isCredit"), textOf(child(a1, "Currency"))]).toEqual(["2", "1234.56", "false", "EUR"]);
    expect(l[0]?.digest?.equals(sha(Buffer.from("first order")))).toBe(true);
    expect(textOf(path(l[1]?.el, "OriginatorInfo", "Name"))).toBe("Synthetic Originator");
    expect(textOf(path(l[1]?.el, "Service", "Scope"))).toBe("DE");
  });

  test("HVZ / HVU service filters", async () => {
    const bank = await rich();
    expect((await hvz(bank, "USER0002", [{ service: "SDD" }])).orders.map((o) => o.orderId)).toEqual(["A002"]);
    expect((await hvz(bank, "USER0002", [{ service: "SCT" }, { msgName: "pain.008" }])).orders.map((o) => o.orderId)).toEqual(["A001", "A002"]);
    expect((await hvz(bank, "USER0002", [{ service: "XCT" }])).init.business).toBe("090005");
  });

  test("HVU carries no DataDigest (orders XSD l. 1181-1231) and is XSD-valid", async () => {
    const bank = await rich();
    const r = await veuDownload(bank, { type: "HVU" }, "USER0002");
    expect(await xsdErrors(r.data ?? "", "ebics_orders_H005.xsd")).toEqual([]);
    const l = listed(r.data ?? Buffer.alloc(0));
    expect(l.map((o) => [o.orderId, o.digest])).toEqual([["A001", null], ["A002", null]]);
    expect(await xsdErrors(Buffer.from(veuDownloadInit(me, BANK, { type: "HVU", filters: [{ service: "SCT", msgName: "pain.001" }] }, "USER0002")))).toEqual([]);
  });

  test("HVD: digest, display file, signers; XSD-valid", async () => {
    const bank = await rich();
    const req = veuDownloadInit(me, BANK, { type: "HVD", ref: ref("A001") }, "USER0002");
    expect(await xsdErrors(Buffer.from(req))).toEqual([]);
    const r = await veuDownload(bank, { type: "HVD", ref: ref("A001") }, "USER0002");
    expect(await xsdErrors(r.data ?? "", "ebics_orders_H005.xsd")).toEqual([]);
    const root = parse(r.data ?? Buffer.alloc(0)).root;
    expect(Buffer.from(textOf(child(root, "DataDigest")) ?? "", "base64").equals(sha(Buffer.from("first order")))).toBe(true);
    expect(Buffer.from(textOf(child(root, "DisplayFile")) ?? "", "base64").toString()).toBe("synthetic display file\n2 orders, 1234.56 EUR\n");
    expect([textOf(child(root, "OrderDataAvailable")), textOf(child(root, "OrderDetailsAvailable"))]).toEqual(["true", "false"]);
    expect(elements(root).filter((e) => e.local === "SignerInfo").map((e) => textOf(child(e, "UserID")))).toEqual(["USER0004"]);
  });

  test("HVT: completeOrderData=true returns the original order data; false answers 090006 (details never offered)", async () => {
    const bank = await rich();
    const req = veuDownloadInit(me, BANK, { type: "HVT", ref: ref("A001"), complete: true }, "USER0002");
    expect(await xsdErrors(Buffer.from(req))).toEqual([]);
    const r = await veuDownload(bank, { type: "HVT", ref: ref("A001"), complete: true }, "USER0002");
    expect(r.data?.toString()).toBe("first order");
    expect((await veuDownload(bank, { type: "HVT", ref: ref("A001"), complete: false }, "USER0002")).init.business).toBe("090006");
  });

  test("HTD lists the signer's VEU orders with its authorisation level; XSD-valid", async () => {
    const bank = await rich();
    const init = await send(bank, downloadInit("H005", me, BANK, { admin: "HTD" }, "USER0006"));
    const data = decrypt(me, init.encryptedKey ?? "", init.orderData ?? "");
    expect(await xsdErrors(data, "ebics_orders_H005.xsd")).toEqual([]);
    const perms = elements(path(parse(data).root, "UserInfo") ?? parse(data).root)
      .filter((e) => e.local === "Permission")
      .map((e) => `${textOf(child(e, "AdminOrderType")) ?? ""}:${attr(e, "AuthorisationLevel") ?? ""}`);
    // The core permissions (an upload of the scenario at level T) come first, then the VEU ones.
    expect(perms).toEqual(["BTU:T", "HVZ:B", "HVU:B"]);
  });

  test("the HVE request and every VEU response envelope are XSD-valid", async () => {
    const bank = await rich();
    const d = sha(Buffer.from("first order"));
    const req = hveInit(me, BANK, ref("A001"), d, await external.sign(d), "USER0002");
    expect(await xsdErrors(Buffer.from(req))).toEqual([]);
    const ok = await send(bank, req);
    expect(ok.business).toBe("000000");
    expect(await xsdErrors(ok.raw)).toEqual([]);
    const refused = await sign(bank, "USER0003", "A001", d, external);
    expect(refused.business).toBe("091007");
    expect(await xsdErrors(refused.raw)).toEqual([]);
    const empty = await hvz(await bankWith(), "USER0002");
    expect(empty.init.business).toBe("090005");
    expect(await xsdErrors(empty.init.raw)).toEqual([]);
  });

  test("a scenario without veu answers HVZ as before (090003 — not an order of the scenario)", async () => {
    const { veu: _veu, ...plain } = scenario();
    const bank = await createMockBank(plain);
    const r = read(await bank.transport.post(post(veuDownloadInit(me, BANK, { type: "HVZ" }, "USER0002"))), vb.auth);
    expect(r.business).toBe("090003");
  });

  test("veu.enqueue adds an order at the bank's counter; the API snapshot is read-only data", async () => {
    const bank = await bankWith();
    const id = bank.veu.enqueue(seed("Q001", "queued by the test") as never);
    expect(id).toBe("Q001");
    const id2 = bank.veu.enqueue({ order: { btf: { service: "SCT", msgName: "pain.001" } }, originator: { partnerId: "PARTNER1", userId: "USER0001" }, data: { random: { bytes: 64, seed: 3 } } });
    expect(id2).toBe("A001");
    expect(bank.veu.queue().map((q) => q.orderId)).toEqual(["A001", "Q001"]);
    expect(() => bank.veu.enqueue(seed("Q001", "again") as never)).toThrow(/already/);
  });
});
