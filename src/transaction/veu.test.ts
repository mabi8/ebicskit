/**
 * Package VF acceptance (veu-plan § 6 row VF, F5 transport half, F6): the VEU transactions against
 * the mock bank (`test/mock-bank`, its own crypto and XML — the only offline judge of HVE), through
 * the real H005 kit, the VEU request builder (VB) and the VEU order-data reader (VC) as
 * `src/internal/wire.ts` wires them, with the A006 signing members removed (`veuCrypto`,
 * `veuProtocolKit`).
 *
 * - **The flow**: HVZ lists the order → the 32-byte digest is signed OUTSIDE the library
 *   (`crypto.subtle`, RSA-PSS, salt 32) → `veuSign` → the mock's own A006 check accepts it and
 *   counts the signature. One request, `NumSegments` 0, no transfer phase: the mock bank's reading
 *   of HVE, **unverified** against the specification (PROVENANCE.md "VEU facts" rows 10–11).
 * - **The `sent` table for HVE** (F6): every refusal before the initialisation is posted says
 *   `sent: false` with nothing posted; every failure after it says `sent: true`, and the library
 *   never posts the HVE a second time.
 * - **VEU downloads**: 090005 → `null`; a positive receipt after `read` returns, a negative one
 *   when it throws; the order data bound.
 * - **F3 on the core runner**: HPB and downloads take X002 / E002 from `transportKeys()`, so a
 *   keyring with an external signature key does not fail `keys_missing`; uploads still do.
 *
 * Keys: the bank knows the subscriber's X002 / E002 as the vector keys (`rsa-2048-b`, `-c`). A real
 * external keyring generates its own X002 / E002, which the mock bank cannot know, so the tests
 * wrap the real keyring's internals and answer `transportKeys()` with the vector keys; everything
 * else (the external A006 key, the bank keys, the refusals) is the real keyring's.
 */
import { createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { describe, expect, test } from "vitest";
import { assembleSignatureCertificate, signatureCertificateTbs } from "../index.js";
import { ClientError, FunctionalError, TechnicalError, TransportError, VerificationError, type EbicsError } from "../errors.js";
import {
  DEFAULT_UNPACK_LIMITS,
  VEU_LIMITS,
  keyringInternals,
  type KeyringInternals,
  type SubscriberKeyRecord,
  type TransportKeySet,
  type Unpacker,
  type VeuTransactionRunner,
} from "../internal/contracts.js";
import { realCrypto, realH005Kit, realKeyStore, realVeuClientDeps, veuCrypto, veuProtocolKit } from "../internal/wire.js";
import type { BtfSpec, TransportRequest } from "../types.js";
import type { VeuOrderRef } from "../veu/types.js";
import type { MockFault, MockFaultTrigger } from "../../test/harness/mock-bank.js";
import type { MockBankVeuScenario, MockBankWithVeu, MockVeuFault, MockVeuFaultTrigger } from "../../test/harness/mock-bank-veu.js";
import { externalSigner, type ExternalSigner } from "../../test/contracts/veu-helpers.js";
import { pemToDer } from "../../test/mock-bank/crypto.js";
import { verifyA006OverDigest as mockVerifyA006Digest } from "../../test/mock-bank/veu.js";
import { createMockBank } from "../../test/mock-bank/index.js";
import { loadKeyIndex, loadKeyPem } from "../../test/oracle/vectors.js";
import { createTransactionRunner } from "./index.js";
import { createVeuTransactionRunner } from "./veu.js";

const crypto = realCrypto();
const veu = realVeuClientDeps();
const HOST = "HOSTID01";
const PARTNER = "PARTNER1";
const USER = "USER0001";
const ORIGINATOR = "USER0009";
const SCT_SERVICE = { kind: "btf", service: "SCT", msgName: "pain.001" } as const;
const ORDER_TEXT = "synthetic pain.001 order data for the VEU queue";
const sha256 = (b: Uint8Array | string): Uint8Array => crypto.sha256(typeof b === "string" ? new TextEncoder().encode(b) : b);
const ref = (orderId: string): VeuOrderRef => ({ orderId, service: SCT_SERVICE, partnerId: PARTNER });

// ---------------------------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------------------------

const index = await loadKeyIndex();
function vectorEntry(name: string) {
  const k = index.keys.find((x) => x.name === name);
  if (!k) throw new Error(`no test key ${name}`);
  return k;
}
async function subscriberRecord(name: string, version: "A006" | "X002" | "E002"): Promise<SubscriberKeyRecord> {
  const privateKey = createPrivateKey(await loadKeyPem(name));
  return { version, privateKey, publicKey: createPublicKey(privateKey), certificate: pemToDer(vectorEntry(name).certificate) };
}
const vectorTransport: TransportKeySet = { authentication: await subscriberRecord("rsa-2048-b", "X002"), encryption: await subscriberRecord("rsa-2048-c", "E002") };

/** The external signer (WebCrypto only) every test signs with, and one the bank does not know. */
const signer: ExternalSigner = await externalSigner();
const stranger: ExternalSigner = await externalSigner();
const spkiPem = (spki: Uint8Array): string =>
  `-----BEGIN PUBLIC KEY-----\n${Buffer.from(spki).toString("base64").replace(/(.{64})/g, "$1\n").trim()}\n-----END PUBLIC KEY-----\n`;

async function activateBankKeys(i: KeyringInternals, activate = true): Promise<void> {
  const pub = async (n: string) => createPublicKey(await loadKeyPem(n));
  i.setPendingBankKeys(
    {
      authentication: { version: "X002", publicKey: await pub("rsa-2048-d"), certificate: pemToDer(vectorEntry("rsa-2048-d").certificate) },
      encryption: { version: "E002", publicKey: await pub("rsa-2048-e"), certificate: pemToDer(vectorEntry("rsa-2048-e").certificate) },
    },
    new Date("2026-03-01T00:00:00Z"),
  );
  if (activate) {
    i.activateBankKeys(
      { authentication: vectorEntry("rsa-2048-d").certificateHash, encryption: vectorEntry("rsa-2048-e").certificateHash },
      "certificate",
      new Date("2026-03-02T00:00:00Z"),
    );
  }
}

/** Delegates to `real`, except `transportKeys()`, which answers with the keys the mock bank knows. */
function withVectorTransport(real: KeyringInternals): KeyringInternals {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(real)) {
    const v: unknown = (real as unknown as Record<string, unknown>)[key];
    out[key] = typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(real) : v;
  }
  out.transportKeys = () => vectorTransport;
  return out as unknown as KeyringInternals;
}

type RingKind = "external" | "private" | "empty";

/** A keyring of the given kind with activated (or pending) bank keys. */
async function ring(kind: RingKind = "external", bank: "activated" | "pending" = "activated", ext: ExternalSigner = signer): Promise<KeyringInternals> {
  const store = realKeyStore();
  let i: KeyringInternals;
  if (kind === "external") {
    const tbs = signatureCertificateTbs({
      publicKey: ext.spki,
      subject: { commonName: USER, organization: "Synthetic Partner", country: "DE" },
      notBefore: new Date("2026-01-01T00:00:00Z"),
      validityDays: 1826,
      serial: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]),
    });
    const certificate = assembleSignatureCertificate(tbs, await ext.signPkcs1(tbs));
    const keyring = await store.createKeyring({ passphrase: "package-vf-tests", externalSignatureKey: { publicKey: ext.spki, certificate }, generate: { bits: 2048 } });
    i = withVectorTransport(keyringInternals(keyring));
  } else {
    i = keyringInternals(await store.createKeyring({ passphrase: "package-vf-tests" }));
    if (kind === "private") {
      i.setSubscriberKeys({
        signature: await subscriberRecord("rsa-2048-a", "A006"),
        authentication: vectorTransport.authentication,
        encryption: vectorTransport.encryption,
      });
    }
  }
  await activateBankKeys(i, bank === "activated");
  return i;
}

// ---------------------------------------------------------------------------------------------
// Bank and runner
// ---------------------------------------------------------------------------------------------

const vectorKeys = { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } };

interface VeuFaultEntry {
  readonly when: MockVeuFaultTrigger;
  readonly fault: MockVeuFault | MockFault;
}

interface ScenarioOptions {
  readonly orders?: number;
  readonly level?: "E" | "A" | "B" | "T";
  readonly veuFaults?: readonly VeuFaultEntry[];
  readonly faults?: readonly { readonly when: MockFaultTrigger; readonly fault: MockFault }[];
  readonly bigOrder?: number;
  readonly downloads?: boolean;
  /** The external signer whose key the bank registers and the keyring holds; default `signer`. */
  readonly signer?: ExternalSigner;
}

function scenario(o: ScenarioOptions = {}): MockBankVeuScenario {
  const count = o.orders ?? 1;
  return {
    format: "ebicskit-mock-bank/1",
    name: "package-vf",
    description: "VEU transactions: one signer with an external A006 key, orders waiting",
    protocols: ["H005"],
    hostId: HOST,
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [
      { partnerId: PARTNER, userId: USER, state: "ready", keys: vectorKeys },
      { partnerId: PARTNER, userId: ORIGINATOR, state: "ready", keys: vectorKeys },
    ],
    ...(o.downloads ? { downloads: [{ order: { btf: { service: "STM", msgName: "mt940" } }, files: [{ payload: { text: "synthetic statement" } }] }] } : {}),
    ...(o.faults ? { faults: o.faults } : {}),
    veu: {
      signers: [{ partnerId: PARTNER, userId: USER, level: o.level ?? "E", key: { publicKeyPem: spkiPem((o.signer ?? signer).spki) } }],
      orders: Array.from({ length: count }, (_v, n) => ({
        orderId: `A${String(n + 1).padStart(3, "0")}`,
        order: { btf: { service: "SCT", msgName: "pain.001" } },
        originator: { partnerId: PARTNER, userId: ORIGINATOR },
        data: n === 0 && o.bigOrder ? { random: { bytes: o.bigOrder, seed: 7 } } : { text: `${ORDER_TEXT} #${n + 1}` },
        required: 2,
      })),
    },
    ...(o.veuFaults ? { veuFaults: o.veuFaults } : {}),
  };
}

interface Harness {
  readonly bank: MockBankWithVeu;
  readonly runner: VeuTransactionRunner;
  readonly posts: TransportRequest[];
  readonly keyring: KeyringInternals;
  readonly bodies: () => string[];
}

async function harness(
  o: ScenarioOptions & { readonly ring?: RingKind; readonly bankKeys?: "activated" | "pending"; readonly limits?: Partial<typeof DEFAULT_UNPACK_LIMITS>; readonly rng?: (n: number) => Uint8Array } = {},
): Promise<Harness> {
  const bank = await createMockBank(scenario(o));
  const keyring = await ring(o.ring ?? "external", o.bankKeys ?? "activated", o.signer ?? signer);
  const posts: TransportRequest[] = [];
  const runner = createVeuTransactionRunner({
    host: { url: bank.url, hostId: HOST },
    subscriber: { partnerId: PARTNER, userId: USER },
    product: { name: "ebicskit test", language: "en" },
    protocol: "H005",
    kit: veuProtocolKit(realH005Kit()),
    crypto: veuCrypto(crypto),
    transport: {
      post: (request) => {
        posts.push(request);
        return bank.transport.post(request);
      },
    },
    rng: { randomBytes: o.rng ?? ((n) => new Uint8Array(randomBytes(n))) },
    clock: { now: () => new Date("2026-03-04T05:06:07.089Z") },
    keyring,
    unpacker: veu.unpacker,
    unpackLimits: { ...DEFAULT_UNPACK_LIMITS, ...o.limits },
    quirks: [],
    emit: () => undefined,
    veuRequest: veu.veuRequest,
  });
  return { bank, runner, posts, keyring, bodies: () => posts.map((p) => Buffer.from(p.body).toString("utf8")) };
}

/** `v`, or a test failure when it is absent. */
function must<T>(v: T | null | undefined): T {
  if (v === null || v === undefined) throw new Error("expected a value");
  return v;
}

/** Order A001 in the bank's queue. */
const queued = (h: Harness) => must(h.bank.veu.order("A001"));

const list = (h: Harness) => h.runner.veuDownload({ params: { order: "HVZ", serviceFilter: [] } }, (d) => veu.veuOrderData.parseOverview("HVZ", d));

function expectError<T extends EbicsError>(e: unknown, cls: abstract new (...args: never[]) => T, code: string, sent: boolean): T {
  expect(e).toBeInstanceOf(cls);
  const err = e as T;
  expect({ code: err.code, sent: err.sent }).toEqual({ code, sent });
  return err;
}

async function rejection(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error("expected a rejection");
}

// ---------------------------------------------------------------------------------------------
// The flow
// ---------------------------------------------------------------------------------------------

describe("HVE: list → sign outside the library → submit", () => {
  test("the bank's own A006 check accepts the signature and counts it", async () => {
    const h = await harness();
    const orders = await list(h);
    expect(orders).toHaveLength(1);
    const order = must(orders?.[0]);
    const digest = must(order.dataDigest);
    expect(order.orderId).toBe("A001");
    expect(Buffer.from(digest).equals(Buffer.from(sha256(`${ORDER_TEXT} #1`)))).toBe(true);

    const signature = await signer.signA006(digest);
    const before = h.posts.length;
    const r = await h.runner.veuSign({ ref: ref(order.orderId), dataDigest: digest, signature });

    expect(r).toMatchObject({ order: ref("A001"), sent: true, returnCode: "000000" });
    expect(r.transactionId).toMatch(/^[0-9A-F]{32}$/);
    const entry = queued(h);
    expect(entry.signatures).toEqual([expect.objectContaining({ partnerId: PARTNER, userId: USER, valid: true })]);
    expect(entry.released).toBe(false);
    // One request, no transfer phase: the mock's reading of HVE (unverified, see the file header).
    expect(h.posts.length - before).toBe(1);
    const last = must(h.bank.log.at(-1));
    expect(last.veu).toMatchObject({ order: "HVE", orderId: "A001", signatureValid: true, businessCode: "000000" });
  });

  test("the HVE initialisation: NumSegments 0, the order's digest, no OrderData, no key but the X002 signature", async () => {
    const h = await harness();
    const digest = sha256(`${ORDER_TEXT} #1`);
    await h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: await signer.signA006(digest) });
    const xml = must(h.bodies().at(-1));
    expect(h.bank.veu.wireReading.numSegments).toBe(0);
    expect(xml).toContain("<NumSegments>0</NumSegments>");
    expect(xml).toContain("<AdminOrderType>HVE</AdminOrderType>");
    expect(xml).toContain(`<DataDigest SignatureVersion="A006">${Buffer.from(digest).toString("base64")}</DataDigest>`);
    expect(xml).not.toMatch(/<(\w+:)?OrderData>/);
    expect(h.bank.veu.wireReading.transferPhase).toBe(false);
  });

  test("a second signer's signature releases nothing the library holds: the bank counts what it verified", async () => {
    const h = await harness();
    const digest = sha256(`${ORDER_TEXT} #1`);
    await h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: await signer.signA006(digest) });
    expect(queued(h).signatures).toHaveLength(1);
    expect(queued(h).required).toBe(2);
  });
});

// ---------------------------------------------------------------------------------------------
// F6: the sent table for HVE
// ---------------------------------------------------------------------------------------------

describe("HVE: every failure ends in a named error with the right sent, and is never retried", () => {
  const digest = sha256(`${ORDER_TEXT} #1`);

  type Local = readonly [name: string, ring: RingKind, bankKeys: "activated" | "pending", params: () => Promise<{ dataDigest: Uint8Array; signature: Uint8Array; abort?: boolean }>, code: string];
  const local: readonly Local[] = [
    ["a keyring with a private A006 key", "private", "activated", async () => ({ dataDigest: digest, signature: await signer.signA006(digest) }), "veu_needs_external_signer"],
    ["a keyring without keys", "empty", "activated", async () => ({ dataDigest: digest, signature: await signer.signA006(digest) }), "veu_needs_external_signer"],
    ["a digest of 31 bytes", "external", "activated", async () => ({ dataDigest: digest.subarray(1), signature: await signer.signA006(digest) }), "invalid_options"],
    ["a signature by a key the keyring does not hold", "external", "activated", async () => ({ dataDigest: digest, signature: await stranger.signA006(digest) }), "invalid_signature"],
    ["a signature over another digest", "external", "activated", async () => ({ dataDigest: digest, signature: await signer.signA006(sha256("another order")) }), "invalid_signature"],
    ["a signature over the order data instead of its digest", "external", "activated", async () => ({ dataDigest: digest, signature: await signer.signA006(new TextEncoder().encode(`${ORDER_TEXT} #1`)) }), "invalid_signature"],
    ["a signature of zero bytes", "external", "activated", () => Promise.resolve({ dataDigest: digest, signature: new Uint8Array(0) }), "invalid_signature"],
    ["a signature of 256 zero bytes", "external", "activated", () => Promise.resolve({ dataDigest: digest, signature: new Uint8Array(256) }), "invalid_signature"],
    ["aborted before start", "external", "activated", async () => ({ dataDigest: digest, signature: await signer.signA006(digest), abort: true }), "aborted"],
    ["bank keys only pending", "external", "pending", async () => ({ dataDigest: digest, signature: await signer.signA006(digest) }), "bank_keys_not_activated"],
  ];

  test.each(local)("refused locally: %s → sent: false, nothing posted", async (_name, kind, bankKeys, params, code) => {
    const h = await harness({ ring: kind, bankKeys });
    const p = await params();
    const controller = new AbortController();
    if (p.abort) controller.abort();
    const e = await rejection(h.runner.veuSign({ ref: ref("A001"), dataDigest: p.dataDigest, signature: p.signature, ...(p.abort ? { signal: controller.signal } : {}) }));
    expectError(e, ClientError, code, false);
    expect(h.posts).toHaveLength(0);
    expect(queued(h).signatures).toHaveLength(0);
  });

  test("an order ID outside the schema: invalid_options, sent: false, nothing posted", async () => {
    const h = await harness();
    const e = await rejection(h.runner.veuSign({ ref: ref("a1"), dataDigest: digest, signature: await signer.signA006(digest) }));
    expectError(e, ClientError, "invalid_options", false);
    expect(h.posts).toHaveLength(0);
  });

  type Remote = readonly [
    name: string,
    setup: { veuFaults?: readonly VeuFaultEntry[]; level?: "E" | "T"; orderId?: string; dataDigest?: Uint8Array },
    cls: abstract new (...args: never[]) => EbicsError,
    code: string,
    sent: boolean,
    /** Whether the bank counted the signature although the client sees an error — why `sent: true` must never be retried. */
    held: boolean,
  ];
  const HVE: MockVeuFaultTrigger = { veu: "HVE" };
  const remote: readonly Remote[] = [
    ["the bank already holds this signer's signature (091306)", { veuFaults: [{ when: HVE, fault: { kind: "veu-duplicate-signature" } }] }, FunctionalError, "EBICS_DUPLICATE_SIGNATURE", true, false],
    ["the bank's verification fails (091301)", { veuFaults: [{ when: HVE, fault: { kind: "veu-signature-failed" } }] }, FunctionalError, "EBICS_SIGNATURE_VERIFICATION_FAILED", true, false],
    ["a valid signature over a digest the bank did not store (091301)", { dataDigest: sha256("not the stored order") }, FunctionalError, "EBICS_SIGNATURE_VERIFICATION_FAILED", true, false],
    ["the order is unknown (091114)", { orderId: "Z999" }, FunctionalError, "EBICS_ORDERID_UNKNOWN", true, false],
    ["the order is answered as unknown (fault, 091114)", { veuFaults: [{ when: HVE, fault: { kind: "veu-order-unknown" } }] }, FunctionalError, "EBICS_ORDERID_UNKNOWN", true, false],
    ["the signer is not authorised (091007)", { veuFaults: [{ when: HVE, fault: { kind: "veu-not-authorised" } }] }, FunctionalError, "EBICS_DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED", true, false],
    ["the signer has level T (091007)", { level: "T" }, FunctionalError, "EBICS_DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED", true, false],
    ["a technical error in the header", { veuFaults: [{ when: HVE, fault: { kind: "return-code", location: "header", code: "091002" } }] }, TechnicalError, "EBICS_INVALID_USER_OR_USER_STATE", true, true],
    ["a bad bank signature on the answer", { veuFaults: [{ when: HVE, fault: { kind: "bad-signature" } }] }, VerificationError, "bank_signature_invalid", true, true],
    ["no bank signature on the answer", { veuFaults: [{ when: HVE, fault: { kind: "no-signature" } }] }, VerificationError, "bank_signature_missing", true, true],
    ["an answer without a return code", { veuFaults: [{ when: HVE, fault: { kind: "missing-return-code" } }] }, VerificationError, "malformed_response", true, true],
    ["an HTML page with HTTP 200", { veuFaults: [{ when: HVE, fault: { kind: "html-page" } }] }, VerificationError, "not_ebics_response", true, false],
    ["HTTP 500", { veuFaults: [{ when: HVE, fault: { kind: "http-status", status: 500 } }] }, TransportError, "http_status", true, false],
    ["the connection dropped after the request", { veuFaults: [{ when: HVE, fault: { kind: "drop-after-request" } }] }, TransportError, "connection_reset", true, true],
    ["the connection was refused (nothing left the process)", { veuFaults: [{ when: HVE, fault: { kind: "refuse-connection" } }] }, TransportError, "connect_failed", false, false],
  ];

  test.each(remote)("%s", async (_name, setup, cls, code, sent, held) => {
    const h = await harness({ ...(setup.veuFaults ? { veuFaults: setup.veuFaults } : {}), ...(setup.level ? { level: setup.level } : {}) });
    const dataDigest = setup.dataDigest ?? digest;
    const e = await rejection(h.runner.veuSign({ ref: ref(setup.orderId ?? "A001"), dataDigest, signature: await signer.signA006(dataDigest) }));
    expectError(e, cls, code, sent);
    // F6: one HVE, never a second one — whatever the outcome.
    expect(h.posts).toHaveLength(1);
    expect(queued(h).signatures.length).toBe(held ? 1 : 0);
  });

  test("a signature the bank holds already (signed twice): the second HVE is FunctionalError 091306, sent: true; one signature held", async () => {
    const h = await harness();
    const signature = await signer.signA006(digest);
    await h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature });
    const e = await rejection(h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature }));
    expectError(e, FunctionalError, "EBICS_DUPLICATE_SIGNATURE", true);
    expect(h.posts).toHaveLength(2);
    expect(queued(h).signatures).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------
// The signature's length: verified and sent in exactly k = ceil(modulusBits / 8) bytes
// ---------------------------------------------------------------------------------------------

/** A signature by `s` over `digest` whose first byte is 0 (PSS is randomised: about 1 in 256). */
async function signatureWithLeadingZero(s: ExternalSigner, digest: Uint8Array): Promise<Uint8Array> {
  for (let n = 0; n < 20_000; n++) {
    const sig = await s.signA006(digest);
    if (sig[0] === 0) return sig;
  }
  throw new Error("no signature with a leading zero byte in 20000 tries");
}

describe("HVE: a signature encoded one byte long or short is sent in the modulus length", () => {
  const digest = sha256(`${ORDER_TEXT} #1`);

  test("premise: the mock bank's own A006 check, like a strict bank, refuses any length but k", async () => {
    const sig = await signatureWithLeadingZero(signer, digest);
    const pub = createPublicKey({ key: Buffer.from(signer.spki), format: "der", type: "spki" });
    expect(mockVerifyA006Digest(pub, digest, sig)).toBe(true);
    expect(mockVerifyA006Digest(pub, digest, Buffer.concat([Buffer.alloc(1), sig]))).toBe(false); // k + 1
    expect(mockVerifyA006Digest(pub, digest, sig.subarray(1))).toBe(false); // k - 1
  });

  test("2048 bits, k + 1 bytes (a signed / DER encoding with a leading 0x00): sent as 256 bytes, the bank counts it", async () => {
    const h = await harness();
    const sig = await signer.signA006(digest);
    const r = await h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: Uint8Array.from([0, ...sig]) });
    expect(r).toMatchObject({ sent: true, returnCode: "000000" });
    expect(queued(h).signatures).toEqual([expect.objectContaining({ userId: USER })]);
    expect(h.bank.log.at(-1)?.veu).toMatchObject({ order: "HVE", signatureValid: true, businessCode: "000000" });
  });

  test("2048 bits, k - 1 bytes (leading zero byte dropped, e.g. BigInteger): left-padded to 256, the bank counts it", async () => {
    const h = await harness();
    const sig = await signatureWithLeadingZero(signer, digest);
    const r = await h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: sig.subarray(1) });
    expect(r).toMatchObject({ sent: true, returnCode: "000000" });
    expect(queued(h).signatures).toHaveLength(1);
  });

  test("4096 bits, k + 1 = 513 bytes: sent as 512, the bank counts it (was: a plain Error from the builder)", async () => {
    const big = await externalSigner(4096);
    const h = await harness({ signer: big });
    const sig = await big.signA006(digest);
    expect(sig).toHaveLength(512);
    const r = await h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: Uint8Array.from([0, ...sig]) });
    expect(r).toMatchObject({ sent: true, returnCode: "000000" });
    expect(queued(h).signatures).toHaveLength(1);
  });

  test.each([
    ["k + 1 bytes whose first byte is not 0", (sig: Uint8Array) => Uint8Array.from([1, ...sig])],
    ["k + 2 bytes", (sig: Uint8Array) => Uint8Array.from([0, 0, ...sig])],
  ])("%s: invalid_signature, sent: false, nothing posted", async (_name, change) => {
    const h = await harness();
    const e = await rejection(h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: change(await signer.signA006(digest)) }));
    expectError(e, ClientError, "invalid_signature", false);
    expect(h.posts).toHaveLength(0);
  });

  test("a plain error raised before the first post is a ClientError, sent: false — never a bare Error", async () => {
    const h = await harness({ rng: (n) => new Uint8Array(n - 1) });
    const e = await rejection(h.runner.veuSign({ ref: ref("A001"), dataDigest: digest, signature: await signer.signA006(digest) }));
    expectError(e, ClientError, "invalid_options", false);
    expect(h.posts).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------------------------
// VEU downloads
// ---------------------------------------------------------------------------------------------

describe("VEU downloads: HVZ / HVU / HVD / HVT", () => {
  test("an empty queue (090005) resolves null; one request, no receipt", async () => {
    const h = await harness({ orders: 0 });
    expect(await list(h)).toBeNull();
    expect(h.posts).toHaveLength(1);
    expect(h.bank.log.map((e) => e.phase)).toEqual(["initialisation"]);
  });

  test("HVZ: read gets the order data; a positive receipt follows", async () => {
    const h = await harness({ orders: 3 });
    const orders = await list(h);
    expect(orders?.map((o) => o.orderId)).toEqual(["A001", "A002", "A003"]);
    const receipts = h.bank.log.filter((e) => e.phase === "receipt");
    expect(receipts.map((e) => e.receiptPositive)).toEqual([true]);
  });

  test("HVU lists without a digest (orders XSD l. 1181–1231)", async () => {
    const h = await harness();
    const orders = await h.runner.veuDownload({ params: { order: "HVU", serviceFilter: [] } }, (d) => veu.veuOrderData.parseOverview("HVU", d));
    expect(orders?.[0]).toMatchObject({ orderId: "A001", dataDigest: null, source: "HVU" });
  });

  test("HVD: the status of one order, with its digest", async () => {
    const h = await harness();
    const status = await h.runner.veuDownload({ params: { order: "HVD", ref: ref("A001") } }, (d) => veu.veuOrderData.parseStatus(ref("A001"), d));
    expect(Buffer.from(must(status).dataDigest).equals(Buffer.from(sha256(`${ORDER_TEXT} #1`)))).toBe(true);
  });

  test("HVT completeOrderData=true: the original order file", async () => {
    const h = await harness();
    const file = await h.runner.veuDownload({ params: { order: "HVT", ref: ref("A001"), completeOrderData: true, fetchLimit: 0, fetchOffset: 0 } }, (d) => d);
    expect(Buffer.from(must(file)).toString("utf8")).toBe(`${ORDER_TEXT} #1`);
  });

  test("read throws: a negative receipt, the error rethrown with sent: true", async () => {
    const h = await harness();
    const e = await rejection(
      h.runner.veuDownload({ params: { order: "HVZ", serviceFilter: [] } }, () => {
        throw new VerificationError("order_data_invalid", "test: the reader refuses");
      }),
    );
    expectError(e, VerificationError, "order_data_invalid", true);
    expect(h.bank.log.filter((x) => x.phase === "receipt").map((x) => x.receiptPositive)).toEqual([false]);
  });

  test("a business error (091114) at initialisation: FunctionalError, sent: true, no receipt", async () => {
    const h = await harness();
    const e = await rejection(h.runner.veuDownload({ params: { order: "HVD", ref: ref("Z999") } }, (d) => d));
    expectError(e, FunctionalError, "EBICS_ORDERID_UNKNOWN", true);
    expect(h.bank.log.some((x) => x.phase === "receipt")).toBe(false);
  });

  test("a bad bank signature on the initialisation: VerificationError, sent: true", async () => {
    const h = await harness({ veuFaults: [{ when: { veu: "HVZ" }, fault: { kind: "bad-signature" } }] });
    expectError(await rejection(list(h)), VerificationError, "bank_signature_invalid", true);
  });

  test("VEU order data is bounded by VEU_LIMITS.maxOrderDataBytes, not by unpackLimits", async () => {
    // HVD answers with the order's display file; an HVT original file is bounded by unpackLimits.
    const h = await harness({ bigOrder: 40_000, limits: { maxTotalBytes: 10_000 } });
    const e = await rejection(h.runner.veuDownload({ params: { order: "HVT", ref: ref("A001"), completeOrderData: true, fetchLimit: 0, fetchOffset: 0 } }, (d) => d));
    expectError(e, VerificationError, "decompression_failed", true);
    expect(h.bank.log.filter((x) => x.phase === "receipt").map((x) => x.receiptPositive)).toEqual([false]);
    // The same bank answers HVZ for that order within VEU_LIMITS although it is above unpackLimits.
    expect(VEU_LIMITS.maxOrderDataBytes).toBeGreaterThan(10_000);
    expect((await list(h))?.[0]?.dataSize).toBe(40_000);
  });

  test("aborted before start: aborted, sent: false, nothing posted", async () => {
    const h = await harness();
    const c = new AbortController();
    c.abort();
    const e = await rejection(h.runner.veuDownload({ params: { order: "HVZ", serviceFilter: [] }, signal: c.signal }, (d) => d));
    expectError(e, ClientError, "aborted", false);
    expect(h.posts).toHaveLength(0);
  });

  test("a keyring without keys: keys_missing, sent: false, nothing posted", async () => {
    const h = await harness({ ring: "empty" });
    expectError(await rejection(list(h)), ClientError, "keys_missing", false);
    expect(h.posts).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------------------------
// F3 on the core runner: HPB and downloads from a keyring with an external signature key
// ---------------------------------------------------------------------------------------------

describe("core runner with an external signature key (F3)", () => {
  async function core(o: ScenarioOptions = {}) {
    const bank = await createMockBank(scenario({ ...o, downloads: true }));
    const keyring = await ring("external");
    const posts: TransportRequest[] = [];
    const runner = createTransactionRunner({
      host: { url: bank.url, hostId: HOST },
      subscriber: { partnerId: PARTNER, userId: USER },
      product: { name: "ebicskit test", language: "en" },
      protocol: "H005",
      kit: realH005Kit(),
      crypto,
      transport: { post: (r) => (posts.push(r), bank.transport.post(r)) },
      rng: { randomBytes: (n) => new Uint8Array(randomBytes(n)) },
      clock: { now: () => new Date("2026-03-04T05:06:07.089Z") },
      keyring,
      unpacker: passThrough,
      unpackLimits: DEFAULT_UNPACK_LIMITS,
      quirks: [],
      emit: () => undefined,
    });
    return { bank, runner, posts, keyring };
  }

  test("HPB: fetched and decrypted with the transport keys (not keys_missing)", async () => {
    const { runner } = await core();
    const data = await runner.fetchHpb();
    expect(Buffer.from(data).toString("utf8")).toContain("HPBResponseOrderData");
  });

  test("a download completes, with the caller's positive receipt", async () => {
    const { runner, bank } = await core();
    const order: BtfSpec = { kind: "btf", service: "STM", msgName: "mt940" };
    const got: string[] = [];
    for await (const f of runner.download({ order, role: null, maxFiles: 5 })) {
      got.push(Buffer.from(f.data).toString("utf8"));
      await f.acknowledge(true);
    }
    expect(got).toEqual(["synthetic statement"]);
    expect(bank.log.filter((e) => e.phase === "receipt").map((e) => e.receiptPositive)).toEqual([true]);
  });

  test("an upload is still refused: keys_missing, sent: false, nothing posted (the backstop behind § 1.2)", async () => {
    const { runner, posts } = await core();
    const e = await rejection(runner.upload({ order: { kind: "btf", service: "SCT", msgName: "pain.001" }, data: new TextEncoder().encode("x") }));
    expectError(e, ClientError, "keys_missing", false);
    expect(posts).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------------------------

const passThrough: Unpacker = {
  unpack: (data, _c, _l, fallbackName) => [{ name: fallbackName, data, sha256: Buffer.from(crypto.sha256(data)).toString("hex") }],
};
