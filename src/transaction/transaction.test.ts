/**
 * Package O acceptance (plan § 12.1 "O transaction"), written before the implementation.
 *
 * Against the mock bank (`test/mock-bank`, its own crypto and XML), through the real H005 kit,
 * crypto and key store wired in `src/internal/wire.ts`:
 *
 * - downloads of 1, 3 and 40 segments (the bank cuts the base64 text at character counts that are
 *   not multiples of 4), several files in a row, "no data", `maxFiles`;
 * - the explicit receipt: positive and negative acknowledgement, an abandoned iterator sends a
 *   negative receipt, asking for the next file while one is unacknowledged sends a negative
 *   receipt and rejects `unacknowledged_file`, a second acknowledge is `already_acknowledged`;
 * - uploads of 1 and 3 segments: the WHOLE order data is compressed and encrypted once, then the
 *   ciphertext is split (EBICS specification, "segmentation of the order data"), so the bank's
 *   join of the segments decrypts; the A006 transport signature verifies at the bank;
 * - every fault of the mock bank's list ends in a named error with the right `sent`, and a
 *   download whose answer cannot be trusted or used is answered with a negative receipt.
 *
 * Checklist: the transaction cases of `@kage0x3b/ebics-client` (MIT, commit bd26081),
 * `test/unit/downloadTransaction.test.ts` and `test/unit/uploadTransaction.test.ts` — segmented
 * download with one join and a positive receipt; single segment; unreadable order data → receipt
 * code 1, never 0; rejected transfer → no receipt; 090005 → nothing more sent; wrong segment
 * number / init not segment 1 / lastSegment missing or early → segment mismatch with receipt 1;
 * base64 cut at non-multiples of 4; receipt answered with 011000 in header or body; receipt
 * failures; upload NumSegments + in-order segments with lastSegment only on the last; segments
 * concatenate to the single encryption; a fresh transaction key per upload; a rejected segment
 * stops the upload. The cases are re-expressed against this library's mock bank; no code is
 * copied.
 */
import { createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { inflateSync } from "node:zlib";
import { describe, expect, test } from "vitest";
import { ClientError, FunctionalError, TechnicalError, TransportError, VerificationError, type EbicsError } from "../errors.js";
import {
  DEFAULT_UNPACK_LIMITS,
  keyringInternals,
  MAX_SEGMENT_BYTES,
  type KeyringInternals,
  type SubscriberKeyRecord,
  type TransactionRunner,
  type Unpacker,
} from "../internal/contracts.js";
import { realCrypto, realH005Kit, realKeyManagement, realKeyStore } from "../internal/wire.js";
import type { QuirkName } from "../profiles/schema.js";
import type { BtfSpec, ClientEvent, DownloadedFile, TransportRequest } from "../types.js";
import type { MockSubscriber } from "../../test/harness/mock-bank.js";
import { aesDecrypt, pemToDer, rsaDecryptKey } from "../../test/mock-bank/crypto.js";
import { createMockBank, type MockBankExt, type MockBankScenarioExt, type MockFaultExt } from "../../test/mock-bank/index.js";
import { seededBytes } from "../../test/mock-bank/keys.js";
import type { MockFaultTrigger } from "../../test/harness/mock-bank.js";
import { loadKeyIndex, loadKeyPem } from "../../test/oracle/vectors.js";
import { createTransactionRunner } from "./index.js";

const crypto = realCrypto();
const HOST = "HOSTID01";
const PARTNER = "PARTNER1";
const USER = "USER0001";
const STM: BtfSpec = { kind: "btf", service: "STM", msgName: "mt940" };
const SCT: BtfSpec = { kind: "btf", service: "SCT", msgName: "pain.001" };
/** Bytes of ciphertext per upload segment: 1 MiB of base64 text. */
const UPLOAD_SEGMENT = (MAX_SEGMENT_BYTES / 4) * 3;

const READY: MockSubscriber = {
  partnerId: PARTNER,
  userId: USER,
  state: "ready",
  keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
};

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

// ---------------------------------------------------------------------------------------------
// Fixture: keyring, bank, runner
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

interface KeyringSetup {
  readonly subscriber?: boolean;
  readonly bank?: "none" | "pending" | "activated";
}

async function keyring(setup: KeyringSetup = {}): Promise<KeyringInternals> {
  const ring = await realKeyStore().createKeyring({ passphrase: "package-o-tests" });
  const i = keyringInternals(ring);
  if (setup.subscriber !== false) {
    i.setSubscriberKeys({
      signature: await subscriberRecord("rsa-2048-a", "A006"),
      authentication: await subscriberRecord("rsa-2048-b", "X002"),
      encryption: await subscriberRecord("rsa-2048-c", "E002"),
    });
  }
  const bank = setup.bank ?? "activated";
  if (bank !== "none") {
    const pub = async (n: string) => createPublicKey(await loadKeyPem(n));
    i.setPendingBankKeys(
      {
        authentication: { version: "X002", publicKey: await pub("rsa-2048-d"), certificate: pemToDer(vectorEntry("rsa-2048-d").certificate) },
        encryption: { version: "E002", publicKey: await pub("rsa-2048-e"), certificate: pemToDer(vectorEntry("rsa-2048-e").certificate) },
      },
      new Date("2026-03-01T00:00:00Z"),
    );
    if (bank === "activated") {
      i.activateBankKeys(
        { authentication: vectorEntry("rsa-2048-d").certificateHash, encryption: vectorEntry("rsa-2048-e").certificateHash },
        "certificate",
        new Date("2026-03-02T00:00:00Z"),
      );
    }
  }
  return i;
}

/** Passes data through as one member; records what it was asked. */
function passThroughUnpacker(calls: { container: string; fallbackName: string }[] = []): Unpacker {
  return {
    unpack(data, container, _limits, fallbackName) {
      calls.push({ container, fallbackName });
      return [{ name: fallbackName, data, sha256: hex(crypto.sha256(data)) }];
    },
  };
}

const rejectingUnpacker: Unpacker = {
  unpack() {
    throw new VerificationError("container_rejected", "test: the container breaks a limit");
  },
};

type Scenario = Partial<Omit<MockBankScenarioExt, "format" | "name" | "description" | "hostId" | "bankKeys">>;

interface Harness {
  readonly bank: MockBankExt;
  readonly runner: TransactionRunner;
  readonly events: ClientEvent[];
  readonly posts: TransportRequest[];
  readonly ring: KeyringInternals;
  /** Request bodies as text. */
  readonly bodies: () => string[];
}

async function harness(
  scenario: Scenario,
  opts: {
    readonly keyring?: KeyringSetup;
    readonly unpacker?: Unpacker;
    readonly quirks?: readonly QuirkName[];
    readonly unpackLimits?: Partial<typeof DEFAULT_UNPACK_LIMITS>;
    /** Called after a request is recorded, before the bank sees it. */
    readonly onPost?: (n: number) => void;
  } = {},
): Promise<Harness> {
  const bank = await createMockBank({
    format: "ebicskit-mock-bank/1",
    name: "package-o",
    description: "transaction runner acceptance",
    hostId: HOST,
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: scenario.subscribers ?? [READY],
    ...(scenario.downloads ? { downloads: scenario.downloads } : {}),
    ...(scenario.uploads ? { uploads: scenario.uploads } : {}),
    ...(scenario.faults ? { faults: scenario.faults } : {}),
    protocols: scenario.protocols ?? ["H005"],
  });
  const ring = await keyring(opts.keyring);
  const events: ClientEvent[] = [];
  const posts: TransportRequest[] = [];
  const runner = createTransactionRunner({
    host: { url: bank.url, hostId: HOST },
    subscriber: { partnerId: PARTNER, userId: USER },
    product: { name: "ebicskit test", language: "en" },
    protocol: "H005",
    kit: realH005Kit(),
    crypto,
    transport: {
      post: (request) => {
        posts.push(request);
        opts.onPost?.(posts.length);
        return bank.transport.post(request);
      },
    },
    rng: { randomBytes: (n) => new Uint8Array(randomBytes(n)) },
    clock: { now: () => new Date("2026-03-04T05:06:07.089Z") },
    keyring: ring,
    unpacker: opts.unpacker ?? passThroughUnpacker(),
    unpackLimits: { ...DEFAULT_UNPACK_LIMITS, ...opts.unpackLimits },
    quirks: opts.quirks ?? [],
    emit: (e) => events.push(e),
  });
  return { bank, runner, events, posts, ring, bodies: () => posts.map((p) => Buffer.from(p.body).toString("utf8")) };
}

const downloadOf = (payload: { bytes: number; seed: number } | string, segmentSize?: number, files = 1) => ({
  downloads: [
    {
      order: { btf: { service: "STM", msgName: "mt940" } },
      files: Array.from({ length: files }, (_v, i) => ({
        payload: typeof payload === "string" ? { text: `${payload} #${i + 1}` } : { random: { bytes: payload.bytes, seed: payload.seed + i } },
      })),
      ...(segmentSize !== undefined ? { segmentSize } : {}),
    },
  ],
});

const fault = (when: MockFaultTrigger, f: MockFaultExt) => ({ when, fault: f });

/** Runs a download, acknowledging every file with `ack`; returns the files or the error. */
async function drain(h: Harness, ack: boolean | null = true, extra: { maxFiles?: number; range?: { from: string; to: string }; signal?: AbortSignal } = {}) {
  const files: DownloadedFile[] = [];
  try {
    for await (const f of h.runner.download({
      order: STM,
      role: "statement.mt940",
      maxFiles: extra.maxFiles ?? 100,
      ...(extra.range ? { range: extra.range } : {}),
      ...(extra.signal ? { signal: extra.signal } : {}),
    })) {
      files.push(f);
      if (ack !== null) await f.acknowledge(ack);
    }
    return { files, error: null };
  } catch (e) {
    return { files, error: e };
  }
}

const phases = (bank: MockBankExt) => bank.log.map((e) => e.phase);
const receipts = (bank: MockBankExt) => bank.log.filter((e) => e.phase === "receipt").map((e) => e.receiptPositive);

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
// Downloads
// ---------------------------------------------------------------------------------------------

describe("download: segmentation", () => {
  test("1 segment: one file, decrypted and decompressed; positive receipt; then the bank has no more", async () => {
    const h = await harness(downloadOf("<Document>statement</Document>"));
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files).toHaveLength(1);
    const f = files[0];
    if (!f) throw new Error("no file");
    expect(Buffer.from(f.data).toString("utf8")).toBe("<Document>statement</Document> #1");
    expect(f.segments).toBe(1);
    expect(f.role).toBe("statement.mt940");
    expect(f.spec).toEqual(STM);
    expect(f.transactionId).toMatch(/^[0-9A-F]{32}$/);
    expect(f.sha256).toBe(hex(crypto.sha256(f.data)));
    expect(f.members).toHaveLength(1);
    expect(f.acknowledged).toEqual({ positive: true, returnCode: "011000" });
    expect(phases(h.bank)).toEqual(["initialisation", "receipt", "initialisation"]);
    expect(receipts(h.bank)).toEqual([true]);
    expect(h.bank.log.every((e) => e.clientSignatureValid !== false)).toBe(true);
  });

  test("3 segments cut at 1001 characters (not a multiple of 4): joined once, then decoded", async () => {
    const h = await harness(downloadOf({ bytes: 2000, seed: 7 }, 1001));
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files[0]?.segments).toBe(3);
    expect(Buffer.from(files[0]?.data ?? [])).toEqual(seededBytes(7, 2000));
    expect(phases(h.bank)).toEqual(["initialisation", "transfer", "transfer", "receipt", "initialisation"]);
    expect(h.bank.log.filter((e) => e.phase === "transfer").map((e) => e.segment)).toEqual([2, 3]);
  });

  test("40 segments", async () => {
    const h = await harness(downloadOf({ bytes: 2000, seed: 8 }, 68));
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files[0]?.segments).toBe(40);
    expect(Buffer.from(files[0]?.data ?? [])).toEqual(seededBytes(8, 2000));
    expect(h.bank.log.filter((e) => e.phase === "transfer").map((e) => e.segment)).toEqual(Array.from({ length: 39 }, (_v, i) => i + 2));
  });

  test("the transfer requests flag lastSegment only on the last one", async () => {
    const h = await harness(downloadOf({ bytes: 2000, seed: 9 }, 1001));
    await drain(h);
    const flags = h.bodies().flatMap((b) => [...b.matchAll(/<SegmentNumber lastSegment="(true|false)">(\d+)</g)].map((m) => `${m[2] ?? ""}:${m[1] ?? ""}`));
    expect(flags).toEqual(["2:false", "3:true"]);
  });

  test("several files: one transaction each, each acknowledged", async () => {
    const h = await harness(downloadOf("file", undefined, 3));
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files.map((f) => Buffer.from(f.data).toString())).toEqual(["file #1", "file #2", "file #3"]);
    expect(new Set(files.map((f) => f.transactionId)).size).toBe(3);
    expect(receipts(h.bank)).toEqual([true, true, true]);
  });

  test("maxFiles stops before the next initialisation", async () => {
    const h = await harness(downloadOf("file", undefined, 3));
    const { files } = await drain(h, true, { maxFiles: 2 });
    expect(files).toHaveLength(2);
    expect(phases(h.bank)).toEqual(["initialisation", "receipt", "initialisation", "receipt"]);
  });

  test("090005 (no data) ends the iteration; nothing more is sent", async () => {
    const h = await harness({ subscribers: [{ ...READY, permissions: [{ order: { btf: { service: "STM" } }, level: "T" }] }] });
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files).toHaveLength(0);
    expect(phases(h.bank)).toEqual(["initialisation"]);
    expect(h.bank.log[0]?.businessCode).toBe("090005");
  });

  test("a date range is sent in the initialisation", async () => {
    const h = await harness(downloadOf("ranged"));
    const { files } = await drain(h, true, { range: { from: "2026-03-01", to: "2026-03-03" }, maxFiles: 1 });
    expect(files).toHaveLength(1);
    expect(h.bodies()[0]).toContain("<DateRange><Start>2026-03-01</Start><End>2026-03-03</End></DateRange>");
  });

  test("the container and a fallback name reach the unpacker; its members are the file's", async () => {
    const calls: { container: string; fallbackName: string }[] = [];
    const h = await harness(downloadOf("zip-ish"), { unpacker: passThroughUnpacker(calls) });
    const files: DownloadedFile[] = [];
    for await (const f of h.runner.download({ order: { ...STM, container: "ZIP" }, role: null, maxFiles: 1 })) {
      files.push(f);
      await f.acknowledge(true);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]?.container).toBe("ZIP");
    expect(calls[0]?.fallbackName.length).toBeGreaterThan(0);
    expect(files[0]?.members[0]?.name).toBe(calls[0]?.fallbackName);
    expect(files[0]?.role).toBeNull();
  });

  test("events: request / response / receipt, with IDs and codes only", async () => {
    const h = await harness(downloadOf("evented"));
    await drain(h);
    expect(h.events.map((e) => `${e.type}:${"phase" in e ? e.phase : ""}`)).toEqual([
      "request:initialisation",
      "response:initialisation",
      "request:receipt",
      "response:receipt",
      "receipt:",
      "request:initialisation",
      "response:initialisation",
    ]);
    const rcpt = h.events.find((e) => e.type === "receipt");
    expect(rcpt).toMatchObject({ type: "receipt", positive: true, order: "BTD STM///mt940" });
    expect(JSON.stringify(h.events)).not.toContain("evented");
  });
});

describe("download: the receipt is the caller's act", () => {
  test("a negative acknowledgement ends the iteration; the bank keeps the file", async () => {
    const h = await harness(downloadOf("keep me", undefined, 2));
    const first = await drain(h, false);
    expect(first.files).toHaveLength(1);
    expect(first.files[0]?.acknowledged).toEqual({ positive: false, returnCode: "011001" });
    expect(receipts(h.bank)).toEqual([false]);
    // Delivered again on the next download.
    const again = await drain(h, true, { maxFiles: 1 });
    expect(Buffer.from(again.files[0]?.data ?? []).toString()).toBe("keep me #1");
  });

  test("an abandoned iterator (break) sends a negative receipt for the unacknowledged file", async () => {
    const h = await harness(downloadOf("abandoned", undefined, 2));
    for await (const f of h.runner.download({ order: STM, role: null, maxFiles: 10 })) {
      expect(f.acknowledged).toBeNull();
      break;
    }
    expect(phases(h.bank)).toEqual(["initialisation", "receipt"]);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("a throw inside the loop sends a negative receipt and the caller's error propagates", async () => {
    const h = await harness(downloadOf("thrown"));
    const boom = new Error("caller failed to store");
    const err = await rejection(
      (async () => {
        for await (const _f of h.runner.download({ order: STM, role: null, maxFiles: 10 })) throw boom;
      })(),
    );
    expect(err).toBe(boom);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("no receipt is sent twice: break after a positive acknowledgement sends nothing more", async () => {
    const h = await harness(downloadOf("once", undefined, 2));
    for await (const f of h.runner.download({ order: STM, role: null, maxFiles: 10 })) {
      await f.acknowledge(true);
      break;
    }
    expect(receipts(h.bank)).toEqual([true]);
  });

  test("asking for the next file while one is unacknowledged: negative receipt, then unacknowledged_file", async () => {
    const h = await harness(downloadOf("unacked", undefined, 2));
    const it = h.runner.download({ order: STM, role: null, maxFiles: 10 })[Symbol.asyncIterator]();
    const first = await it.next();
    expect(first.done).toBe(false);
    const err = await rejection(it.next());
    const e = expectError(err, ClientError, "unacknowledged_file", true);
    expect(e.transactionId).toBe((first.value as DownloadedFile).transactionId);
    expect(receipts(h.bank)).toEqual([false]);
    expect(phases(h.bank)).toEqual(["initialisation", "receipt"]);
    await expect(it.next()).resolves.toEqual({ done: true, value: undefined });
  });

  test("acknowledge twice: already_acknowledged, nothing sent", async () => {
    const h = await harness(downloadOf("twice"));
    for await (const f of h.runner.download({ order: STM, role: null, maxFiles: 1 })) {
      await f.acknowledge(true);
      expectError(await rejection(f.acknowledge(false)), ClientError, "already_acknowledged", true);
    }
    expect(receipts(h.bank)).toEqual([true]);
  });

  test("acknowledge after the iterator was abandoned: already_acknowledged", async () => {
    const h = await harness(downloadOf("late"));
    let kept: DownloadedFile | null = null;
    for await (const f of h.runner.download({ order: STM, role: null, maxFiles: 1 })) {
      kept = f;
      break;
    }
    if (!kept) throw new Error("no file");
    expectError(await rejection(kept.acknowledge(true)), ClientError, "already_acknowledged", true);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("a receipt answered with a technical error rejects acknowledge (sent: true); no second receipt", async () => {
    const h = await harness({ ...downloadOf("rcpt"), faults: [fault({ phase: "receipt" }, { kind: "return-code", location: "header", code: "091101" })] });
    let caught: unknown = null;
    for await (const f of h.runner.download({ order: STM, role: null, maxFiles: 5 })) {
      caught = await rejection(f.acknowledge(true));
      expect(f.acknowledged).toBeNull();
    }
    const e = expectError(caught, TechnicalError, "EBICS_TX_UNKNOWN_TXID", true);
    expect(e.phase).toBe("receipt");
    expect(receipts(h.bank)).toEqual([true]);
  });

  test("a receipt that cannot be delivered (connection refused) still says sent: true", async () => {
    const h = await harness({ ...downloadOf("rcpt"), faults: [fault({ phase: "receipt" }, { kind: "refuse-connection" })] });
    const { error } = await drain(h);
    const e = expectError(error, TransportError, "connect_failed", true);
    expect(e.phase).toBe("receipt");
  });

  test("a receipt answered 000000 is accepted and reported as such", async () => {
    const h = await harness({ ...downloadOf("ok-code"), faults: [fault({ phase: "receipt" }, { kind: "return-code", location: "header", code: "000000" })] });
    const { files, error } = await drain(h, true, { maxFiles: 1 });
    expect(error).toBeNull();
    expect(files[0]?.acknowledged).toEqual({ positive: true, returnCode: "000000" });
  });
});

describe("download: faults end in a named error with the right sent", () => {
  const three = downloadOf({ bytes: 2000, seed: 11 }, 1001);

  type Case = readonly [name: string, when: MockFaultTrigger, fault: MockFaultExt, cls: abstract new (...args: never[]) => EbicsError, code: string, sent: boolean, negativeReceipt: boolean];
  const cases: readonly Case[] = [
    ["bad signature on the initialisation", { phase: "initialisation" }, { kind: "bad-signature" }, VerificationError, "bank_signature_invalid", true, false],
    ["bad signature on segment 2", { phase: "transfer", segment: 2 }, { kind: "bad-signature" }, VerificationError, "bank_signature_invalid", true, true],
    ["wrong digest", { phase: "transfer", segment: 3 }, { kind: "wrong-digest" }, VerificationError, "digest_mismatch", true, true],
    ["no signature", { phase: "initialisation" }, { kind: "no-signature" }, VerificationError, "bank_signature_missing", true, false],
    ["signed by the bank's next (pending) key", { phase: "transfer", segment: 2 }, { kind: "signed-by-pending-key" }, VerificationError, "bank_signature_invalid", true, true],
    ["missing return code", { phase: "initialisation" }, { kind: "missing-return-code" }, VerificationError, "malformed_response", true, false],
    ["HTML page with HTTP 200", { phase: "transfer", segment: 2 }, { kind: "html-page" }, VerificationError, "not_ebics_response", true, true],
    ["HTTP 500", { phase: "initialisation" }, { kind: "http-status", status: 500 }, TransportError, "http_status", true, false],
    ["NumSegments larger than sent", { phase: "initialisation" }, { kind: "segment-count-mismatch", numSegments: 5 }, VerificationError, "segment_mismatch", true, true],
    ["NumSegments smaller than sent", { phase: "initialisation" }, { kind: "segment-count-mismatch", numSegments: 2 }, VerificationError, "segment_mismatch", true, true],
    ["NumSegments absent without the quirk", { phase: "initialisation" }, { kind: "segment-count-absent" }, VerificationError, "malformed_response", true, false],
    ["segment replayed", { phase: "transfer", segment: 3 }, { kind: "replayed-segment" }, VerificationError, "segment_replayed", true, true],
    ["base64 truncated", { phase: "transfer", segment: 3 }, { kind: "truncated-base64" }, VerificationError, "invalid_base64", true, true],
    ["answer for another transaction", { phase: "transfer", segment: 2 }, { kind: "wrong-transaction-id" }, VerificationError, "unexpected_transaction", true, true],
    ["transaction key with broken padding", { phase: "initialisation" }, { kind: "bad-key-padding" }, VerificationError, "decryption_failed", true, true],
    ["encrypted for a key we do not hold", { phase: "initialisation" }, { kind: "bank-key-unknown" }, VerificationError, "bank_key_unknown", true, true],
    ["technical error on segment 2 (the bank ends the transaction)", { phase: "transfer", segment: 2 }, { kind: "return-code", location: "header", code: "091101" }, TechnicalError, "EBICS_TX_UNKNOWN_TXID", true, false],
    ["business error at initialisation", { phase: "initialisation" }, { kind: "return-code", location: "body", code: "090003" }, FunctionalError, "EBICS_AUTHORISATION_ORDER_TYPE_FAILED", true, false],
    ["connection refused at initialisation", { phase: "initialisation" }, { kind: "refuse-connection" }, TransportError, "connect_failed", false, false],
    ["connection refused at segment 2 (after the initialisation was sent)", { phase: "transfer", segment: 2 }, { kind: "refuse-connection" }, TransportError, "connect_failed", true, true],
    ["connection dropped after the initialisation was read", { phase: "initialisation" }, { kind: "drop-after-request" }, TransportError, "connection_reset", true, false],
  ];

  test.each(cases)("%s", async (_name, when, f, cls, code, sent, negativeReceipt) => {
    const h = await harness({ ...three, faults: [fault(when, f)] });
    const { files, error } = await drain(h);
    expect(files).toHaveLength(0);
    const e = expectError(error, cls, code, sent);
    expect(e.phase).not.toBe("local");
    expect(e.order).toBe("BTD STM///mt940");
    expect(receipts(h.bank)).toEqual(negativeReceipt ? [false] : []);
    expect(receipts(h.bank)).not.toContain(true);
  });

  test("NumSegments absent WITH the quirk: the download completes on lastSegment", async () => {
    const h = await harness({ ...three, faults: [fault({ phase: "initialisation" }, { kind: "segment-count-absent" })] }, { quirks: ["segment-count-absent"] });
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files[0]?.segments).toBe(3);
    expect(Buffer.from(files[0]?.data ?? [])).toEqual(seededBytes(11, 2000));
  });

  test("a container the unpacker refuses: container_rejected, negative receipt", async () => {
    const h = await harness(downloadOf("bomb"), { unpacker: rejectingUnpacker });
    const { error } = await drain(h);
    const e = expectError(error, VerificationError, "container_rejected", true);
    expect(e.transactionId).toMatch(/^[0-9A-F]{32}$/);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("errors after the transaction started carry its ID and the segment", async () => {
    const h = await harness({ ...three, faults: [fault({ phase: "transfer", segment: 3 }, { kind: "replayed-segment" })] });
    const { error } = await drain(h);
    const e = expectError(error, VerificationError, "segment_replayed", true);
    expect(e.transactionId).toMatch(/^[0-9A-F]{32}$/);
    expect(e.segment).toBe(3);
    expect(e.phase).toBe("transfer");
  });

  test("a failing negative receipt does not hide the original error", async () => {
    const h = await harness({
      ...three,
      faults: [fault({ phase: "transfer", segment: 2 }, { kind: "bad-signature" }), fault({ phase: "receipt" }, { kind: "refuse-connection" })],
    });
    const { error } = await drain(h);
    expectError(error, VerificationError, "bank_signature_invalid", true);
  });
});

describe("download: the order data is bounded by unpackLimits.maxTotalBytes before it is fetched", () => {
  const transfers = (h: Harness) => h.bank.log.filter((e) => e.phase === "transfer").length;

  test("a NumSegments too large for maxTotalBytes is refused at initialisation; nothing more is fetched", async () => {
    // Segment 1 is 1001 characters; 10^6 such segments are ~1 GB of text for a 1 MiB limit.
    const h = await harness(
      { ...downloadOf({ bytes: 2000, seed: 21 }, 1001), faults: [fault({ phase: "initialisation" }, { kind: "segment-count-mismatch", numSegments: 1_000_000 })] },
      { unpackLimits: { maxTotalBytes: 1024 * 1024 } },
    );
    const { files, error } = await drain(h);
    expect(files).toHaveLength(0);
    const e = expectError(error, VerificationError, "decompression_failed", true);
    expect(e.phase).toBe("initialisation");
    expect(e.transactionId).toMatch(/^[0-9A-F]{32}$/);
    expect(transfers(h)).toBe(0);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("an announced download larger than maxTotalBytes is refused at initialisation", async () => {
    // 20,000 random bytes do not compress: ~26,700 characters of base64 in 27 segments of 1001.
    const h = await harness(downloadOf({ bytes: 20_000, seed: 22 }, 1001), { unpackLimits: { maxTotalBytes: 4000 } });
    const { error } = await drain(h);
    const e = expectError(error, VerificationError, "decompression_failed", true);
    expect(e.phase).toBe("initialisation");
    expect(transfers(h)).toBe(0);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("without NumSegments (quirk), the joined text is capped while the segments arrive", async () => {
    const h = await harness(
      { ...downloadOf({ bytes: 20_000, seed: 23 }, 1001), faults: [fault({ phase: "initialisation" }, { kind: "segment-count-absent" })] },
      { quirks: ["segment-count-absent"], unpackLimits: { maxTotalBytes: 4000 } },
    );
    const { error } = await drain(h);
    const e = expectError(error, VerificationError, "decompression_failed", true);
    expect(e.phase).toBe("transfer");
    // The cap (~7,400 characters for 4,000 bytes) is crossed at segment 8, long before segment 27.
    expect(transfers(h)).toBeLessThan(10);
    expect(e.segment).toBe(transfers(h) + 1);
    expect(receipts(h.bank)).toEqual([false]);
  });

  test("incompressible order data of exactly maxTotalBytes still downloads (the cap leaves room for overhead)", async () => {
    const h = await harness(downloadOf({ bytes: 2000, seed: 24 }, 68), { unpackLimits: { maxTotalBytes: 2000 } });
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(files[0]?.segments).toBe(40);
    expect(Buffer.from(files[0]?.data ?? [])).toEqual(seededBytes(24, 2000));
  });

  test("the same with the segment-count-absent quirk", async () => {
    const h = await harness(
      { ...downloadOf({ bytes: 2000, seed: 25 }, 68), faults: [fault({ phase: "initialisation" }, { kind: "segment-count-absent" })] },
      { quirks: ["segment-count-absent"], unpackLimits: { maxTotalBytes: 2000 } },
    );
    const { files, error } = await drain(h);
    expect(error).toBeNull();
    expect(Buffer.from(files[0]?.data ?? [])).toEqual(seededBytes(25, 2000));
  });
});

describe("download: preconditions and abort", () => {
  test("no subscriber keys: keys_missing, sent: false, nothing posted", async () => {
    const h = await harness(downloadOf("x"), { keyring: { subscriber: false, bank: "none" } });
    const { error } = await drain(h);
    expectError(error, ClientError, "keys_missing", false);
    expect(h.posts).toHaveLength(0);
  });

  test("bank keys only pending: bank_keys_not_activated, sent: false, nothing posted", async () => {
    const h = await harness(downloadOf("x"), { keyring: { bank: "pending" } });
    const { error } = await drain(h);
    expectError(error, ClientError, "bank_keys_not_activated", false);
    expect(h.posts).toHaveLength(0);
  });

  test("aborted before start: ClientError aborted, sent: false, nothing posted", async () => {
    const h = await harness(downloadOf("x"));
    const ac = new AbortController();
    ac.abort();
    const { error } = await drain(h, true, { signal: ac.signal });
    expectError(error, ClientError, "aborted", false);
    expect(h.posts).toHaveLength(0);
  });

  test("aborted while a file is unacknowledged: aborted, sent: true; the file gets a negative receipt", async () => {
    const h = await harness(downloadOf("x", undefined, 2));
    const ac = new AbortController();
    const it = h.runner.download({ order: STM, role: null, maxFiles: 10, signal: ac.signal })[Symbol.asyncIterator]();
    const first = await it.next();
    expect(first.done).toBe(false);
    ac.abort();
    // acknowledge honours the signal and sends nothing ...
    expectError(await rejection((first.value as DownloadedFile).acknowledge(true)), TransportError, "aborted", true);
    // ... and the iteration ends with the abort; the file is answered negatively, without the signal.
    expectError(await rejection(it.next()), TransportError, "aborted", true);
    expect(receipts(h.bank)).toEqual([false]);
    expect(phases(h.bank)).toEqual(["initialisation", "receipt"]);
  });

  test("aborted mid-transfer: aborted, sent: true; the open transaction gets a negative receipt", async () => {
    const ac = new AbortController();
    const h = await harness(downloadOf({ bytes: 2000, seed: 12 }, 1001), { onPost: (n) => (n === 2 ? queueMicrotask(() => ac.abort()) : undefined) });
    const { error } = await drain(h, true, { signal: ac.signal });
    const e = expectError(error, TransportError, "aborted", true);
    expect(e.transactionId).toMatch(/^[0-9A-F]{32}$/);
    expect(receipts(h.bank)).toEqual([false]);
  });
});

// ---------------------------------------------------------------------------------------------
// Uploads
// ---------------------------------------------------------------------------------------------

const uploadScenario = (extra: Scenario = {}): Scenario => ({ uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } } }], ...extra });

/** The `OrderData` texts of the upload transfer requests. */
const orderDataTexts = (h: Harness) => h.bodies().flatMap((b) => [...b.matchAll(/<OrderData>([^<]*)<\/OrderData>/g)].map((m) => m[1] ?? ""));

describe("upload", () => {
  test("1 segment: the bank receives the data, the A006 signature verifies, the order ID comes back", async () => {
    const h = await harness(uploadScenario({ uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } }, orderId: "B042" }] }));
    const data = Buffer.from("<Document>pain.001 one segment</Document>");
    const r = await h.runner.upload({ order: SCT, data, fileName: "pay.xml" });
    expect(r).toMatchObject({ orderId: "B042", sent: true, segments: 1, returnCode: "000000", sha256: hex(crypto.sha256(data)) });
    expect(r.transactionId).toMatch(/^[0-9A-F]{32}$/);
    const up = h.bank.log.find((e) => e.upload)?.upload;
    expect(Buffer.from(up?.data ?? [])).toEqual(data);
    expect(up?.signatureValid).toBe(true);
    expect(phases(h.bank)).toEqual(["initialisation", "transfer"]);
    expect(h.bodies()[0]).toContain("<NumSegments>1</NumSegments>");
    expect(h.bodies()[0]).toContain('fileName="pay.xml"');
    expect(h.bodies()[1]).toContain('<SegmentNumber lastSegment="true">1</SegmentNumber>');
  });

  // EBICS 3.0 §14: CR, LF and Ctrl-Z are not included in the hash values of the A005/A006 ES, and
  // DataDigest is "the hash value of the order data that has been signed" (§ PreValidation).
  test("multi-line order data: the ES and DataDigest hash it without CR/LF/Ctrl-Z; the bytes sent and the result's sha256 are the file's own", async () => {
    const h = await harness(uploadScenario());
    const data = Buffer.from('<?xml version="1.0" encoding="UTF-8"?>\n<Document>\r\n  <CstmrCdtTrfInitn/>\r\n</Document>\n\x1a');
    const stripped = Buffer.from('<?xml version="1.0" encoding="UTF-8"?><Document>  <CstmrCdtTrfInitn/></Document>');
    const r = await h.runner.upload({ order: SCT, data });
    expect(r.returnCode).toBe("000000");
    expect(r.sha256).toBe(hex(crypto.sha256(data)));
    const digest = /<DataDigest[^>]*>([^<]*)<\/DataDigest>/.exec(h.bodies()[0] ?? "")?.[1];
    expect(digest).toBe(Buffer.from(crypto.sha256(stripped)).toString("base64"));
    const up = h.bank.log.find((e) => e.upload)?.upload;
    expect(Buffer.from(up?.data ?? [])).toEqual(data);
    expect(up?.signatureValid).toBe(true);
    expect(up?.dataDigestValid).toBe(true);
  });

  test("3 segments: the whole order data is compressed and encrypted once, then split", async () => {
    const h = await harness(uploadScenario());
    const data = seededBytes(31, 1_700_000); // incompressible: about 1.7 MB of ciphertext
    const r = await h.runner.upload({ order: SCT, data });
    expect(r.segments).toBe(3);
    expect(h.bodies()[0]).toContain("<NumSegments>3</NumSegments>");
    const flags = h.bodies().flatMap((b) => [...b.matchAll(/<SegmentNumber lastSegment="(true|false)">(\d+)</g)].map((m) => `${m[2] ?? ""}:${m[1] ?? ""}`));
    expect(flags).toEqual(["1:false", "2:false", "3:true"]);
    const texts = orderDataTexts(h);
    expect(texts).toHaveLength(3);
    // Every segment but the last is exactly 1 MiB of base64 text without padding: the joined text is
    // the base64 of the one ciphertext.
    expect(texts.slice(0, 2).map((t) => t.length)).toEqual([MAX_SEGMENT_BYTES, MAX_SEGMENT_BYTES]);
    expect(texts.slice(0, 2).every((t) => !t.includes("="))).toBe(true);
    expect(Buffer.from(texts.join(""), "base64").length).toBeGreaterThan(2 * UPLOAD_SEGMENT);
    const up = h.bank.log.find((e) => e.upload)?.upload;
    expect(up?.signatureValid).toBe(true);
    expect(Buffer.from(up?.data ?? []).equals(data)).toBe(true);
  }, 60_000);

  test("the segments are cuts of ONE ciphertext of the whole compressed order data", async () => {
    const h = await harness(uploadScenario());
    const data = seededBytes(32, 1_700_000);
    await h.runner.upload({ order: SCT, data });
    // Independently of src/crypto: the bank's E002 key opens the transaction key, the joined
    // segments decrypt and inflate to the data in one piece ...
    const keyB64 = /<TransactionKey>([^<]*)<\/TransactionKey>/.exec(h.bodies()[0] ?? "")?.[1] ?? "";
    const tk = rsaDecryptKey(createPrivateKey(await loadKeyPem("rsa-2048-e")), Buffer.from(keyB64, "base64"));
    const texts = orderDataTexts(h);
    expect(texts).toHaveLength(3);
    expect(inflateSync(aesDecrypt(tk, Buffer.from(texts.join(""), "base64")))).toEqual(data);
    // ... while the first segment alone is not an encrypted unit (no padding block of its own).
    expect(() => inflateSync(aesDecrypt(tk, Buffer.from(texts[0] ?? "", "base64")))).toThrow();
  }, 60_000);

  test("a fresh transaction key for every upload", async () => {
    const h = await harness(uploadScenario());
    const data = Buffer.from("<Document>same</Document>");
    await h.runner.upload({ order: SCT, data });
    await h.runner.upload({ order: SCT, data });
    const keys = h.bodies().flatMap((b) => [...b.matchAll(/<TransactionKey>([^<]*)<\/TransactionKey>/g)].map((m) => m[1]));
    const od = orderDataTexts(h);
    expect(keys).toHaveLength(2);
    expect(keys[0]).not.toBe(keys[1]);
    expect(od[0]).not.toBe(od[1]);
  });

  test("events for each request and response; no order data in them", async () => {
    const h = await harness(uploadScenario());
    await h.runner.upload({ order: SCT, data: Buffer.from("<Document>secret-payload</Document>") });
    expect(h.events.map((e) => `${e.type}:${"phase" in e ? e.phase : ""}`)).toEqual([
      "request:initialisation",
      "response:initialisation",
      "request:transfer",
      "response:transfer",
    ]);
    expect(h.events[2]).toMatchObject({ segment: 1, order: "BTU SCT///pain.001" });
    expect(JSON.stringify(h.events)).not.toContain("secret-payload");
  });

  test("empty data: invalid_order_data, sent: false, nothing posted", async () => {
    const h = await harness(uploadScenario());
    expectError(await rejection(h.runner.upload({ order: SCT, data: new Uint8Array(0) })), ClientError, "invalid_order_data", false);
    expect(h.posts).toHaveLength(0);
  });

  test("no subscriber keys: keys_missing, sent: false", async () => {
    const h = await harness(uploadScenario(), { keyring: { subscriber: false, bank: "none" } });
    expectError(await rejection(h.runner.upload({ order: SCT, data: Buffer.from("x") })), ClientError, "keys_missing", false);
    expect(h.posts).toHaveLength(0);
  });

  test("bank keys pending: bank_keys_not_activated, sent: false", async () => {
    const h = await harness(uploadScenario(), { keyring: { bank: "pending" } });
    expectError(await rejection(h.runner.upload({ order: SCT, data: Buffer.from("x") })), ClientError, "bank_keys_not_activated", false);
    expect(h.posts).toHaveLength(0);
  });

  test("aborted before start: ClientError aborted, sent: false", async () => {
    const h = await harness(uploadScenario());
    const ac = new AbortController();
    ac.abort();
    expectError(await rejection(h.runner.upload({ order: SCT, data: Buffer.from("x"), signal: ac.signal })), ClientError, "aborted", false);
    expect(h.posts).toHaveLength(0);
  });

  test("aborted after the initialisation was sent: aborted, sent: true; no segment is sent", async () => {
    const ac = new AbortController();
    const h = await harness(uploadScenario(), { onPost: (n) => (n === 1 ? queueMicrotask(() => ac.abort()) : undefined) });
    const e = expectError(await rejection(h.runner.upload({ order: SCT, data: Buffer.from("x"), signal: ac.signal })), TransportError, "aborted", true);
    expect(e.phase).toBe("transfer");
    expect(phases(h.bank)).toEqual(["initialisation"]);
  });

  test("a user signature the bank does not accept (091301): FunctionalError, sent: true", async () => {
    // The bank holds a different A006 key than the keyring signs with.
    const h = await harness(uploadScenario({ subscribers: [{ ...READY, keys: { signature: { vectorKey: "rsa-2048-e" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } } }] }));
    const e = expectError(await rejection(h.runner.upload({ order: SCT, data: Buffer.from("<Document/>") })), FunctionalError, "EBICS_SIGNATURE_VERIFICATION_FAILED", true);
    expect(e.phase).toBe("transfer");
  });

  test("a business code set by the bank on the last segment: FunctionalError, sent: true", async () => {
    const h = await harness(uploadScenario({ uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } }, businessCode: "090004" }] }));
    expectError(await rejection(h.runner.upload({ order: SCT, data: Buffer.from("<Document/>") })), FunctionalError, "EBICS_INVALID_ORDER_DATA_FORMAT", true);
  });

  type Case = readonly [name: string, when: MockFaultTrigger, fault: MockFaultExt, cls: abstract new (...args: never[]) => EbicsError, code: string, sent: boolean];
  const cases: readonly Case[] = [
    ["connection refused at initialisation", { phase: "initialisation" }, { kind: "refuse-connection" }, TransportError, "connect_failed", false],
    ["connection refused at segment 2", { phase: "transfer", segment: 2 }, { kind: "refuse-connection" }, TransportError, "connect_failed", true],
    ["connection dropped after the last segment was read", { phase: "transfer", segment: 3 }, { kind: "drop-after-request" }, TransportError, "connection_reset", true],
    ["HTTP 503 at initialisation", { phase: "initialisation" }, { kind: "http-status", status: 503 }, TransportError, "http_status", true],
    ["HTML page at segment 1", { phase: "transfer", segment: 1 }, { kind: "html-page" }, VerificationError, "not_ebics_response", true],
    ["bad bank signature on the initialisation answer", { phase: "initialisation" }, { kind: "bad-signature" }, VerificationError, "bank_signature_invalid", true],
    ["wrong digest on segment 3", { phase: "transfer", segment: 3 }, { kind: "wrong-digest" }, VerificationError, "digest_mismatch", true],
    ["missing return code", { phase: "transfer", segment: 1 }, { kind: "missing-return-code" }, VerificationError, "malformed_response", true],
    ["answer for another transaction", { phase: "transfer", segment: 2 }, { kind: "wrong-transaction-id" }, VerificationError, "unexpected_transaction", true],
    ["technical error on segment 2", { phase: "transfer", segment: 2 }, { kind: "return-code", location: "header", code: "091101" }, TechnicalError, "EBICS_TX_UNKNOWN_TXID", true],
    ["business error at initialisation", { phase: "initialisation" }, { kind: "return-code", location: "body", code: "090003" }, FunctionalError, "EBICS_AUTHORISATION_ORDER_TYPE_FAILED", true],
  ];

  test.each(cases)("fault: %s", async (_name, when, f, cls, code, sent) => {
    const h = await harness(uploadScenario({ faults: [fault(when, f)] }));
    const e = expectError(await rejection(h.runner.upload({ order: SCT, data: seededBytes(33, 1_700_000) })), cls, code, sent);
    expect(e.order).toBe("BTU SCT///pain.001");
    expect(e.phase).toBe(when.phase);
    if (when.phase === "transfer") expect(e.segment).toBe(when.segment);
  }, 60_000);

  test("a rejected segment stops the upload: segment 3 is never sent", async () => {
    const h = await harness(uploadScenario({ faults: [fault({ phase: "transfer", segment: 2 }, { kind: "return-code", location: "body", code: "091112" })] }));
    await rejection(h.runner.upload({ order: SCT, data: seededBytes(34, 1_700_000) }));
    expect(h.bank.log.filter((e) => e.phase === "transfer").map((e) => e.segment)).toEqual([1, 2]);
  }, 60_000);
});

// ---------------------------------------------------------------------------------------------
// Key management: HEV, INI, HIA, HPB
// ---------------------------------------------------------------------------------------------

describe("key management", () => {
  const km = realKeyManagement();

  test("HEV: posts the document and returns the body", async () => {
    const h = await harness({});
    const body = await h.runner.exchange(km.hevRequest(HOST), "HEV");
    expect(km.parseHevResponse(body).map((v) => v.protocol)).toEqual(["H005"]);
  });

  test("HEV with HTTP 502: http_status, sent: true; refused connection: sent: false", async () => {
    const h = await harness({ faults: [fault({ request: 1 }, { kind: "http-status", status: 502 }), fault({ request: 2 }, { kind: "refuse-connection" })] });
    const a = expectError(await rejection(h.runner.exchange(km.hevRequest(HOST), "HEV")), TransportError, "http_status", true);
    expect(a.phase).toBe("key-management");
    expectError(await rejection(h.runner.exchange(km.hevRequest(HOST), "HEV")), TransportError, "connect_failed", false);
  });

  test("INI, HIA, release, HPB: HPB order data comes back decrypted and decompressed", async () => {
    const h = await harness({ subscribers: [{ partnerId: PARTNER, userId: USER, state: "new" }] }, { keyring: { bank: "none" } });
    const keys = h.ring.subscriberKeys();
    if (!keys) throw new Error("no keys");
    const input = { protocol: "H005" as const, form: "x509-self-signed" as const, partnerId: PARTNER, userId: USER, timestamp: new Date("2026-03-04T05:06:07Z") };
    await h.runner.sendKeyManagement("INI", km.iniOrderData(input, keys.signature));
    await h.runner.sendKeyManagement("HIA", km.hiaOrderData(input, { authentication: keys.authentication, encryption: keys.encryption }));
    expect(h.bank.subscriberState(PARTNER, USER)).toBe("initialised");
    expectError(await rejection(h.runner.fetchHpb()), TechnicalError, "EBICS_INVALID_USER_OR_USER_STATE", true);
    h.bank.release(PARTNER, USER);
    const data = await h.runner.fetchHpb();
    const hpb = km.parseHpbOrderData("H005", data);
    expect(hpb.authentication.publicKey.export({ format: "der", type: "spki" })).toEqual(createPublicKey(await loadKeyPem("rsa-2048-d")).export({ format: "der", type: "spki" }));
    expect(h.events.filter((e) => e.type === "request").map((e) => e.order)).toEqual(["INI", "HIA", "HPB", "HPB"]);
  });

  test("INI refused by the bank: TechnicalError, sent: true", async () => {
    const h = await harness({ subscribers: [{ ...READY, state: "ready" }] }, { keyring: { bank: "none" } });
    const keys = h.ring.subscriberKeys();
    if (!keys) throw new Error("no keys");
    const input = { protocol: "H005" as const, form: "x509-self-signed" as const, partnerId: PARTNER, userId: USER, timestamp: new Date() };
    const e = expectError(await rejection(h.runner.sendKeyManagement("INI", km.iniOrderData(input, keys.signature))), TechnicalError, "EBICS_INVALID_USER_OR_USER_STATE", true);
    expect(e.phase).toBe("key-management");
  });

  test("HPB with broken transaction-key padding: decryption_failed, sent: true", async () => {
    const h = await harness({ faults: [fault({ order: "HPB" }, { kind: "bad-key-padding" })] }, { keyring: { bank: "none" } });
    const e = expectError(await rejection(h.runner.fetchHpb()), VerificationError, "decryption_failed", true);
    expect(e.order).toBe("HPB");
  });

  test("HPB refused connection: sent: false; HPB without subscriber keys: keys_missing", async () => {
    const h = await harness({ faults: [fault({ order: "HPB" }, { kind: "refuse-connection" })] }, { keyring: { bank: "none" } });
    expectError(await rejection(h.runner.fetchHpb()), TransportError, "connect_failed", false);
    const h2 = await harness({}, { keyring: { subscriber: false, bank: "none" } });
    expectError(await rejection(h2.runner.fetchHpb()), ClientError, "keys_missing", false);
    expect(h2.posts).toHaveLength(0);
  });
});
