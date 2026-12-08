/**
 * Package Q acceptance: the facade's own rules, with a scripted transaction runner in place of
 * package O (the contract boundary is {@link TransactionRunner}): validation before anything is
 * sent, profile resolution, the keyring persistence rule and its `sent`, the transport guard,
 * binding, info() isolation, the download iterator's laziness and abandon path, upload copying.
 * End to end against the mock bank: `client.e2e.test.ts`.
 */
import { randomBytes } from "node:crypto";
import { beforeAll, describe, expect, test } from "vitest";
import { createClientFactory } from "./client.js";
import { createCrypto } from "./crypto/index.js";
import { ClientError, EbicsError, TechnicalError, TransportError, VerificationError } from "./errors.js";
import {
  DEFAULT_UNPACK_LIMITS,
  type ClientDeps,
  type HpbKeys,
  type KeyManagementOrders,
  type KeyStore,
  type ProtocolKit,
  type RunDownloadParams,
  type RunUploadParams,
  type SubscriberKeySet,
  type TransactionDeps,
  type TransactionRunner,
} from "./internal/contracts.js";
import { createKeyring } from "./internal/wire.js";
import { createKeyStore } from "./keys/index.js";
import { createLetterRenderer } from "./letter/index.js";
import { createAdminOrders } from "./orders/admin.js";
import { createKeyManagementOrders } from "./orders/keymgmt.js";
import { profiles } from "./profiles/index.js";
import type { Profile, RoleSpec } from "./profiles/schema.js";
import type { ClientEvent, ClientOptions, DownloadedFile, Keyring, KeyringState, ReceiptResult, Transport, UploadResult } from "./types.js";
import { createUnpacker } from "./unpack.js";
import { createXmlCodec } from "./xml/index.js";

const tick = (): Promise<void> => Promise.resolve();
const rng = { randomBytes: (n: number) => new Uint8Array(randomBytes(n)) };
const clock = { now: () => new Date("2026-12-08T10:00:00Z") };
const crypto = createCrypto({ rng });
const xml = createXmlCodec();
const realStore = createKeyStore({ crypto, rng, clock });

let subscriberKeys: SubscriberKeySet;
let bankHpb: HpbKeys;
beforeAll(async () => {
  subscriberKeys = await realStore.generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "USER0001" }, validityDays: 30 });
  const bank = await realStore.generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "BANK" }, validityDays: 30 });
  bankHpb = {
    authentication: { publicKey: bank.authentication.publicKey, certificate: bank.authentication.certificate, version: "X002" },
    encryption: { publicKey: bank.encryption.publicKey, certificate: bank.encryption.certificate, version: "E002" },
  };
}, 60_000);

// ---------------------------------------------------------------------------------------------
// A scripted runner
// ---------------------------------------------------------------------------------------------

interface Script {
  calls: string[];
  runnerDeps?: TransactionDeps;
  files: (role: string | null) => Uint8Array[];
  receipts: boolean[];
  returned: number;
  failNext?: { op: string; error: unknown };
  uploads: RunUploadParams[];
  downloads: RunDownloadParams[];
}

function scripted(): Script {
  return { calls: [], files: () => [new TextEncoder().encode("<x/>")], receipts: [], returned: 0, uploads: [], downloads: [] };
}

function runnerFor(s: Script) {
  return (d: TransactionDeps): TransactionRunner => {
    s.runnerDeps = d;
    const maybeFail = (op: string) => {
      if (s.failNext?.op === op) {
        const e = s.failNext.error;
        delete s.failNext;
        throw e;
      }
    };
    return {
      async exchange(_body, order) {
        await tick();
        s.calls.push(order);
        maybeFail(order);
        return new TextEncoder().encode(
          '<ebicsHEVResponse xmlns="http://www.ebics.org/H000"><SystemReturnCode><ReturnCode>000000</ReturnCode><ReportText>[EBICS_OK]</ReportText></SystemReturnCode><VersionNumber ProtocolVersion="H005">03.00</VersionNumber></ebicsHEVResponse>',
        );
      },
      async sendKeyManagement(order) {
        await tick();
        s.calls.push(order);
        maybeFail(order);
      },
      async fetchHpb() {
        await tick();
        s.calls.push("HPB");
        maybeFail("HPB");
        return new Uint8Array([1]);
      },
      download(params) {
        s.downloads.push(params);
        const label = params.order.kind === "admin" ? params.order.type : "BTD";
        return {
          [Symbol.asyncIterator]() {
            const queue = s.files(params.role).slice(0, params.maxFiles);
            let current: { acked: ReceiptResult | null } | undefined;
            return {
              async next() {
                await tick();
                s.calls.push(`download ${label}`);
                maybeFail(`download ${label}`);
                const data = queue.shift();
                if (!data) return { done: true, value: undefined };
                const state: { acked: ReceiptResult | null } = { acked: null };
                current = state;
                const file: DownloadedFile = {
                  role: params.role,
                  spec: params.order,
                  transactionId: "00".repeat(16),
                  orderId: null,
                  segments: 1,
                  data,
                  sha256: "",
                  members: [],
                  get acknowledged() {
                    return state.acked;
                  },
                  async acknowledge(positive) {
                    await tick();
                    s.receipts.push(positive);
                    state.acked = { positive, returnCode: "011000" };
                    return state.acked;
                  },
                };
                return { done: false, value: file };
              },
              async return() {
                await tick();
                s.returned++;
                if (current && !current.acked) s.receipts.push(false);
                return { done: true, value: undefined };
              },
            };
          },
        };
      },
      async upload(params) {
        await tick();
        s.calls.push("upload");
        s.uploads.push(params);
        maybeFail("upload");
        return { orderId: "A001", transactionId: "11".repeat(16), sent: true, segments: 1, returnCode: "000000", reportText: "ok", sha256: "" } satisfies UploadResult;
      },
    };
  };
}

function deps(s: Script, over: Partial<ClientDeps> = {}): ClientDeps {
  const keyStore: KeyStore = { ...realStore, generateSubscriberKeys: () => Promise.resolve(subscriberKeys) };
  const realKm = createKeyManagementOrders({ crypto, xml, keys: realStore });
  const keyManagement: KeyManagementOrders = { ...realKm, parseHpbOrderData: () => bankHpb };
  const kit = {} as ProtocolKit;
  return {
    crypto,
    xml,
    keyStore,
    protocols: { H005: kit, H004: kit },
    keyManagement,
    adminOrders: createAdminOrders({ xml }),
    letter: createLetterRenderer(),
    unpacker: createUnpacker(),
    createTransactionRunner: runnerFor(s),
    createDefaultTransport: () => ({ post: () => Promise.reject(new Error("no default transport in tests")) }),
    defaultRng: rng,
    defaultClock: clock,
    version: "9.9.9",
    ...over,
  };
}

interface Harness {
  s: Script;
  keyring: Keyring;
  persisted: KeyringState[];
  events: ClientEvent[];
  opts: ClientOptions;
}

async function harness(over: Partial<ClientOptions> = {}, profile: Profile = profiles.de): Promise<Harness> {
  const s = scripted();
  const keyring = await createKeyring({ passphrase: "pw" });
  const persisted: KeyringState[] = [];
  const events: ClientEvent[] = [];
  const opts: ClientOptions = {
    host: { url: "https://bank.example/ebics", hostId: "HOSTID01" },
    subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
    protocol: "H005",
    profile,
    keyring,
    onKeyringChange: (_sealed, state) => {
      persisted.push(state);
    },
    onEvent: (e) => events.push(e),
    ...over,
  };
  return { s, keyring, persisted, events, opts };
}

const make = (h: Harness, over: Partial<ClientDeps> = {}) => createClientFactory(deps(h.s, over))(h.opts);

async function ready(h: Harness) {
  const c = make(h);
  await c.keys.generate();
  await c.keys.sendIniHia();
  const p = await c.keys.fetchBankKeys();
  await c.keys.activateBankKeys(p.hashes);
  h.s.calls.length = 0;
  return c;
}

async function rejectsClient(p: Promise<unknown> | (() => unknown), code: string): Promise<ClientError> {
  const err = await rejects(p, code, false);
  if (!(err instanceof ClientError)) throw new Error("expected a ClientError");
  return err;
}

async function rejects(p: Promise<unknown> | (() => unknown), code: string, sent: boolean): Promise<EbicsError> {
  let err: unknown;
  try {
    await (typeof p === "function" ? p() : p);
  } catch (e) {
    err = e;
  }
  expect(err).toBeInstanceOf(EbicsError);
  expect(err).toMatchObject({ code, sent });
  return err as EbicsError;
}

// ---------------------------------------------------------------------------------------------

describe("createClient validates everything and sends nothing", () => {
  test.each<[string, Partial<ClientOptions>]>([
    ["http URL", { host: { url: "http://bank.example/ebics", hostId: "H" } }],
    ["URL with credentials", { host: { url: "https://u:p@bank.example/", hostId: "H" } }],
    ["not a URL", { host: { url: "bank", hostId: "H" } }],
    ["empty hostId", { host: { url: "https://bank.example/", hostId: "" } }],
    ["hostId too long", { host: { url: "https://bank.example/", hostId: "H".repeat(36) } }],
    ["partnerId with a space", { subscriber: { partnerId: "PART NER", userId: "U" } }],
    ["empty userId", { subscriber: { partnerId: "P", userId: "" } }],
    ["protocol H003", { protocol: "H003" as never }],
    ["a keyring not made by the library", { keyring: { state: {} as KeyringState, seal: () => Promise.resolve(new Uint8Array()) } }],
    ["no onKeyringChange", { onKeyringChange: undefined as never }],
    ["transport without post", { transport: {} as Transport }],
    ["rng without randomBytes", { rng: {} as never }],
    ["product name too long", { product: { name: "x".repeat(65), language: "en" } }],
    ["product language", { product: { name: "x", language: "eng" } }],
    ["unpackLimits zero", { unpackLimits: { maxMembers: 0 } }],
    ["unpackLimits unknown key", { unpackLimits: { maxFiles: 1 } as never }],
  ])("%s → invalid_options, sent false", async (_name, over) => {
    const h = await harness(over);
    const err = await rejectsClient(() => make(h), "invalid_options");
    expect(err.issues.length).toBeGreaterThan(0);
    expect(h.s.calls).toEqual([]);
  });

  test("an invalid profile is invalid_profile with every issue", async () => {
    const h = await harness({ profile: { ...profiles.de, id: "BAD", roles: {} } });
    const err = await rejectsClient(() => make(h), "invalid_profile");
    expect(err.issues.some((i) => i.startsWith("id"))).toBe(true);
  });

  test("a protocol the profile has no mappings for → protocol_not_in_profile", async () => {
    const only5 = { ...profiles.de, protocols: ["H005"], keyManagement: { H005: "x509-self-signed" }, letter: { ...profiles.de.letter, hash: { H005: "certificate" } } };
    const roles: Record<string, RoleSpec> = {};
    for (const [k, r] of Object.entries(profiles.de.roles)) {
      const { h004: _h004, ...rest } = r as RoleSpec;
      roles[k] = rest;
    }
    const h = await harness({ profile: { ...only5, roles } as unknown as Profile, protocol: "H004" });
    await rejects(() => make(h), "protocol_not_in_profile", false);
  });

  test("the profile is copied and frozen: changing the caller's object later changes nothing", async () => {
    const mine = structuredClone(profiles.de) as unknown as { roles: Record<string, { h005: { service: string } }> };
    const h = await harness({ profile: mine as unknown as Profile });
    const c = make(h);
    (mine.roles["statement.camt053"] as { h005: { service: string } }).h005.service = "XXX";
    expect((c.profile.roles["statement.camt053"]?.h005 as { service: string }).service).toBe("EOP");
    expect(Object.isFrozen(c.profile.roles)).toBe(true);
  });

  test("defaults handed to the runner: product, unpack limits, quirks", async () => {
    const h = await harness();
    make(h);
    const d = h.s.runnerDeps;
    expect(d?.product).toEqual({ name: "ebicskit 9.9.9", language: "en" });
    expect(d?.unpackLimits).toEqual(DEFAULT_UNPACK_LIMITS);
    expect(d?.quirks).toEqual([]);
    expect(d?.protocol).toBe("H005");
    const h2 = await harness({ unpackLimits: { maxMembers: 5 }, product: { name: "Mine 1.0", language: "de" } });
    make(h2);
    expect(h2.s.runnerDeps?.unpackLimits).toEqual({ ...DEFAULT_UNPACK_LIMITS, maxMembers: 5 });
    expect(h2.s.runnerDeps?.product).toEqual({ name: "Mine 1.0", language: "de" });
  });

  test("a keyring bound to another subscriber is refused at createClient", async () => {
    const h = await harness();
    await make(h).keys.generate();
    h.opts = { ...h.opts, subscriber: { partnerId: "OTHER", userId: "USER0001" } };
    await rejects(() => make(h), "keyring_binding_mismatch", false);
  });
});

describe("the transport guard", () => {
  test("a foreign throw becomes TransportError transport_failed, sent true; an EbicsError passes as is", async () => {
    const h = await harness({
      transport: {
        post: (req) =>
          Promise.reject(req.url.endsWith("/a") ? new Error("socket hang up") : new TransportError("connect_failed", "refused", false)),
      },
    });
    make(h);
    const t = h.s.runnerDeps?.transport;
    if (!t) throw new Error("no runner deps");
    const e1 = await rejects(t.post({ url: "https://x/a", body: new Uint8Array(1), headers: {} }), "transport_failed", true);
    expect(e1).toBeInstanceOf(TransportError);
    await rejects(t.post({ url: "https://x/b", body: new Uint8Array(1), headers: {} }), "connect_failed", false);
  });
});

describe("versions()", () => {
  test("HEV through the runner; parsed by the key-management orders", async () => {
    const h = await harness();
    const v = await make(h).versions();
    expect(h.s.calls).toEqual(["HEV"]);
    expect(v).toEqual({ supported: [{ protocol: "H005", version: "03.00" }], clientProtocolSupported: true });
  });
});

describe("keys.*", () => {
  test("generate persists once (binding + keys); a second generate is keys_exist", async () => {
    const h = await harness();
    const c = make(h);
    const st = await c.keys.generate();
    expect(h.persisted).toHaveLength(1);
    expect(st.binding).toEqual({ hostId: "HOSTID01", partnerId: "PARTNER1", userId: "USER0001" });
    expect(h.events.filter((e) => e.type === "keyring")).toHaveLength(1);
    await rejects(c.keys.generate(), "keys_exist", false);
  });

  test("sendIni / sendHia need keys; each acceptance is persisted with sent true when persisting fails", async () => {
    const h = await harness();
    let fail = false;
    h.opts = {
      ...h.opts,
      onKeyringChange: () => {
        if (fail) throw new Error("disk full");
      },
    };
    const c = make(h);
    await rejects(c.keys.sendIni(), "keys_missing", false);
    expect(h.s.calls).toEqual([]);
    await c.keys.generate();
    fail = true;
    const err = await rejects(c.keys.sendIni(), "keyring_persist_failed", true);
    expect(err.cause).toBeInstanceOf(Error);
    expect(h.s.calls).toEqual(["INI"]);
  });

  test("a failing onKeyringChange on generate is keyring_persist_failed with sent false", async () => {
    const h = await harness({ onKeyringChange: () => Promise.reject(new Error("no")) });
    await rejects(make(h).keys.generate(), "keyring_persist_failed", false);
  });

  test("sendIniHia skips what was accepted; HIA failing after INI went out says sent true", async () => {
    const h = await harness();
    const c = make(h);
    await c.keys.generate();
    h.s.failNext = { op: "HIA", error: new TransportError("connect_failed", "refused", false) };
    await rejects(c.keys.sendIniHia(), "connect_failed", true);
    expect(h.s.calls).toEqual(["INI", "HIA"]);
    // INI is recorded; the retry sends only HIA. A refusal by the runner before HIA is sent now
    // keeps sent false, because INI was not part of this call.
    h.s.failNext = { op: "HIA", error: new TransportError("connect_failed", "refused", false) };
    await rejects(c.keys.sendIniHia(), "connect_failed", false);
    await c.keys.sendIniHia();
    expect(h.s.calls).toEqual(["INI", "HIA", "HIA", "HIA"]);
    await rejects(c.keys.sendIniHia(), "already_initialised", false);
  });

  test("letter: language from the profile only; hashes are the keyring's", async () => {
    const h = await harness();
    const c = make(h);
    await rejects(c.keys.letter({ lang: "de" }), "keys_missing", false);
    await c.keys.generate();
    await rejects(c.keys.letter({ lang: "it" as never }), "letter_language", false);
    const l = await c.keys.letter({ lang: "en" });
    expect(l.hashes.signature).toBe(c.keys.state().subscriber.signature?.certificateHash);
    expect(l.text.toLowerCase().replace(/[\s:]/g, "")).toContain(l.hashes.authentication);
  });

  test("H004 with the de profile prints public-key hashes", async () => {
    const h = await harness({ protocol: "H004" });
    const c = make(h);
    await c.keys.generate();
    const l = await c.keys.letter({ lang: "de" });
    expect(l.hashes.encryption).toBe(c.keys.state().subscriber.encryption?.publicKeyHash);
  });

  test("fetchBankKeys → pending, hashes in the letter's form; activation only with matching hashes", async () => {
    const h = await harness();
    const c = make(h);
    await c.keys.generate();
    expect(c.keys.pendingBankKeyHashes()).toBeNull();
    const p = await c.keys.fetchBankKeys();
    expect(p.hashes.authentication).toBe(p.authentication.certificateHash);
    expect(c.keys.pendingBankKeyHashes()).toEqual(p.hashes);
    await rejects(c.keys.activateBankKeys({ ...p.hashes, encryption: "ab".repeat(32) }), "bank_key_hash_mismatch", false);
    await rejects(c.keys.activateBankKeys({} as never), "invalid_options", false);
    const st = await c.keys.activateBankKeys({ authentication: p.hashes.authentication.toUpperCase(), encryption: p.hashes.encryption.replace(/(..)/g, "$1:") });
    expect(st.bank.status).toBe("activated");
    expect(c.keys.pendingBankKeyHashes()).toBeNull();
    await rejects(c.keys.activateBankKeys(p.hashes), "bank_keys_not_pending", false);
  });

  test("HPB data that cannot be read is a verification error with sent true; nothing is persisted", async () => {
    const h = await harness();
    const c = createClientFactory(
      deps(h.s, {
        keyManagement: {
          ...createKeyManagementOrders({ crypto, xml, keys: realStore }),
          parseHpbOrderData: () => {
            throw new VerificationError("order_data_invalid", "bad");
          },
        },
      }),
    )(h.opts);
    await c.keys.generate();
    const before = h.persisted.length;
    await rejects(c.keys.fetchBankKeys(), "order_data_invalid", true);
    expect(h.persisted.length).toBe(before);
    expect(c.keys.state().bank.status).toBe("none");
  });
});

describe("profile resolution", () => {
  test("a role → the profile's BTF with the defaults filled; H004 → order type DZHNN", async () => {
    const h = await harness();
    const c = await ready(h);
    await c.upload("payment.sepa", new Uint8Array([1]));
    expect(h.s.uploads[0]?.order).toEqual({ kind: "btf", service: "SCT", option: "VOO", msgName: "pain.001", signatureFlag: "absent" });
    for await (const f of c.download("statement.camt053")) await f.acknowledge(true);
    expect(h.s.downloads[0]?.order).toEqual({ kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053", container: "ZIP" });

    const h4 = await harness({ protocol: "H004" });
    const c4 = await ready(h4);
    await c4.upload("payment.sepa", new Uint8Array([1]));
    expect(h4.s.uploads[0]?.order).toEqual({ kind: "orderType", orderType: "CCT", attribute: "DZHNN" });
  });

  test("unknown role, wrong direction, no mapping for the protocol — all refused before sending", async () => {
    const h = await harness({ protocol: "H004" }, profiles.ch);
    const c = await ready(h);
    await rejects(c.upload("payment.nope", new Uint8Array([1])), "unknown_role", false);
    await rejects(c.upload("toString", new Uint8Array([1])), "unknown_role", false);
    await rejects(c.upload("statement.camt053", new Uint8Array([1])), "role_direction_mismatch", false);
    await rejects(c.upload("debit.sepa-ch", new Uint8Array([1])), "role_not_available", false);
    const it = c.download("payment.mixed")[Symbol.asyncIterator]();
    await rejects(it.next(), "role_direction_mismatch", false);
    expect(await it.next()).toEqual({ done: true, value: undefined });
    expect(h.s.calls).toEqual([]);
  });

  test("raw specs: protocol mismatch, bad fields, admin uploads", async () => {
    const h = await harness();
    const c = await ready(h);
    await rejects(c.uploadRaw({ kind: "orderType", orderType: "CCT" }, new Uint8Array([1])), "spec_protocol_mismatch", false);
    await rejects(c.uploadRaw({ kind: "btf", service: "sct", msgName: "pain.001" }, new Uint8Array([1])), "invalid_options", false);
    await rejects(c.uploadRaw({ kind: "admin", type: "HAC" } as never, new Uint8Array([1])), "invalid_options", false);
    await rejects(c.uploadRaw({ kind: "btf", service: "SCT", msgName: "pain.001", extra: 1 } as never, new Uint8Array([1])), "invalid_options", false);
    await rejects(c.downloadRaw({ kind: "orderType", orderType: "C53" })[Symbol.asyncIterator]().next(), "spec_protocol_mismatch", false);
    await rejects(c.downloadRaw({ kind: "admin", type: "HVU" as never })[Symbol.asyncIterator]().next(), "invalid_options", false);
    expect(h.s.calls).toEqual([]);
    await c.uploadRaw({ kind: "btf", service: "MCT", scope: "CH", msgName: "pain.001", signatureFlag: "present" }, new Uint8Array([1]), { fileName: "p.xml" });
    expect(h.s.uploads[0]?.order).toMatchObject({ signatureFlag: "present" });
    expect(h.s.uploads[0]?.fileName).toBe("p.xml");
    for await (const f of c.downloadRaw({ kind: "admin", type: "HAC" })) await f.acknowledge(true);
    expect(h.s.downloads[0]?.role).toBeNull();
  });
});

describe("downloads", () => {
  test("nothing happens until iteration starts; options are checked then", async () => {
    const h = await harness();
    const c = await ready(h);
    const iterable = c.download("statement.camt053", { from: "2026-02-30", to: "2026-03-01" });
    expect(h.s.calls).toEqual([]);
    const e = await rejectsClient(iterable[Symbol.asyncIterator]().next(), "invalid_options");
    expect(e.issues[0]).toMatch(/not a calendar date/);
    await rejects(c.download("statement.camt053", { from: "2026-03-02", to: "2026-03-01" })[Symbol.asyncIterator]().next(), "invalid_options", false);
    await rejects(c.download("statement.camt053", { from: "2026-03-01" } as never)[Symbol.asyncIterator]().next(), "invalid_options", false);
    await rejects(c.download("statement.camt053", { maxFiles: 0 })[Symbol.asyncIterator]().next(), "invalid_options", false);
    const ac = new AbortController();
    ac.abort();
    await rejects(c.download("statement.camt053", { signal: ac.signal })[Symbol.asyncIterator]().next(), "aborted", false);
    expect(h.s.calls).toEqual([]);
  });

  test("maxFiles defaults: 1 with a date range, 100 without", async () => {
    const h = await harness();
    const c = await ready(h);
    for await (const f of c.download("statement.camt053", { from: "2026-03-01", to: "2026-03-31" })) await f.acknowledge(true);
    for await (const f of c.download("statement.camt053")) await f.acknowledge(true);
    expect(h.s.downloads.map((d) => [d.maxFiles, d.range])).toEqual([
      [1, { from: "2026-03-01", to: "2026-03-31" }],
      [100, undefined],
    ]);
  });

  test("leaving the loop reaches the runner's return(): the unacknowledged file gets a negative receipt", async () => {
    const h = await harness();
    const c = await ready(h);
    h.s.files = () => [new Uint8Array([1]), new Uint8Array([2])];
    for await (const f of c.download("statement.camt053")) {
      expect(f.acknowledged).toBeNull();
      break;
    }
    expect(h.s.returned).toBe(1);
    expect(h.s.receipts).toEqual([false]);
  });

  test("needs activated bank keys and subscriber keys", async () => {
    const h = await harness();
    const c = make(h);
    await rejects(c.download("statement.camt053")[Symbol.asyncIterator]().next(), "keys_missing", false);
    await c.keys.generate();
    await rejects(c.download("statement.camt053")[Symbol.asyncIterator]().next(), "bank_keys_not_activated", false);
    await rejects(c.upload("payment.sepa", new Uint8Array([1])), "bank_keys_not_activated", false);
  });
});

describe("uploads", () => {
  test("empty or non-bytes data is invalid_order_data; the bytes handed on are a copy", async () => {
    const h = await harness();
    const c = await ready(h);
    await rejects(c.upload("payment.sepa", new Uint8Array(0)), "invalid_order_data", false);
    await rejects(c.upload("payment.sepa", "text" as never), "invalid_order_data", false);
    await rejects(c.upload("payment.sepa", new Uint8Array([1]), { fileName: "a\nb" }), "invalid_options", false);
    expect(h.s.calls).toEqual([]);
    const data = new Uint8Array([1, 2, 3]);
    const r = await c.upload("payment.sepa", data);
    expect(r.sent).toBe(true);
    data[0] = 9;
    expect(Array.from(h.s.uploads[0]?.data ?? [])).toEqual([1, 2, 3]);
  });

  test("the runner's error passes through with its own sent", async () => {
    const h = await harness();
    const c = await ready(h);
    h.s.failNext = { op: "upload", error: new TechnicalError("091116", "processing error", { phase: "transfer" }) };
    await rejects(c.upload("payment.sepa", new Uint8Array([1])), "EBICS_PROCESSING_ERROR", true);
  });

  test("H004: fileName is not passed on (it is an H005 field)", async () => {
    const h = await harness({ protocol: "H004" });
    const c = await ready(h);
    await c.upload("payment.sepa", new Uint8Array([1]), { fileName: "x.xml" });
    expect(h.s.uploads[0]).not.toHaveProperty("fileName");
  });
});

describe("info()", () => {
  test("one failing order does not fail the others; each part is acknowledged", async () => {
    const h = await harness();
    const adminOrders = {
      entries: [],
      get: (type: string) => ({
        type,
        direction: "download",
        parse: (_p: string, data: Uint8Array) => {
          if (type === "HKD") throw new VerificationError("order_data_invalid", "unreadable");
          return { accounts: [], orders: [], bytes: data.length };
        },
      }),
    } as unknown as ClientDeps["adminOrders"];
    const c = createClientFactory(deps(h.s, { adminOrders }))(h.opts);
    await c.keys.generate();
    const p = await c.keys.fetchBankKeys();
    await c.keys.activateBankKeys(p.hashes);
    h.s.failNext = { op: "download HAA", error: new TransportError("connect_failed", "down", false) };
    const info = await c.info({ include: ["HTD", "HAA", "HKD"] });
    expect(Object.keys(info)).toEqual(["HAA", "HTD", "HKD"]);
    expect(info.HAA).toMatchObject({ ok: false, error: { code: "connect_failed", sent: false } });
    expect(info.HTD).toMatchObject({ ok: true, parsed: { bytes: 4 } });
    expect(info.HTD?.ok && Array.from(info.HTD.raw)).toEqual(Array.from(new TextEncoder().encode("<x/>")));
    // HKD's data is unreadable → its own failure (sent true), negatively acknowledged.
    expect(info.HKD).toMatchObject({ ok: false, error: { kind: "verification", code: "order_data_invalid", sent: true } });
    expect(h.s.receipts).toEqual([true, false]);
  });

  test("include is validated; bank keys must be activated", async () => {
    const h = await harness();
    const c = make(h);
    await c.keys.generate();
    await rejects(c.info(), "bank_keys_not_activated", false);
    await rejects(c.info({ include: ["HAC" as never] }), "invalid_options", false);
    await rejects(c.info({ include: [] }), "invalid_options", false);
  });
});

describe("events and keyring binding", () => {
  test("a throwing onEvent is ignored", async () => {
    const h = await harness({
      onEvent: () => {
        throw new Error("journal down");
      },
    });
    await make(h).keys.generate();
  });

  test("an imported keyring without binding is bound (and persisted) on first use", async () => {
    const h = await harness();
    const c = make(h);
    await c.keys.generate();
    expect(h.persisted.at(-1)?.binding).not.toBeNull();
  });

  test("two subscribers cannot share one keyring", async () => {
    const h = await harness();
    const a = make(h);
    const b = createClientFactory(deps(h.s))({ ...h.opts, subscriber: { partnerId: "PARTNER2", userId: "USER0001" } });
    await a.keys.generate();
    await rejects(b.keys.sendIni(), "keyring_binding_mismatch", false);
  });
});
