/**
 * Package P acceptance, end to end: an EBICS 2.5 subscriber from nothing to an upload, against the
 * mock bank (its own XML and crypto, written independently of `src/`), with this package's request
 * builder, user signature and response reader and the real modules of the other packages
 * (crypto, xml, key store, key-management and admin orders) as `src/internal/wire.ts` builds them.
 *
 * Key management with key-value keys (profile form `rsa-key-value`, no certificates anywhere):
 * INI → HIA → (letter, the bank releases) → HPB → pending bank keys → activation with the
 * public-key hashes the bank letter prints → HTD → a segmented order-type download with receipts
 * → uploads in one and three segments, transport-signed (DZHNN by default, OZHNN when asked for).
 *
 * The transaction runner (package O) is not used: the steps it automates are spelled out here, so
 * a failure points at the protocol layer.
 */
import { describe, expect, test } from "vitest";
import { EbicsError, VerificationError, type TechnicalError } from "../../errors.js";
import {
  joinOrderDataSegments,
  KEYRING_INTERNALS,
  type InternalKeyring,
  type KeyOrderDataInput,
  type RequestContext,
  type ResponseExpectation,
  type TransactionResponse,
} from "../../internal/contracts.js";
import { realAdminOrders, realCrypto, realKeyManagement, realKeyStore, realXml } from "../../internal/wire.js";
import type { OrderSpec, OrderTypeSpec } from "../../types.js";
import { createMockBank } from "../../../test/mock-bank/index.js";
import { seededBytes } from "../../../test/mock-bank/keys.js";
import { createH004RequestBuilder, createH004ResponseReader, createH004UserSignature } from "./index.js";

const crypto = realCrypto();
const xml = realXml();
const keyStore = realKeyStore();
const keyManagement = realKeyManagement();
const adminOrders = realAdminOrders();
const builder = createH004RequestBuilder({ crypto, xml });
const reader = createH004ResponseReader({ crypto, xml });
const userSignature = createH004UserSignature({ crypto, xml });
const T = 180_000;

const STA_BYTES = 5000;
const STA_SEED = 11;
const PARTNER = "PARTNER1";
const USER = "USER0001";

const bankP = createMockBank({
  format: "ebicskit-mock-bank/1",
  name: "package-p-e2e",
  description: "package P: an EBICS 2.5 subscriber end to end, key-value keys",
  protocols: ["H004"],
  hostId: "HOSTID01",
  bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" }, form: "key-value" },
  subscribers: [
    {
      partnerId: PARTNER,
      userId: USER,
      state: "new",
      permissions: [
        { order: { orderType: "STA" }, level: "T" },
        { order: { orderType: "C53" }, level: "T" },
        { order: { orderType: "CCT" }, level: "T" },
        { order: { admin: "HTD" }, level: "T" },
        { order: { admin: "HAA" }, level: "T" },
      ],
    },
  ],
  downloads: [{ order: { orderType: "STA" }, files: [{ payload: { random: { bytes: STA_BYTES, seed: STA_SEED } } }], segmentSize: 2000 }],
  uploads: [{ order: { orderType: "CCT" } }],
});

let ring: InternalKeyring | undefined;
let n = 0;

async function keyring(): Promise<InternalKeyring> {
  if (ring) return ring;
  const r = await keyStore.createKeyring({ passphrase: "package-p-e2e" });
  const keys = await keyStore.generateSubscriberKeys({ bits: 2048, certificates: false, subject: { commonName: "ebicskit test" }, validityDays: 365 });
  r[KEYRING_INTERNALS].setSubscriberKeys(keys);
  ring = r;
  return r;
}

async function ctx(withBank = true): Promise<RequestContext> {
  const i = (await keyring())[KEYRING_INTERNALS];
  const keys = i.subscriberKeys();
  if (!keys) throw new Error("no subscriber keys");
  n += 1;
  return {
    hostId: "HOSTID01",
    partnerId: PARTNER,
    userId: USER,
    product: { name: "ebicskit test", language: "en" },
    nonce: crypto.sha256(Buffer.from(`p-e2e-nonce-${n}`)).subarray(0, 16),
    timestamp: new Date(),
    authenticationKey: keys.authentication,
    ...(withBank ? { bankKeys: i.activatedBankKeys() } : {}),
  };
}

async function send(body: Uint8Array): Promise<Uint8Array> {
  const bank = await bankP;
  const res = await bank.transport.post({ url: bank.url, body, headers: { "content-type": "text/xml; charset=UTF-8" } });
  expect(res.status).toBe(200);
  return res.body;
}

async function lastLog() {
  const bank = await bankP;
  return bank.log[bank.log.length - 1];
}

const keyInput = (): KeyOrderDataInput => ({ protocol: "H004", form: "rsa-key-value", partnerId: PARTNER, userId: USER, timestamp: new Date() });

/** Opens the order data of a download: RSA-unwraps the key, AES-decrypts the joined text, inflates. */
async function open(first: TransactionResponse, texts: readonly string[], expect_: ResponseExpectation): Promise<Uint8Array> {
  const keys = (await keyring())[KEYRING_INTERNALS].subscriberKeys();
  if (!keys || !first.encryptedTransactionKey) throw new Error("nothing to open");
  // The bank names the subscriber key it encrypted for: EBICS 2.5's public-key hash.
  expect(Buffer.from(first.encryptionKeyDigest ?? [])).toEqual(Buffer.from(crypto.publicKeyHash(keys.encryption.publicKey)));
  const tk = crypto.decryptTransactionKey(keys.encryption.privateKey, first.encryptedTransactionKey);
  return crypto.inflate(crypto.decryptOrderData(tk, joinOrderDataSegments(texts, expect_)), 1 << 24);
}

/** A whole download: initialisation, every transfer, then a receipt. Returns the plain order data. */
async function download(order: OrderSpec, label: string, positive: boolean, range?: { from: string; to: string }): Promise<{ data: Uint8Array; segments: number }> {
  const bankKeys = (await keyring())[KEYRING_INTERNALS].activatedBankKeys();
  const initExpect: ResponseExpectation = { phase: "initialisation", order: label, quirks: [] };
  const init = reader.readTransaction(await send(builder.downloadInit(await ctx(), { order, ...(range ? { range } : {}) })), initExpect, bankKeys);
  expect((await lastLog())?.clientSignatureValid).toBe(true);
  const tx = init.transactionId ?? "";
  const total = init.numSegments ?? 0;
  const texts = [init.segmentBase64 ?? ""];
  let last = init.lastSegment === true;
  for (let s = 2; !last; s++) {
    const r = reader.readTransaction(
      await send(builder.transfer(await ctx(), "download", { transactionId: tx, segmentNumber: s, lastSegment: s === total })),
      { phase: "transfer", order: label, transactionId: tx, segmentNumber: s, quirks: [] },
      bankKeys,
    );
    expect((await lastLog())?.clientSignatureValid).toBe(true);
    texts.push(r.segmentBase64 ?? "");
    last = r.lastSegment === true;
  }
  expect(texts.length).toBe(total);
  const data = await open(init, texts, { phase: "transfer", order: label, transactionId: tx, quirks: [] });
  const done = reader.readTransaction(
    await send(builder.receipt(await ctx(), tx, positive)),
    { phase: "receipt", order: label, transactionId: tx, acceptCodes: ["011000", "011001"], quirks: [] },
    bankKeys,
  );
  expect(done.technical.code).toBe(positive ? "011000" : "011001");
  expect((await lastLog())?.receiptPositive).toBe(positive);
  return { data, segments: total };
}

/** A whole upload: user signature, E002, initialisation, transfers. Returns the bank's log entry. */
async function upload(order: OrderTypeSpec, data: Uint8Array, segments: number) {
  const i = (await keyring())[KEYRING_INTERNALS];
  const keys = i.subscriberKeys();
  const bankKeys = i.activatedBankKeys();
  if (!keys) throw new Error("no keys");
  const tk = crypto.sha256(Buffer.from(`p-e2e-tk-${segments}-${order.attribute ?? "default"}`)).subarray(0, 16);
  const us = userSignature.build({ orderData: data, signatureKey: keys.signature, partnerId: PARTNER, userId: USER, signatureClass: "transport" });
  const encrypted = crypto.encryptOrderData(tk, crypto.deflate(data));
  const label = order.orderType;
  const init = reader.readTransaction(
    await send(
      builder.uploadInit(await ctx(), {
        order,
        encryptedUserSignature: crypto.encryptOrderData(tk, crypto.deflate(us)),
        encryptedTransactionKey: crypto.encryptTransactionKey(bankKeys.encryption.publicKey, tk),
        numSegments: segments,
        dataDigest: crypto.sha256(data),
      }),
    ),
    { phase: "initialisation", order: label, quirks: [] },
    bankKeys,
  );
  expect((await lastLog())?.clientSignatureValid).toBe(true);
  expect(init.orderId).toMatch(/^[A-Z][A-Z0-9]{3}$/);
  // Each segment's base64 must concatenate cleanly: cut the bytes at multiples of 3.
  const size = Math.ceil(encrypted.length / segments / 3) * 3;
  expect(Math.ceil(encrypted.length / size)).toBe(segments);
  for (let s = 1; s <= segments; s++) {
    const r = reader.readTransaction(
      await send(
        builder.transfer(await ctx(), "upload", {
          transactionId: init.transactionId ?? "",
          segmentNumber: s,
          lastSegment: s === segments,
          segment: encrypted.subarray((s - 1) * size, s * size),
        }),
      ),
      { phase: "transfer", order: label, transactionId: init.transactionId ?? "", segmentNumber: s, quirks: [] },
      bankKeys,
    );
    expect((await lastLog())?.clientSignatureValid).toBe(true);
    expect(r.orderId).toBe(init.orderId);
    if (s === segments) expect(r.business?.code).toBe("000000");
  }
  return lastLog();
}

const filler = (k: number) => Array.from({ length: k }, (_, i) => Buffer.from(crypto.sha256(Buffer.from(`f${i}`))).toString("hex")).join("");

describe("H004 end to end against the mock bank (key-value keys)", { timeout: T }, () => {
  test("INI and HIA are accepted unsigned; HPB is refused until the bank has the letter", async () => {
    const bank = await bankP;
    const i = (await keyring())[KEYRING_INTERNALS];
    const keys = i.subscriberKeys();
    if (!keys) throw new Error("no keys");
    expect(keys.signature.certificate).toBeNull();

    const ini = await send(builder.keyManagement(await ctx(false), "INI", keyManagement.iniOrderData(keyInput(), keys.signature)));
    expect(reader.readKeyManagement(ini, "INI")).toMatchObject({ technical: { code: "000000" }, business: { code: "000000" }, orderData: null });
    i.markIniSent(new Date());
    const hia = await send(builder.keyManagement(await ctx(false), "HIA", keyManagement.hiaOrderData(keyInput(), keys)));
    expect(reader.readKeyManagement(hia, "HIA").business?.code).toBe("000000");
    i.markHiaSent(new Date());
    expect(bank.subscriberState(PARTNER, USER)).toBe("initialised");

    // A second INI is refused by the bank: the reader turns it into the bank's error.
    const again = await send(builder.keyManagement(await ctx(false), "INI", keyManagement.iniOrderData(keyInput(), keys.signature)));
    const err = (() => {
      try {
        reader.readKeyManagement(again, "INI");
      } catch (e) {
        return e;
      }
      return null;
    })();
    expect(err).toBeInstanceOf(EbicsError);
    expect((err as TechnicalError).returnCode).toBe("091002");
    expect((err as EbicsError).sent).toBe(true);

    expect(() => reader.readKeyManagement(Buffer.from("x"), "HPB")).toThrow(VerificationError);
    const early = await send(builder.hpb(await ctx(false)));
    expect(() => reader.readKeyManagement(early, "HPB")).toThrow(expect.objectContaining({ returnCode: "091002" }) as Error);
  });

  test("HPB after release: the bank keys arrive in RSAKeyValue form, pending until the typed hashes match", async () => {
    const bank = await bankP;
    bank.release(PARTNER, USER);
    const i = (await keyring())[KEYRING_INTERNALS];
    const keys = i.subscriberKeys();
    if (!keys) throw new Error("no keys");
    const r = reader.readKeyManagement(await send(builder.hpb(await ctx(false))), "HPB");
    expect((await lastLog())?.clientSignatureValid).toBe(true);
    const od = r.orderData;
    if (!od) throw new Error("no HPB order data");
    const tk = crypto.decryptTransactionKey(keys.encryption.privateKey, od.encryptedTransactionKey);
    const hpb = keyManagement.parseHpbOrderData("H004", crypto.inflate(crypto.decryptOrderData(tk, od.data), 1 << 20));
    expect(hpb.authentication.certificate).toBeNull();
    expect(hpb.encryption.certificate).toBeNull();
    i.setPendingBankKeys(
      {
        authentication: { version: "X002", publicKey: hpb.authentication.publicKey, certificate: null },
        encryption: { version: "E002", publicKey: hpb.encryption.publicKey, certificate: null },
      },
      new Date(),
    );
    expect(() => i.activatedBankKeys()).toThrow(expect.objectContaining({ code: "bank_keys_not_activated" }) as Error);
    // A wrong hash changes nothing.
    expect(() => i.activateBankKeys({ authentication: "00".repeat(32), encryption: bank.bankKeys.encryption.publicKeyHash }, "public-key", new Date())).toThrow(
      expect.objectContaining({ code: "bank_key_hash_mismatch" }) as Error,
    );
    i.activateBankKeys({ authentication: bank.bankKeys.authentication.publicKeyHash, encryption: bank.bankKeys.encryption.publicKeyHash }, "public-key", new Date());
    const active = i.activatedBankKeys();
    expect(Buffer.from(crypto.publicKeyHash(active.authentication.publicKey)).toString("hex")).toBe(bank.bankKeys.authentication.publicKeyHash);
  });

  test("HTD: the admin order is read, verified, decrypted and parsed for H004", async () => {
    const { data } = await download({ kind: "admin", type: "HTD" }, "HTD", true);
    const htd = adminOrders.get("HTD").parse("H004", data);
    const types = htd.orders.map((o) => (o.spec.kind === "orderType" ? o.spec.orderType : o.spec.kind === "admin" ? o.spec.type : o.spec.service));
    expect(types).toEqual(expect.arrayContaining(["STA", "CCT"]));
    expect(htd.orders.find((o) => o.spec.kind === "orderType" && o.spec.orderType === "CCT")?.authorisationLevel).toBe("T");
  });

  test("STA in several segments: a negative receipt redelivers, a positive one ends it, then 090005", async () => {
    const bank = await bankP;
    const first = await download({ kind: "orderType", orderType: "STA" }, "STA", false);
    expect(first.segments).toBeGreaterThanOrEqual(3);
    expect(Buffer.from(first.data)).toEqual(seededBytes(STA_SEED, STA_BYTES));
    const again = await download({ kind: "orderType", orderType: "STA", attribute: "DZHNN" }, "STA", true);
    expect(Buffer.from(again.data)).toEqual(seededBytes(STA_SEED, STA_BYTES));
    const none = reader.readTransaction(
      await send(builder.downloadInit(await ctx(), { order: { kind: "orderType", orderType: "STA" } })),
      { phase: "initialisation", order: "STA", acceptCodes: ["090005"], quirks: [] },
      (await keyring())[KEYRING_INTERNALS].activatedBankKeys(),
    );
    expect(none.business?.code).toBe("090005");
    expect(none.segmentBase64).toBeNull();
    expect(bank.log.filter((e) => e.clientSignatureValid === false)).toEqual([]);
  });

  test("a date range is sent and accepted", async () => {
    const r = reader.readTransaction(
      await send(builder.downloadInit(await ctx(), { order: { kind: "orderType", orderType: "STA" }, range: { from: "2026-01-01", to: "2026-01-31" } })),
      { phase: "initialisation", order: "STA", acceptCodes: ["090005"], quirks: [] },
      (await keyring())[KEYRING_INTERNALS].activatedBankKeys(),
    );
    expect(["000000", "090005"]).toContain(r.business?.code);
  });

  test("an order the subscriber may not use is the bank's functional error, signed and verified", async () => {
    const body = await send(builder.downloadInit(await ctx(), { order: { kind: "orderType", orderType: "Z53" } }));
    const keys = (await keyring())[KEYRING_INTERNALS].activatedBankKeys();
    expect(() => reader.readTransaction(body, { phase: "initialisation", order: "Z53", quirks: [] }, keys)).toThrow(expect.objectContaining({ kind: "functional", returnCode: "090003", sent: true }) as Error);
  });

  test("CCT uploads in one and three segments, DZHNN by default and OZHNN on request: the bank verifies the S001 transport signature", async () => {
    for (const [segments, attribute] of [
      [1, undefined],
      [3, undefined],
      [1, "OZHNN"],
    ] as const) {
      const data = Buffer.from(`<Document>pain.001 package P, ${segments} segment(s) ${filler(60)}</Document>`);
      const order: OrderTypeSpec = { kind: "orderType", orderType: "CCT", ...(attribute ? { attribute } : {}) };
      const done = await upload(order, data, segments);
      expect(done?.upload?.signatureValid).toBe(true);
      expect(Buffer.from(done?.upload?.data ?? new Uint8Array())).toEqual(data);
      expect(done?.businessCode ?? "000000").toBe("000000");
    }
  });

  test("after the bank changes its keys, its answers no longer verify with the activated keys", async () => {
    const bank = await bankP;
    await bank.rotateBankKeys();
    const body = await send(builder.downloadInit(await ctx(), { order: { kind: "admin", type: "HTD" } }));
    const keys = (await keyring())[KEYRING_INTERNALS].activatedBankKeys();
    expect(() => reader.readTransaction(body, { phase: "initialisation", order: "HTD", quirks: [] }, keys)).toThrow(
      expect.objectContaining({ code: "bank_signature_invalid" }) as Error,
    );
  });
});
