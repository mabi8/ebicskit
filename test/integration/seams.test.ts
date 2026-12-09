/**
 * Fix-1: two seams QA-1 found between packages.
 *
 * - A006 message semantics (crypto A ↔ user signature J / P ↔ mock bank E): the EBICS order
 *   signature is RSASSA-PSS over `SHA-256(orderData)` as the PSS message (so the PSS encoding
 *   hashes once more). `Crypto.signA006(key, message)` is plain PSS over `message`; the caller
 *   passes the digest. The mock bank refuses an upload whose A006 does not verify (091301), so an
 *   upload test that passes the raw order data fails on the business code, not only in the log.
 * - Bank key size (crypto A ↔ keys C): every bank key set that enters a keyring — HPB through
 *   `setPendingBankKeys`, a sealed keyring through `openKeyring` — is RSA of 2048–16384 bits.
 *
 * Fix-2: one seam QA-2 found.
 *
 * - Download segmentation (response K ↔ bank E ↔ transaction O): EBICS segments the base64 TEXT
 *   of the order data, and a bank may cut it at any character count. The reader returns each
 *   segment's text undecoded (`segmentBase64`) and the runner joins them with
 *   `joinOrderDataSegments` before decrypting. The mock bank used to round its segment size to a
 *   multiple of 4, which hid a reader that decoded each segment on its own.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { describe, expect, test } from "vitest";
import { ClientError, VerificationError } from "../../src/errors.js";
import {
  keyringInternals,
  joinOrderDataSegments,
  orderSignatureDigest,
  type BankKeySet,
  type RequestContext,
  type ResponseExpectation,
  type SubscriberKeyRecord,
} from "../../src/internal/contracts.js";
import { realCrypto, realH005Kit, realKeyStore } from "../../src/internal/wire.js";
import { deserialize, emptyModel, serialize } from "../../src/keys/ring.js";
import * as mc from "../mock-bank/crypto.js";
import { createMockBank } from "../mock-bank/index.js";
import { post, read, transfer, upload, vectorBankKeys, vectorParty, type Bank } from "../mock-bank/test-client.js";
import { loadKeyIndex, loadKeyPem } from "../oracle/vectors.js";
import { seededBytes } from "../mock-bank/keys.js";

const crypto = realCrypto();
const me = await vectorParty();
const vb = await vectorBankKeys();
const BANK: Bank = { auth: vb.auth, enc: vb.enc, authCert: vb.authCert, encCert: vb.encCert };

describe("seam: A006 signs SHA-256(orderData)", () => {
  const data = Buffer.from("<Document>pain.001 seam</Document>");

  test("library and mock agree only on the digest form", async () => {
    const priv = createPrivateKey(await loadKeyPem("rsa-2048-a"));
    const pub = createPublicKey(priv);
    expect(mc.verifyA006(pub, data, crypto.signA006(priv, crypto.sha256(data)))).toBe(true);
    expect(mc.verifyA006(pub, data, crypto.signA006(priv, data))).toBe(false);
    expect(crypto.verifyA006(pub, crypto.sha256(data), mc.signA006(priv, data))).toBe(true);
    expect(crypto.verifyA006(pub, data, mc.signA006(priv, data))).toBe(false);
  });

  test("multi-line data: library and mock agree on SHA-256 without CR, LF and Ctrl-Z (EBICS 3.0 §14)", async () => {
    const priv = createPrivateKey(await loadKeyPem("rsa-2048-a"));
    const pub = createPublicKey(priv);
    const lines = Buffer.from("<?xml version=\"1.0\"?>\r\n<Document>\n</Document>\x1a");
    expect(Buffer.from(orderSignatureDigest(crypto, lines))).toEqual(mc.esDigest(lines));
    expect(Buffer.from(orderSignatureDigest(crypto, lines))).toEqual(Buffer.from(crypto.sha256(Buffer.from('<?xml version="1.0"?><Document></Document>'))));
    expect(mc.verifyA006(pub, lines, crypto.signA006(priv, orderSignatureDigest(crypto, lines)))).toBe(true);
    expect(mc.verifyA006(pub, lines, crypto.signA006(priv, crypto.sha256(lines)))).toBe(false);
    expect(crypto.verifyA006(pub, orderSignatureDigest(crypto, lines), mc.signA006(priv, lines))).toBe(true);
    expect(Buffer.from(orderSignatureDigest(crypto, data))).toEqual(Buffer.from(crypto.sha256(data)));
  });

  async function uploadWith(signature: Uint8Array) {
    const bank = await createMockBank({
      format: "ebicskit-mock-bank/1",
      name: "seam",
      description: "A006 seam",
      protocols: ["H005", "H004"],
      hostId: "HOSTID01",
      bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
      subscribers: [
        {
          partnerId: "PARTNER1",
          userId: "USER0001",
          state: "ready",
          keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
        },
      ],
      uploads: [{ order: { btf: { service: "SCT", msgName: "pain.001" } } }],
    });
    const u = upload("H005", me, BANK, { btf: { service: "SCT", msgName: "pain.001" } }, data, 1, { signature });
    const i = read(await bank.transport.post(post(u.init)), vb.auth);
    expect([i.technical, i.business]).toEqual(["000000", "000000"]);
    const t = read(await bank.transport.post(post(transfer("H005", me, i.txId ?? "", 1, true, u.segments[0]))), vb.auth);
    return { t, log: bank.log.find((e) => e.upload)?.upload };
  }

  test("mock bank accepts an upload signed over the digest", async () => {
    const { t, log } = await uploadWith(crypto.signA006(me.signature, crypto.sha256(data)));
    expect([t.technical, t.business]).toEqual(["000000", "000000"]);
    expect(log?.signatureValid).toBe(true);
  });

  test("mock bank refuses (091301) an upload signed over the raw order data", async () => {
    const { t, log } = await uploadWith(crypto.signA006(me.signature, data));
    expect([t.technical, t.business]).toEqual(["000000", "091301"]);
    expect(log?.signatureValid).toBe(false);
  });
});

describe("seam: bank keys enter a keyring only at 2048–16384 bits", () => {
  const rsaPublic = (bits: number): KeyObject => {
    // A public key needs no factorisation: an odd modulus of exactly `bits` bits is enough.
    const n = randomBytes(Math.ceil(bits / 8));
    const top = bits - 8 * (n.length - 1);
    n[0] = ((n[0] ?? 0) & ((1 << top) - 1)) | (1 << (top - 1));
    n[n.length - 1] = (n[n.length - 1] ?? 0) | 1;
    return crypto.publicKeyFromComponents({ modulus: n, exponent: Uint8Array.of(1, 0, 1) });
  };
  const set = (pk: KeyObject): BankKeySet => ({
    authentication: { version: "X002", publicKey: pk, certificate: null },
    encryption: { version: "E002", publicKey: pk, certificate: null },
  });
  const isRefused = (e: unknown): boolean => e instanceof VerificationError && e.code === "order_data_invalid";

  test.each([
    ["1024 bits (RSAKeyValue form, H004 HPB)", () => generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey],
    ["2047 bits", () => rsaPublic(2047)],
    ["16392 bits", () => rsaPublic(16392)],
  ])("setPendingBankKeys refuses %s; nothing is stored", async (_name, make) => {
    const pk = crypto.publicKeyFromComponents(crypto.publicComponents(make()));
    const ring = await realKeyStore().createKeyring({ passphrase: "x".repeat(12) });
    const i = keyringInternals(ring);
    expect(() => i.setPendingBankKeys(set(pk), new Date())).toThrow();
    try {
      i.setPendingBankKeys(set(pk), new Date());
    } catch (e) {
      expect(isRefused(e)).toBe(true);
    }
    expect(i.bankKeysStatus()).toBe("none");
    expect(i.pendingBankKeys()).toBeNull();
  }, 30_000);

  test("2048 and 16384 bits are accepted", async () => {
    for (const bits of [2048, 16384]) {
      const ring = await realKeyStore().createKeyring({ passphrase: "x".repeat(12) });
      const i = keyringInternals(ring);
      i.setPendingBankKeys(set(rsaPublic(bits)), new Date());
      expect(i.bankKeysStatus()).toBe("pending");
    }
  }, 30_000);

  test("a sealed keyring carrying a 1024-bit bank key does not open", () => {
    const weak = generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey;
    const m = emptyModel();
    m.bank = { keys: set(weak), status: "activated", fetchedAt: new Date(0), activatedAt: new Date(0) };
    expect(() => deserialize(serialize(m))).toThrow(ClientError);
    try {
      deserialize(serialize(m));
    } catch (e) {
      expect((e as ClientError).code).toBe("keyring_format");
    }
  });
});

describe("seam: download segments are cuts of the base64 text, joined before decoding", () => {
  const kit = realH005Kit();
  const STM = { kind: "btf" as const, service: "STM", msgName: "mt940" };
  const BYTES = 5000;

  /** J's request context for the vector subscriber, with bank keys activated by certificate hash. */
  async function context(): Promise<() => RequestContext> {
    const idx = await loadKeyIndex();
    const entry = (l: string) => {
      const k = idx.keys.find((x) => x.name === `rsa-2048-${l}`);
      if (!k) throw new Error(`no test key rsa-2048-${l}`);
      return k;
    };
    const ring = await realKeyStore().createKeyring({ passphrase: "fix-2-segments" });
    const i = keyringInternals(ring);
    i.setPendingBankKeys(
      {
        authentication: { version: "X002", publicKey: vb.auth, certificate: mc.pemToDer(entry("d").certificate) },
        encryption: { version: "E002", publicKey: vb.enc, certificate: mc.pemToDer(entry("e").certificate) },
      },
      new Date("2026-03-01T00:00:00Z"),
    );
    i.activateBankKeys({ authentication: entry("d").certificateHash, encryption: entry("e").certificateHash }, "certificate", new Date("2026-03-02T00:00:00Z"));
    const auth: SubscriberKeyRecord = {
      version: "X002",
      privateKey: me.authentication,
      publicKey: createPublicKey(me.authentication),
      certificate: mc.pemToDer(entry("b").certificate),
    };
    const bankKeys = i.activatedBankKeys();
    return () => ({
      hostId: "HOSTID01",
      partnerId: "PARTNER1",
      userId: "USER0001",
      product: { name: "ebicskit test", language: "en" },
      nonce: randomBytes(16),
      timestamp: new Date(),
      authenticationKey: auth,
      bankKeys,
    });
  }

  async function bankCutAt(segmentSize: number) {
    return createMockBank({
      format: "ebicskit-mock-bank/1",
      name: "segments",
      description: "unaligned download segmentation",
      protocols: ["H005"],
      hostId: "HOSTID01",
      bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
      subscribers: [
        {
          partnerId: "PARTNER1",
          userId: "USER0001",
          state: "ready",
          keys: { signature: { vectorKey: "rsa-2048-a" }, authentication: { vectorKey: "rsa-2048-b" }, encryption: { vectorKey: "rsa-2048-c" } },
        },
      ],
      downloads: [{ order: { btf: { service: "STM", msgName: "mt940" } }, files: [{ payload: { random: { bytes: BYTES, seed: 21 } } }], segmentSize }],
    });
  }

  /** J builds, the mock bank answers, K reads; returns the texts and the transaction key. */
  async function run(segmentSize: number) {
    const bank = await bankCutAt(segmentSize);
    const ctx = await context();
    const reader = kit.response;
    const keys = ctx().bankKeys;
    if (!keys) throw new Error("no bank keys");
    const call = async (body: Uint8Array) => (await bank.transport.post({ url: "https://bank.invalid/ebics", body, headers: {} })).body;
    const label = "BTD STM///mt940";
    const init = reader.readTransaction(await call(kit.request.downloadInit(ctx(), { order: STM })), { phase: "initialisation", order: label, quirks: [] }, keys);
    const tx = init.transactionId ?? "";
    const n = init.numSegments ?? 0;
    const texts = [init.segmentBase64 ?? ""];
    let last: ResponseExpectation = { phase: "initialisation", order: label, quirks: [] };
    for (let s = 2; s <= n; s++) {
      last = { phase: "transfer", order: label, transactionId: tx, segmentNumber: s, quirks: [] };
      const body = kit.request.transfer(ctx(), "download", { transactionId: tx, segmentNumber: s, lastSegment: s === n });
      const r = reader.readTransaction(await call(body), last, keys);
      expect(r.segmentNumber).toBe(s);
      texts.push(r.segmentBase64 ?? "");
    }
    const receipt = reader.readTransaction(await call(kit.request.receipt(ctx(), tx, true)), { phase: "receipt", order: label, transactionId: tx, acceptCodes: ["011000", "011001"], quirks: [] }, keys);
    expect(receipt.technical.code).toBe("011000");
    const key = crypto.decryptTransactionKey(me.encryption, init.encryptedTransactionKey ?? new Uint8Array());
    return { texts, key, tx, last };
  }

  test.each([1001, 1002, 1003, 999, 1000, 4096])("segment size %i: the joined text decrypts to the file", async (size) => {
    const { texts, key, last } = await run(size);
    expect(texts.length).toBeGreaterThanOrEqual(2);
    expect(texts.slice(0, -1).every((t) => t.length === size)).toBe(true);
    const plain = crypto.inflate(crypto.decryptOrderData(key, joinOrderDataSegments(texts, last)), 1 << 20);
    expect(Buffer.from(plain)).toEqual(seededBytes(21, BYTES));
  }, 30_000);

  test("decoding each unaligned segment on its own loses bits (the bug this seam closes)", async () => {
    const { texts, key } = await run(1001);
    const perSegment = Buffer.concat(texts.map((t) => Buffer.from(t, "base64")));
    expect(() => crypto.inflate(crypto.decryptOrderData(key, perSegment), 1 << 20)).toThrow();
  }, 30_000);

  // Through the transaction runner and the public client: `src/transaction/transaction.test.ts`
  // ("3 segments cut at 1001 characters") and `test/integration/wire-wave3.test.ts` (H005 + H004).
});
