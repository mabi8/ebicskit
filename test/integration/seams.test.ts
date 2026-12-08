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
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { describe, expect, test } from "vitest";
import { ClientError, VerificationError } from "../../src/errors.js";
import { KEYRING_INTERNALS, type BankKeySet } from "../../src/internal/contracts.js";
import { realCrypto, realKeyStore } from "../../src/internal/wire.js";
import { deserialize, emptyModel, serialize } from "../../src/keys/ring.js";
import * as mc from "../mock-bank/crypto.js";
import { createMockBank } from "../mock-bank/index.js";
import { post, read, transfer, upload, vectorBankKeys, vectorParty, type Bank } from "../mock-bank/test-client.js";
import { loadKeyPem } from "../oracle/vectors.js";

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
    const i = ring[KEYRING_INTERNALS];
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
      const i = ring[KEYRING_INTERNALS];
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
