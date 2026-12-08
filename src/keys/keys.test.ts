/**
 * Package C acceptance (plan § 12.1, row "C keys"):
 *
 * - round trip: a keyring sealed and opened again holds the same keys, state and bank-key status;
 * - a wrong passphrase is one named error (`keyring_unlock_failed`), and a tampered blob is the
 *   same error; bytes that are not a keyring at all are `keyring_format`;
 * - generated self-signed certificates parse in node and in OpenSSL, carry the key usage of their
 *   key version and verify against their own key;
 * - bank keys are used only after activation with matching typed hashes;
 * - key and certificate hashes equal the oracle's for every test key (test/vectors/keys).
 *
 * Synthetic only: every key here is generated at run time or is a public test key of
 * test/vectors/keys/index.json; IDs are made up.
 */
import { execFileSync } from "node:child_process";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
  X509Certificate,
  type KeyObject,
} from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { ClientError, VerificationError } from "../errors.js";
import {
  isInternalKeyring,
  KEYRING_INTERNALS,
  type BankKeySet,
  type Crypto,
  type InternalKeyring,
  type KeyStore,
  type SubscriberKeySet,
} from "../internal/contracts.js";
import type { KeyringBinding } from "../types.js";
import { exportKeyring } from "./export.js";
import { createKeyStore } from "./index.js";
import { SEAL_MAGIC, SEAL_FORMAT_VERSION } from "./seal.js";

const T = 120_000;
const NOW = new Date("2026-03-04T05:06:07.890Z");
const PASS = "correct horse battery staple";
const BINDING: KeyringBinding = { hostId: "HOSTID01", partnerId: "PARTNER1", userId: "USER0001" };

/** C must not reach for package A: every access to the injected Crypto fails the test. */
const noCrypto = new Proxy({} as Crypto, {
  get(_t, prop) {
    throw new Error(`package C used deps.crypto.${String(prop)}`);
  },
});
let rngCalls = 0;
const store: KeyStore = createKeyStore({
  crypto: noCrypto,
  rng: {
    randomBytes: (n: number) => {
      rngCalls++;
      return new Uint8Array(Buffer.from(Array.from({ length: n }, () => Math.floor(Math.random() * 256))));
    },
  },
  clock: { now: () => new Date(NOW) },
});

const PEM_PRIVATE = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
const PEM_ENCRYPTED = ["-----BEGIN", "ENCRYPTED", "PRIVATE", "KEY-----"].join(" ");

function rsa(bits = 2048): { privateKey: KeyObject; publicKey: KeyObject } {
  return generateKeyPairSync("rsa", { modulusLength: bits, publicExponent: 65537 });
}
const spki = (k: KeyObject): Buffer => k.export({ type: "spki", format: "der" });
const pkcs8Pem = (k: KeyObject): string => k.export({ type: "pkcs8", format: "pem" }) as string;
const pkcs8Der = (k: KeyObject): Buffer => k.export({ type: "pkcs8", format: "der" });
const internals = (k: InternalKeyring) => k[KEYRING_INTERNALS];

function must<T>(v: T | null | undefined): T {
  if (v === null || v === undefined) throw new Error("expected a value");
  return v;
}

async function catchErr(p: Promise<unknown> | (() => unknown)): Promise<unknown> {
  try {
    if (typeof p === "function") p();
    else await p;
  } catch (e) {
    return e;
  }
  throw new Error("expected a throw");
}
function expectClient(e: unknown, code: string): void {
  expect(e).toBeInstanceOf(ClientError);
  expect((e as ClientError).code).toBe(code);
  expect((e as ClientError).sent).toBe(false);
}

interface VectorKey {
  name: string;
  bits: number;
  publicKey: string;
  certificate: string;
  publicKeyHash: string;
  certificateHash: string;
}
const vectorKeys = (
  JSON.parse(readFileSync(new URL("../../test/vectors/keys/index.json", import.meta.url), "utf8")) as { keys: VectorKey[] }
).keys;
const vk = (name: string): VectorKey => {
  const k = vectorKeys.find((x) => x.name === name);
  if (!k) throw new Error(name);
  return k;
};
/** The bank's two vector keys as a BankKeySet (certificates included). */
function vectorBankKeys(bits = 2048, withCerts = true): BankKeySet {
  const rec = (letter: "d" | "e", version: "X002" | "E002") => {
    const k = vk(`rsa-${bits}-${letter}`);
    return {
      version,
      publicKey: createPublicKey(k.publicKey),
      certificate: withCerts ? new Uint8Array(new X509Certificate(k.certificate).raw) : null,
    };
  };
  return { authentication: rec("d", "X002"), encryption: rec("e", "E002") };
}
/** A hash the way a person might type it from a letter: upper case, grouped, with colons. */
const typed = (hex: string): string => (hex.toUpperCase().match(/.{2}/g) ?? []).join(":").replace(/(..:..:..:..:)/g, "$1 ");

const openssl = (() => {
  try {
    execFileSync("openssl", ["version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
})();

let generated: SubscriberKeySet | undefined;
async function subscriberKeys(): Promise<SubscriberKeySet> {
  generated ??= await store.generateSubscriberKeys({
    bits: 2048,
    certificates: true,
    subject: { commonName: "USER0001", organization: "Example Org & Co", country: "DE" },
    validityDays: 365,
  });
  return generated;
}

describe("createKeyring / state", { timeout: T }, () => {
  test("an empty keyring, safe to log, internals behind a non-enumerable symbol", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    expect(isInternalKeyring(k)).toBe(true);
    expect(k.state).toEqual({
      formatVersion: 1,
      binding: null,
      subscriber: { signature: null, authentication: null, encryption: null, iniSentAt: null, hiaSentAt: null },
      bank: { status: "none", authentication: null, encryption: null, fetchedAt: null, activatedAt: null },
    });
    expect(Object.keys(k)).not.toContain(String(KEYRING_INTERNALS));
    expect(Object.getOwnPropertyDescriptor(k, KEYRING_INTERNALS)?.enumerable).toBe(false);
    expect(internals(k).bankKeysStatus()).toBe("none");
    expect(internals(k).pendingBankKeys()).toBeNull();
    expect(internals(k).subscriberKeys()).toBeNull();
  });

  test("an empty or non-text passphrase is refused", async () => {
    expectClient(await catchErr(store.createKeyring({ passphrase: "" })), "invalid_options");
    expectClient(await catchErr(store.createKeyring({ passphrase: new Uint8Array(0) })), "invalid_options");
    expectClient(await catchErr(store.createKeyring({ passphrase: 42 as unknown as string })), "invalid_options");
  });

  test("bind: same binding is a no-op, another one is keyring_binding_mismatch", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    internals(k).bind(BINDING);
    internals(k).bind({ ...BINDING });
    expect(k.state.binding).toEqual(BINDING);
    expectClient(await catchErr(() => internals(k).bind({ ...BINDING, userId: "USER0002" })), "keyring_binding_mismatch");
    expect(k.state.binding).toEqual(BINDING);
  });
});

describe("generateSubscriberKeys", { timeout: T }, () => {
  test("three distinct RSA keys of the right versions and size, with self-signed certificates", async () => {
    const keys = await subscriberKeys();
    const roles = [
      [keys.signature, "A006", "Non Repudiation"],
      [keys.authentication, "X002", "Digital Signature"],
      [keys.encryption, "E002", "Key Encipherment"],
    ] as const;
    const moduli = new Set<string>();
    for (const [rec, version, usage] of roles) {
      expect(rec.version).toBe(version);
      expect(rec.privateKey.type).toBe("private");
      expect(rec.privateKey.asymmetricKeyType).toBe("rsa");
      expect(rec.privateKey.asymmetricKeyDetails?.modulusLength).toBe(2048);
      expect(rec.privateKey.asymmetricKeyDetails?.publicExponent).toBe(65537n);
      expect(spki(createPublicKey(rec.privateKey)).equals(spki(rec.publicKey))).toBe(true);
      moduli.add(spki(rec.publicKey).toString("hex"));

      expect(rec.certificate).not.toBeNull();
      const der = Buffer.from(rec.certificate ?? new Uint8Array());
      const cert = new X509Certificate(der);
      expect(spki(cert.publicKey).equals(spki(rec.publicKey))).toBe(true);
      expect(cert.verify(rec.publicKey)).toBe(true);
      // No keyCertSign in keyUsage (as ebics-client-php), so OpenSSL's checkIssued says false;
      // self-signed means: issuer = subject, and the signature verifies with the key itself.
      expect(cert.subject).toBe("C=DE\nO=Example Org & Co\nCN=USER0001");
      expect(cert.issuer).toBe(cert.subject);
      expect(cert.ca).toBe(false);
      expect(new Date(cert.validFrom).toISOString()).toBe("2026-03-04T05:06:07.000Z");
      expect(new Date(cert.validTo).toISOString()).toBe("2027-03-04T05:06:07.000Z");
      expect(BigInt(`0x${cert.serialNumber}`)).toBeGreaterThan(0n);

      if (openssl) {
        const text = execFileSync("openssl", ["x509", "-inform", "DER", "-noout", "-text"], { input: der }).toString();
        expect(text).toContain("Signature Algorithm: sha256WithRSAEncryption");
        expect(text).toMatch(/X509v3 Key Usage: critical\s+([^\n]+)/);
        expect(/X509v3 Key Usage: critical\s+([^\n]+)/.exec(text)?.[1]?.trim()).toBe(usage);
        expect(text).toContain("CA:FALSE");
        expect(text).toContain("X509v3 Subject Key Identifier");
        // OpenSSL re-encodes nothing: DER in, DER out, byte-equal.
        const back = execFileSync("openssl", ["x509", "-inform", "DER", "-outform", "DER"], { input: der });
        expect(back.equals(der)).toBe(true);
      }
    }
    expect(moduli.size).toBe(3);
  });

  test("without certificates, certificate is null; a 3072-bit key is 3072 bits", async () => {
    const keys = await store.generateSubscriberKeys({ bits: 3072, certificates: false, subject: { commonName: "U" }, validityDays: 10 });
    for (const rec of [keys.signature, keys.authentication, keys.encryption]) {
      expect(rec.certificate).toBeNull();
      expect(rec.publicKey.asymmetricKeyDetails?.modulusLength).toBe(3072);
    }
  });

  test("UTF8String for a subject outside PrintableString, GeneralizedTime after 2049", async () => {
    const far = createKeyStore({
      crypto: noCrypto,
      rng: { randomBytes: (n) => new Uint8Array(n).fill(0x5a) },
      clock: { now: () => new Date("2049-12-30T00:00:00Z") },
    });
    const keys = await far.generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "user@example.test" }, validityDays: 5 });
    const cert = new X509Certificate(Buffer.from(keys.signature.certificate ?? new Uint8Array()));
    expect(cert.subject).toBe("CN=user@example.test");
    expect(new Date(cert.validTo).toISOString()).toBe("2050-01-04T00:00:00.000Z");
    expect(cert.verify(keys.signature.publicKey)).toBe(true);
    // Serial from the injected rng, made positive and minimal.
    expect(cert.serialNumber.toUpperCase()).toBe("5A".repeat(16));
  });

  test("bad options are invalid_options, before any key is generated", async () => {
    const ok = { bits: 2048, certificates: true, subject: { commonName: "U" }, validityDays: 10 };
    for (const bad of [
      { ...ok, bits: 1024 },
      { ...ok, bits: 4097 },
      { ...ok, bits: 2048.5 },
      { ...ok, validityDays: 0 },
      { ...ok, validityDays: 1.5 },
      { ...ok, subject: { commonName: "" } },
      { ...ok, subject: { commonName: "Müller" } },
      { ...ok, subject: { commonName: "x".repeat(65) } },
      { ...ok, subject: { commonName: "U", country: "DEU" } },
      { ...ok, subject: { commonName: "U", organization: "line\nbreak" } },
    ]) {
      expectClient(await catchErr(store.generateSubscriberKeys(bad)), "invalid_options");
    }
  });

  test("setSubscriberKeys twice is keys_exist", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    internals(k).setSubscriberKeys(await subscriberKeys());
    expectClient(await catchErr(() => internals(k).setSubscriberKeys(must(generated))), "keys_exist");
  });
});

describe("seal / open", { timeout: T }, () => {
  async function fullKeyring(): Promise<InternalKeyring> {
    const k = await store.createKeyring({ passphrase: PASS });
    const i = internals(k);
    i.bind(BINDING);
    i.setSubscriberKeys(await subscriberKeys());
    i.markIniSent(new Date("2026-03-05T00:00:00Z"));
    i.markHiaSent(new Date("2026-03-05T00:01:00Z"));
    const bank = vectorBankKeys();
    i.setPendingBankKeys(bank, new Date("2026-03-06T00:00:00Z"));
    i.activateBankKeys(
      { authentication: vk("rsa-2048-d").publicKeyHash, encryption: vk("rsa-2048-e").publicKeyHash },
      "public-key",
      new Date("2026-03-07T00:00:00Z"),
    );
    return k;
  }

  test("round trip: same state, same keys, keys still sign and decrypt", async () => {
    const k = await fullKeyring();
    const sealed = await k.seal();
    expect(sealed).toBeInstanceOf(Uint8Array);
    const o = await store.openKeyring(sealed, { passphrase: PASS });
    expect(o.state).toEqual(k.state);
    expect(o.state.subscriber.iniSentAt).toBe("2026-03-05T00:00:00.000Z");
    expect(o.state.bank).toMatchObject({ status: "activated", fetchedAt: "2026-03-06T00:00:00.000Z", activatedAt: "2026-03-07T00:00:00.000Z" });

    const a = internals(k).subscriberKeys();
    const b = internals(o).subscriberKeys();
    for (const role of ["signature", "authentication", "encryption"] as const) {
      const x = must(a?.[role]);
      const y = must(b?.[role]);
      expect(y.version).toBe(x.version);
      expect(pkcs8Der(y.privateKey).equals(pkcs8Der(x.privateKey))).toBe(true);
      expect(Buffer.from(y.certificate ?? []).equals(Buffer.from(x.certificate ?? []))).toBe(true);
      const sig = nodeSign("sha256", Buffer.from("data"), y.privateKey);
      expect(nodeVerify("sha256", Buffer.from("data"), x.publicKey, sig)).toBe(true);
    }
    const bank = internals(o).activatedBankKeys();
    expect(spki(bank.authentication.publicKey).equals(spki(createPublicKey(vk("rsa-2048-d").publicKey)))).toBe(true);
    expect(bank.encryption.version).toBe("E002");
    // Sealing the opened keyring with the same passphrase opens again.
    const again = await store.openKeyring(await o.seal(), { passphrase: PASS });
    expect(again.state).toEqual(k.state);
  });

  test("an empty keyring and a pending-only keyring round-trip too", async () => {
    const e = await store.createKeyring({ passphrase: new Uint8Array([1, 2, 3]) });
    expect((await store.openKeyring(await e.seal(), { passphrase: new Uint8Array([1, 2, 3]) })).state).toEqual(e.state);
    const p = await store.createKeyring({ passphrase: PASS });
    internals(p).setPendingBankKeys(vectorBankKeys(2048, false), new Date("2026-03-06T00:00:00Z"));
    const o = await store.openKeyring(await p.seal(), { passphrase: Buffer.from(PASS, "utf8") });
    expect(o.state.bank.status).toBe("pending");
    expect(internals(o).pendingBankKeys()?.authentication.certificate).toBeNull();
    expectClient(await catchErr(() => internals(o).activatedBankKeys()), "bank_keys_not_activated");
  });

  test("versioned header; sealed bytes leak nothing; every seal has a fresh IV", async () => {
    const k = await fullKeyring();
    const s1 = Buffer.from(await k.seal());
    const s2 = Buffer.from(await k.seal());
    expect(s1.subarray(0, 4).toString("latin1")).toBe(SEAL_MAGIC);
    expect(s1[4]).toBe(SEAL_FORMAT_VERSION);
    expect(s1.equals(s2)).toBe(false);
    for (const needle of ["HOSTID01", "PARTNER1", "USER0001", "A006", "PRIVATE"]) expect(s1.includes(needle)).toBe(false);
    expect((await store.openKeyring(s2, { passphrase: PASS })).state).toEqual(k.state);
  });

  test("wrong passphrase and tampering are the same named error; non-keyrings are keyring_format", async () => {
    const k = await fullKeyring();
    const sealed = Buffer.from(await k.seal());
    const wrong = await catchErr(store.openKeyring(sealed, { passphrase: "wrong" }));
    expectClient(wrong, "keyring_unlock_failed");

    const flip = (i: number): Buffer => {
      const b = Buffer.from(sealed);
      b[i] = (b[i] ?? 0) ^ 0x01;
      return b;
    };
    const saltAt = 10;
    for (const i of [
      7, // scrypt r (still in range)
      saltAt, // salt
      saltAt + 16, // IV
      saltAt + 16 + 12 + 5, // ciphertext
      sealed.length - 1, // GCM tag
    ]) {
      const e = await catchErr(store.openKeyring(flip(i), { passphrase: PASS }));
      expectClient(e, "keyring_unlock_failed");
      expect((e as Error).message).toBe((wrong as Error).message);
    }
    // Truncated by one byte: the tag no longer authenticates.
    expectClient(await catchErr(store.openKeyring(sealed.subarray(0, sealed.length - 1), { passphrase: PASS })), "keyring_unlock_failed");
    // Appended byte: same.
    expectClient(await catchErr(store.openKeyring(Buffer.concat([sealed, Buffer.from([0])]), { passphrase: PASS })), "keyring_unlock_failed");

    for (const bad of [
      new Uint8Array(0),
      Buffer.from("not a keyring at all, just some bytes that are long enough to pass a length check"),
      flip(0), // magic
      flip(4), // format version
      flip(5), // KDF id
      (() => {
        const b = Buffer.from(sealed);
        b[6] = 40; // scrypt N = 2^40: refused before any work
        return b;
      })(),
      sealed.subarray(0, 20),
      "a string" as unknown as Uint8Array,
    ]) {
      expectClient(await catchErr(store.openKeyring(bad, { passphrase: PASS })), "keyring_format");
    }
  });
});

describe("bank keys: pending until typed hashes match", { timeout: T }, () => {
  test("activation needs both hashes; a mismatch changes nothing", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    const i = internals(k);
    expectClient(await catchErr(() => i.activatedBankKeys()), "bank_keys_not_activated");
    const right = { authentication: vk("rsa-2048-d").publicKeyHash, encryption: vk("rsa-2048-e").publicKeyHash };
    expectClient(await catchErr(() => i.activateBankKeys(right, "public-key", NOW)), "bank_keys_not_pending");

    i.setPendingBankKeys(vectorBankKeys(), new Date("2026-03-06T00:00:00Z"));
    expect(i.bankKeysStatus()).toBe("pending");
    expect(k.state.bank.authentication?.publicKeyHash).toBe(right.authentication);
    expect(k.state.bank.fetchedAt).toBe("2026-03-06T00:00:00.000Z");
    expectClient(await catchErr(() => i.activatedBankKeys()), "bank_keys_not_activated");

    for (const bad of [
      { authentication: right.authentication, encryption: right.authentication },
      { authentication: right.encryption, encryption: right.encryption },
      { authentication: "", encryption: "" },
      { authentication: right.authentication.slice(0, 62), encryption: right.encryption },
      // the certificate hashes are not the public-key hashes
      { authentication: vk("rsa-2048-d").certificateHash, encryption: vk("rsa-2048-e").certificateHash },
    ]) {
      expectClient(await catchErr(() => i.activateBankKeys(bad, "public-key", NOW)), "bank_key_hash_mismatch");
      expect(i.bankKeysStatus()).toBe("pending");
      expect(k.state.bank.activatedAt).toBeNull();
    }

    i.activateBankKeys({ authentication: typed(right.authentication), encryption: ` ${typed(right.encryption)} ` }, "public-key", NOW);
    expect(i.bankKeysStatus()).toBe("activated");
    expect(k.state.bank.activatedAt).toBe(NOW.toISOString());
    expect(i.pendingBankKeys()).toBeNull();
    const act = i.activatedBankKeys();
    expect(act.authentication.version).toBe("X002");
    expectClient(await catchErr(() => i.activateBankKeys(right, "public-key", NOW)), "bank_keys_not_pending");
  });

  test("certificate form compares certificate hashes; no certificate is a mismatch", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    const i = internals(k);
    i.setPendingBankKeys(vectorBankKeys(3072), NOW);
    const pk = { authentication: vk("rsa-3072-d").publicKeyHash, encryption: vk("rsa-3072-e").publicKeyHash };
    expectClient(await catchErr(() => i.activateBankKeys(pk, "certificate", NOW)), "bank_key_hash_mismatch");
    i.activateBankKeys({ authentication: vk("rsa-3072-d").certificateHash, encryption: vk("rsa-3072-e").certificateHash }, "certificate", NOW);
    expect(i.bankKeysStatus()).toBe("activated");

    const n = await store.createKeyring({ passphrase: PASS });
    internals(n).setPendingBankKeys(vectorBankKeys(2048, false), NOW);
    expectClient(
      await catchErr(() => internals(n).activateBankKeys({ authentication: "", encryption: "" }, "certificate", NOW)),
      "bank_key_hash_mismatch",
    );
  });

  test("HPB again: equal keys change nothing; different keys drop the activation", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    const i = internals(k);
    i.setPendingBankKeys(vectorBankKeys(), new Date("2026-03-06T00:00:00Z"));
    i.activateBankKeys({ authentication: vk("rsa-2048-d").publicKeyHash, encryption: vk("rsa-2048-e").publicKeyHash }, "public-key", NOW);
    const before = k.state;
    i.setPendingBankKeys(vectorBankKeys(), new Date("2026-04-01T00:00:00Z"));
    expect(k.state).toEqual(before);
    expect(i.bankKeysStatus()).toBe("activated");

    // Same keys without the certificates are different keys (the letter may print certificate hashes).
    i.setPendingBankKeys(vectorBankKeys(2048, false), new Date("2026-04-02T00:00:00Z"));
    expect(i.bankKeysStatus()).toBe("pending");
    expectClient(await catchErr(() => i.activatedBankKeys()), "bank_keys_not_activated");
    expect(k.state.bank).toMatchObject({ status: "pending", fetchedAt: "2026-04-02T00:00:00.000Z", activatedAt: null });

    // Pending replaced by pending.
    i.setPendingBankKeys(vectorBankKeys(4096), new Date("2026-04-03T00:00:00Z"));
    expect(k.state.bank.authentication?.bits).toBe(4096);
    expect(k.state.bank.fetchedAt).toBe("2026-04-03T00:00:00.000Z");
  });

  test("bank data whose certificate does not hold its public key is order_data_invalid", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    const good = vectorBankKeys();
    const bad: BankKeySet = { ...good, encryption: { ...good.encryption, publicKey: good.authentication.publicKey } };
    const e = await catchErr(() => internals(k).setPendingBankKeys(bad, NOW));
    expect(e).toBeInstanceOf(VerificationError);
    expect((e as VerificationError).code).toBe("order_data_invalid");
    expect(internals(k).bankKeysStatus()).toBe("none");
  });

  test("returned records are copies: mutating one does not change the keyring", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    internals(k).setPendingBankKeys(vectorBankKeys(), NOW);
    const p = internals(k).pendingBankKeys();
    p?.authentication.certificate?.fill(0);
    expect(k.state.bank.authentication?.certificateHash).toBe(vk("rsa-2048-d").certificateHash);
  });
});

describe("hashes equal the oracle's for every test key", () => {
  test.each(vectorKeys.map((k) => [k.name, k] as const))("%s", async (_name, key) => {
    const k = await store.createKeyring({ passphrase: PASS });
    const rec = { version: "X002" as const, publicKey: createPublicKey(key.publicKey), certificate: new Uint8Array(new X509Certificate(key.certificate).raw) };
    const info = internals(k).keyInfo(rec);
    expect(info).toEqual({ version: "X002", bits: key.bits, publicKeyHash: key.publicKeyHash, certificateHash: key.certificateHash });
    expect(internals(k).keyInfo({ ...rec, certificate: null }).certificateHash).toBeNull();
  }, T);
});

describe("importKeyring", { timeout: T }, () => {
  const sub = () => ({ signature: rsa(), authentication: rsa(), encryption: rsa() });
  let subs: ReturnType<typeof sub> | undefined;
  const keys = () => (subs ??= sub());

  test("PKCS#8 PEM and DER, with and without certificates; bank keys arrive pending", async () => {
    const s = keys();
    const certs = await store.generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "X" }, validityDays: 30 });
    const k = await store.importKeyring({
      passphrase: PASS,
      subscriber: {
        signature: { privateKey: pkcs8Pem(certs.signature.privateKey), certificate: new X509Certificate(Buffer.from(certs.signature.certificate ?? [])).toString() },
        authentication: { privateKey: new Uint8Array(pkcs8Der(s.authentication.privateKey)) },
        encryption: { privateKey: pkcs8Der(certs.encryption.privateKey), certificate: certs.encryption.certificate ?? new Uint8Array() },
      },
      bank: {
        authentication: { publicKey: vk("rsa-2048-d").publicKey },
        encryption: { certificate: vk("rsa-2048-e").certificate },
      },
      binding: BINDING,
    });
    expect(k.state.binding).toEqual(BINDING);
    expect(k.state.subscriber.iniSentAt).toBe(NOW.toISOString());
    expect(k.state.subscriber.hiaSentAt).toBe(NOW.toISOString());
    expect(k.state.subscriber.signature?.certificateHash).not.toBeNull();
    expect(k.state.subscriber.authentication?.certificateHash).toBeNull();
    expect(k.state.subscriber.signature?.version).toBe("A006");
    expect(k.state.subscriber.encryption?.version).toBe("E002");
    expect(k.state.bank).toMatchObject({ status: "pending", fetchedAt: NOW.toISOString(), activatedAt: null });
    expect(k.state.bank.authentication?.certificateHash).toBeNull();
    expect(k.state.bank.encryption?.certificateHash).toBe(vk("rsa-2048-e").certificateHash);
    const i = internals(k);
    expect(pkcs8Der(must(i.subscriberKeys()).authentication.privateKey).equals(pkcs8Der(s.authentication.privateKey))).toBe(true);
    expectClient(await catchErr(() => i.activatedBankKeys()), "bank_keys_not_activated");

    const o = await store.openKeyring(await k.seal(), { passphrase: PASS });
    expect(o.state).toEqual(k.state);
  });

  test("initialised: false leaves INI / HIA open; no bank keys means status none", async () => {
    const s = keys();
    const k = await store.importKeyring({
      passphrase: PASS,
      initialised: false,
      subscriber: {
        signature: { privateKey: pkcs8Pem(s.signature.privateKey) },
        authentication: { privateKey: pkcs8Pem(s.authentication.privateKey) },
        encryption: { privateKey: pkcs8Pem(s.encryption.privateKey) },
      },
    });
    expect(k.state.subscriber.iniSentAt).toBeNull();
    expect(k.state.binding).toBeNull();
    expect(k.state.bank.status).toBe("none");
  });

  test("unusable keys are key_import_failed", async () => {
    const s = keys();
    const good = {
      signature: { privateKey: pkcs8Pem(s.signature.privateKey) },
      authentication: { privateKey: pkcs8Pem(s.authentication.privateKey) },
      encryption: { privateKey: pkcs8Pem(s.encryption.privateKey) },
    };
    const otherCert = new X509Certificate(vk("rsa-2048-a").certificate).toString();
    const encrypted = s.signature.privateKey.export({ type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "x" }) as string;
    expect(encrypted).toContain(PEM_ENCRYPTED);
    const pkcs1 = s.signature.privateKey.export({ type: "pkcs1", format: "pem" }) as string;
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const pss = generateKeyPairSync("rsa-pss", { modulusLength: 2048 }).privateKey;
    const short = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey;
    const subCases = [
      { ...good, signature: { privateKey: encrypted } },
      { ...good, signature: { privateKey: pkcs1 } },
      { ...good, signature: { privateKey: pkcs8Pem(ec) } },
      { ...good, signature: { privateKey: pkcs8Pem(pss) } },
      { ...good, signature: { privateKey: pkcs8Pem(short) } },
      { ...good, signature: { privateKey: "garbage" } },
      { ...good, signature: { privateKey: new Uint8Array([1, 2, 3]) } },
      { ...good, signature: { privateKey: pkcs8Pem(s.signature.privateKey), certificate: otherCert } },
      { ...good, signature: { privateKey: pkcs8Pem(s.signature.privateKey), certificate: otherCert + otherCert } },
      { ...good, signature: { privateKey: pkcs8Pem(s.signature.privateKey), certificate: "not a certificate" } },
      { ...good, encryption: undefined as unknown as { privateKey: string } },
    ];
    for (const subscriber of subCases) {
      expectClient(await catchErr(store.importKeyring({ passphrase: PASS, subscriber })), "key_import_failed");
    }
    const bankCases = [
      { authentication: {}, encryption: { publicKey: vk("rsa-2048-e").publicKey } },
      { authentication: { publicKey: vk("rsa-2048-d").publicKey, certificate: vk("rsa-2048-e").certificate }, encryption: { publicKey: vk("rsa-2048-e").publicKey } },
      // a private key where a public key belongs: refused, never silently turned into its public half
      { authentication: { publicKey: pkcs8Pem(s.signature.privateKey) }, encryption: { publicKey: vk("rsa-2048-e").publicKey } },
      { authentication: { publicKey: vk("rsa-2048-d").certificate }, encryption: { publicKey: vk("rsa-2048-e").publicKey } },
      { authentication: { publicKey: new Uint8Array([0x30, 0x00]) }, encryption: { publicKey: vk("rsa-2048-e").publicKey } },
    ];
    for (const bank of bankCases) {
      expectClient(await catchErr(store.importKeyring({ passphrase: PASS, subscriber: good, bank })), "key_import_failed");
    }
    expect(PEM_PRIVATE).toContain("PRIVATE");
  });

  test("an empty passphrase is invalid_options", async () => {
    const s = keys();
    const subscriber = {
      signature: { privateKey: pkcs8Pem(s.signature.privateKey) },
      authentication: { privateKey: pkcs8Pem(s.authentication.privateKey) },
      encryption: { privateKey: pkcs8Pem(s.encryption.privateKey) },
    };
    expectClient(await catchErr(store.importKeyring({ passphrase: "", subscriber })), "invalid_options");
  });
});

describe("exportKeyring: PKCS#8 / X.509 export, the inverse of importKeyring", { timeout: T }, () => {
  test("PEM export of a generated keyring re-imports to the same keys, binding and hashes", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    const i = internals(k);
    i.bind(BINDING);
    i.setSubscriberKeys(await store.generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "X" }, validityDays: 30 }));
    i.markIniSent(NOW);
    i.markHiaSent(NOW);
    i.setPendingBankKeys(vectorBankKeys(), NOW);

    const out = exportKeyring(k);
    expect(typeof out.subscriber.signature.privateKey).toBe("string");
    expect(out.subscriber.signature.privateKey).toContain(PEM_PRIVATE);
    expect(out.subscriber.signature.privateKey).not.toContain(PEM_ENCRYPTED);
    expect(typeof out.subscriber.signature.certificate).toBe("string");
    expect(out.initialised).toBe(true);
    expect(out.binding).toEqual(BINDING);
    expect(Object.isFrozen(out)).toBe(true);
    // OpenSSL-compatible: node parses every exported certificate
    expect(new X509Certificate(String(out.subscriber.encryption.certificate)).publicKey.asymmetricKeyType).toBe("rsa");

    const back = await store.importKeyring({ passphrase: PASS, ...out });
    expect(back.state.subscriber).toEqual(k.state.subscriber);
    expect(back.state.binding).toEqual(BINDING);
    expect(back.state.bank.authentication).toEqual(k.state.bank.authentication);
    expect(back.state.bank.encryption).toEqual(k.state.bank.encryption);
    expect(back.state.bank.status).toBe("pending");
    const a = must(i.subscriberKeys());
    const b = must(internals(back).subscriberKeys());
    for (const r of ["signature", "authentication", "encryption"] as const) {
      expect(pkcs8Der(b[r].privateKey).equals(pkcs8Der(a[r].privateKey))).toBe(true);
    }
  });

  test("DER export without certificates; activated bank keys export and re-import as pending", async () => {
    const s = { signature: rsa(), authentication: rsa(), encryption: rsa() };
    const k = await store.importKeyring({
      passphrase: PASS,
      initialised: false,
      subscriber: {
        signature: { privateKey: pkcs8Pem(s.signature.privateKey) },
        authentication: { privateKey: pkcs8Pem(s.authentication.privateKey) },
        encryption: { privateKey: pkcs8Pem(s.encryption.privateKey) },
      },
    });
    const i = internals(k);
    i.setPendingBankKeys(vectorBankKeys(2048, false), NOW);
    i.activateBankKeys({ authentication: vk("rsa-2048-d").publicKeyHash, encryption: vk("rsa-2048-e").publicKeyHash }, "public-key", NOW);

    const out = exportKeyring(k, { format: "der" });
    expect(out.subscriber.signature.privateKey).toBeInstanceOf(Uint8Array);
    expect(out.subscriber.signature.certificate).toBeUndefined();
    expect(out.initialised).toBe(false);
    expect(out.binding).toBeUndefined();
    expect(Buffer.from(out.bank?.authentication.publicKey as Uint8Array).equals(spki(createPublicKey(vk("rsa-2048-d").publicKey)))).toBe(true);
    expect(out.bank?.authentication.certificate).toBeUndefined();

    const back = await store.importKeyring({ passphrase: PASS, ...out });
    expect(back.state.subscriber.iniSentAt).toBeNull();
    expect(back.state.bank.status).toBe("pending");
    expect(back.state.bank.authentication?.publicKeyHash).toBe(vk("rsa-2048-d").publicKeyHash);
  });

  test("a keyring without subscriber keys is keys_missing; a foreign object or bad format is invalid_options", async () => {
    const k = await store.createKeyring({ passphrase: PASS });
    expectClient(await catchErr(() => exportKeyring(k)), "keys_missing");
    const foreign = { state: k.state, seal: () => k.seal() };
    expectClient(await catchErr(() => exportKeyring(foreign)), "invalid_options");
    expectClient(await catchErr(() => exportKeyring(k, { format: "jwk" as "pem" })), "invalid_options");
  });
});

describe("publicKeyFromCertificate", () => {
  test("returns the certificate's RSA key", () => {
    const der = new Uint8Array(new X509Certificate(vk("rsa-4096-d").certificate).raw);
    const key = store.publicKeyFromCertificate(der);
    expect(spki(key).equals(spki(createPublicKey(vk("rsa-4096-d").publicKey)))).toBe(true);
  });

  test("garbage or a non-RSA certificate is order_data_invalid", async () => {
    const cases: Uint8Array[] = [new Uint8Array(0), new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x00]), Buffer.from(vk("rsa-2048-d").certificate)];
    if (openssl) {
      const dir = mkdtempSync(join(tmpdir(), "ebicskit-keys-"));
      let pem: Buffer;
      try {
        pem = execFileSync(
          "openssl",
          ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", join(dir, "k"), "-subj", "/CN=EC", "-days", "1", "-outform", "DER"],
          { stdio: ["pipe", "pipe", "pipe"] },
        );
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
      cases.push(new Uint8Array(pem));
    }
    for (const der of cases) {
      const e = await catchErr(() => store.publicKeyFromCertificate(der));
      expect(e).toBeInstanceOf(VerificationError);
      expect((e as VerificationError).code).toBe("order_data_invalid");
    }
  });

  test("it does not need the injected crypto, and the rng was used for salts, IVs and serials", () => {
    expect(rngCalls).toBeGreaterThan(0);
    expect(createPrivateKey).toBeTypeOf("function");
  });
});
