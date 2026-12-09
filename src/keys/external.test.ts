/**
 * Package VA acceptance (veu-plan § 6, row VA; features F1 and F2):
 *
 * - F2: `signatureCertificateTbs` + an externally made PKCS#1 v1.5 signature +
 *   `assembleSignatureCertificate` give a certificate that parses and verifies in node and OpenSSL;
 *   it is byte-equal to what `selfSignedCertificate` makes with the same inputs (one encoder); a bad
 *   signature is refused (`invalid_signature`); a TBS this library could not have made is
 *   `invalid_options`;
 * - F1: `createKeyring({ externalSignatureKey })` generates X002 + E002 only, holds the A006 key as
 *   public facts, seals as content version 2 and opens again unchanged; a tampered blob fails; a
 *   version-1 keyring round-trips byte for byte; no private signature key is reachable; generate /
 *   setSubscriberKeys on such a keyring is `keys_exist`.
 *
 * Synthetic only: every key is generated at run time; IDs are made up.
 */
import { execFileSync } from "node:child_process";
import {
  constants,
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  sign as nodeSign,
  webcrypto,
  X509Certificate,
} from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { ClientError } from "../errors.js";
import { keyringInternals, type Crypto, type InternalKeyring, type KeyStore } from "../internal/contracts.js";
import type { SignatureCertificateInput } from "../types.js";
import { selfSignedCertificate } from "./certificate.js";
import { exportKeyring } from "./export.js";
import { assembleSignatureCertificate, signatureCertificateTbs } from "./external-certificate.js";
import { createKeyStore } from "./index.js";
import { deriveSealKey, open, seal } from "./seal.js";

const T = 120_000;
const NOW = new Date("2026-03-04T05:06:07.890Z");
const PASS = "external signer pass";

const noCrypto = new Proxy({} as Crypto, {
  get(_t, prop) {
    throw new Error(`package C used deps.crypto.${String(prop)}`);
  },
});
const store: KeyStore = createKeyStore({
  crypto: noCrypto,
  rng: { randomBytes: (n: number) => new Uint8Array(Array.from({ length: n }, () => Math.floor(Math.random() * 256))) },
  clock: { now: () => new Date(NOW) },
});

const rsa = (bits = 2048) => generateKeyPairSync("rsa", { modulusLength: bits, publicExponent: 65537 });
const spki = (k: KeyObject): Uint8Array => new Uint8Array(k.export({ type: "spki", format: "der" }));
const pkcs1Sign = (data: Uint8Array, key: KeyObject): Uint8Array => new Uint8Array(nodeSign("sha256", data, key));

function expectClient(e: unknown, code: string): void {
  expect(e).toBeInstanceOf(ClientError);
  expect([(e as ClientError).code, (e as ClientError).sent]).toEqual([code, false]);
}
function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new Error("expected a throw");
}
async function rejected(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error("expected a rejection");
}

const SUBJECT = { commonName: "USER0001", organization: "Synthetic Partner", country: "DE" } as const;
const fixedInput = (publicKey: Uint8Array | string): SignatureCertificateInput => ({
  publicKey,
  subject: SUBJECT,
  notBefore: new Date("2026-01-01T00:00:00.500Z"),
  validityDays: 1826,
  serial: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8),
});

/** An external A006 key: the private half stays here; the library gets SPKI + certificate. */
function externalKey(bits = 2048) {
  const pair = rsa(bits);
  const tbs = signatureCertificateTbs(fixedInput(spki(pair.publicKey)));
  const certificate = assembleSignatureCertificate(tbs, pkcs1Sign(tbs, pair.privateKey));
  return { ...pair, tbs, certificate };
}

const openssl = (() => {
  try {
    execFileSync("openssl", ["version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
})();

// ---------------------------------------------------------------------------------------------
// F2 — the certificate in two steps
// ---------------------------------------------------------------------------------------------

describe("F2: signatureCertificateTbs + assembleSignatureCertificate", { timeout: T }, () => {
  test("the TBS is deterministic for fixed input and does not depend on PEM vs DER", () => {
    const { publicKey } = rsa();
    const a = signatureCertificateTbs(fixedInput(spki(publicKey)));
    const b = signatureCertificateTbs(fixedInput(publicKey.export({ type: "spki", format: "pem" })));
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(true);
    expect(a[0]).toBe(0x30);
  });

  test("the caller's serial bytes are not modified", () => {
    const { publicKey } = rsa();
    const serial = Uint8Array.of(0xff, 0, 1);
    signatureCertificateTbs({ ...fixedInput(spki(publicKey)), serial });
    expect([...serial]).toEqual([0xff, 0, 1]);
  });

  test("assembled certificate verifies in node, holds the key, carries the A006 key usage", () => {
    const ext = externalKey();
    const cert = new X509Certificate(ext.certificate);
    expect(cert.verify(ext.publicKey)).toBe(true);
    expect(cert.issuer).toBe(cert.subject);
    expect(Buffer.from(spki(cert.publicKey)).equals(Buffer.from(spki(ext.publicKey)))).toBe(true);
    expect(cert.subject).toContain("CN=USER0001");
    expect(cert.validFrom).toBe("Jan  1 00:00:00 2026 GMT");
    expect(cert.serialNumber.toUpperCase()).toBe("4102030405060708");
  });

  test.runIf(openssl)("OpenSSL parses it (nonRepudiation, DER byte-equal) and verifies the signature with the certificate's key", () => {
    const ext = externalKey();
    const der = Buffer.from(ext.certificate);
    const text = execFileSync("openssl", ["x509", "-inform", "DER", "-noout", "-text"], { input: der }).toString();
    expect(text).toContain("Signature Algorithm: sha256WithRSAEncryption");
    expect(/X509v3 Key Usage: critical\s+([^\n]+)/.exec(text)?.[1]?.trim()).toBe("Non Repudiation");
    expect(execFileSync("openssl", ["x509", "-inform", "DER", "-outform", "DER"], { input: der }).equals(der)).toBe(true);
    const dir = mkdtempSync(join(tmpdir(), "ebicskit-va-"));
    try {
      const pub = execFileSync("openssl", ["x509", "-inform", "DER", "-noout", "-pubkey"], { input: der });
      writeFileSync(join(dir, "pub.pem"), pub);
      writeFileSync(join(dir, "tbs"), ext.tbs);
      writeFileSync(join(dir, "sig"), pkcs1Sign(ext.tbs, ext.privateKey));
      const out = execFileSync("openssl", ["dgst", "-sha256", "-verify", join(dir, "pub.pem"), "-signature", join(dir, "sig"), join(dir, "tbs")]).toString();
      expect(out).toMatch(/Verified OK/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("one encoder: equal to selfSignedCertificate with the same inputs, byte for byte", () => {
    const pair = rsa();
    const input = fixedInput(spki(pair.publicKey));
    const viaTwoSteps = (() => {
      const tbs = signatureCertificateTbs(input);
      return assembleSignatureCertificate(tbs, pkcs1Sign(tbs, pair.privateKey));
    })();
    const direct = selfSignedCertificate({
      version: "A006",
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      subject: input.subject,
      notBefore: input.notBefore ?? new Date(),
      validityDays: input.validityDays ?? 1826,
      serial: Uint8Array.from(input.serial ?? []),
    });
    expect(Buffer.from(viaTwoSteps).equals(Buffer.from(direct))).toBe(true);
  });

  test("a signature made with WebCrypto (RSASSA-PKCS1-v1_5) assembles", async () => {
    const { subtle } = webcrypto;
    const pair = await subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    const key = new Uint8Array(await subtle.exportKey("spki", pair.publicKey));
    const tbs = signatureCertificateTbs({ publicKey: key, subject: { commonName: "USER0001" } });
    const sig = new Uint8Array(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, pair.privateKey, tbs));
    const cert = new X509Certificate(assembleSignatureCertificate(tbs, sig));
    expect(cert.subject).toBe("CN=USER0001");
  });

  test("a bad signature is refused: zeros, another key, PSS instead of PKCS#1 v1.5, wrong length, flipped bit", () => {
    const ext = externalKey();
    const other = rsa();
    const good = pkcs1Sign(ext.tbs, ext.privateKey);
    const flipped = Uint8Array.from(good);
    flipped[10] = (flipped[10] ?? 0) ^ 1;
    const pss = new Uint8Array(
      nodeSign("sha256", ext.tbs, { key: ext.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }),
    );
    for (const sig of [new Uint8Array(256), pkcs1Sign(ext.tbs, other.privateKey), pss, good.subarray(1), new Uint8Array(0), flipped]) {
      expectClient(
        thrown(() => assembleSignatureCertificate(ext.tbs, sig)),
        "invalid_signature",
      );
    }
  });

  test("a signature over a changed TBS is refused; a TBS this library could not have made is invalid_options", () => {
    const ext = externalKey();
    // Another subject: a valid TBS, but the signature was made over the first one.
    const tbs2 = signatureCertificateTbs({ ...fixedInput(spki(ext.publicKey)), subject: { commonName: "USER0002" } });
    expectClient(
      thrown(() => assembleSignatureCertificate(tbs2, pkcs1Sign(ext.tbs, ext.privateKey))),
      "invalid_signature",
    );

    const sig = (b: Uint8Array) => pkcs1Sign(b, ext.privateKey);
    const trailing = Uint8Array.from([...ext.tbs, 0]);
    const truncated = ext.tbs.subarray(0, ext.tbs.length - 1);
    // The key-usage bit (nonRepudiation, 0x40) changed to digitalSignature (0x80): a well-formed
    // TBS, signed by the right key, that step 1 never makes for an A006 key.
    const ku = Buffer.from(ext.tbs);
    const at = ku.indexOf(Buffer.from([0x03, 0x02, 0x06, 0x40]));
    expect(at).toBeGreaterThan(0);
    ku[at + 2] = 0x07;
    ku[at + 3] = 0x80;
    const keyUsage = new Uint8Array(ku);
    for (const bad of [trailing, truncated, keyUsage, Uint8Array.of(0x30, 0x00), Uint8Array.of(0x04, 0x01, 0x00)]) {
      expectClient(
        thrown(() => assembleSignatureCertificate(bad, sig(bad))),
        "invalid_options",
      );
    }
    // A whole certificate passed as the TBS.
    expectClient(
      thrown(() => assembleSignatureCertificate(ext.certificate, sig(ext.certificate))),
      "invalid_options",
    );
    for (const notBytes of [undefined, "tbs", [1, 2, 3]]) {
      expectClient(
        thrown(() => assembleSignatureCertificate(notBytes as unknown as Uint8Array, new Uint8Array(256))),
        "invalid_options",
      );
      expectClient(
        thrown(() => assembleSignatureCertificate(ext.tbs, notBytes as unknown as Uint8Array)),
        "invalid_options",
      );
    }
  });

  test("bad input to step 1 is invalid_options", () => {
    const pair = rsa();
    const weak = rsa(1024);
    const key = spki(pair.publicKey);
    const privatePem = pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
    const bad: unknown[] = [
      null,
      { ...fixedInput(key), publicKey: privatePem },
      { ...fixedInput(key), publicKey: spki(weak.publicKey) },
      { ...fixedInput(key), publicKey: new Uint8Array([0x30, 1, 2]) },
      { ...fixedInput(key), subject: { commonName: "" } },
      { ...fixedInput(key), subject: { commonName: "x", country: "DEU" } },
      { ...fixedInput(key), validityDays: 0 },
      { ...fixedInput(key), validityDays: 1.5 },
      { ...fixedInput(key), serial: new Uint8Array(0) },
      { ...fixedInput(key), serial: new Uint8Array(21) },
      { ...fixedInput(key), notBefore: new Date(Number.NaN) },
      { ...fixedInput(key), notBefore: "2026-01-01" },
    ];
    for (const input of bad) {
      expectClient(
        thrown(() => signatureCertificateTbs(input as SignatureCertificateInput)),
        "invalid_options",
      );
    }
  });

  test("defaults: notBefore now, five years, a 16-byte serial", () => {
    const pair = rsa();
    const before = Date.now();
    const tbs = signatureCertificateTbs({ publicKey: spki(pair.publicKey), subject: { commonName: "USER0001" } });
    const cert = new X509Certificate(assembleSignatureCertificate(tbs, pkcs1Sign(tbs, pair.privateKey)));
    const from = Date.parse(cert.validFrom);
    expect(from).toBeGreaterThanOrEqual(Math.floor(before / 1000) * 1000);
    expect(Date.parse(cert.validTo) - from).toBe(1826 * 86_400_000);
    expect(cert.serialNumber.length).toBe(32);
  });
});

// ---------------------------------------------------------------------------------------------
// F1 — a keyring with an external signature key
// ---------------------------------------------------------------------------------------------

async function externalKeyring(ext = externalKey(), generate: object = { bits: 2048 }): Promise<InternalKeyring> {
  return store.createKeyring({ passphrase: PASS, externalSignatureKey: { publicKey: ext.publicKey.export({ type: "spki", format: "pem" }), certificate: ext.certificate }, generate });
}

/** Decrypts a sealed keyring with the library's own seal module and returns the content JSON. */
async function contentOf(sealed: Uint8Array): Promise<Record<string, unknown>> {
  const { plaintext } = await open(sealed, PASS);
  return JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>;
}

/** Re-seals hand-edited content under the same passphrase (format as `seal.ts` documents it). */
async function resealed(content: unknown): Promise<Uint8Array> {
  const key = await deriveSealKey(PASS, new Uint8Array(16).fill(7), { log2N: 14, r: 8, p: 1 });
  return seal(new TextEncoder().encode(JSON.stringify(content)), key, new Uint8Array(12).fill(1));
}

describe("F1: createKeyring({ externalSignatureKey })", { timeout: T }, () => {
  test("holds the A006 key as public facts, generates X002 + E002 with certificates, reports signatureExternal", async () => {
    const ext = externalKey();
    const ring = await externalKeyring(ext);
    const i = keyringInternals(ring);
    expect(i.signatureKeyKind?.()).toBe("external");
    expect(i.subscriberKeys()).toBeNull();
    const rec = i.externalSignatureKey?.();
    expect(rec).toBeTruthy();
    expect(Object.keys(rec ?? {}).sort()).toEqual(["certificate", "external", "publicKey", "version"]);
    expect(rec?.version).toBe("A006");
    expect(rec?.publicKey.type).toBe("public");
    expect(Buffer.from(rec?.certificate ?? []).equals(Buffer.from(ext.certificate))).toBe(true);
    expect(Object.isFrozen(rec)).toBe(true);

    const t = i.transportKeys?.();
    expect(t?.authentication.version).toBe("X002");
    expect(t?.encryption.version).toBe("E002");
    expect(t?.authentication.publicKey.asymmetricKeyDetails?.modulusLength).toBe(2048);
    // Default subject of the transport certificates: the external certificate's common name.
    expect(new X509Certificate(t?.authentication.certificate ?? new Uint8Array()).subject).toBe("CN=USER0001");

    const s = ring.state.subscriber;
    expect(s.signatureExternal).toBe(true);
    expect(s.signature).toEqual(i.keyInfo(rec ?? (null as never)));
    expect(s.authentication?.version).toBe("X002");
    expect(s.encryption?.certificateHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(ring)).not.toMatch(/PRIVATE/);
  });

  test("generate options: certificates false, a subject, 3072 bits", async () => {
    const ring = await externalKeyring(externalKey(), { bits: 3072, certificates: false });
    const t = keyringInternals(ring).transportKeys?.();
    expect(t?.authentication.certificate).toBeNull();
    expect(t?.encryption.publicKey.asymmetricKeyDetails?.modulusLength).toBe(3072);
    const ring2 = await externalKeyring(externalKey(), { bits: 2048, subject: { commonName: "OTHER01" }, validityDays: 10 });
    const c = new X509Certificate(keyringInternals(ring2).transportKeys?.()?.encryption.certificate ?? new Uint8Array());
    expect(c.subject).toBe("CN=OTHER01");
  });

  test("seals as content version 2 with no signature private key, opens to the same state; tampering fails", async () => {
    const ext = externalKey();
    const ring = await externalKeyring(ext);
    const sealed = await ring.seal();
    const doc = await contentOf(sealed);
    expect(doc.version).toBe(2);
    const sub = doc.subscriber as Record<string, Record<string, unknown>>;
    expect(Object.keys(sub.signature ?? {}).sort()).toEqual(["certificate", "external", "publicKey", "version"]);
    expect(sub.signature?.external).toBe(true);
    expect(typeof sub.authentication?.privateKey).toBe("string");

    const reopened = await store.openKeyring(sealed, { passphrase: PASS });
    expect(reopened.state).toEqual(ring.state);
    const ri = keyringInternals(reopened);
    expect(ri.signatureKeyKind?.()).toBe("external");
    expect(ri.subscriberKeys()).toBeNull();
    expect(Buffer.from(spki(ri.externalSignatureKey?.()?.publicKey ?? ext.privateKey)).equals(Buffer.from(spki(ext.publicKey)))).toBe(true);
    // Sealing the reopened keyring gives the same content, byte for byte.
    const again = await contentOf(await reopened.seal());
    expect(again).toEqual(doc);

    for (const at of [5, 30, sealed.length - 40, sealed.length - 1]) {
      const t = Uint8Array.from(sealed);
      t[at] = (t[at] ?? 0) ^ 0x01;
      const e = await rejected(store.openKeyring(t, { passphrase: PASS }));
      expect(e).toBeInstanceOf(ClientError);
      expect(["keyring_unlock_failed", "keyring_format"]).toContain((e as ClientError).code);
    }
  });

  test("version-1 content still seals as version 1 with the same fields, and has no VEU field", async () => {
    const ring = await store.createKeyring({ passphrase: PASS });
    const i = keyringInternals(ring);
    expect(i.signatureKeyKind?.()).toBe("none");
    expect(i.transportKeys?.()).toBeNull();
    expect(i.externalSignatureKey?.()).toBeNull();
    const keys = await store.generateSubscriberKeys({ bits: 2048, certificates: false, subject: { commonName: "U" }, validityDays: 1 });
    i.setSubscriberKeys(keys);
    expect(i.signatureKeyKind?.()).toBe("private");
    expect(i.externalSignatureKey?.()).toBeNull();
    expect(i.transportKeys?.()?.authentication.privateKey).toBe(keys.authentication.privateKey);
    expect("signatureExternal" in ring.state.subscriber).toBe(false);
    const doc = await contentOf(await ring.seal());
    expect(doc.version).toBe(1);
    expect(Object.keys(doc)).toEqual(["content", "version", "binding", "subscriber", "initialisation", "bank"]);
  });

  test("a version-1 keyring's content comes back byte for byte through open / seal", async () => {
    const ring = await store.createKeyring({ passphrase: PASS });
    keyringInternals(ring).setSubscriberKeys(
      await store.generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "U" }, validityDays: 1 }),
    );
    const first = (await open(await ring.seal(), PASS)).plaintext;
    const reopened = await store.openKeyring(await ring.seal(), { passphrase: PASS });
    const second = (await open(await reopened.seal(), PASS)).plaintext;
    expect(Buffer.from(second).equals(Buffer.from(first))).toBe(true);
  });

  test("no private key matching the A006 public key is reachable", async () => {
    const ext = externalKey();
    const ring = await externalKeyring(ext);
    const i = keyringInternals(ring);
    const seen = new Set<unknown>();
    const found: KeyObject[] = [];
    const walk = (v: unknown, d: number): void => {
      if (v instanceof KeyObject && v.type === "private") found.push(v);
      if (v === null || (typeof v !== "object" && typeof v !== "function") || seen.has(v) || d > 8) return;
      seen.add(v);
      for (const k of Reflect.ownKeys(v)) walk((v as Record<PropertyKey, unknown>)[k], d + 1);
    };
    walk(ring, 0);
    walk(i.externalSignatureKey?.(), 0);
    walk(i.transportKeys?.(), 0);
    walk(i.subscriberKeys(), 0);
    const a006 = Buffer.from(spki(ext.publicKey));
    expect(found.length).toBeGreaterThan(0); // the X002 / E002 keys are there and were walked
    expect(found.filter((k) => Buffer.from(spki(createPublicKey(k))).equals(a006))).toEqual([]);
  });

  test("setSubscriberKeys on it is keys_exist; nothing changes", async () => {
    const ring = await externalKeyring();
    const i = keyringInternals(ring);
    const keys = await store.generateSubscriberKeys({ bits: 2048, certificates: false, subject: { commonName: "U" }, validityDays: 1 });
    expectClient(
      thrown(() => i.setSubscriberKeys(keys)),
      "keys_exist",
    );
    expect(i.signatureKeyKind?.()).toBe("external");
    expect(i.subscriberKeys()).toBeNull();
  });

  test("exportKeyring refuses it: there is no private signature key to export", async () => {
    const ring = await externalKeyring();
    expectClient(
      thrown(() => exportKeyring(ring)),
      "keys_missing",
    );
  });

  test("refused: a certificate that does not hold the key, one not self-signed by it, a private key, a weak key, generate without external", async () => {
    const ext = externalKey();
    const other = externalKey();
    const weak = rsa(1024);
    const pem = (k: KeyObject) => k.export({ type: "spki", format: "pem" }) as string;
    // A certificate that holds ext's public key but was signed by another key.
    const forged = selfSignedCertificate({
      version: "A006",
      privateKey: other.privateKey,
      publicKey: ext.publicKey,
      subject: SUBJECT,
      notBefore: NOW,
      validityDays: 10,
      serial: Uint8Array.of(9),
    });
    const cases: [unknown, string][] = [
      [{ publicKey: pem(ext.publicKey), certificate: other.certificate }, "key_import_failed"],
      [{ publicKey: pem(ext.publicKey), certificate: forged }, "key_import_failed"],
      [{ publicKey: ext.privateKey.export({ type: "pkcs8", format: "pem" }), certificate: ext.certificate }, "key_import_failed"],
      [{ publicKey: pem(weak.publicKey), certificate: ext.certificate }, "key_import_failed"],
      [{ publicKey: pem(ext.publicKey), certificate: new Uint8Array([0x30, 0x03, 1, 2, 3]) }, "key_import_failed"],
      [{ publicKey: pem(ext.publicKey) }, "key_import_failed"],
      ["not an object", "invalid_options"],
    ];
    for (const [externalSignatureKey, code] of cases) {
      const e = await rejected(store.createKeyring({ passphrase: PASS, externalSignatureKey } as never));
      expectClient(e, code);
    }
    expectClient(await rejected(store.createKeyring({ passphrase: PASS, generate: { bits: 2048 } })), "invalid_options");
    expectClient(
      await rejected(store.createKeyring({ passphrase: PASS, externalSignatureKey: { publicKey: pem(ext.publicKey), certificate: ext.certificate }, generate: { bits: 1024 } })),
      "invalid_options",
    );
    expectClient(
      await rejected(store.createKeyring({ passphrase: "", externalSignatureKey: { publicKey: pem(ext.publicKey), certificate: ext.certificate } })),
      "invalid_options",
    );
  });

  test("opening refuses content that mixes the kinds: v2 with a private signature key, v1 with an external one, v2 with a certificate that does not hold the key", async () => {
    const ext = externalKey();
    const ring = await externalKeyring(ext);
    const v2 = await contentOf(await ring.seal());
    const sub = v2.subscriber as Record<string, Record<string, unknown>>;
    const priv = ext.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
    const otherCert = Buffer.from(externalKey().certificate).toString("base64");
    const variants: unknown[] = [
      { ...v2, version: 1 },
      { ...v2, version: 3 },
      { ...v2, subscriber: { ...sub, signature: { version: "A006", privateKey: priv, certificate: null } } },
      { ...v2, subscriber: { ...sub, signature: { ...sub.signature, privateKey: priv } } },
      { ...v2, subscriber: { ...sub, signature: { ...sub.signature, external: false } } },
      { ...v2, subscriber: { ...sub, signature: { ...sub.signature, certificate: null } } },
      { ...v2, subscriber: { ...sub, signature: { ...sub.signature, certificate: otherCert } } },
      { ...v2, subscriber: null },
    ];
    for (const content of variants) {
      expectClient(await rejected(store.openKeyring(await resealed(content), { passphrase: PASS })), "keyring_format");
    }
    // The unmodified content, resealed the same way, opens.
    const ok = await store.openKeyring(await resealed(v2), { passphrase: PASS });
    expect(keyringInternals(ok).signatureKeyKind?.()).toBe("external");
  });
});

// Sanity for the helper above.
test("resealed() produces what open() accepts", async () => {
  const sealed = await resealed({ hello: 1 });
  const { plaintext } = await open(sealed, PASS);
  expect(new TextDecoder().decode(plaintext)).toBe('{"hello":1}');
});
