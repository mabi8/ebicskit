/**
 * Soundness of the committed golden vectors, checked in the NORMAL suite with node:crypto only
 * (no PHP, no Docker). The packages that consume the vectors test the library against them; this
 * file tests the vectors themselves, so a vector that PHP and node:crypto would disagree on can
 * never be committed unnoticed.
 *
 * Second half of this file — package VE (VEU run) acceptance, vectors half (veu-plan F8 and § 5
 * "Differential (oracle)"), in the NORMAL suite: the committed VEU vectors checked without PHP or Docker, and the library checked against
 * them where the VEU packages have landed.
 *
 * Committed by the oracle generator (test/oracle/generate.ts), regenerate with
 * `EBICS_ORACLE_UPDATE=1 npm run test:ebics-oracle`:
 *
 * - `verify-a006/webcrypto.json` — A006 signatures made with WebCrypto (`crypto.subtle`, RSA-PSS,
 *   salt 32) over the DataDigests of the synthetic VEU orders, PHP's verdicts. Here: the verdicts
 *   equal node:crypto's, WebCrypto's and the library's own `verifyA006` (the check the VEU client
 *   runs before it sends a signature).
 * - `veu/external-certificates.json` + `hash/veu-certificates.json` — self-signed certificates of
 *   the A006 test keys made OUTSIDE the library (TBS by test/oracle/veu.ts, signature by
 *   WebCrypto), accepted by OpenSSL and PHP. Here: they parse and verify in node:crypto, regenerate
 *   byte-identically, and the hashes are node's.
 * - `build-request/veu-ini.json` — the oracle's INI for each such certificate. The library's INI
 *   from a keyring that holds only that public key and certificate is byte-equal (VA + VQ).
 *
 * Also here: F2 (VA) — the library's TBS signed by WebCrypto assembles into a certificate that
 * node:crypto verifies; and VB (+ VC, through the wiring) — the HVE initialisation's shared frame equals the oracle's BTU
 * initialisation (build-request/h005.json) where the schema is common. The VEU-only parts (HVx
 * order data, the HVE wire form) are not something this oracle can check (it has no HVx order):
 * test/fixtures/veu/ and the mock bank cover them.
 */
import { X509Certificate, constants, createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { validateXML } from "xmllint-wasm";
import { beforeAll, describe, expect, test } from "vitest";
import { assembleSignatureCertificate, createClient, createKeyring, signatureCertificateTbs } from "../../src/index.js";
import { ClientError } from "../../src/errors.js";
import { keyringInternals, NS, type ActivatedBankKeySet, type RequestContext, type SubscriberKeyRecord, type XmlElement } from "../../src/internal/contracts.js";
import { realCrypto, realKeyStore, realVeuClientDeps, realXml } from "../../src/internal/wire.js";
import type { OracleCommand } from "../harness/oracle.js";
import { clientOptions, countingTransport } from "../contracts/veu-helpers.js";
import { aesDecrypt, pkcs1Decrypt } from "../oracle/det.js";
import { ACCOUNT_SHAPED, veuOrderFiles } from "../oracle/generate.js";
import { REFERENCE_COMMIT, baseImage, patchInfo } from "../oracle/oracle.js";
import { testKeyPem, testKeySeed } from "../oracle/test-keys.js";
import { loadKeyIndex, loadKeyPem, loadVectors } from "../oracle/vectors.js";
import {
  EXTERNAL_CERTIFICATES_FILE,
  assembleExternalCertificate,
  derToPem,
  externalCertificate,
  externalCertificateInput,
  externalTbs,
  freshWebCryptoSigner,
  webCryptoSigner,
  type ExternalCertificateFile,
} from "../oracle/veu.js";

const dir = new URL("./", import.meta.url);
const unb64 = (s: string): Buffer => Buffer.from(s, "base64");
const keyCache = new Map<string, KeyObject>();
const priv = (name: string): KeyObject => {
  let k = keyCache.get(name);
  if (!k) {
    k = createPrivateKey(testKeyPem(name));
    keyCache.set(name, k);
  }
  return k;
};
const pubOf = (refOrPem: string): KeyObject => (refOrPem.includes("-----BEGIN") ? createPublicKey(refOrPem) : createPublicKey(priv(refOrPem)));

/** EBICS public-key hash: SHA-256 of "<e hex> <n hex>", lower case, no leading zeros. */
function ebicsKeyHash(k: KeyObject): string {
  const jwk = k.export({ format: "jwk" });
  const hex = (v: string | undefined): string => Buffer.from(v ?? "", "base64url").toString("hex").replace(/^0+/, "");
  return createHash("sha256").update(`${hex(jwk.e)} ${hex(jwk.n)}`).digest("hex");
}

const suites: [OracleCommand, string][] = [];
for (const d of readdirSync(dir, { withFileTypes: true })) {
  // keys/ is the key index; veu/ holds VEU vectors that are not one oracle call each (test/oracle/veu.ts), read below.
  if (!d.isDirectory() || d.name === "keys" || d.name === "veu") continue;
  for (const f of readdirSync(new URL(`${d.name}/`, dir))) if (f.endsWith(".json")) suites.push([d.name as OracleCommand, f.slice(0, -5)]);
}

describe("vector files", () => {
  test("all thirteen suites are present (ten of package D, three VEU suites of package VE)", () => {
    expect(suites.map(([c, s]) => `${c}/${s}`).sort()).toEqual([
      "build-request/h004", "build-request/h005", "build-request/veu-ini", "c14n/ebics-fragments", "hash/basic", "hash/veu-certificates",
      "sign-a006/basic", "sign-x002/basic", "unwrap-e002/basic", "verify-a006/basic", "verify-a006/webcrypto", "verify-x002/basic", "wrap-e002/basic",
    ]);
  });

  test.each(suites)("%s/%s: envelope, and the generator matches test/oracle", async (command, suite) => {
    const f = await loadVectors(command, suite);
    expect(f.generator.reference.commit).toBe(REFERENCE_COMMIT);
    expect(f.generator.image).toBe(baseImage());
    expect(f.generator.patch).toEqual(patchInfo());
    expect(readFileSync(new URL(`${command}/${suite}.json`, dir), "utf8")).toBe(JSON.stringify(f, null, 2) + "\n");
  });
});

describe("keys/index.json agrees with node:crypto", async () => {
  const index = await loadKeyIndex();
  // Deriving the 15 keys from their seeds takes a few seconds; do it once, up front.
  beforeAll(() => {
    for (const k of index.keys) priv(k.name);
  }, 120_000);
  test("15 keys: 2048 / 3072 / 4096 × a..e", () => {
    expect(index.keys.map((k) => k.name)).toEqual(
      [2048, 3072, 4096].flatMap((b) => ["a", "b", "c", "d", "e"].map((l) => `rsa-${b}-${l}`)),
    );
  });
  test("no private key is committed: keys come from seeds, and nothing under test/vectors/ holds key material", () => {
    for (const k of index.keys) expect(k.seed, k.name).toBe(testKeySeed(k.name));
    const walk = (u: URL): string[] =>
      readdirSync(u, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(new URL(`${e.name}/`, u)) : [new URL(e.name, u).pathname]));
    for (const f of walk(dir)) {
      expect(f.endsWith(".pem") || f.endsWith(".key"), f).toBe(false);
      expect(readFileSync(f, "latin1"), f).not.toMatch(new RegExp(["PRIVATE", "KEY-----"].join(" ")));
    }
  });
  test.each(index.keys.map((k) => [k.name, k] as const))("%s", (_n, k) => {
    const p = priv(k.name);
    expect(p.asymmetricKeyDetails?.modulusLength).toBe(k.bits);
    expect(createPublicKey(p).export({ type: "spki", format: "pem" })).toBe(k.publicKey);
    expect(ebicsKeyHash(p)).toBe(k.publicKeyHash);
    const cert = new X509Certificate(k.certificate);
    expect(createHash("sha256").update(cert.raw).digest("hex")).toBe(k.certificateHash);
    expect(cert.checkPrivateKey(p)).toBe(true);
    expect(cert.verify(cert.publicKey)).toBe(true);
    expect(cert.subject).toContain(`CN=${k.name}`);
  });
});

describe("byte-equal and verify cases agree with node:crypto", () => {
  test("hash", async () => {
    const index = await loadKeyIndex();
    for (const c of (await loadVectors("hash", "basic")).cases) {
      const i = c.input;
      const expected =
        i.kind === "sha256"
          ? createHash("sha256").update(unb64(i.data)).digest("hex")
          : i.kind === "public-key"
            ? ebicsKeyHash(pubOf(i.key))
            : createHash("sha256").update(new X509Certificate(i.certificate).raw).digest("hex");
      expect(c.output.hash, c.name).toBe(expected);
    }
    expect(index.keys.length).toBe(15);
  });

  test("sign-x002 is node's RSASSA-PKCS1-v1_5 SHA-256, byte for byte", async () => {
    for (const c of (await loadVectors("sign-x002", "basic")).cases) {
      expect(c.output.signature, c.name).toBe(sign("sha256", unb64(c.input.data), priv(c.input.privateKey)).toString("base64"));
    }
  });

  test("verify-x002 verdicts equal node's", async () => {
    const f = await loadVectors("verify-x002", "basic");
    for (const c of f.cases) {
      expect(c.output.valid, c.name).toBe(verify("sha256", unb64(c.input.data), pubOf(c.input.publicKey), unb64(c.input.signature)));
    }
    expect(f.cases.some((c) => c.output.valid) && f.cases.some((c) => !c.output.valid)).toBe(true);
  });

  test("sign-a006 signatures verify with node (PSS, SHA-256, salt 32)", async () => {
    for (const c of (await loadVectors("sign-a006", "basic")).cases) {
      expect(c.compare).toBe("verify");
      const ok = verify("sha256", unb64(c.input.data), { key: pubOf(c.input.privateKey), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, unb64(c.output.signature));
      expect(ok, c.name).toBe(true);
    }
  });

  test("verify-a006 verdicts equal node's (salt 32)", async () => {
    const f = await loadVectors("verify-a006", "basic");
    for (const c of f.cases) {
      const ok = verify("sha256", unb64(c.input.data), { key: pubOf(c.input.publicKey), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, unb64(c.input.signature));
      expect(c.output.valid, c.name).toBe(ok);
    }
    expect(f.cases.filter((c) => c.output.valid)).toHaveLength(3);
  });

  test("wrap-e002 outputs unwrap to the inputs", async () => {
    for (const c of (await loadVectors("wrap-e002", "basic")).cases) {
      const pubName = c.input.publicKey;
      const key = pkcs1Decrypt(priv(pubName), unb64(c.output.encryptedTransactionKey));
      expect(key.toString("base64"), c.name).toBe(c.input.transactionKey);
      const plain = aesDecrypt(key, unb64(c.output.encryptedData));
      expect((c.input.compress ? inflateSync(plain) : plain).toString("base64"), c.name).toBe(c.input.data);
    }
  });

  test("unwrap-e002 outputs are what node unwraps", async () => {
    for (const c of (await loadVectors("unwrap-e002", "basic")).cases) {
      const key = pkcs1Decrypt(priv(c.input.privateKey), unb64(c.input.encryptedTransactionKey));
      expect(key.toString("base64"), c.name).toBe(c.output.transactionKey);
      const plain = aesDecrypt(key, unb64(c.input.encryptedData));
      expect((c.input.decompress ? inflateSync(plain) : plain).toString("base64"), c.name).toBe(c.output.data);
    }
  });

  test.each(["h005", "h004"])("build-request/%s: SignatureValue verifies over signedInfoC14n; nonce, timestamp and IDs are the inputs", async (suite) => {
    const f = await loadVectors("build-request", suite);
    for (const c of f.cases) {
      const o = c.output;
      expect(o.xml.startsWith('<?xml version="1.0" encoding="utf-8"?>\n'), c.name).toBe(true);
      expect(o.xml, c.name).toContain(`<HostID>${c.input.host.hostId}</HostID>`);
      if (c.input.order === "HEV") {
        expect(o.signatureValue).toBeUndefined();
        continue;
      }
      if (c.input.order === "INI" || c.input.order === "HIA") {
        expect(o.signatureValue, c.name).toBeUndefined();
      } else {
        const x = c.input.keys.authentication?.privateKey ?? "";
        expect(verify("sha256", unb64(o.signedInfoC14n ?? ""), pubOf(x), unb64(o.signatureValue ?? "")), c.name).toBe(true);
        expect(unb64(o.digestValue ?? "")).toHaveLength(32);
      }
      if (!["TRANSFER_DOWNLOAD", "TRANSFER_UPLOAD", "RECEIPT"].includes(c.input.order)) {
        expect(o.xml, c.name).toContain(`<PartnerID>${c.input.subscriber.partnerId}</PartnerID>`);
        if (c.input.order !== "INI" && c.input.order !== "HIA") {
          expect(o.xml, c.name).toContain(`<Nonce>${c.input.nonce.toUpperCase()}</Nonce>`);
          expect(o.xml, c.name).toContain(`<Timestamp>${c.input.timestamp}</Timestamp>`);
        }
      }
      expect(c.compare, c.name).toBe(c.input.order === "BTU" ? "verify" : "structural");
    }
  });
});

describe("order data the oracle and ebicskit hash alike", () => {
  // EBICS 3.0 §14: "The characters restricted to the operating system (CR, LF and Ctrl-Z) are not
  // included in the calculation of hash values of the A005/A006 ES." ebicskit leaves them out of
  // the A006 hash and DataDigest; ebics-client-php (the oracle) hashes the raw bytes. A BTU vector
  // whose order data held one of them would encode the oracle's gap, not the specification, and
  // ebicskit deliberately deviates from it there. So the vectors carry none; a regenerated vector
  // that does must come with a note here, not be accepted silently.
  test.each(["h005", "h004"])("build-request/%s: no upload's order data holds CR, LF or Ctrl-Z", async (suite) => {
    const withData = (await loadVectors("build-request", suite)).cases.filter((c) => typeof c.input.params?.data === "string");
    expect(withData.length).toBeGreaterThan(0);
    for (const c of withData) {
      const bytes = Buffer.from(c.input.params?.data ?? "", "base64");
      expect([0x0d, 0x0a, 0x1a].filter((b) => bytes.includes(b)), c.name).toEqual([]);
    }
  });
});

describe("synthetic only", () => {
  test("no vector file names anything but the synthetic IDs", () => {
    const text = [...suites.map(([c, s]) => `${c}/${s}.json`), "veu/external-certificates.json"].map((p) => readFileSync(new URL(p, dir), "utf8")).join("\n");
    const hostIds = new Set([...text.matchAll(/<HostID>([^<]*)<\/HostID>/g)].map((m) => m[1]));
    const partners = new Set([...text.matchAll(/<PartnerID>([^<]*)<\/PartnerID>/g)].map((m) => m[1]));
    const users = new Set([...text.matchAll(/<UserID>([^<]*)<\/UserID>/g)].map((m) => m[1]));
    expect([...hostIds]).toEqual(["HOSTID01"]);
    expect([...partners]).toEqual(["PARTNER1"]);
    expect([...users]).toEqual(["USER0001"]);
    // Nothing iban-shaped, by naive patterns (no mod-97 check, so they flag every candidate a real
    // iban check would, and more): any two letters at a word start, and the common country codes
    // anywhere in a token (as a secret scanner matches them, e.g. inside upper-case hex).
    expect([...text.matchAll(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g)].map((m) => m[0])).toEqual([]);
    expect([...text.matchAll(new RegExp(ACCOUNT_SHAPED.source, "g"))].map((m) => m[0])).toEqual([]);
  });
});

// =============================================================================================
// VEU vectors (package VE)
// =============================================================================================

const T = 120_000;
const xml = realXml();
const crypto = realCrypto();
const pub = (refOrPem: string): KeyObject =>
  createPublicKey(refOrPem.includes("-----BEGIN") ? refOrPem : testKeyPem(refOrPem));
const pssVerify = (key: KeyObject, data: Uint8Array, sig: Uint8Array): boolean =>
  verify("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);

const extFile = JSON.parse(readFileSync(new URL(EXTERNAL_CERTIFICATES_FILE, new URL("./", import.meta.url)), "utf8")) as ExternalCertificateFile;
const orders = await veuOrderFiles();

describe("the VEU vector files", () => {
  test("are present, and their generator is test/oracle's", async () => {
    for (const [command, suite] of [["verify-a006", "webcrypto"], ["hash", "veu-certificates"], ["build-request", "veu-ini"]] as const) {
      const f = await loadVectors(command, suite);
      expect(f.generator.reference.commit).toBe(REFERENCE_COMMIT);
      expect(f.generator.image).toBe(baseImage());
      expect(f.generator.patch).toEqual(patchInfo());
    }
    expect(extFile.format).toBe("ebicskit-vectors/1");
    expect(extFile.generator.reference.commit).toBe(REFERENCE_COMMIT);
    expect(extFile.suite).toBe("external-certificates");
    expect(extFile.cases.map((c) => c.name)).toEqual(["veu-external-rsa-2048-a", "veu-external-rsa-3072-a", "veu-external-rsa-4096-a"]);
    expect(extFile.cases.map((c) => c.key)).toEqual(["rsa-2048-a", "rsa-3072-a", "rsa-4096-a"]);
    expect(readFileSync(new URL(EXTERNAL_CERTIFICATES_FILE, new URL("./", import.meta.url)), "utf8")).toBe(JSON.stringify(extFile, null, 2) + "\n");
  });
});

// ---------------------------------------------------------------------------------------------
// F8: A006 signatures made with WebCrypto
// ---------------------------------------------------------------------------------------------

describe("verify-a006/webcrypto: WebCrypto A006 signatures over VEU order digests", async () => {
  const f = await loadVectors("verify-a006", "webcrypto");
  const digests = new Set(orders.map((o) => o.digest.toString("base64")));

  test("every case checks a signature against a DataDigest of the synthetic VEU orders", () => {
    for (const c of f.cases) expect(digests.has(c.input.data), c.name).toBe(true);
    expect(f.cases.filter((c) => c.output.valid).map((c) => c.name)).toEqual([
      "webcrypto-2048-V001", "webcrypto-2048-V002", "webcrypto-2048-V003", "webcrypto-3072-V001", "webcrypto-4096-V001",
    ]);
  });

  test("PHP's verdicts equal node:crypto's (PSS, salt 32) and WebCrypto's", async () => {
    for (const c of f.cases) {
      const data = unb64(c.input.data), sig = unb64(c.input.signature);
      expect(pssVerify(pub(c.input.publicKey), data, sig), c.name).toBe(c.output.valid);
      const signer = await webCryptoSigner(c.input.publicKey);
      expect(await signer.verifyPss(data, sig), c.name).toBe(c.output.valid);
    }
  }, T);

  test("PHP's verdicts equal the library's verifyA006 (the check before an external signature is sent)", () => {
    for (const c of f.cases) {
      expect(crypto.verifyA006(pub(c.input.publicKey), unb64(c.input.data), unb64(c.input.signature)), c.name).toBe(c.output.valid);
    }
  });

  test("the valid signatures are over the digest itself: the PSS message is the 32 bytes, not the order file", () => {
    for (const c of f.cases.filter((x) => x.output.valid)) {
      const o = orders.find((x) => x.digest.toString("base64") === c.input.data);
      expect(o, c.name).toBeDefined();
      expect(unb64(c.input.data)).toHaveLength(32);
      expect(pssVerify(pub(c.input.publicKey), o?.data ?? Buffer.alloc(0), unb64(c.input.signature)), c.name).toBe(false);
    }
  });

  test("live: a fresh WebCrypto key and signature (non-extractable, never a KeyObject) verify in the library", async () => {
    const signer = await freshWebCryptoSigner(2048);
    const key = createPublicKey({ key: Buffer.from(signer.spki), format: "der", type: "spki" });
    for (const o of orders) {
      const sig = await signer.signPss(o.digest);
      expect(crypto.verifyA006(key, o.digest, sig)).toBe(true);
      expect(crypto.verifyA006(key, o.data, sig)).toBe(false);
      expect(crypto.verifyA006(key, o.digest, await signer.signPss(o.digest, 20))).toBe(false);
    }
  }, T);
});

// ---------------------------------------------------------------------------------------------
// Certificates of external A006 keys, made outside the library
// ---------------------------------------------------------------------------------------------

describe("veu/external-certificates: made outside the library, accepted by OpenSSL, PHP and node", async () => {
  const index = await loadKeyIndex();
  const hashes = await loadVectors("hash", "veu-certificates");

  test.each(extFile.cases.map((c) => [c.key, c] as const))("%s", async (_k, v) => {
    const cert = new X509Certificate(v.certificate);
    expect(cert.verify(cert.publicKey)).toBe(true);
    expect(cert.publicKey.export({ type: "spki", format: "der" }).equals(unb64(v.spki))).toBe(true);
    expect(cert.publicKey.export({ type: "spki", format: "pem" })).toBe(index.keys.find((k) => k.name === v.key)?.publicKey);
    expect(cert.subject).toBe(`O=${v.subject.organisation}\nCN=${v.subject.commonName}`);
    expect(cert.serialNumber.toLowerCase()).toBe(v.serial);
    // Certificate = TBS + sha256WithRSAEncryption + the signature, nothing else.
    expect(Buffer.from(cert.raw).equals(assembleExternalCertificate(unb64(v.tbs), unb64(v.signature)))).toBe(true);
    // PKCS#1 v1.5 is deterministic: WebCrypto and node:crypto make the same signature over the TBS.
    expect(sign("sha256", unb64(v.tbs), await loadKeyPem(v.key)).equals(unb64(v.signature))).toBe(true);
    // The generator is deterministic: the same inputs give the same certificate.
    const again = await externalCertificate(v.key);
    expect(again.pem).toBe(v.certificate);
    expect(externalTbs(externalCertificateInput(v.key, unb64(v.spki))).equals(unb64(v.tbs))).toBe(true);
    expect(v.checks).toEqual({ opensslVerify: "certificate: OK", phpOpensslX509Verify: 1 });
    // Hashes: the oracle's equal node's; the key hash is the test key's.
    expect(v.certificateHash).toBe(createHash("sha256").update(cert.raw).digest("hex"));
    expect(v.publicKeyHash).toBe(ebicsKeyHash(cert.publicKey));
    expect(v.publicKeyHash).toBe(index.keys.find((k) => k.name === v.key)?.publicKeyHash);
    expect(hashes.cases.find((c) => c.name === `veu-certificate-${v.key}`)?.output.hash).toBe(v.certificateHash);
    expect(hashes.cases.find((c) => c.name === `veu-public-key-${v.key}`)?.output.hash).toBe(v.publicKeyHash);
  }, T);
});

// ---------------------------------------------------------------------------------------------
// INI from a keyring that holds only the external key's public half and certificate (F1 + F3)
// ---------------------------------------------------------------------------------------------

const orderDataOf = (requestXml: string | Uint8Array): Buffer => {
  const m = /<(?:\w+:)?OrderData>([^<]+)<\//.exec(Buffer.from(requestXml).toString("utf8"));
  if (!m?.[1]) throw new Error("no OrderData in the request");
  return inflateSync(unb64(m[1]));
};

describe("build-request/veu-ini: INI with an external certificate", async () => {
  const f = await loadVectors("build-request", "veu-ini");

  test("the oracle's INI carries the external certificate, unchanged", () => {
    expect(f.cases).toHaveLength(3);
    for (const c of f.cases) {
      const v = extFile.cases.find((x) => x.certificate === c.input.keys.signature?.certificate);
      expect(v, c.name).toBeDefined();
      const od = orderDataOf(c.output.xml).toString("utf8");
      expect(od.replace(/\s+/g, ""), c.name).toContain(new X509Certificate(v?.certificate ?? "").raw.toString("base64"));
      expect(od, c.name).toContain("<SignatureVersion>A006</SignatureVersion>");
      expect(od, c.name).toContain(`<ds:X509IssuerName>${v?.subject.commonName}</ds:X509IssuerName>`);
    }
  });

  for (const c of f.cases) {
    test(`${c.name}: the library's INI order data from an external keyring is byte-equal to the oracle's`, async () => {
      const v = extFile.cases.find((x) => x.certificate === c.input.keys.signature?.certificate);
      if (!v) throw new Error("no certificate");
      const keyring = await createKeyring({
        passphrase: "veu-vectors",
        externalSignatureKey: { publicKey: derToPem(unb64(v.spki), "PUBLIC KEY"), certificate: new X509Certificate(v.certificate).raw },
      });
      const transport = countingTransport();
      await createClient(clientOptions(keyring, transport)).keys.sendIni().catch(() => undefined);
      expect(transport.posts).toHaveLength(1);
      expect(orderDataOf(transport.posts[0]?.body ?? new Uint8Array()).toString("utf8")).toBe(orderDataOf(c.output.xml).toString("utf8"));
    });
  }
});

// ---------------------------------------------------------------------------------------------
// F2 (VA): the library's two-step certificate, signed by WebCrypto
// ---------------------------------------------------------------------------------------------

describe("F2: signatureCertificateTbs + a WebCrypto signature + assembleSignatureCertificate", { timeout: T }, () => {
  const input = async (key: string) => {
    const s = await webCryptoSigner(key);
    return {
      signer: s,
      tbsInput: {
        publicKey: derToPem(s.spki, "PUBLIC KEY"),
        subject: { commonName: `${key} external`, organization: "ebicskit test keys" },
        notBefore: new Date("2026-01-01T00:00:00Z"),
        validityDays: 1826,
        serial: Uint8Array.from([0x11, 0x22, 0x33, 0x44]),
      },
    };
  };

  for (const key of ["rsa-2048-a", "rsa-3072-a", "rsa-4096-a"]) {
    test(`${key}: the assembled certificate verifies under the key, and equals node:crypto's signing of the same TBS`, async () => {
      const { signer, tbsInput } = await input(key);
      const tbs = signatureCertificateTbs(tbsInput);
      expect(Buffer.from(signatureCertificateTbs(tbsInput)).equals(Buffer.from(tbs))).toBe(true);
      const der = assembleSignatureCertificate(tbs, await signer.signPkcs1(tbs));
      const cert = new X509Certificate(der);
      expect(cert.verify(cert.publicKey)).toBe(true);
      expect(cert.publicKey.export({ type: "spki", format: "der" }).equals(Buffer.from(signer.spki))).toBe(true);
      expect(cert.subject).toContain(`CN=${key} external`);
      // PKCS#1 v1.5 is deterministic: a node:crypto signature over the same TBS gives the same certificate.
      expect(Buffer.from(assembleSignatureCertificate(tbs, sign("sha256", tbs, await loadKeyPem(key)))).equals(Buffer.from(der))).toBe(true);
      // And a keyring accepts it as the external key's certificate.
      const keyring = await createKeyring({ passphrase: "veu-vectors", externalSignatureKey: { publicKey: tbsInput.publicKey, certificate: der } });
      expect(keyring.state.subscriber.signature?.certificateHash).toBe(createHash("sha256").update(der).digest("hex"));
    });
  }

  test("refused: a PSS signature over the TBS (wrong scheme), another key's signature, a flipped bit", async () => {
    const { signer, tbsInput } = await input("rsa-2048-a");
    const tbs = signatureCertificateTbs(tbsInput);
    const good = await signer.signPkcs1(tbs);
    const flipped = Uint8Array.from(good);
    flipped[7] = flipped[7]! ^ 1;
    const other = sign("sha256", tbs, await loadKeyPem("rsa-2048-b"));
    for (const bad of [await signer.signPss(tbs), other, flipped]) {
      let err: unknown;
      try {
        assembleSignatureCertificate(tbs, bad);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(ClientError);
      expect((err as ClientError).code).toBe("invalid_signature");
      expect((err as ClientError).sent).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// VB: the HVE initialisation's shared frame against the oracle's BTU initialisation
// ---------------------------------------------------------------------------------------------

const XSD_DIR = new URL("../fixtures/xsd/H005/", import.meta.url);
const xsdFiles = readdirSync(XSD_DIR)
  .filter((x) => x.endsWith(".xsd"))
  .map((x) => ({ fileName: x, contents: readFileSync(new URL(x, XSD_DIR), "utf8") }));
async function xsdErrors(doc: Uint8Array): Promise<string[]> {
  const main = xsdFiles.find((x) => x.fileName === "ebics_H005.xsd");
  if (!main) throw new Error("no schema");
  const r = await validateXML({ xml: [{ fileName: "request.xml", contents: Buffer.from(doc).toString("utf8") }], schema: [main], preload: xsdFiles.filter((x) => x !== main) });
  return r.errors.map((e) => e.message);
}

const pemToDer = (pem: string): Uint8Array => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");

/** X002 / E002 of the subscriber and the bank's keys, activated through the real key store (as request.test.ts). */
async function contextKeys(bits: 2048 | 3072 | 4096): Promise<{ authentication: SubscriberKeyRecord; bank: ActivatedBankKeySet }> {
  const idx = await loadKeyIndex();
  const info = (l: string) => {
    const k = idx.keys.find((x) => x.name === `rsa-${bits}-${l}`);
    if (!k) throw new Error(`no test key rsa-${bits}-${l}`);
    return k;
  };
  const priv = async (l: string) => createPrivateKey(await loadKeyPem(`rsa-${bits}-${l}`));
  const b = await priv("b");
  const ring = await realKeyStore().createKeyring({ passphrase: "veu-vectors" });
  const internals = keyringInternals(ring);
  internals.setPendingBankKeys(
    {
      authentication: { version: "X002", publicKey: createPublicKey(await priv("d")), certificate: pemToDer(info("d").certificate) },
      encryption: { version: "E002", publicKey: createPublicKey(await priv("e")), certificate: pemToDer(info("e").certificate) },
    },
    new Date("2026-03-01T00:00:00Z"),
  );
  internals.activateBankKeys({ authentication: info("d").certificateHash, encryption: info("e").certificateHash }, "certificate", new Date("2026-03-02T00:00:00Z"));
  return {
    authentication: { version: "X002", privateKey: b, publicKey: createPublicKey(b), certificate: pemToDer(info("b").certificate) },
    bank: internals.activatedBankKeys(),
  };
}

/** An element as {namespace, name, attributes, element children or text}; whitespace between elements ignored. */
const shape = (e: XmlElement): unknown => {
  const kids = elementChildren(e);
  return {
    ns: e.namespaceUri,
    name: e.localName,
    attributes: e.attributes.map((a) => [a.namespaceUri, a.localName, a.value]).sort(),
    content: kids.length > 0 ? kids.map(shape) : xml.text(e),
  };
};
const childNames = (e: XmlElement): string[] => e.children.flatMap((n) => (n.type === "element" ? [n.localName] : []));
const elementChildren = (e: XmlElement): XmlElement[] => e.children.flatMap((n) => (n.type === "element" ? [n] : []));
function must(e: XmlElement | null, what: string): XmlElement {
  if (!e) throw new Error(`missing ${what}`);
  return e;
}

describe("HVE initialisation vs the oracle's BTU initialisation (the frame the schema shares)", { timeout: T }, async () => {
  const btu = (await loadVectors("build-request", "h005")).cases.find((c) => c.name === "h005-btu-sct-2048");
  let keys: Awaited<ReturnType<typeof contextKeys>>;
  beforeAll(async () => {
    keys = await contextKeys(2048);
  }, T);

  test("the BTU vector is there", () => {
    expect(btu?.input.order).toBe("BTU");
  });

  test("same header (all but OrderDetails and NumSegments), mutable, AuthSignature algorithms, DataTransfer frame; XSD-valid", async () => {
    if (!btu) throw new Error("no BTU vector");
    const php = xml.parse(btu.output.xml).root;
    const text = (root: XmlElement, path: string[]): string => xml.text(must(xml.path(root, NS.H005, path), path.join("/")));
    const ctx: RequestContext = {
      hostId: btu.input.host.hostId,
      partnerId: btu.input.subscriber.partnerId,
      userId: btu.input.subscriber.userId,
      product: btu.input.product ?? { name: "Ebics client PHP", language: "en" },
      nonce: new Uint8Array(Buffer.from(btu.input.nonce, "hex")),
      timestamp: new Date(btu.input.timestamp),
      authenticationKey: keys.authentication,
      bankKeys: keys.bank,
    };
    const v001 = orders[0];
    if (!v001) throw new Error("no order");
    for (const numSegments of [0, 1]) {
      const bytes = realVeuClientDeps().veuRequest.signatureInit(ctx, {
        order: "HVE",
        ref: { orderId: "V001", service: { kind: "btf", service: "SCT", msgName: "pain.001", msgVersion: "09" }, partnerId: "PARTNER1" },
        // Random by design in the oracle's BTU (PKCS#1 v1.5 padding, PSS salt): taken from it.
        encryptedUserSignature: unb64(text(php, ["body", "DataTransfer", "SignatureData"])),
        encryptedTransactionKey: unb64(text(php, ["body", "DataTransfer", "DataEncryptionInfo", "TransactionKey"])),
        dataDigest: v001.digest,
        numSegments,
      });
      expect(await xsdErrors(bytes), `numSegments ${numSegments}`).toEqual([]);
      const mine = xml.parse(bytes).root;
      expect([mine.namespaceUri, mine.localName]).toEqual([php.namespaceUri, php.localName]);
      for (const a of ["Version", "Revision"]) expect(xml.attribute(mine, null, a)).toBe(xml.attribute(php, null, a));
      // header/static: same elements in the same order; equal text except the two that differ by design.
      const sMine = must(xml.path(mine, NS.H005, ["header", "static"]), "static");
      const sPhp = must(xml.path(php, NS.H005, ["header", "static"]), "static");
      expect(childNames(sMine)).toEqual(childNames(sPhp));
      // Compared as a namespace-resolved shape, not by canonicalising a detached child: its
      // namespace is declared on the root, so C14N of the child alone refuses it (Int-1).
      for (const n of childNames(sPhp).filter((x) => x !== "OrderDetails" && x !== "NumSegments")) {
        expect(shape(must(xml.child(sMine, NS.H005, n), n)), n).toEqual(shape(must(xml.child(sPhp, NS.H005, n), n)));
      }
      expect(text(mine, ["header", "static", "OrderDetails", "AdminOrderType"])).toBe("HVE");
      expect(text(mine, ["header", "static", "NumSegments"])).toBe(String(numSegments));
      expect(text(mine, ["header", "mutable", "TransactionPhase"])).toBe(text(php, ["header", "mutable", "TransactionPhase"]));
      // AuthSignature: the same algorithms and reference (the values differ with the content).
      const algs = (root: XmlElement): (string | null)[] => {
        const si = must(xml.child(must(xml.child(root, NS.H005, "AuthSignature"), "AuthSignature"), NS.DS, "SignedInfo"), "SignedInfo");
        return elementChildren(si).flatMap((e) => [e.localName, xml.attribute(e, null, "Algorithm"), xml.attribute(e, null, "URI"), ...elementChildren(e).flatMap((x) => [x.localName, xml.attribute(x, null, "Algorithm")])]);
      };
      expect(algs(mine)).toEqual(algs(php));
      // body/DataTransfer: same frame; the bank's E002 key digest is the same.
      const dMine = must(xml.path(mine, NS.H005, ["body", "DataTransfer"]), "DataTransfer");
      const dPhp = must(xml.path(php, NS.H005, ["body", "DataTransfer"]), "DataTransfer");
      expect(childNames(dMine)).toEqual(childNames(dPhp));
      const epd = (d: XmlElement): XmlElement => must(xml.path(d, NS.H005, ["DataEncryptionInfo", "EncryptionPubKeyDigest"]), "EncryptionPubKeyDigest");
      expect(xml.text(epd(dMine))).toBe(xml.text(epd(dPhp)));
      for (const a of ["Version", "Algorithm"]) expect(xml.attribute(epd(dMine), null, a)).toBe(xml.attribute(epd(dPhp), null, a));
      for (const n of ["DataEncryptionInfo", "SignatureData"]) expect(xml.attribute(must(xml.child(dMine, NS.H005, n), n), null, "authenticate")).toBe("true");
      const dd = must(xml.child(dMine, NS.H005, "DataDigest"), "DataDigest");
      expect(xml.attribute(dd, null, "SignatureVersion")).toBe("A006");
      expect(unb64(xml.text(dd))).toHaveLength(32);
    }
  });
});
