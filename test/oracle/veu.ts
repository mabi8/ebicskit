/**
 * Test tooling for the VEU vectors (package VE, veu-plan F8 and § 5): an external signer that
 * holds its key only as WebCrypto `CryptoKey`s, and an X.509 encoder for the self-signed
 * certificate of such a key that shares no code with `src/keys/` (so a certificate made here
 * is an independent second encoding, checked by node:crypto, OpenSSL and the oracle).
 *
 * The rule the VEU feature is built around (veu-plan § 1): the library never signs a release; a
 * signature is made outside it. Here "outside" is `crypto.subtle` (WebCrypto, as a browser has it),
 * with the seed-derived test keys of `test-keys.ts` imported as PKCS#8 — the private key never
 * becomes a `node:crypto` `KeyObject` on this path.
 *
 * Sources: RFC 8017 (RSASSA-PSS, RSASSA-PKCS1-v1_5), RFC 5280 (X.509 v3 structure: § 4.1
 * TBSCertificate, § 4.2.1.3 key usage, § 4.1.2.5.1 UTCTime), ITU-T X.690 (DER), the W3C Web
 * Cryptography API (`RSA-PSS` `saltLength`). Test tooling only — never library code.
 */
import { createHash, webcrypto } from "node:crypto";
import type { VectorGenerator } from "../harness/vectors.js";
import { testKeyPem } from "./test-keys.js";

const { subtle } = webcrypto;

const pemBody = (pem: string): Buffer => Buffer.from(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""), "base64");
export const derToPem = (der: Uint8Array, label = "CERTIFICATE"): string =>
  `-----BEGIN ${label}-----\n${(Buffer.from(der).toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END ${label}-----\n`;

/** An A006 signer living in WebCrypto: the test key `name`, imported twice (PSS and PKCS#1 v1.5). */
export interface WebCryptoSigner {
  readonly name: string;
  /** SPKI DER of the public key, as WebCrypto exports it. */
  readonly spki: Uint8Array;
  /** A006: `subtle.sign({ name: "RSA-PSS", saltLength }, key, message)` — PSS hashes `message` once more. */
  signPss(message: Uint8Array, saltLength?: number): Promise<Uint8Array>;
  /** WebCrypto's own verdict on a PSS signature. */
  verifyPss(message: Uint8Array, signature: Uint8Array, saltLength?: number): Promise<boolean>;
  /** `sha256WithRSAEncryption` (RSASSA-PKCS1-v1_5, SHA-256) — deterministic. */
  signPkcs1(message: Uint8Array): Promise<Uint8Array>;
}

const signers = new Map<string, Promise<WebCryptoSigner>>();

/** The WebCrypto signer of a seed-derived test key (`rsa-2048-a` …). Cached per name. */
export function webCryptoSigner(name: string): Promise<WebCryptoSigner> {
  let s = signers.get(name);
  if (!s) {
    s = (async () => {
      const pkcs8 = pemBody(testKeyPem(name));
      const pss = await subtle.importKey("pkcs8", pkcs8, { name: "RSA-PSS", hash: "SHA-256" }, true, ["sign"]);
      const pkcs1 = await subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
      // The public half, through WebCrypto too: export the JWK's public members and re-import.
      const jwk = await subtle.exportKey("jwk", pss);
      if (!jwk.n || !jwk.e) throw new Error(`WebCrypto exported no public members for ${name}`);
      const pssPublic = await subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e, alg: "PS256", ext: true }, { name: "RSA-PSS", hash: "SHA-256" }, true, ["verify"]);
      const spki = new Uint8Array(await subtle.exportKey("spki", pssPublic));
      return {
        name,
        spki,
        signPss: async (message, saltLength = 32) => new Uint8Array(await subtle.sign({ name: "RSA-PSS", saltLength }, pss, message)),
        verifyPss: (message, signature, saltLength = 32) => subtle.verify({ name: "RSA-PSS", saltLength }, pssPublic, signature, message),
        signPkcs1: async (message) => new Uint8Array(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, pkcs1, message)),
      } satisfies WebCryptoSigner;
    })();
    signers.set(name, s);
  }
  return s;
}

/** A fresh RSA key that only ever exists in WebCrypto (non-extractable private half). */
export async function freshWebCryptoSigner(bits: 2048 | 3072 | 4096): Promise<WebCryptoSigner> {
  const pair = await subtle.generateKey({ name: "RSA-PSS", modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, false, ["sign", "verify"]);
  const spki = new Uint8Array(await subtle.exportKey("spki", pair.publicKey));
  return {
    name: `fresh-${bits}`,
    spki,
    signPss: async (message, saltLength = 32) => new Uint8Array(await subtle.sign({ name: "RSA-PSS", saltLength }, pair.privateKey, message)),
    verifyPss: (message, signature, saltLength = 32) => subtle.verify({ name: "RSA-PSS", saltLength }, pair.publicKey, signature, message),
    signPkcs1: () => Promise.reject(new Error("a fresh RSA-PSS key cannot make a PKCS#1 v1.5 signature (WebCrypto binds a key to one algorithm)")),
  };
}

// ------------------------------------------------------------------------------------------------
// DER (ITU-T X.690), just enough for one X.509 v3 certificate
// ------------------------------------------------------------------------------------------------

function len(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, ...content: Uint8Array[]): Buffer => {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...c: Uint8Array[]): Buffer => tlv(0x30, ...c);
const set = (...c: Uint8Array[]): Buffer => tlv(0x31, ...c);
function oid(dotted: string): Buffer {
  const p = dotted.split(".").map(Number);
  const out = [40 * p[0]! + p[1]!];
  for (const v of p.slice(2)) {
    const b: number[] = [v & 0x7f];
    for (let x = Math.floor(v / 128); x > 0; x = Math.floor(x / 128)) b.unshift(0x80 | (x & 0x7f));
    out.push(...b);
  }
  return tlv(0x06, Buffer.from(out));
}
/** A non-negative INTEGER from big-endian magnitude bytes (minimal, sign byte where needed). */
function uint(bytes: Uint8Array): Buffer {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  const m = Buffer.from(bytes.subarray(i));
  return tlv(0x02, m[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), m]) : m);
}
const utf8String = (s: string): Buffer => tlv(0x0c, Buffer.from(s, "utf8"));
const bitString = (b: Uint8Array, unused = 0): Buffer => tlv(0x03, Buffer.from([unused]), b);
const NULL = Buffer.from([0x05, 0x00]);

const SHA256_WITH_RSA = seq(oid("1.2.840.113549.1.1.11"), NULL);
const name = (o: string, cn: string): Buffer => seq(set(seq(oid("2.5.4.10"), utf8String(o))), set(seq(oid("2.5.4.3"), utf8String(cn))));
/** UTCTime YYMMDDHHMMSSZ (RFC 5280 § 4.1.2.5.1; years 1950–2049). */
function utcTime(d: Date): Buffer {
  const iso = d.toISOString();
  return tlv(0x17, Buffer.from(`${iso.slice(2, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}Z`, "ascii"));
}

/** What goes into an external A006 key's self-signed certificate. */
export interface ExternalCertificateInput {
  readonly spki: Uint8Array;
  readonly organisation: string;
  readonly commonName: string;
  /** Serial magnitude bytes. */
  readonly serial: Uint8Array;
  readonly notBefore: Date;
  readonly notAfter: Date;
}

/**
 * TBSCertificate (RFC 5280 § 4.1): v3, the serial, sha256WithRSAEncryption, issuer = subject,
 * the validity, the SPKI as WebCrypto exported it, one extension: key usage (critical)
 * `nonRepudiation` — an A006 key signs orders, not certificates.
 */
export function externalTbs(i: ExternalCertificateInput): Buffer {
  const subject = name(i.organisation, i.commonName);
  const keyUsage = seq(oid("2.5.29.15"), tlv(0x01, Buffer.from([0xff])), tlv(0x04, bitString(Buffer.from([0x40]), 6)));
  return seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    uint(i.serial),
    SHA256_WITH_RSA,
    subject,
    seq(utcTime(i.notBefore), utcTime(i.notAfter)),
    subject,
    Buffer.from(i.spki),
    tlv(0xa3, seq(keyUsage)),
  );
}

/** Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }. */
export function assembleExternalCertificate(tbs: Uint8Array, signature: Uint8Array): Buffer {
  return seq(Buffer.from(tbs), SHA256_WITH_RSA, bitString(signature));
}

/** One external certificate made outside the library: TBS here, signature by WebCrypto. */
export interface ExternalCertificate {
  readonly key: string;
  readonly input: ExternalCertificateInput;
  readonly tbs: Buffer;
  readonly signature: Uint8Array;
  readonly der: Buffer;
  readonly pem: string;
}

/** Fixed inputs for test key `key` (serial from its name, validity 2026-01-01 … 2031-01-01). */
export function externalCertificateInput(key: string, spki: Uint8Array): ExternalCertificateInput {
  const serial = createHash("sha256").update(`ebicskit-veu-external-certificate-serial:${key}`).digest().subarray(0, 8);
  serial[0] = serial[0]! & 0x7f;
  return {
    spki,
    organisation: "ebicskit test keys",
    commonName: `${key} external`,
    serial,
    notBefore: new Date("2026-01-01T00:00:00Z"),
    notAfter: new Date("2031-01-01T00:00:00Z"),
  };
}

/** The external certificate of test key `key`: deterministic (PKCS#1 v1.5 has no randomness). */
export async function externalCertificate(key: string): Promise<ExternalCertificate> {
  const signer = await webCryptoSigner(key);
  const input = externalCertificateInput(key, signer.spki);
  const tbs = externalTbs(input);
  const signature = await signer.signPkcs1(tbs);
  const der = assembleExternalCertificate(tbs, signature);
  return { key, input, tbs, signature, der, pem: derToPem(der) };
}

// ------------------------------------------------------------------------------------------------
// test/vectors/veu/external-certificates.json — certificates made outside the library
// ------------------------------------------------------------------------------------------------

/**
 * Format of test/vectors/veu/external-certificates.json: the golden-vector envelope
 * (test/harness/vectors.d.ts — format, generator, cases) without an oracle `command`, because a
 * case is not one oracle call (TBS by test tooling, signature by WebCrypto, checks by OpenSSL and
 * PHP in the oracle image, hashes by the oracle).
 */
export interface ExternalCertificateFile {
  readonly format: "ebicskit-vectors/1";
  readonly suite: "external-certificates";
  readonly description: string;
  readonly generator: VectorGenerator;
  readonly cases: readonly ExternalCertificateVector[];
}

/** One certificate of an external A006 key: TBS encoded by test tooling, signed by WebCrypto. */
export interface ExternalCertificateVector {
  /** `veu-external-<key>`. */
  readonly name: string;
  /** Test key (`rsa-2048-a` …): the A006 key whose public half the certificate holds. */
  readonly key: string;
  readonly bits: 2048 | 3072 | 4096;
  readonly subject: { readonly organisation: string; readonly commonName: string };
  /** Serial number, lower-case hex of the INTEGER's magnitude. */
  readonly serial: string;
  readonly notBefore: string;
  readonly notAfter: string;
  /** SPKI DER (base64) as WebCrypto exported it. */
  readonly spki: string;
  /** TBSCertificate DER (base64). */
  readonly tbs: string;
  /** `sha256WithRSAEncryption` over `tbs` by WebCrypto (RSASSA-PKCS1-v1_5; deterministic), base64. */
  readonly signature: string;
  /** The assembled certificate, PEM. */
  readonly certificate: string;
  /** SHA-256 of the certificate DER, from the oracle (`hash` kind `certificate`). */
  readonly certificateHash: string;
  /** EBICS public-key hash of the key, from the oracle (`hash` kind `public-key` of the SPKI). */
  readonly publicKeyHash: string;
  /** What OpenSSL in the oracle image says: `openssl verify -check_ss_sig` and PHP `openssl_x509_verify`. */
  readonly checks: { readonly opensslVerify: string; readonly phpOpensslX509Verify: number };
}

export const EXTERNAL_CERTIFICATES_FILE = "veu/external-certificates.json";
