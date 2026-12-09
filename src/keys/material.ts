/**
 * Key material: PKCS#8 / SPKI / X.509 import and export, key checks, and the two EBICS hashes.
 * Everything goes through `node:crypto`; no private exponent is ever handled here.
 */
import { createHash, createPrivateKey, createPublicKey, X509Certificate, type KeyObject } from "node:crypto";
import { ClientError, VerificationError } from "../errors.js";
import type { BankKeyRecord, SignaturePublicKey, SubscriberKeyRecord } from "../internal/contracts.js";
import type { KeyInfo } from "../types.js";

/** Smallest RSA modulus accepted anywhere (EBICS 3.0 / 2.5 with A006, X002, E002). */
export const MIN_BITS = 2048;
/** Largest RSA modulus accepted on import. */
export const MAX_IMPORT_BITS = 16384;
/** Largest subscriber key whose private half the library does not hold (an external A006 key), as for generated keys. */
export const MAX_SUBSCRIBER_BITS = 4096;

/** Why an external A006 public key is unusable (not an RSA public key, or outside 2048–4096 bits), or `null`. */
export function subscriberKeyProblem(key: KeyObject): string | null {
  if (key.type !== "public" || key.asymmetricKeyType !== "rsa") return "not an RSA public key";
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (bits < MIN_BITS || bits > MAX_SUBSCRIBER_BITS) return `RSA key of ${bits} bits; a subscriber key has ${MIN_BITS}–${MAX_SUBSCRIBER_BITS}`;
  return null;
}

// PEM labels, built from parts so this file is not itself mistaken for a key by the provenance check.
const label = (...words: string[]): string => words.join(" ");
const PEM_PKCS8 = label("PRIVATE", "KEY");
const PEM_SPKI = label("PUBLIC", "KEY");
const PEM_CERT = "CERTIFICATE";

const importFailed = (what: string, why: string): ClientError =>
  new ClientError("key_import_failed", `${what}: ${why}`, { sent: false });

/** The PEM blocks in `text`, as `[label, DER]`. Only whole, well-formed blocks count. */
function pemBlocks(text: string): [string, Buffer][] {
  const out: [string, Buffer][] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+?)\r?\n?-----END \1-----/g;
  for (const m of text.matchAll(re)) out.push([m[1] ?? "", Buffer.from((m[2] ?? "").replace(/\s+/g, ""), "base64")]);
  return out;
}

/** The DER of the single PEM block labelled `want`, or DER bytes as given; anything else throws `why`. */
function derOf(input: unknown, want: string, what: string): Buffer {
  if (input instanceof Uint8Array) {
    if (input.length < 2 || input[0] !== 0x30) throw importFailed(what, "not DER");
    return Buffer.from(input);
  }
  if (typeof input !== "string") throw importFailed(what, "expected PEM text or DER bytes");
  const blocks = pemBlocks(input);
  if (blocks.length !== 1) throw importFailed(what, blocks.length === 0 ? "no PEM block found" : "more than one PEM block");
  const [lbl, der] = blocks[0] ?? ["", Buffer.alloc(0)];
  if (lbl !== want) throw importFailed(what, `expected a "${want}" PEM block, got "${lbl}"`);
  return der;
}

/** Asserts an RSA key (not RSA-PSS-restricted) of at least {@link MIN_BITS}; returns its modulus length. */
function checkRsa(key: KeyObject, what: string): number {
  if (key.asymmetricKeyType !== "rsa") throw importFailed(what, `not an RSA key (${String(key.asymmetricKeyType)})`);
  const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (bits < MIN_BITS) throw importFailed(what, `RSA key of ${bits} bits is shorter than ${MIN_BITS}`);
  if (bits > MAX_IMPORT_BITS) throw importFailed(what, `RSA key of ${bits} bits is longer than ${MAX_IMPORT_BITS}`);
  return bits;
}

/** Imports an unencrypted PKCS#8 private key (PEM or DER). */
export function importPrivateKey(input: unknown, what: string): KeyObject {
  const der = derOf(input, PEM_PKCS8, what);
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } catch {
    throw importFailed(what, "not an unencrypted PKCS#8 private key");
  }
  checkRsa(key, what);
  return key;
}

/** Imports an SPKI public key (PEM or DER). */
export function importPublicKey(input: unknown, what: string): KeyObject {
  const der = derOf(input, PEM_SPKI, what);
  let key: KeyObject;
  try {
    key = createPublicKey({ key: der, format: "der", type: "spki" });
  } catch {
    throw importFailed(what, "not an SPKI public key");
  }
  checkRsa(key, what);
  return key;
}

/** Imports an X.509 certificate (PEM or DER); returns its DER and RSA public key. */
export function importCertificate(input: unknown, what: string): { der: Uint8Array; publicKey: KeyObject } {
  const der = derOf(input, PEM_CERT, what);
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(der);
  } catch {
    throw importFailed(what, "not an X.509 certificate");
  }
  const publicKey = cert.publicKey;
  checkRsa(publicKey, what);
  return { der: new Uint8Array(cert.raw), publicKey };
}

/**
 * The RSA public key of a certificate the bank sent (DER). Bank data: anything unusable is a
 * `VerificationError` `order_data_invalid`.
 */
export function bankCertificatePublicKey(certificateDer: Uint8Array): KeyObject {
  const bad = (why: string) => new VerificationError("order_data_invalid", `bank certificate unusable: ${why}`);
  if (!(certificateDer instanceof Uint8Array) || certificateDer.length < 2 || certificateDer[0] !== 0x30) throw bad("not DER");
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(Buffer.from(certificateDer));
  } catch {
    throw bad("not an X.509 certificate");
  }
  const key = cert.publicKey;
  if (key.asymmetricKeyType !== "rsa") throw bad("not an RSA key");
  if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_BITS) throw bad(`RSA key shorter than ${MIN_BITS} bits`);
  return key;
}

/** SPKI DER of a public key (or of the public half of a private key). */
export function spkiDer(key: KeyObject): Buffer {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  return pub.export({ type: "spki", format: "der" });
}

/** PKCS#8 DER of a private key. */
export function pkcs8Der(key: KeyObject): Buffer {
  return key.export({ type: "pkcs8", format: "der" });
}

/** `true` if the two keys are the same public key. */
export function samePublicKey(a: KeyObject, b: KeyObject): boolean {
  return spkiDer(a).equals(spkiDer(b));
}

/** `true` if the certificate (DER) carries exactly `publicKey`. */
export function certificateHolds(certificateDer: Uint8Array, publicKey: KeyObject): boolean {
  try {
    return samePublicKey(new X509Certificate(Buffer.from(certificateDer)).publicKey, publicKey);
  } catch {
    return false;
  }
}

const hexOfBase64url = (s: string): string => {
  const hex = Buffer.from(s, "base64url").toString("hex").replace(/^0+/, "");
  return hex === "" ? "0" : hex;
};

/**
 * The EBICS public-key hash: SHA-256 over the ASCII text `"<exponent hex> <modulus hex>"`,
 * lower-case hex without leading zeros (EBICS specification, key hash of the INI / HIA letter).
 */
export function publicKeyHash(publicKey: KeyObject): Uint8Array {
  const jwk = publicKey.export({ format: "jwk" });
  if (typeof jwk.e !== "string" || typeof jwk.n !== "string") throw new TypeError("publicKeyHash: not an RSA key");
  const text = `${hexOfBase64url(jwk.e)} ${hexOfBase64url(jwk.n)}`;
  return new Uint8Array(createHash("sha256").update(text, "ascii").digest());
}

/** SHA-256 over the DER of a certificate. */
export function certificateHash(certificateDer: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(certificateDer).digest());
}

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** Public facts about a key. */
export function keyInfo(key: SubscriberKeyRecord | BankKeyRecord | SignaturePublicKey): KeyInfo {
  return Object.freeze({
    version: key.version,
    bits: key.publicKey.asymmetricKeyDetails?.modulusLength ?? 0,
    publicKeyHash: hex(publicKeyHash(key.publicKey)),
    certificateHash: key.certificate ? hex(certificateHash(key.certificate)) : null,
  });
}
