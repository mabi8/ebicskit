/**
 * The external signer of the VEU example: the one place that holds a private A006 key.
 *
 * This module does not import ebicskit, on purpose. In a real system the signer is somewhere else, a
 * browser holding a passkey-wrapped key, a hardware token, another service, and it hands the library
 * only what the library may have: the public key, a signature over the certificate's to-be-signed part
 * once, and a signature over each digest it chooses to sign. Here it is WebCrypto (`crypto.subtle`) in
 * the same process, so the example runs by itself.
 *
 * What "the signer decides" means: nothing in ebicskit calls `signA006` here. If this module is not
 * asked to sign, no order is released, whatever else the process holds.
 */
import { webcrypto } from "node:crypto";

const { subtle } = webcrypto;

/** What the outside world can ask of the signer. The private key is not on this interface. */
export interface ExternalSigner {
  /** The public key, SPKI DER. */
  readonly spki: Uint8Array;
  /** RSASSA-PKCS1-v1_5 with SHA-256: the signature of the self-signed certificate (`sha256WithRSAEncryption`). */
  signPkcs1(message: Uint8Array): Promise<Uint8Array>;
  /**
   * A006: RSASSA-PSS, SHA-256, MGF1 with SHA-256, salt length 32, over `message` exactly as given. For an
   * order, `message` is the 32-byte digest (`SignatureRequest.toBeSigned`); PSS hashes it once more, so do
   * not hash it first.
   */
  signA006(message: Uint8Array): Promise<Uint8Array>;
}

/** Makes a signer with a fresh RSA key. */
export async function createExternalSigner(bits = 2048): Promise<ExternalSigner> {
  const pair = await subtle.generateKey(
    { name: "RSA-PSS", modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  // A WebCrypto key is bound to one algorithm. The certificate is signed with PKCS#1 v1.5 and the
  // orders with PSS, so the same key material is imported a second time for the certificate. A signer
  // whose key cannot be exported keeps the wrapped key and imports it twice, the same way.
  const pkcs8 = await subtle.exportKey("pkcs8", pair.privateKey);
  const pkcs1 = await subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const pss = await subtle.importKey("pkcs8", pkcs8, { name: "RSA-PSS", hash: "SHA-256" }, false, ["sign"]);
  return {
    spki: new Uint8Array(await subtle.exportKey("spki", pair.publicKey)),
    signPkcs1: async (message) => new Uint8Array(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, pkcs1, message)),
    signA006: async (message) => new Uint8Array(await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, pss, message)),
  };
}
