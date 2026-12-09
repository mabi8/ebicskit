/**
 * Shared pieces of the VEU contract tests (V0). Not a test file itself.
 *
 * ## Pending tests — how the integration agent knows
 *
 * The § 1 contract tests are written before the code they test. Each is declared with
 * {@link pending}, which names the package(s) that turn it green and prefixes its title with
 * `[VEU-PENDING <owner>]`:
 *
 * - **Default run** (`npm test`): a pending test runs as `test.fails` — it *executes*, and the suite
 *   stays green only while it fails. So every wave-1 package can keep `npm run check` green on the
 *   V0 base, and **a pending test that starts to pass turns the suite red**: that is the signal for
 *   its owner (or integration) to flip it from `pending(...)` to a plain `test(...)`.
 * - **Strict run** (`VEU_STRICT=1 npm test`): pending tests run as plain tests and are red until
 *   their owner lands — the view the integration agent and QA use. After integration no `pending`
 *   may remain (`grep -rn "pending(" test/contracts/veu-*.test.ts` is empty).
 *
 * Nothing is skipped: there is no `skip`, `todo` or `only` in these files.
 */
import { createHash, webcrypto } from "node:crypto";
import { test } from "vitest";
import type { Keyring, Profile, Transport, TransportRequest } from "../../src/index.js";

/** `VEU_STRICT=1`: pending tests run as plain tests. */
export const VEU_STRICT = process.env.VEU_STRICT === "1";

/** A test that must fail until `owner` lands (see the file header). */
export function pending(owner: string, title: string, fn: () => Promise<void> | void, timeout = 120_000): void {
  const name = `[VEU-PENDING ${owner}] ${title}`;
  if (VEU_STRICT) test(name, fn, timeout);
  else test.fails(name, fn, timeout);
}

/** A transport that records every post and never answers: anything that reaches it is a finding. */
export interface CountingTransport extends Transport {
  readonly posts: TransportRequest[];
}

export function countingTransport(): CountingTransport {
  const posts: TransportRequest[] = [];
  return {
    posts,
    post(request) {
      posts.push(request);
      return Promise.reject(new Error("no network in a contract test"));
    },
  };
}

export const sha256 = (data: Uint8Array): Uint8Array => new Uint8Array(createHash("sha256").update(data).digest());

/**
 * An external signer as a browser would hold it: an RSA key made and used through WebCrypto only.
 * The private key never leaves this object; the library gets SPKI and the certificate.
 */
export interface ExternalSigner {
  /** SPKI DER of the public key. */
  readonly spki: Uint8Array;
  /** A006: RSASSA-PSS, SHA-256, salt 32, over `message` (for an order: the 32-byte digest). */
  signA006(message: Uint8Array): Promise<Uint8Array>;
  /** RSASSA-PKCS1-v1_5 with SHA-256 (the certificate's `sha256WithRSAEncryption`). */
  signPkcs1(message: Uint8Array): Promise<Uint8Array>;
}

export async function externalSigner(bits = 2048): Promise<ExternalSigner> {
  const { subtle } = webcrypto;
  const pair = await subtle.generateKey(
    { name: "RSA-PSS", modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = await subtle.exportKey("pkcs8", pair.privateKey);
  // A WebCrypto key is bound to one algorithm: the certificate's PKCS#1 v1.5 signature needs the
  // same key material imported a second time. (A consumer whose key is non-extractable must keep
  // the wrapped key material and import it twice the same way.)
  const pkcs1Key = await subtle.importKey("pkcs8", pkcs8, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const spki = new Uint8Array(await subtle.exportKey("spki", pair.publicKey));
  return {
    spki,
    signA006: async (message) => new Uint8Array(await subtle.sign({ name: "RSA-PSS", saltLength: 32 }, pair.privateKey, message)),
    signPkcs1: async (message) => new Uint8Array(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, pkcs1Key, message)),
  };
}

/** A small H005 profile for the contract tests (synthetic; one download, one upload role). */
export const veuTestProfile = {
  id: "veu-contract",
  label: "VEU contract test",
  sources: [{ id: "s", title: "synthetic", url: "https://example.org", version: "1" }],
  protocols: ["H005"],
  keyManagement: { H005: "x509-self-signed" },
  letter: { hash: { H005: "certificate" }, langs: ["en"] },
  roles: {
    "statement.camt053": {
      direction: "download",
      description: "end-of-day statement",
      h005: { service: "EOP", msgName: "camt.053", container: "ZIP" },
      status: "spec",
      source: { ref: "s", locator: "p. 1" },
    },
    "payment.sepa": {
      direction: "upload",
      description: "SEPA credit transfer",
      h005: { service: "SCT", msgName: "pain.001" },
      status: "unverified",
      source: { ref: "s", locator: "p. 2" },
    },
  },
} as const satisfies Profile;

/** Client options with synthetic IDs, the given keyring and a counting transport. */
export function clientOptions(keyring: Keyring, transport: Transport) {
  return {
    host: { url: "https://bank.invalid/ebics", hostId: "HOSTID01" },
    subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
    protocol: "H005" as const,
    profile: veuTestProfile,
    keyring,
    transport,
    onKeyringChange: () => undefined,
  };
}
