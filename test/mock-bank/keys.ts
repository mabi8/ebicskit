/**
 * Key material and payloads of a mock-bank scenario: resolves {@link MockKeySource} and
 * {@link MockPayload} into `node:crypto` keys and bytes.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { readFile } from "node:fs/promises";
import { loadKeyIndex, loadKeyPem } from "../oracle/vectors.js";
import type { MockKeySource, MockPayload } from "../harness/mock-bank.js";
import { pemToDer, selfSignedCertificate } from "./crypto.js";

export const FIXTURES_URL = new URL("../fixtures/", import.meta.url);

/** A key pair the bank holds, with the certificate it would deliver in HPB. */
export interface BankKey {
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
  readonly certificateDer: Buffer;
}

function fixturePath(rel: string): URL {
  if (rel.startsWith("/") || rel.split(/[\\/]/).includes("..")) throw new Error(`fixture path must stay under test/fixtures/: ${rel}`);
  return new URL(rel, FIXTURES_URL);
}

/** Resolves a key source. A vector key comes with its committed certificate; others get a self-signed one. */
export async function resolveKey(source: MockKeySource, commonName: string): Promise<BankKey> {
  if ("vectorKey" in source) {
    const privateKey = createPrivateKey(await loadKeyPem(source.vectorKey));
    const entry = (await loadKeyIndex()).keys.find((k) => k.name === source.vectorKey);
    if (!entry) throw new Error(`unknown vector key ${source.vectorKey}`);
    return { privateKey, publicKey: createPublicKey(privateKey), certificateDer: pemToDer(entry.certificate) };
  }
  let privateKey: KeyObject;
  if ("fixture" in source) {
    privateKey = createPrivateKey(await readFile(fixturePath(source.fixture), "utf8"));
  } else {
    if (![2048, 3072, 4096].includes(source.generate.bits)) throw new Error(`unsupported key size ${source.generate.bits}`);
    privateKey = generateKeyPairSync("rsa", { modulusLength: source.generate.bits }).privateKey;
  }
  return { privateKey, publicKey: createPublicKey(privateKey), certificateDer: selfSignedCertificate(privateKey, commonName) };
}

/** `n` deterministic pseudo-random bytes: SHA-256 over (seed, counter) blocks. */
export function seededBytes(seed: number, n: number): Buffer {
  const out = Buffer.alloc(n);
  let off = 0;
  for (let i = 0; off < n; i++) {
    const block = createHash("sha256").update(`ebicskit-mock-bank/${seed}/${i}`).digest();
    off += block.copy(out, off);
  }
  return out;
}

export async function resolvePayload(p: MockPayload): Promise<Buffer> {
  if ("fixture" in p) return readFile(fixturePath(p.fixture));
  if ("text" in p) return Buffer.from(p.text, "utf8");
  if ("base64" in p) return Buffer.from(p.base64, "base64");
  if (!Number.isInteger(p.random.bytes) || p.random.bytes < 0) throw new Error("random payload size must be a non-negative integer");
  return seededBytes(p.random.seed, p.random.bytes);
}
