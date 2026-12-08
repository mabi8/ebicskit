/**
 * The mock bank's own crypto against the oracle's golden vectors (ebics-client-php). The bank's
 * code is independent of `src/crypto`; these vectors are what ties it to a real implementation.
 */
import { X509Certificate, createPrivateKey, createPublicKey } from "node:crypto";
import { describe, expect, test, vi } from "vitest";
import { loadKeyIndex, loadKeyPem, loadVectors } from "../oracle/vectors.js";
import {
  aesDecrypt,
  certificateHash,
  pemToDer,
  publicKeyFromComponents,
  publicKeyHash,
  rsaComponents,
  rsaDecryptKey,
  rsaEncryptKey,
  selfSignedCertificate,
  signX002,
  unwrapE002,
  verifyA006,
  verifyX002,
  wrapE002,
} from "./crypto.js";
import { parse, path, textOf } from "./xml.js";

// Deriving the 4096-bit test keys from their seeds takes seconds on a loaded machine.
vi.setConfig({ testTimeout: 60_000 });

const priv = async (name: string) => createPrivateKey(await loadKeyPem(name));
const pub = async (name: string) => createPublicKey(await priv(name));
const b64 = (s: string) => Buffer.from(s, "base64");

describe("key hashes equal the oracle's", async () => {
  const index = await loadKeyIndex();
  test.each(index.keys.map((k) => [k.name, k] as const))("%s", (_n, k) => {
    expect(publicKeyHash(createPublicKey(k.publicKey)).toString("hex")).toBe(k.publicKeyHash);
    expect(certificateHash(pemToDer(k.certificate)).toString("hex")).toBe(k.certificateHash);
    const { modulus, exponent } = rsaComponents(createPublicKey(k.publicKey));
    expect(publicKeyHash(publicKeyFromComponents(modulus, exponent)).toString("hex")).toBe(k.publicKeyHash);
  });
});

describe("X002", async () => {
  const signs = await loadVectors("sign-x002", "basic");
  test.each(signs.cases.map((c) => [c.name, c] as const))("sign %s byte-equal", async (_n, c) => {
    expect(signX002(await priv(c.input.privateKey), b64(c.input.data)).toString("base64")).toBe(c.output.signature);
  });
  const verifies = await loadVectors("verify-x002", "basic");
  test.each(verifies.cases.map((c) => [c.name, c] as const))("verify %s", async (_n, c) => {
    expect(verifyX002(await pub(c.input.publicKey), b64(c.input.data), b64(c.input.signature))).toBe(c.output.valid);
  });
});

describe("E002", async () => {
  const unwraps = await loadVectors("unwrap-e002", "basic");
  test.each(unwraps.cases.map((c) => [c.name, c] as const))("unwrap %s", async (_n, c) => {
    const key = await priv(c.input.privateKey);
    if (c.input.decompress) {
      const r = unwrapE002(key, b64(c.input.encryptedTransactionKey), b64(c.input.encryptedData));
      expect(r.transactionKey.toString("base64")).toBe(c.output.transactionKey);
      expect(r.data.toString("base64")).toBe(c.output.data);
    } else {
      const tk = rsaDecryptKey(key, b64(c.input.encryptedTransactionKey));
      expect(tk.toString("base64")).toBe(c.output.transactionKey);
      expect(aesDecrypt(tk, b64(c.input.encryptedData)).toString("base64")).toBe(c.output.data);
    }
  });
  const wraps = await loadVectors("wrap-e002", "basic");
  test.each(wraps.cases.filter((c) => c.input.compress).map((c) => [c.name, c] as const))("unwraps the oracle's wrap %s", async (_n, c) => {
    const name = typeof c.input.publicKey === "string" && !c.input.publicKey.includes("BEGIN") ? c.input.publicKey : "";
    const r = unwrapE002(await priv(name), b64(c.output.encryptedTransactionKey), b64(c.output.encryptedData));
    expect(r.data.toString("base64")).toBe(c.input.data);
    expect(r.transactionKey.toString("base64")).toBe(c.input.transactionKey);
  });
  test("own wrap round-trips; a broken block is refused", async () => {
    const key = await priv("rsa-2048-c");
    const tk = Buffer.alloc(16, 7);
    const w = wrapE002(createPublicKey(key), tk, Buffer.from("hello"));
    expect(unwrapE002(key, w.encryptedKey, w.encryptedData).data.toString()).toBe("hello");
    expect(() => rsaDecryptKey(key, rsaEncryptKey(createPublicKey(key), tk, true))).toThrow(/block type/);
  });
});

describe("A006 user signature, as the oracle builds BTU", async () => {
  const file = await loadVectors("build-request", "h005");
  const c = file.cases.find((x) => x.name === "h005-btu-sct-2048");
  test("SignatureData decrypts with the bank key and verifies over SHA-256 of the order data", async () => {
    if (!c?.input.params?.data) throw new Error("vector missing");
    const doc = parse(c.output.xml);
    const dt = path(doc.root, "body", "DataTransfer");
    const tk = rsaDecryptKey(await priv("rsa-2048-e"), b64(textOf(path(dt, "DataEncryptionInfo", "TransactionKey")) ?? ""));
    expect(tk.toString("base64")).toBe(c.input.params.transactionKey);
    const { inflateSync } = await import("node:zlib");
    const usd = parse(inflateSync(aesDecrypt(tk, b64(textOf(path(dt, "SignatureData")) ?? ""))));
    const sig = b64(textOf(path(usd.root, "OrderSignatureData", "SignatureValue")) ?? "");
    const data = b64(c.input.params.data);
    expect(verifyA006(await pub("rsa-2048-a"), data, sig)).toBe(true);
    expect(verifyA006(await pub("rsa-2048-a"), Buffer.concat([data, Buffer.from(" ")]), sig)).toBe(false);
  });
});

describe("self-signed certificates", () => {
  test("parse, verify with their own key, and are deterministic", async () => {
    const key = await priv("rsa-2048-d");
    const der = selfSignedCertificate(key, "MOCK BANK X002");
    const cert = new X509Certificate(der);
    expect(cert.verify(createPublicKey(key))).toBe(true);
    expect(cert.subject).toContain("MOCK BANK X002");
    expect(selfSignedCertificate(key, "MOCK BANK X002").equals(der)).toBe(true);
  });
});
