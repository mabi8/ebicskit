/**
 * Live cross-verification against node:crypto, both directions, at 2048 / 3072 / 4096 bits.
 * The oracle runs UNSEEDED here (real randomness), unlike the vector generator.
 *
 * D's acceptance: `verify-a006` accepts node:crypto PSS signatures at all three sizes.
 */
import { constants, createHash, createPrivateKey, createPublicKey, publicEncrypt, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { deflateSync, inflateSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { aesDecrypt, aesEncrypt, pkcs1Decrypt } from "./det.js";
import { okOutput, startOracle, type OracleSession } from "./oracle.js";
import { testKeyPem } from "./test-keys.js";
import { loadVectors } from "./vectors.js";

const SIZES = [2048, 3072, 4096] as const;
const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
const unb64 = (s: string): Buffer => Buffer.from(s, "base64");
const priv = (name: string): KeyObject => createPrivateKey(testKeyPem(name));
const pub = (name: string): KeyObject => createPublicKey(priv(name));

let oracle: OracleSession;
beforeAll(async () => {
  oracle = await startOracle();
});
afterAll(async () => {
  await oracle?.close();
});

describe.each(SIZES)("%i-bit keys", (bits) => {
  const a = `rsa-${bits}-a`;
  const x = `rsa-${bits}-b`;
  const e = `rsa-${bits}-c`;
  const data = randomBytes(777);

  test("A006: node:crypto PSS (salt 32) → PHP verify-a006 accepts; a flipped bit is refused", async () => {
    for (const saltLength of [32, constants.RSA_PSS_SALTLEN_DIGEST]) {
      const sig = sign("sha256", data, { key: priv(a), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength });
      const r = okOutput(await oracle.run({ v: 1, command: "verify-a006", input: { publicKey: a, data: b64(data), signature: b64(sig) } }));
      expect(r.valid).toBe(true);
      sig[5] = (sig[5]!) ^ 1;
      const bad = okOutput(await oracle.run({ v: 1, command: "verify-a006", input: { publicKey: a, data: b64(data), signature: b64(sig) } }));
      expect(bad.valid).toBe(false);
    }
  });

  test("A006: node:crypto PSS with salt 20 is refused (A006 means salt 32)", async () => {
    const sig = sign("sha256", data, { key: priv(a), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 20 });
    const r = okOutput(await oracle.run({ v: 1, command: "verify-a006", input: { publicKey: a, data: b64(data), signature: b64(sig) } }));
    expect(r.valid).toBe(false);
  });

  test("A006: PHP sign-a006 → node:crypto verifies (salt 32); unseeded signatures differ", async () => {
    const one = okOutput(await oracle.run({ v: 1, command: "sign-a006", input: { privateKey: a, data: b64(data) } }));
    const two = okOutput(await oracle.run({ v: 1, command: "sign-a006", input: { privateKey: a, data: b64(data) } }));
    expect(one.signature).not.toBe(two.signature);
    for (const s of [one.signature, two.signature]) {
      expect(verify("sha256", data, { key: pub(a), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, unb64(s))).toBe(true);
    }
  });

  test("X002: PHP sign-x002 equals node:crypto RSASSA-PKCS1-v1_5 byte for byte; PHP verifies node's", async () => {
    const php = okOutput(await oracle.run({ v: 1, command: "sign-x002", input: { privateKey: x, data: b64(data) } }));
    const node = sign("sha256", data, priv(x));
    expect(php.signature).toBe(b64(node));
    const v = okOutput(await oracle.run({ v: 1, command: "verify-x002", input: { publicKey: x, data: b64(data), signature: b64(node) } }));
    expect(v.valid).toBe(true);
  });

  test("E002: PHP wrap → node unwraps (strict PKCS#1 v1.5, AES-128-CBC, zlib)", async () => {
    const key = randomBytes(16);
    const w = okOutput(await oracle.run({ v: 1, command: "wrap-e002", input: { publicKey: e, transactionKey: b64(key), data: b64(data), compress: true } }));
    const k2 = pkcs1Decrypt(priv(e), unb64(w.encryptedTransactionKey));
    expect(k2.equals(key)).toBe(true);
    expect(inflateSync(aesDecrypt(k2, unb64(w.encryptedData))).equals(data)).toBe(true);
    // The symmetric part is deterministic: node's AES of PHP's zlib output gives the same bytes.
    expect(aesEncrypt(key, aesDecrypt(key, unb64(w.encryptedData))).equals(unb64(w.encryptedData))).toBe(true);
  });

  test("E002: node wrap (publicEncrypt PKCS#1 v1.5, random padding) → PHP unwraps", async () => {
    const key = randomBytes(16);
    const encKey = publicEncrypt({ key: pub(e), padding: constants.RSA_PKCS1_PADDING }, key);
    const encData = aesEncrypt(key, deflateSync(data));
    const u = okOutput(
      await oracle.run({ v: 1, command: "unwrap-e002", input: { privateKey: e, encryptedTransactionKey: b64(encKey), encryptedData: b64(encData), decompress: true } }),
    );
    expect(u.transactionKey).toBe(b64(key));
    expect(u.data).toBe(b64(data));
  });
});

describe("committed build-request vectors, re-checked against the oracle and node:crypto", () => {
  test.each(["h005", "h004"])("%s: SignatureValue verifies (node:crypto) and DigestValue = SHA-256 of the oracle's authenticate C14N", async (suite) => {
    const f = await loadVectors("build-request", suite);
    let signed = 0;
    for (const c of f.cases) {
      const o = c.output;
      if (o.signatureValue === undefined) continue;
      signed++;
      const xKey = c.input.keys.authentication?.privateKey;
      expect(xKey, c.name).toBeDefined();
      expect(verify("sha256", unb64(o.signedInfoC14n ?? ""), pub(xKey!), unb64(o.signatureValue)), c.name).toBe(true);
      const auth = okOutput(await oracle.run({ v: 1, command: "c14n", input: { xml: o.xml, mode: "authenticate" } }));
      expect(createHash("sha256").update(unb64(auth.canonical)).digest("base64"), c.name).toBe(o.digestValue);
    }
    expect(signed).toBeGreaterThan(10);
  });
});
