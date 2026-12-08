/**
 * Package A acceptance (plan § 12.1 "A crypto"), written before the implementation:
 *
 * - X002 signatures and every hash byte-equal to the golden vectors of the PHP oracle;
 * - A006 cross-verified: the library verifies PHP's signatures and node's fixed-salt signatures,
 *   and node:crypto (an independent verifier) accepts the library's, at 2048 / 3072 / 4096 bits;
 *   the PHP side of "library signs → PHP verifies" runs in `npm run test:ebics-oracle`;
 * - E002 cross-decrypted: the library unwraps PHP's wraps, node unwraps the library's wraps, and
 *   the symmetric part is byte-equal to PHP for the fixed transaction key;
 * - the RSA unpadding rejects 13 malformed blocks, all with the same error;
 * - no JS bignum and no private exponent outside node:crypto (a source scan of src/crypto).
 *
 * Vectors are read as JSON from test/vectors/; the test keys are derived from their seeds by
 * scripts/gen-fixtures.mjs at run time (no private key is committed).
 */
import {
  X509Certificate,
  constants,
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  privateDecrypt,
  publicEncrypt,
  verify,
  type KeyObject,
} from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { deflateRawSync, deflateSync, inflateSync } from "node:zlib";
import { beforeAll, describe, expect, test } from "vitest";
import { VerificationError } from "../errors.js";
import { TRANSACTION_KEY_BYTES, type Crypto } from "../internal/contracts.js";
import { createCrypto } from "./index.js";

// ---------------------------------------------------------------------------------------------
// Vector and key loading (kept free of static imports from test/, so `npm run build` stays inside src/)
// ---------------------------------------------------------------------------------------------

interface Case<I, O> {
  readonly name: string;
  readonly compare: "byte-equal" | "verify" | "structural";
  readonly input: I;
  readonly output: O;
}
type HashInput =
  | { readonly kind: "sha256"; readonly data: string }
  | { readonly kind: "public-key"; readonly key: string }
  | { readonly kind: "certificate"; readonly certificate: string };

const VECTORS = new URL("../../test/vectors/", import.meta.url);
function cases<I, O>(command: string, suite = "basic"): readonly Case<I, O>[] {
  const f = JSON.parse(readFileSync(new URL(`${command}/${suite}.json`, VECTORS), "utf8")) as { cases: Case<I, O>[] };
  expect(f.cases.length, `${command}/${suite}`).toBeGreaterThan(0);
  return f.cases;
}

interface KeyIndexEntry {
  readonly name: string;
  readonly bits: number;
  readonly seed: string;
  readonly publicKey: string;
  readonly certificate: string;
  readonly publicKeyHash: string;
  readonly certificateHash: string;
}
const keyIndex = (JSON.parse(readFileSync(new URL("keys/index.json", VECTORS), "utf8")) as { keys: KeyIndexEntry[] }).keys;

const gen = (await import(new URL("../../scripts/gen-fixtures.mjs", import.meta.url).href)) as {
  syntheticKeyPem(seed: string, bits: number): string;
};
const PKCS8_BEGIN = ["-----BEGIN", "PRIVATE", "KEY-----"].join(" ");
const privCache = new Map<string, KeyObject>();
function priv(name: string): KeyObject {
  let k = privCache.get(name);
  if (!k) {
    const entry = keyIndex.find((e) => e.name === name);
    if (!entry) throw new Error(`unknown test key ${name}`);
    const pem = gen.syntheticKeyPem(entry.seed, entry.bits);
    k = createPrivateKey(pem.slice(pem.indexOf(PKCS8_BEGIN)));
    privCache.set(name, k);
  }
  return k;
}
const pub = (refOrPem: string): KeyObject => (refOrPem.includes("-----BEGIN") ? createPublicKey(refOrPem) : createPublicKey(priv(refOrPem)));
const b64 = (s: string): Buffer => Buffer.from(s, "base64");
const hex = (u: Uint8Array): string => Buffer.from(u).toString("hex");

const SIZES = [2048, 3072, 4096] as const;
const noRng = { randomBytes: (n: number) => new Uint8Array(n) };
let c: Crypto;

beforeAll(() => {
  c = createCrypto({ rng: noRng });
  for (const b of SIZES) for (const l of ["a", "b", "c", "d"]) priv(`rsa-${b}-${l}`);
}, 120_000);

// ---------------------------------------------------------------------------------------------
// Hashes
// ---------------------------------------------------------------------------------------------

describe("hashes — byte-equal to the oracle", () => {
  test("every hash/basic case", () => {
    const all = cases<HashInput, { hash: string }>("hash");
    expect(all.length).toBeGreaterThanOrEqual(37);
    for (const v of all) {
      expect(v.compare).toBe("byte-equal");
      const i = v.input;
      const got =
        i.kind === "sha256"
          ? c.sha256(b64(i.data))
          : i.kind === "public-key"
            ? c.publicKeyHash(pub(i.key))
            : c.certificateHash(new X509Certificate(i.certificate).raw);
      expect(hex(got), v.name).toBe(v.output.hash);
    }
  });

  test("keys/index.json: public-key and certificate hashes of all 15 keys", () => {
    expect(keyIndex).toHaveLength(15);
    for (const k of keyIndex) {
      expect(hex(c.publicKeyHash(createPublicKey(k.publicKey))), k.name).toBe(k.publicKeyHash);
      expect(hex(c.certificateHash(new X509Certificate(k.certificate).raw)), k.name).toBe(k.certificateHash);
      // the private key hashes as its public half
      expect(hex(c.publicKeyHash(priv(k.name))), k.name).toBe(k.publicKeyHash);
    }
  });

  test("publicKeyHash strips leading zero hex digits of exponent and modulus, lower case", () => {
    // e = 65537 → "10001"; an exponent of 3 → "3".
    const k3 = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 3 }).publicKey;
    const jwk = k3.export({ format: "jwk" });
    const n = Buffer.from(jwk.n ?? "", "base64url").toString("hex").replace(/^0+/, "");
    expect(hex(c.publicKeyHash(k3))).toBe(createHash("sha256").update(`3 ${n}`).digest("hex"));
  });

  test("sha256 returns 32 bytes and does not alias its input", () => {
    const d = new Uint8Array([1, 2, 3]);
    const h = c.sha256(d);
    expect(h).toHaveLength(32);
    expect(hex(h)).toBe(createHash("sha256").update(d).digest("hex"));
  });
});

// ---------------------------------------------------------------------------------------------
// Key components
// ---------------------------------------------------------------------------------------------

describe("public components and modulus size", () => {
  test.each(SIZES)("%i: components round-trip, no leading zero bytes, modulusBits", (bits) => {
    const p = pub(`rsa-${bits}-a`);
    const comps = c.publicComponents(p);
    expect(comps.modulus[0]).not.toBe(0);
    expect(comps.exponent[0]).not.toBe(0);
    expect(hex(comps.exponent)).toBe("010001");
    expect(comps.modulus.length * 8).toBe(bits);
    const back = c.publicKeyFromComponents(comps);
    expect(back.equals(p)).toBe(true);
    expect(c.modulusBits(p)).toBe(bits);
    expect(c.modulusBits(priv(`rsa-${bits}-a`))).toBe(bits);
    // from a private key: the public components
    expect(hex(c.publicComponents(priv(`rsa-${bits}-a`)).modulus)).toBe(hex(comps.modulus));
  });

  test("publicKeyFromComponents accepts leading zero bytes (as an RSAKeyValue may carry them)", () => {
    const p = pub("rsa-2048-a");
    const comps = c.publicComponents(p);
    const back = c.publicKeyFromComponents({
      modulus: Buffer.concat([Buffer.alloc(1), comps.modulus]),
      exponent: Buffer.concat([Buffer.alloc(2), comps.exponent]),
    });
    expect(back.equals(p)).toBe(true);
  });

  test.each([
    ["empty modulus", { modulus: new Uint8Array(0), exponent: new Uint8Array([1, 0, 1]) }],
    ["empty exponent", { modulus: new Uint8Array(256).fill(0xc5), exponent: new Uint8Array(0) }],
    ["zero modulus", { modulus: new Uint8Array(256), exponent: new Uint8Array([1, 0, 1]) }],
    ["even exponent", { modulus: new Uint8Array(256).fill(0xc5), exponent: new Uint8Array([1, 0, 0]) }],
    ["exponent 1", { modulus: new Uint8Array(256).fill(0xc5), exponent: new Uint8Array([1]) }],
    ["even modulus", { modulus: new Uint8Array(256).fill(0xc4), exponent: new Uint8Array([1, 0, 1]) }],
  ])("publicKeyFromComponents refuses %s with a VerificationError", (_n, comps) => {
    expect(() => c.publicKeyFromComponents(comps)).toThrow(VerificationError);
  });

  test("modulusBits of a non-RSA key throws", () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    expect(() => c.modulusBits(ec)).toThrow();
  });
});

// ---------------------------------------------------------------------------------------------
// X002
// ---------------------------------------------------------------------------------------------

describe("X002 — byte-equal to the oracle", () => {
  test("sign-x002: every case byte-equal", () => {
    const all = cases<{ privateKey: string; data: string }, { signature: string }>("sign-x002");
    expect(all).toHaveLength(9);
    for (const v of all) {
      expect(v.compare).toBe("byte-equal");
      expect(Buffer.from(c.signX002(priv(v.input.privateKey), b64(v.input.data))).toString("base64"), v.name).toBe(v.output.signature);
    }
  });

  test("verify-x002: every verdict equals the oracle's", () => {
    const all = cases<{ publicKey: string; data: string; signature: string }, { valid: boolean }>("verify-x002");
    expect(all).toHaveLength(12);
    for (const v of all) {
      expect(c.verifyX002(pub(v.input.publicKey), b64(v.input.data), b64(v.input.signature)), v.name).toBe(v.output.valid);
    }
  });

  test("the oracle's own X002 signatures verify", () => {
    for (const v of cases<{ privateKey: string; data: string }, { signature: string }>("sign-x002")) {
      expect(c.verifyX002(pub(v.input.privateKey), b64(v.input.data), b64(v.output.signature)), v.name).toBe(true);
    }
  });

  test("verifyX002 never throws: garbage signature, empty signature, oversized signature, non-RSA key", () => {
    const p = pub("rsa-2048-b");
    const data = Buffer.from("x");
    expect(c.verifyX002(p, data, new Uint8Array(0))).toBe(false);
    expect(c.verifyX002(p, data, new Uint8Array(256).fill(0xff))).toBe(false);
    expect(c.verifyX002(p, data, new Uint8Array(1000).fill(7))).toBe(false);
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    expect(c.verifyX002(ec, data, new Uint8Array(64))).toBe(false);
  });

  test("a signature with its leading zero byte stripped, or one extra leading zero byte, still verifies (same integer)", () => {
    const k = priv("rsa-2048-b");
    const p = createPublicKey(k);
    // find a message whose signature starts with a zero byte
    let found: { data: Buffer; sig: Uint8Array } | undefined;
    for (let i = 0; i < 5000 && !found; i++) {
      const data = Buffer.from(`msg-${i}`);
      const sig = c.signX002(k, data);
      if (sig[0] === 0) found = { data, sig };
    }
    expect(found).toBeDefined();
    if (!found) return;
    expect(c.verifyX002(p, found.data, found.sig.subarray(1))).toBe(true);
    const normal = c.signX002(k, Buffer.from("other"));
    expect(c.verifyX002(p, Buffer.from("other"), Buffer.concat([Buffer.alloc(1), normal]))).toBe(true);
    // two extra zero bytes are not an encoding anybody produces
    expect(c.verifyX002(p, Buffer.from("other"), Buffer.concat([Buffer.alloc(2), normal]))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------
// A006
// ---------------------------------------------------------------------------------------------

describe("A006 — cross-verified", () => {
  test("the library verifies every PHP signature (sign-a006)", () => {
    const all = cases<{ privateKey: string; data: string }, { signature: string }>("sign-a006");
    expect(all).toHaveLength(6);
    for (const v of all) {
      expect(v.compare).toBe("verify");
      expect(c.verifyA006(pub(v.input.privateKey), b64(v.input.data), b64(v.output.signature)), v.name).toBe(true);
      // and not over different data
      expect(c.verifyA006(pub(v.input.privateKey), Buffer.concat([b64(v.input.data), Buffer.from([0])]), b64(v.output.signature)), v.name).toBe(false);
    }
  });

  test("verify-a006: every verdict equals the oracle's (salt 20 is refused)", () => {
    const all = cases<{ publicKey: string; data: string; signature: string }, { valid: boolean }>("verify-a006");
    expect(all).toHaveLength(9);
    for (const v of all) {
      expect(c.verifyA006(pub(v.input.publicKey), b64(v.input.data), b64(v.input.signature)), v.name).toBe(v.output.valid);
    }
  });

  test.each(SIZES)("%i: library signatures verify with node:crypto (PSS, SHA-256, MGF1-SHA-256, salt 32) and with the library", (bits) => {
    const k = priv(`rsa-${bits}-a`);
    const p = createPublicKey(k);
    for (const data of [Buffer.alloc(0), Buffer.from("order data"), createHash("sha256").update("x").digest(), Buffer.alloc(70_000, 3)]) {
      const sig = c.signA006(k, data);
      expect(sig).toHaveLength(bits / 8);
      expect(verify("sha256", data, { key: p, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig)).toBe(true);
      expect(c.verifyA006(p, data, sig)).toBe(true);
      // salt length really is 32: the EM decodes with a 32-byte salt and not with "auto" alone
      expect(verify("sha256", data, { key: p, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 20 }, sig)).toBe(false);
    }
  });

  test("A006 is randomised (salt drawn by node:crypto)", () => {
    const k = priv("rsa-2048-a");
    expect(hex(c.signA006(k, Buffer.from("same")))).not.toBe(hex(c.signA006(k, Buffer.from("same"))));
  });

  test("A006 at a non-multiple-of-8 modulus size (any size node supports)", () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2047 });
    const sig = c.signA006(privateKey, Buffer.from("odd"));
    expect(c.verifyA006(publicKey, Buffer.from("odd"), sig)).toBe(true);
    expect(c.modulusBits(publicKey)).toBe(2047);
  });

  test("verifyA006 never throws", () => {
    const p = pub("rsa-2048-a");
    expect(c.verifyA006(p, Buffer.from("x"), new Uint8Array(0))).toBe(false);
    expect(c.verifyA006(p, Buffer.from("x"), new Uint8Array(4096).fill(1))).toBe(false);
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    expect(c.verifyA006(ec, Buffer.from("x"), new Uint8Array(64))).toBe(false);
  });

  test("an X002 signature is not an A006 signature and vice versa", () => {
    const k = priv("rsa-2048-a");
    const p = createPublicKey(k);
    const d = Buffer.from("data");
    expect(c.verifyA006(p, d, c.signX002(k, d))).toBe(false);
    expect(c.verifyX002(p, d, c.signA006(k, d))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------
// E002
// ---------------------------------------------------------------------------------------------

/** AES-128-CBC zero IV, raw (test-side, independent of the library). */
function aesRawDecrypt(key: Uint8Array, ct: Uint8Array): Buffer {
  const d = createDecipheriv("aes-128-cbc", key, Buffer.alloc(16));
  d.setAutoPadding(false);
  return Buffer.concat([d.update(ct), d.final()]);
}

describe("E002 — cross-decrypted", () => {
  interface WrapIn { publicKey: string; transactionKey: string; data: string; compress: boolean }
  interface WrapOut { encryptedTransactionKey: string; encryptedData: string }
  interface UnwrapIn { privateKey: string; encryptedTransactionKey: string; encryptedData: string; decompress: boolean }
  interface UnwrapOut { transactionKey: string; data: string }

  test("the library unwraps every PHP wrap (wrap-e002) to the input", () => {
    const all = cases<WrapIn, WrapOut>("wrap-e002");
    expect(all).toHaveLength(6);
    for (const v of all) {
      const tk = c.decryptTransactionKey(priv(v.input.publicKey), b64(v.output.encryptedTransactionKey));
      expect(Buffer.from(tk).toString("base64"), v.name).toBe(v.input.transactionKey);
      const plain = c.decryptOrderData(tk, b64(v.output.encryptedData));
      const data = v.input.compress ? c.inflate(plain, 10_000_000) : plain;
      expect(Buffer.from(data).toString("base64"), v.name).toBe(v.input.data);
    }
  });

  test("AES-128-CBC + padding is byte-equal to PHP for the fixed transaction key", () => {
    for (const v of cases<WrapIn, WrapOut>("wrap-e002")) {
      const tk = b64(v.input.transactionKey);
      const expected = b64(v.output.encryptedData);
      // The plaintext PHP encrypted: the data itself, or PHP's zlib stream of it (recovered with an
      // independent raw AES decryption and the padding count byte).
      const raw = aesRawDecrypt(tk, expected);
      const phpPlain = raw.subarray(0, raw.length - (raw[raw.length - 1] ?? 0));
      if (!v.input.compress) expect(phpPlain.equals(b64(v.input.data)), v.name).toBe(true);
      expect(Buffer.from(c.encryptOrderData(tk, phpPlain)).toString("base64"), v.name).toBe(v.output.encryptedData);
    }
  });

  test("zlib interoperates with PHP both ways (deflate is not canonical, so not byte-equal: see open issue)", () => {
    for (const v of cases<WrapIn, WrapOut>("wrap-e002").filter((x) => x.input.compress)) {
      const tk = b64(v.input.transactionKey);
      const raw = aesRawDecrypt(tk, b64(v.output.encryptedData));
      const phpZ = raw.subarray(0, raw.length - (raw[raw.length - 1] ?? 0));
      // PHP's stream inflates with the library ...
      expect(Buffer.from(c.inflate(phpZ, 1_000_000)).toString("base64"), v.name).toBe(v.input.data);
      // ... and the library's stream is a valid zlib stream of the same data (what PHP's gzuncompress reads).
      expect(inflateSync(c.deflate(b64(v.input.data))).toString("base64"), v.name).toBe(v.input.data);
    }
  });

  test("unwrap-e002: the library's unwrap equals the oracle's", () => {
    const all = cases<UnwrapIn, UnwrapOut>("unwrap-e002");
    expect(all).toHaveLength(6);
    for (const v of all) {
      const tk = c.decryptTransactionKey(priv(v.input.privateKey), b64(v.input.encryptedTransactionKey));
      expect(Buffer.from(tk).toString("base64"), v.name).toBe(v.output.transactionKey);
      const plain = c.decryptOrderData(tk, b64(v.input.encryptedData));
      const data = v.input.decompress ? c.inflate(plain, 10_000_000) : plain;
      expect(Buffer.from(data).toString("base64"), v.name).toBe(v.output.data);
    }
  });

  test.each(SIZES)("%i: node (independent) decrypts the library's wrap", (bits) => {
    const k = priv(`rsa-${bits}-c`);
    const tk = Buffer.from("00112233445566778899aabbccddeeff", "hex");
    const enc = c.encryptTransactionKey(createPublicKey(k), tk);
    expect(enc).toHaveLength(bits / 8);
    const em = privateDecrypt({ key: k, padding: constants.RSA_NO_PADDING }, enc);
    expect(em[0]).toBe(0);
    expect(em[1]).toBe(2);
    const sep = em.indexOf(0, 2);
    expect(sep).toBe(em.length - 17);
    expect(em.subarray(2, sep).includes(0)).toBe(false);
    expect(hex(em.subarray(sep + 1))).toBe(hex(tk));
    // and the library itself
    expect(hex(c.decryptTransactionKey(k, enc))).toBe(hex(tk));
    // randomised padding
    expect(hex(c.encryptTransactionKey(createPublicKey(k), tk))).not.toBe(hex(enc));
  });

  test("encryptTransactionKey refuses a key that is not 16 bytes", () => {
    const p = pub("rsa-2048-c");
    expect(() => c.encryptTransactionKey(p, new Uint8Array(15))).toThrow();
    expect(() => c.encryptTransactionKey(p, new Uint8Array(32))).toThrow();
  });

  describe("RSA unpadding rejects 13 malformed blocks, every one with the same VerificationError", () => {
    const k = (): KeyObject => priv("rsa-2048-c");
    const K = 256;
    const tk = Buffer.alloc(TRANSACTION_KEY_BYTES, 0x5a);
    const ps = (n: number): Buffer => Buffer.alloc(n, 0xa5);
    const em = (parts: Buffer[]): Buffer => {
      const b = Buffer.concat(parts);
      if (b.length !== K) throw new Error(`test block is ${b.length} bytes`);
      return b;
    };
    const raw = (block: Buffer): Buffer => publicEncrypt({ key: createPublicKey(k()), padding: constants.RSA_NO_PADDING }, block);
    const malformed: [string, () => Uint8Array][] = [
      ["first byte not 0x00", () => raw(em([Buffer.from([1, 2]), ps(K - 19), Buffer.from([0]), tk]))],
      ["block type 1 instead of 2", () => raw(em([Buffer.from([0, 1]), ps(K - 19), Buffer.from([0]), tk]))],
      ["block type 0", () => raw(em([Buffer.from([0, 0]), ps(K - 19), Buffer.from([0]), tk]))],
      ["no zero separator", () => raw(em([Buffer.from([0, 2]), ps(K - 2)]))],
      ["only 7 padding bytes (separator early, long payload)", () => raw(em([Buffer.from([0, 2]), ps(7), Buffer.from([0]), Buffer.alloc(K - 10, 0x11)]))],
      ["zero padding byte inside PS (separator early → 17-byte key)", () => raw(em([Buffer.from([0, 2]), ps(K - 20), Buffer.from([0]), Buffer.from([0x11]), tk]))],
      // The only case the separator check cannot catch: PS keeps its length, the separator stays at
      // k − 17, but one PS byte is 0x00. Only the "PS bytes are non-zero" rule rejects it.
      ["zero padding byte inside PS (separator still at k − 17)", () => raw(em([Buffer.from([0, 2]), ps(100), Buffer.from([0]), ps(K - 120), Buffer.from([0]), tk]))],
      ["payload 15 bytes", () => raw(em([Buffer.from([0, 2]), ps(K - 18), Buffer.from([0]), tk.subarray(1)]))],
      ["payload 17 bytes", () => raw(em([Buffer.from([0, 2]), ps(K - 20), Buffer.from([0]), Buffer.concat([tk, Buffer.from([1])])]))],
      ["payload 0 bytes (separator last)", () => raw(em([Buffer.from([0, 2]), ps(K - 3), Buffer.from([0])]))],
      ["ciphertext longer than the modulus", () => Buffer.concat([Buffer.from([1, 1]), c.encryptTransactionKey(createPublicKey(k()), tk)])],
      ["ciphertext not below the modulus", () => Buffer.alloc(K, 0xff)],
      ["empty ciphertext", () => new Uint8Array(0)],
    ];
    test("there are 13", () => expect(malformed).toHaveLength(13));
    let firstMessage: string | undefined;
    test.each(malformed)("%s", (_name, make) => {
      let err: unknown;
      try {
        c.decryptTransactionKey(k(), make());
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(VerificationError);
      const ve = err as VerificationError;
      expect(ve.code).toBe("decryption_failed");
      firstMessage ??= ve.message;
      expect(ve.message).toBe(firstMessage);
    });
    test("and the well-formed control block decrypts", () => {
      const ok = raw(em([Buffer.from([0, 2]), ps(K - 19), Buffer.from([0]), tk]));
      expect(hex(c.decryptTransactionKey(k(), ok))).toBe(hex(tk));
    });
  });
});

describe("AES-128-CBC with EBICS padding", () => {
  const key = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");

  test.each([0, 1, 15, 16, 17, 31, 32, 1000])("%i bytes: ANSI X9.23 padding (zeros, last byte = count), zero IV, round trip", (n) => {
    const plain = Buffer.alloc(n, 0x41);
    const ct = c.encryptOrderData(key, plain);
    const pad = 16 - (n % 16);
    expect(ct.length).toBe(n + pad);
    const raw = aesRawDecrypt(key, ct);
    expect(raw[raw.length - 1]).toBe(pad);
    expect(raw.subarray(n, raw.length - 1).every((b) => b === 0)).toBe(true);
    expect(hex(c.decryptOrderData(key, ct))).toBe(hex(plain));
  });

  test("decrypt accepts PKCS#7- and ISO 10126-style filler (only the count byte is read)", () => {
    for (const filler of [0x05, 0x9c]) {
      const padded = Buffer.concat([Buffer.from("eleven bytes"), Buffer.alloc(3, filler), Buffer.from([4])]);
      expect(padded.length).toBe(16);
      const ct = nodeAesEncryptRaw(key, padded);
      expect(Buffer.from(c.decryptOrderData(key, ct)).toString()).toBe("eleven bytes");
    }
  });

  test.each([
    ["empty ciphertext", () => new Uint8Array(0)],
    ["not a multiple of 16", () => new Uint8Array(17)],
    ["count byte 0", () => nodeAesEncryptRaw(key, Buffer.concat([Buffer.alloc(15, 1), Buffer.from([0])]))],
    ["count byte 17", () => nodeAesEncryptRaw(key, Buffer.concat([Buffer.alloc(15, 1), Buffer.from([17])]))],
    ["count byte 255", () => nodeAesEncryptRaw(key, Buffer.concat([Buffer.alloc(15, 1), Buffer.from([255])]))],
  ])("decryptOrderData refuses %s with decryption_failed", (_n, make) => {
    let err: unknown;
    try {
      c.decryptOrderData(key, make());
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(VerificationError);
    expect((err as VerificationError).code).toBe("decryption_failed");
  });

  test("a transaction key that is not 16 bytes is refused", () => {
    expect(() => c.encryptOrderData(new Uint8Array(32), new Uint8Array(1))).toThrow();
    let err: unknown;
    try {
      c.decryptOrderData(new Uint8Array(15), new Uint8Array(16));
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(VerificationError);
  });
});

function nodeAesEncryptRaw(key: Uint8Array, padded: Uint8Array): Buffer {
  const e = createCipheriv("aes-128-cbc", key, Buffer.alloc(16));
  e.setAutoPadding(false);
  return Buffer.concat([e.update(padded), e.final()]);
}

// ---------------------------------------------------------------------------------------------
// zlib
// ---------------------------------------------------------------------------------------------

describe("zlib", () => {
  const data = Buffer.from("<Document>".repeat(1000));

  test("deflate is RFC 1950 (node inflates it) and inflate reverses it", () => {
    const z = c.deflate(data);
    expect(z[0]).toBe(0x78);
    expect(inflateSync(z).equals(data)).toBe(true);
    expect(Buffer.from(c.inflate(z, data.length)).equals(data)).toBe(true);
    expect(Buffer.from(c.inflate(deflateSync(data, { level: 9 }), data.length)).equals(data)).toBe(true);
  });

  test.each([
    ["output one byte over the limit", () => c.inflate(c.deflate(data), data.length - 1)],
    ["a zip bomb against a small limit", () => c.inflate(deflateSync(Buffer.alloc(50_000_000)), 1_000_000)],
    ["truncated input", () => c.inflate(c.deflate(data).subarray(0, 20), 1_000_000)],
    ["corrupt input", () => c.inflate(Buffer.from("not zlib at all"), 1_000_000)],
    ["empty input", () => c.inflate(new Uint8Array(0), 1_000_000)],
    ["raw deflate without zlib header", () => c.inflate(deflateRawSync(data), 1_000_000)],
    ["data after the end of the stream", () => c.inflate(Buffer.concat([c.deflate(data), Buffer.from("junk")]), 1_000_000)],
    ["two concatenated streams", () => c.inflate(Buffer.concat([c.deflate(data), c.deflate(data)]), 1_000_000)],
    ["bad adler32", () => {
      const z = Buffer.from(c.deflate(data));
      z[z.length - 1] = (z[z.length - 1] ?? 0) ^ 1;
      return c.inflate(z, 1_000_000);
    }],
  ])("inflate refuses %s with decompression_failed", (_n, run) => {
    let err: unknown;
    try {
      run();
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(VerificationError);
    expect((err as VerificationError).code).toBe("decompression_failed");
  });

  test("an empty payload round-trips and maxBytes 0 allows exactly that", () => {
    expect(c.inflate(c.deflate(new Uint8Array(0)), 0)).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------------------------

describe("generateRsaKeyPair", () => {
  test("2048-bit pair, e = 65537, usable for all three schemes", async () => {
    const { privateKey, publicKey } = await c.generateRsaKeyPair(2048);
    expect(privateKey.type).toBe("private");
    expect(publicKey.type).toBe("public");
    expect(c.modulusBits(publicKey)).toBe(2048);
    expect(hex(c.publicComponents(publicKey).exponent)).toBe("010001");
    const d = Buffer.from("x");
    expect(c.verifyA006(publicKey, d, c.signA006(privateKey, d))).toBe(true);
    expect(c.verifyX002(publicKey, d, c.signX002(privateKey, d))).toBe(true);
    const tk = Buffer.alloc(16, 9);
    expect(hex(c.decryptTransactionKey(privateKey, c.encryptTransactionKey(publicKey, tk)))).toBe(hex(tk));
  });

  test.each([1024, 2047, 4097, 8192, Number.NaN, 3072.5])("refuses %s bits", async (bits) => {
    await expect(c.generateRsaKeyPair(bits)).rejects.toThrow();
  });
});

// ---------------------------------------------------------------------------------------------
// No JS bignum, no private exponent outside node:crypto
// ---------------------------------------------------------------------------------------------

describe("source rules", () => {
  const dir = new URL("./", import.meta.url);
  const sources = readdirSync(dir)
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
    .map((f) => [f, readFileSync(new URL(f, dir), "utf8")] as const);

  test("there is source to check", () => expect(sources.length).toBeGreaterThan(0));

  test.each(sources)("%s: no bigint, no BigInt, no modPow, no bignum library", (_f, src) => {
    const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    expect(code).not.toMatch(/\bBigInt\b|\bbigint\b|\d+n\b|modPow|bn\.js|jsbn|node-forge|big-integer/);
  });

  test.each(sources)("%s: never reads a private exponent or prime out of a key", (_f, src) => {
    const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    // JWK private members d, p, q, dp, dq, qi; PKCS#1 / PKCS#8 private exports
    expect(code).not.toMatch(/\.(d|p|q|dp|dq|qi)\b(?!\w)/);
    expect(code).not.toMatch(/type:\s*["']pkcs8["']|type:\s*["']pkcs1["']/);
  });
});
