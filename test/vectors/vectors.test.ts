/**
 * Soundness of the committed golden vectors, checked in the NORMAL suite with node:crypto only
 * (no PHP, no Docker). The packages that consume the vectors test the library against them; this
 * file tests the vectors themselves, so a vector that PHP and node:crypto would disagree on can
 * never be committed unnoticed.
 */
import { X509Certificate, constants, createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { beforeAll, describe, expect, test } from "vitest";
import type { OracleCommand } from "../harness/oracle.js";
import { aesDecrypt, pkcs1Decrypt } from "../oracle/det.js";
import { ACCOUNT_SHAPED } from "../oracle/generate.js";
import { REFERENCE_COMMIT, baseImage, patchInfo } from "../oracle/oracle.js";
import { testKeyPem, testKeySeed } from "../oracle/test-keys.js";
import { loadKeyIndex, loadVectors } from "../oracle/vectors.js";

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
  if (!d.isDirectory() || d.name === "keys") continue;
  for (const f of readdirSync(new URL(`${d.name}/`, dir))) if (f.endsWith(".json")) suites.push([d.name as OracleCommand, f.slice(0, -5)]);
}

describe("vector files", () => {
  test("all ten suites are present", () => {
    expect(suites.map(([c, s]) => `${c}/${s}`).sort()).toEqual([
      "build-request/h004", "build-request/h005", "c14n/ebics-fragments", "hash/basic", "sign-a006/basic",
      "sign-x002/basic", "unwrap-e002/basic", "verify-a006/basic", "verify-x002/basic", "wrap-e002/basic",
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
    const text = suites.map(([c, s]) => readFileSync(new URL(`${c}/${s}.json`, dir), "utf8")).join("\n");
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
