/**
 * VEU adds keyring content version 2 (an external signature key). A version-1 keyring must behave
 * exactly as before (veu-plan § 5, "a version-1 keyring is byte-stable through open / seal").
 *
 * This test writes a version-1 keyring **by hand from the documented format** — the seal layout of
 * `src/keys/seal.ts`'s header and the content document of `src/keys/ring.ts`'s header — with its own
 * AES-256-GCM and scrypt on `node:crypto`, opens it through the public API, seals it again and
 * decrypts that with the same hand-written code. The content must come back byte for byte, and the
 * public state must not grow a VEU field. It passes on the V0 base and must keep passing after VA.
 */
import { createCipheriv, createDecipheriv, generateKeyPairSync, randomBytes, scryptSync } from "node:crypto";
import { describe, expect, test } from "vitest";
import { openKeyring } from "../../src/index.js";

const PASS = "v1-contract";
const LOG2N = 14; // the format's minimum: fast, still a valid version-1 blob

function sealV1(plaintext: Uint8Array): Uint8Array {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const header = Buffer.concat([Buffer.from("EBKR"), Buffer.from([1, 1, LOG2N, 8, 1, salt.length]), salt, iv]);
  const key = scryptSync(PASS, salt, 32, { N: 2 ** LOG2N, r: 8, p: 1 });
  const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  cipher.setAAD(header);
  return new Uint8Array(Buffer.concat([header, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]));
}

function openV1(sealed: Uint8Array): Uint8Array {
  const b = Buffer.from(sealed);
  expect(b.subarray(0, 4).toString("latin1")).toBe("EBKR");
  expect(b[4]).toBe(1); // still seal format version 1
  const saltLen = b[9] ?? 0;
  const headerLen = 10 + saltLen + 12;
  const salt = b.subarray(10, 10 + saltLen);
  const iv = b.subarray(10 + saltLen, headerLen);
  const key = scryptSync(PASS, salt, 32, { N: 2 ** (b[6] ?? 0), r: b[7] ?? 0, p: b[8] ?? 0, maxmem: 288 * 1024 * 1024 });
  const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  decipher.setAAD(b.subarray(0, headerLen));
  decipher.setAuthTag(b.subarray(b.length - 16));
  return new Uint8Array(Buffer.concat([decipher.update(b.subarray(headerLen, b.length - 16)), decipher.final()]));
}

const rsa = () => generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
const b64 = (b: Buffer): string => b.toString("base64");

function v1Content(withBank: boolean): Uint8Array {
  const [sig, auth, enc, bankAuth, bankEnc] = [rsa(), rsa(), rsa(), rsa(), rsa()];
  const pk = (k: typeof sig) => b64(k.privateKey.export({ type: "pkcs8", format: "der" }));
  const spki = (k: typeof sig) => b64(k.publicKey.export({ type: "spki", format: "der" }));
  // Field order as `serialize` in src/keys/ring.ts writes it (content version 1).
  const doc = {
    content: "ebicskit-keyring",
    version: 1,
    binding: { hostId: "HOSTID01", partnerId: "PARTNER1", userId: "USER0001" },
    subscriber: {
      signature: { version: "A006", privateKey: pk(sig), certificate: null },
      authentication: { version: "X002", privateKey: pk(auth), certificate: null },
      encryption: { version: "E002", privateKey: pk(enc), certificate: null },
    },
    initialisation: { iniSentAt: "2026-01-02T03:04:05.000Z", hiaSentAt: "2026-01-02T03:05:06.000Z" },
    bank: withBank
      ? {
          status: "activated",
          fetchedAt: "2026-01-03T00:00:00.000Z",
          activatedAt: "2026-01-04T00:00:00.000Z",
          authentication: { version: "X002", publicKey: spki(bankAuth), certificate: null },
          encryption: { version: "E002", publicKey: spki(bankEnc), certificate: null },
        }
      : null,
  };
  return new TextEncoder().encode(JSON.stringify(doc));
}

describe("a version-1 keyring is byte-stable through open / seal", { timeout: 120_000 }, () => {
  for (const withBank of [false, true]) {
    test(`content comes back byte for byte (${withBank ? "with activated bank keys" : "no bank keys"})`, async () => {
      const content = v1Content(withBank);
      const keyring = await openKeyring(sealV1(content), { passphrase: PASS });
      const again = openV1(await keyring.seal());
      expect(Buffer.from(again).equals(Buffer.from(content))).toBe(true);

      // And once more through a second open: still the same bytes.
      const reopened = await openKeyring(await keyring.seal(), { passphrase: PASS });
      expect(Buffer.from(openV1(await reopened.seal())).equals(Buffer.from(content))).toBe(true);
    });
  }

  test("its public state has no VEU field and reports the own (private) signature key as before", async () => {
    const keyring = await openKeyring(sealV1(v1Content(true)), { passphrase: PASS });
    const state = keyring.state;
    expect(state.formatVersion).toBe(1);
    expect("signatureExternal" in state.subscriber).toBe(false);
    expect(Object.keys(state.subscriber).sort()).toEqual(["authentication", "encryption", "hiaSentAt", "iniSentAt", "signature"]);
    expect(state.subscriber.signature?.version).toBe("A006");
    expect(state.bank.status).toBe("activated");
  });
});
