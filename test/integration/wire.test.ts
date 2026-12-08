/**
 * Int-1: the public keyring entry points reach the real key store (C) through
 * `src/internal/wire.ts`, and the client stays unwired until Int-3.
 */
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, test } from "vitest";
import { ClientError, createClient, createKeyring, importKeyring, openKeyring } from "../../src/index.js";
import { isInternalKeyring, NotImplementedError } from "../../src/internal/contracts.js";

const pkcs8 = (): string =>
  generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }).toString();

describe("wire (Int-1)", () => {
  test("createKeyring → seal → openKeyring round-trips through the real key store", async () => {
    const ring = await createKeyring({ passphrase: "correct horse" });
    expect(isInternalKeyring(ring)).toBe(true);
    const sealed = await ring.seal();
    expect(sealed).toBeInstanceOf(Uint8Array);
    const reopened = await openKeyring(sealed, { passphrase: "correct horse" });
    expect(isInternalKeyring(reopened)).toBe(true);
    await expect(openKeyring(sealed, { passphrase: "wrong" })).rejects.toSatisfy(
      (e: unknown) => e instanceof ClientError && e.code === "keyring_unlock_failed" && !e.sent,
    );
  }, 30_000);

  test("importKeyring takes PKCS#8 keys and seals", async () => {
    const ring = await importKeyring({
      passphrase: "p",
      subscriber: {
        signature: { privateKey: pkcs8() },
        authentication: { privateKey: pkcs8() },
        encryption: { privateKey: pkcs8() },
      },
    });
    expect(isInternalKeyring(ring)).toBe(true);
    expect((await ring.seal()).byteLength).toBeGreaterThan(0);
  }, 30_000);

  test("createClient is not wired before Int-3", () => {
    expect(() => createClient({} as never)).toThrow(NotImplementedError);
  });
});
