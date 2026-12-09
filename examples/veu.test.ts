/**
 * Acceptance of the VEU example (veu-plan § 6, package VR): the flow of examples/veu-external-signer.ts runs
 * against the mock bank, and the rule it teaches holds: the private A006 key lives in the signer module only.
 *
 * The VEU client is wired. The guard below stays: should createVeuClient ever throw NotImplementedError
 * again, the end-to-end test skips locally, saying so, and fails in CI, so "every example runs in CI
 * against the mock bank" cannot pass by skipping.
 */
import { createPublicKey, createVerify, createHash, constants } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, test } from "vitest";
import { openKeyring } from "ebicskit";
import { createVeuClient } from "ebicskit/veu";
import { externalKeyring, runVeu } from "./veu-external-signer.js";
import { createExternalSigner } from "./veu-signer.js";

const source = (name: string) => readFile(new URL(name, import.meta.url), "utf8");

async function veuIsWired(): Promise<boolean> {
  const signer = await createExternalSigner(2048);
  const keyring = await externalKeyring(signer, "USER0002");
  try {
    createVeuClient({
      host: { url: "https://bank.invalid/ebics", hostId: "HOSTID01" },
      subscriber: { partnerId: "PARTNER1", userId: "USER0002" },
      protocol: "H005",
      profile: (await import("ebicskit")).profiles.de,
      keyring,
      onKeyringChange: () => undefined,
    });
    return true;
  } catch (error) {
    if (error instanceof Error && error.name === "NotImplementedError") return false;
    throw error;
  }
}

const wired = await veuIsWired();
const inCi = (process.env.CI ?? "") !== "" && process.env.CI !== "false";
if (!wired) process.stderr.write("examples: createVeuClient is not wired yet (package VQ); the VEU end-to-end test is skipped\n");

test.runIf(!wired && inCi)("in CI, the VEU example may not be skipped: createVeuClient must be wired", () => {
  expect.fail("createVeuClient throws NotImplementedError (package VQ not wired); the VEU example did not run");
});

describe("the external signer of the example", () => {
  test("its A006 signature over a digest verifies under its public key with the A006 parameters (PSS, SHA-256, salt 32)", async () => {
    const signer = await createExternalSigner(2048);
    const digest = createHash("sha256").update("synthetic order data").digest();
    const signature = await signer.signA006(digest);
    const verify = createVerify("sha256"); // PSS hashes the 32 bytes once more: the message is the digest, not the order data
    verify.update(digest);
    expect(verify.verify({ key: createPublicKey({ key: Buffer.from(signer.spki), format: "der", type: "spki" }), padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature)).toBe(true);
  });

  test("the keyring made from it is sealed with an external key, and opens again", async () => {
    const signer = await createExternalSigner(2048);
    const keyring = await externalKeyring(signer, "USER0002");
    const reopened = await openKeyring(await keyring.seal(), { passphrase: "example passphrase, not a secret" });
    expect(reopened).toBeDefined();
  });

  test("the library cannot be handed the private key: the flow file has no key import, no signer call but the one it is given", async () => {
    const flow = await source("veu-external-signer.ts");
    expect(flow).not.toMatch(/createPrivateKey|importKey|privateKey|node:crypto/);
    expect((await source("veu-signer.ts")).includes('from "ebicskit"')).toBe(false);
  });
});

describe.skipIf(!wired)("the VEU example against the mock bank", () => {
  test("list, prepare, sign elsewhere, submit: the bank counts a valid signature and releases the order", { timeout: 120_000 }, async () => {
    const { io, results, bank } = await runVeu({ bits: 2048 });

    expect(results).toHaveLength(1);
    expect(results[0]?.sent).toBe(true);
    expect(io.lines.some((l) => l.includes("Bank keys: activated"))).toBe(true);

    // The bank verified the signature with its own cryptography, against the digest it stored.
    const hve = bank.log.find((e) => e.veu?.order === "HVE");
    expect(hve?.veu?.signatureValid).toBe(true);
    const entry = bank.veu.order("A001");
    expect(entry?.signatures).toHaveLength(1);
    expect(entry?.released).toBe(true);
  });
});
