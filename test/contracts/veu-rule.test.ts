/**
 * The rule of the VEU feature (veu-plan § 1), as contract tests written before the code:
 *
 * > The library never signs a release. It forwards a signature made somewhere else.
 *
 * 1. A VEU client is created only from a keyring whose signature key is external; a keyring that
 *    holds a private A006 key is refused (`veu_needs_external_signer`).
 * 2. A keyring with an external signature key cannot `upload` (`external_signature_key`,
 *    `sent: false`).
 * 3. Nothing under `src/veu/**` imports `signA006` or reads a subscriber private signature key.
 * 4. The HVE request builders take a signature as bytes and have no key parameter (the type half
 *    is in `veu-api.test-d.ts`).
 *
 * Plus what makes 1–4 hold in practice: the external keyring holds no private A006 key anywhere,
 * and `submitSignature` verifies before any I/O.
 *
 * Tests marked `[VEU-PENDING <owner>]` fail until that package lands; see `veu-helpers.ts` for how
 * they run (`test.fails` by default, plain tests with `VEU_STRICT=1`). Owners flip them to `test`.
 */
import { KeyObject } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import {
  ClientError,
  assembleSignatureCertificate,
  createClient,
  createKeyring,
  openKeyring,
  signatureCertificateTbs,
  type Keyring,
} from "../../src/index.js";
import { createVeuClient } from "../../src/veu/index.js";
import { A006_PARAMETERS, VEU_DIGEST_BYTES, keyringInternals } from "../../src/internal/contracts.js";
import { realCrypto, realXml } from "../../src/internal/wire.js";
import { createVeuRequestBuilder } from "../../src/protocol/h005/veu-request.js";
import { clientOptions, countingTransport, externalSigner, pending, sha256, type ExternalSigner } from "./veu-helpers.js";

const root = new URL("../../", import.meta.url);
const T = 120_000;

/** An external signer and a keyring made for it through the public API only (F1 + F2). */
async function externalKeyring(): Promise<{ signer: ExternalSigner; keyring: Keyring; certificate: Uint8Array }> {
  const signer = await externalSigner();
  const tbs = signatureCertificateTbs({
    publicKey: signer.spki,
    subject: { commonName: "USER0001", organization: "Synthetic Partner", country: "DE" },
    notBefore: new Date("2026-01-01T00:00:00Z"),
    validityDays: 1826,
    serial: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]),
  });
  const certificate = assembleSignatureCertificate(tbs, await signer.signPkcs1(tbs));
  const keyring = await createKeyring({
    passphrase: "contract-test",
    externalSignatureKey: { publicKey: signer.spki, certificate },
    generate: { bits: 2048 },
  });
  return { signer, keyring, certificate };
}

/** A keyring that holds its own private A006 key (the version-1 kind), via the core client. */
async function privateKeyring(): Promise<Keyring> {
  const keyring = await createKeyring({ passphrase: "contract-test" });
  await createClient(clientOptions(keyring, countingTransport())).keys.generate({ bits: 2048 });
  return keyring;
}

/** Every value reachable from `root` through own properties (string and symbol keys). */
function reachable(start: unknown): unknown[] {
  const seen = new Set<unknown>();
  const out: unknown[] = [];
  const walk = (v: unknown, depth: number): void => {
    out.push(v);
    if (v === null || (typeof v !== "object" && typeof v !== "function") || seen.has(v) || depth > 8) return;
    seen.add(v);
    for (const key of Reflect.ownKeys(v)) {
      let child: unknown;
      try {
        child = (v as Record<PropertyKey, unknown>)[key];
      } catch {
        continue;
      }
      walk(child, depth + 1);
    }
  };
  walk(start, 0);
  return out;
}

/** What `fn` threw, or `undefined`. */
function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return undefined;
}

const isPrivateKey = (v: unknown): boolean => v instanceof KeyObject && v.type === "private";

/** Every .ts file under a directory (tests excluded). */
function sources(dir: string): string[] {
  const abs = new URL(dir, root).pathname;
  const out: string[] = [];
  const walk = (d: string): void => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else if (name.endsWith(".ts") && !name.endsWith(".test.ts")) out.push(p);
    }
  };
  walk(abs);
  return out;
}

// ---------------------------------------------------------------------------------------------
// Statement 3 — static: holds at every commit (stubs included), so a plain test.
// ---------------------------------------------------------------------------------------------

describe("§ 1.3 nothing under src/veu/** signs or reaches a private signature key", () => {
  // A006 *verification* (`verifyA006`) is what src/veu does with the external public key; signing,
  // the private key slot, and the pre-VEU accessor that returns private keys are forbidden.
  const forbidden: readonly [RegExp, string][] = [
    [/\bsignA006\b/, "signA006"],
    [/\bprivateKey\b/, "a privateKey field"],
    [/\bsubscriberKeys\s*\(/, "KeyringInternals.subscriberKeys() (returns private keys)"],
    [/\buserSignature\s*\.\s*build\b/, "UserSignatureBuilder.build (signs with a private key)"],
    [/\bcreatePrivateKey\b|\bcrypto\.sign\b|\bsign\s*\(\s*["']sha256["']/, "a node:crypto signing call"],
  ];
  const files = sources("src/veu/");

  test("src/veu/ exists and has the entry point and the client", () => {
    const names = files.map((f) => f.slice(f.lastIndexOf("/src/veu/") + 9)).sort();
    expect(names).toEqual(expect.arrayContaining(["client.ts", "index.ts", "types.ts"]));
  });

  for (const [re, what] of forbidden) {
    test(`no file under src/veu/ uses ${what}`, () => {
      const hits = files.filter((f) => re.test(readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "")));
      expect(hits).toEqual([]);
    });
  }

  test("the VEU request builder module has no signature-key parameter and never calls signA006", () => {
    const src = readFileSync(new URL("src/protocol/h005/veu-request.ts", root), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    expect(src).not.toMatch(/\bsignA006\b/);
    expect(src).not.toMatch(/\bsignatureKey\b/);
    expect(src).not.toMatch(/\buserSignature\s*\.\s*build\b/);
  });

  pending("VQ", "src/veu/client.ts and src/veu/index.ts are implemented (no stub left)", () => {
    for (const f of ["src/veu/client.ts", "src/veu/index.ts"]) {
      expect(readFileSync(new URL(f, root), "utf8"), f).not.toMatch(/\bnotImplemented\s*\(/);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// F1 — the external keyring holds no private A006 key (VA)
// ---------------------------------------------------------------------------------------------

describe("F1: a keyring with an external signature key", { timeout: T }, () => {
  pending("VA", "holds the signature key as public facts only, and generates X002 + E002", async () => {
    const { keyring, signer } = await externalKeyring();
    const state = keyring.state;
    expect(state.subscriber.signatureExternal).toBe(true);
    expect(state.subscriber.signature?.version).toBe("A006");
    expect(state.subscriber.authentication?.version).toBe("X002");
    expect(state.subscriber.encryption?.version).toBe("E002");

    const internals = keyringInternals(keyring);
    expect(internals.subscriberKeys()).toBeNull();
    expect(internals.signatureKeyKind?.()).toBe("external");
    const ext = internals.externalSignatureKey?.();
    expect(ext?.external).toBe(true);
    expect(ext && "privateKey" in ext).toBe(false);
    expect(Buffer.from(ext?.publicKey.export({ type: "spki", format: "der" }) ?? []).equals(Buffer.from(signer.spki))).toBe(true);
    expect(internals.transportKeys?.()?.authentication.version).toBe("X002");
  });

  pending("VA", "no private key matching the A006 public key is reachable from the keyring or its internals", async () => {
    const { keyring, signer } = await externalKeyring();
    const internals = keyringInternals(keyring);
    const values = [...reachable(keyring), ...reachable(internals.externalSignatureKey?.()), ...reachable(internals.transportKeys?.())];
    const a006 = Buffer.from(signer.spki);
    const leaked = values.filter(
      (v) => isPrivateKey(v) && Buffer.from((v as KeyObject).export({ type: "spki", format: "der" })).equals(a006),
    );
    expect(leaked).toEqual([]);
    expect(internals.signatureKeyKind?.()).toBe("external");
  });

  pending("VA", "seals as content version 2 without a signature private key, and opens again unchanged", async () => {
    const { keyring } = await externalKeyring();
    const sealed = await keyring.seal();
    const reopened = await openKeyring(sealed, { passphrase: "contract-test" });
    expect(reopened.state).toEqual(keyring.state);
    expect(keyringInternals(reopened).signatureKeyKind?.()).toBe("external");
    expect(keyringInternals(reopened).subscriberKeys()).toBeNull();
  });

  pending("VA", "generate() on it is refused: its keys exist from the start", async () => {
    const { keyring } = await externalKeyring();
    const transport = countingTransport();
    const err = await createClient(clientOptions(keyring, transport)).keys.generate({ bits: 2048 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ClientError);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["keys_exist", false]);
    expect(transport.posts).toHaveLength(0);
  });

  pending("VA", "the certificate is refused when its signature does not verify under the key in the TBS", async () => {
    const signer = await externalSigner();
    const other = await externalSigner();
    const tbs = signatureCertificateTbs({ publicKey: signer.spki, subject: { commonName: "USER0001" } });
    const err = thrown(() => assembleSignatureCertificate(tbs, new Uint8Array(256)));
    expect(err).toBeInstanceOf(ClientError);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["invalid_signature", false]);
    const wrongKey = await other.signPkcs1(tbs);
    expect(() => assembleSignatureCertificate(tbs, wrongKey)).toThrow(ClientError);
  });
});

// ---------------------------------------------------------------------------------------------
// Statements 1 and 2 (VQ, with VA for the keyring)
// ---------------------------------------------------------------------------------------------

describe("§ 1.1 a VEU client only from an external signature key", { timeout: T }, () => {
  pending("VQ", "a keyring holding a private A006 key is refused: veu_needs_external_signer, nothing sent", async () => {
    const keyring = await privateKeyring();
    const transport = countingTransport();
    const err = thrown(() => createVeuClient(clientOptions(keyring, transport)));
    expect(err).toBeInstanceOf(ClientError);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["veu_needs_external_signer", false]);
    expect(transport.posts).toHaveLength(0);
  });

  pending("VQ", "an empty keyring (no signature key at all) is refused the same way", async () => {
    const keyring = await createKeyring({ passphrase: "contract-test" });
    const err = thrown(() => createVeuClient(clientOptions(keyring, countingTransport())));
    expect(err).toBeInstanceOf(ClientError);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["veu_needs_external_signer", false]);
  });

  pending("VA+VQ", "a keyring with an external signature key makes a VEU client with the § 4 methods", async () => {
    const { keyring } = await externalKeyring();
    const transport = countingTransport();
    const veu = createVeuClient(clientOptions(keyring, transport));
    expect(veu.protocol).toBe("H005");
    for (const m of ["list", "prepareSignature", "submitSignature", "status", "details", "originalFile"] as const) {
      expect(typeof veu[m], m).toBe("function");
    }
    expect(transport.posts).toHaveLength(0);
  });
});

describe("§ 1.2 a keyring with an external signature key cannot upload", { timeout: T }, () => {
  pending("VA+VQ", "upload and uploadRaw refuse with external_signature_key, sent: false, before any other check", async () => {
    const { keyring } = await externalKeyring();
    const transport = countingTransport();
    const client = createClient(clientOptions(keyring, transport));
    const data = new TextEncoder().encode("<synthetic/>");
    // Bank keys are not activated: the refusal must still be this one, because it comes first.
    for (const attempt of [
      () => client.upload("payment.sepa", data),
      () => client.uploadRaw({ kind: "btf", service: "SCT", msgName: "pain.001" }, data),
    ]) {
      const err = await attempt().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ClientError);
      expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["external_signature_key", false]);
    }
    expect(transport.posts).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------------------------
// F5 — prepare is pure, submit verifies before any I/O (VQ)
// ---------------------------------------------------------------------------------------------

describe("F5: signing through the external signer", { timeout: T }, () => {
  const ref = { orderId: "A001", service: { kind: "btf", service: "SCT", msgName: "pain.001" }, partnerId: "PARTNER1" } as const;
  const digest = sha256(new TextEncoder().encode("synthetic order data"));

  pending("VA+VQ", "prepareSignature is pure: no I/O, the digest is what is signed, fixed A006 parameters, frozen", async () => {
    const { keyring } = await externalKeyring();
    const transport = countingTransport();
    const veu = createVeuClient(clientOptions(keyring, transport));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    expect(transport.posts).toHaveLength(0);
    expect(request.purpose).toBe("HVE");
    expect(Buffer.from(request.toBeSigned).equals(Buffer.from(digest))).toBe(true);
    expect(request.toBeSigned).toHaveLength(VEU_DIGEST_BYTES);
    expect(request.algorithm).toEqual(A006_PARAMETERS);
    expect(request.signer).toEqual({ partnerId: "PARTNER1", userId: "USER0001" });
    expect(request.order.orderId).toBe("A001");
    expect(Object.isFrozen(request)).toBe(true);
    expect(request.signatureKey.publicKeyHash).toBe(keyring.state.subscriber.signature?.publicKeyHash);
  });

  pending("VA+VQ", "prepareSignature refuses a digest that is not 32 bytes: invalid_options, sent: false", async () => {
    const { keyring } = await externalKeyring();
    const veu = createVeuClient(clientOptions(keyring, countingTransport()));
    for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0)]) {
      const err = thrown(() => veu.prepareSignature({ ...ref, dataDigest: bad }));
      expect(err).toBeInstanceOf(ClientError);
      expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["invalid_options", false]);
    }
  });

  pending("VA+VQ", "submitSignature refuses a signature that does not verify, before any I/O", async () => {
    const { keyring } = await externalKeyring();
    const stranger = await externalSigner();
    const transport = countingTransport();
    const veu = createVeuClient(clientOptions(keyring, transport));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    for (const signature of [
      await stranger.signA006(request.toBeSigned), // right scheme, wrong key
      new Uint8Array(256), // garbage
      new Uint8Array(0),
    ]) {
      const err = await veu.submitSignature(request, signature).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ClientError);
      expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["invalid_signature", false]);
    }
    expect(transport.posts).toHaveLength(0);
  });

  pending("VA+VQ", "a signature over the order data instead of its digest is refused (SHA-256 runs twice in A006)", async () => {
    const { keyring, signer } = await externalKeyring();
    const transport = countingTransport();
    const veu = createVeuClient(clientOptions(keyring, transport));
    const data = new TextEncoder().encode("synthetic order data");
    const request = veu.prepareSignature({ ...ref, dataDigest: sha256(data) });
    const err = await veu.submitSignature(request, await signer.signA006(data)).catch((e: unknown) => e);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["invalid_signature", false]);
    expect(transport.posts).toHaveLength(0);
  });

  pending("VA+VQ", "a valid WebCrypto signature passes verification and only then meets the next precondition", async () => {
    const { keyring, signer } = await externalKeyring();
    const transport = countingTransport();
    const veu = createVeuClient(clientOptions(keyring, transport));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const err = await veu.submitSignature(request, await signer.signA006(request.toBeSigned)).catch((e: unknown) => e);
    // Bank keys are not activated in this offline test: whatever stops it now, it is not the signature.
    expect(err).toBeInstanceOf(ClientError);
    expect((err as ClientError).code).not.toBe("invalid_signature");
    expect((err as ClientError).code).toBe("bank_keys_not_activated");
    expect((err as ClientError).sent).toBe(false);
    expect(transport.posts).toHaveLength(0);
  });

  pending("VA+VQ", "submitSignature accepts only a request this client prepared, unchanged", async () => {
    const { keyring, signer } = await externalKeyring();
    const veu = createVeuClient(clientOptions(keyring, countingTransport()));
    const otherVeu = createVeuClient(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const signature = await signer.signA006(request.toBeSigned);
    for (const forged of [{ ...request }, { ...request, order: { ...request.order, orderId: "B002" } }]) {
      const err = await veu.submitSignature(forged, signature).catch((e: unknown) => e);
      expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["unknown_signature_request", false]);
    }
    const err = await otherVeu.submitSignature(request, signature).catch((e: unknown) => e);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["unknown_signature_request", false]);
  });
});

// ---------------------------------------------------------------------------------------------
// Statement 4, runtime half (VB)
// ---------------------------------------------------------------------------------------------

describe("§ 1.4 the HVE user signature is built from bytes", () => {
  pending("VB", "userSignatureData wraps the given signature in S002 UserSignatureData, nothing computed", () => {
    const builder = createVeuRequestBuilder({ crypto: realCrypto(), xml: realXml() });
    const signature = new Uint8Array(256).map((_, i) => i);
    const xml = new TextDecoder().decode(builder.userSignatureData({ signature, partnerId: "PARTNER1", userId: "USER0001" }));
    expect(xml).toContain('xmlns="http://www.ebics.org/S002"');
    expect(xml).toContain("<SignatureVersion>A006</SignatureVersion>");
    expect(xml).toContain(`<SignatureValue>${Buffer.from(signature).toString("base64")}</SignatureValue>`);
    expect(xml).toContain("<PartnerID>PARTNER1</PartnerID>");
    expect(xml).toContain("<UserID>USER0001</UserID>");
    expect(builder.signatureInit.length).toBe(2);
    expect(builder.userSignatureData.length).toBe(1);
  });
});
