/**
 * Package VQ acceptance (veu-plan § 6, row VQ), beyond the § 1 contract tests in
 * `test/contracts/veu-rule.test.ts`:
 *
 * - **The facade over a scripted runner.** VF's runner is replaced by a recorder, and the keyring
 *   by test internals that say "external key, bank keys activated" — so the paths behind the
 *   offline preconditions are reached: what `submitSignature` hands the runner (the remembered
 *   digest and reference, a copy of the verified signature), the lazy runner, `sent` on runner
 *   failures, the HVZ / HVU / HVD / HVT parameters, 090005.
 * - **Option validation equals the core client's**, over one table of bad options (the VEU client
 *   repeats it; see `./client.ts`).
 * - **F3**: INI order data from an external key's public facts is byte-equal to INI from a key
 *   record with the same public key and certificate.
 * - **F9**: HTD / HKD report the VEU orders and this user's level for each.
 *
 * Synthetic only: made-up IDs, keys generated per run.
 */
import { createPublicKey } from "node:crypto";
import { describe, expect, test } from "vitest";
import { ClientError, EbicsError, FunctionalError, TechnicalError, TransportError } from "../errors.js";
import {
  attachKeyringInternals,
  type ExternalSignatureKeyRecord,
  type KeyringInternals,
  type RunVeuDownloadParams,
  type RunVeuSignParams,
  type VeuClientDeps,
  type VeuOrderDataReader,
  type VeuTransactionDeps,
  type VeuTransactionRunner,
} from "../internal/contracts.js";
import { createClient, createKeyring, realCrypto, realKeyStore, realVeuClientDeps, realXml } from "../internal/wire.js";
import { createAdminOrders } from "../orders/admin.js";
import { createKeyManagementOrders } from "../orders/keymgmt.js";
import type { ClientOptions, Keyring, KeyringState } from "../types.js";
import { createVeuClientFactory } from "./client.js";
import type { VeuOrderRef } from "./types.js";
import { clientOptions, countingTransport, externalSigner, sha256, veuTestProfile } from "../../test/contracts/veu-helpers.js";

const T = 120_000;
const ref: VeuOrderRef = { orderId: "A001", service: { kind: "btf", service: "SCT", msgName: "pain.001" }, partnerId: "PARTNER9" };
const digest = sha256(new TextEncoder().encode("synthetic order data"));

// ---------------------------------------------------------------------------------------------
// A keyring whose internals say: external A006 key, X002 / E002 present, bank keys activated
// ---------------------------------------------------------------------------------------------

async function readyKeyring(bankKeys: "activated" | "none" = "activated", bits = 2048) {
  const signer = await externalSigner(bits);
  const publicKey = createPublicKey({ key: Buffer.from(signer.spki), format: "der", type: "spki" });
  const external: ExternalSignatureKeyRecord = Object.freeze({ version: "A006", publicKey, certificate: new Uint8Array([0x30, 0x00]), external: true });
  const binds: unknown[] = [];
  let binding: ReturnType<KeyringInternals["binding"]> = null;
  const state = { subscriber: {}, bank: {} } as unknown as KeyringState;
  const keyring: Keyring = { state, seal: () => Promise.resolve(new Uint8Array([1])) };
  const internals = {
    binding: () => binding,
    bind: (b: NonNullable<typeof binding>) => {
      binds.push(b);
      binding = b;
    },
    subscriberKeys: () => null,
    bankKeysStatus: () => bankKeys,
    keyInfo: () => ({ version: "A006", bits: 2048, publicKeyHash: "ab".repeat(32), certificateHash: "cd".repeat(32) }),
    seal: () => Promise.resolve(new Uint8Array([1])),
    signatureKeyKind: () => "external",
    externalSignatureKey: () => external,
    transportKeys: () => ({ authentication: {}, encryption: {} }),
  } as unknown as KeyringInternals;
  attachKeyringInternals(keyring, internals);
  return { signer, keyring, binds };
}

/** A runner that records every call and answers from `script`. */
function recordingRunner(script: { sign?: () => Promise<unknown>; download?: (p: RunVeuDownloadParams) => Uint8Array | null } = {}) {
  const created: VeuTransactionDeps[] = [];
  const signs: RunVeuSignParams[] = [];
  const downloads: RunVeuDownloadParams[] = [];
  const factory = (d: VeuTransactionDeps): VeuTransactionRunner => {
    created.push(d);
    return {
      async veuDownload<R>(params: RunVeuDownloadParams, read: (data: Uint8Array) => R): Promise<R | null> {
        downloads.push(params);
        await Promise.resolve();
        const data = script.download ? script.download(params) : new Uint8Array([1, 2, 3]);
        return data === null ? null : read(data);
      },
      async veuSign(params) {
        signs.push({ ...params, signature: new Uint8Array(params.signature), dataDigest: new Uint8Array(params.dataDigest) });
        await Promise.resolve();
        if (script.sign) return (await script.sign()) as never;
        return { order: params.ref, transactionId: "00".repeat(16), sent: true, returnCode: "000000", reportText: "[EBICS_OK] OK" };
      },
    };
  };
  return { factory, created, signs, downloads };
}

const fakeOrderData: VeuOrderDataReader = {
  parseOverview: (order) => [{ source: order } as never],
  parseStatus: (r) => ({ order: r }) as never,
  parseDetails: (r, page) => ({ order: r, page, total: 0, items: [] }),
  hvsRequestOrderData: () => new Uint8Array(),
};

function veuWith(runner: ReturnType<typeof recordingRunner>, over: Partial<VeuClientDeps> = {}) {
  const deps: VeuClientDeps = { ...realVeuClientDeps(), veuOrderData: fakeOrderData, createVeuTransactionRunner: runner.factory, ...over };
  return createVeuClientFactory(deps);
}

// ---------------------------------------------------------------------------------------------
// The facade over a scripted runner
// ---------------------------------------------------------------------------------------------

describe("submitSignature over a scripted runner", { timeout: T }, () => {
  test("the runner is made lazily: not by createVeuClient, prepareSignature or a refused submit", async () => {
    const { keyring, signer } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    await expect(veu.submitSignature(request, await signer.signA006(sha256(digest)))).rejects.toMatchObject({ code: "invalid_signature", sent: false });
    expect(r.created).toHaveLength(0);
    await veu.submitSignature(request, await signer.signA006(request.toBeSigned));
    await veu.list();
    expect(r.created).toHaveLength(1);
    expect(r.created[0]?.protocol).toBe("H005");
    expect("signA006" in (r.created[0]?.crypto ?? {})).toBe(false);
    expect("userSignature" in (r.created[0]?.kit ?? {})).toBe(false);
  });

  test("an accepted signature: the runner gets the remembered reference and digest and the verified bytes", async () => {
    const { keyring, signer, binds } = await readyKeyring();
    const r = recordingRunner();
    const persisted: number[] = [];
    const veu = veuWith(r)({ ...clientOptions(keyring, countingTransport()), onKeyringChange: () => void persisted.push(r.signs.length) });
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const signature = await signer.signA006(request.toBeSigned);
    const pending = veu.submitSignature(request, signature);
    signature.fill(0); // the caller changes its buffer after the call: what was verified is sent
    const result = await pending;
    expect(result).toMatchObject({ sent: true, returnCode: "000000" });
    expect(r.signs).toHaveLength(1);
    const call = r.signs[0];
    expect(call?.ref).toEqual(ref);
    expect(Buffer.from(call?.dataDigest ?? []).equals(Buffer.from(digest))).toBe(true);
    expect(realCrypto().verifyA006(createPublicKey({ key: Buffer.from(signer.spki), format: "der", type: "spki" }), digest, call?.signature ?? new Uint8Array())).toBe(true);
    // The binding was persisted before the runner was called.
    expect(binds).toHaveLength(1);
    expect(persisted).toEqual([0]);
  });

  test("the reference is copied: extra fields of a VeuOrder are dropped, later changes to the input do nothing", async () => {
    const { keyring, signer } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const input = { ...ref, service: { ...ref.service }, dataDigest: new Uint8Array(digest), source: "HVZ", signers: [] };
    const request = veu.prepareSignature(input);
    input.service.service = "XXX";
    input.dataDigest.fill(7);
    expect(Object.keys(request.order).sort()).toEqual(["orderId", "partnerId", "service"]);
    await veu.submitSignature(request, await signer.signA006(digest));
    expect(r.signs[0]?.ref.service.service).toBe("SCT");
    expect(Buffer.from(r.signs[0]?.dataDigest ?? []).equals(Buffer.from(digest))).toBe(true);
  });

  test("a request whose toBeSigned bytes were changed is unknown, nothing reaches the runner", async () => {
    const { keyring, signer } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const other = sha256(new TextEncoder().encode("another order"));
    request.toBeSigned.set(other);
    const err = await veu.submitSignature(request, await signer.signA006(other)).catch((e: unknown) => e);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["unknown_signature_request", false]);
    expect(r.created).toHaveLength(0);
  });

  test("4096 bits, a 513-byte signature with a leading 0x00: verified and handed to the runner as the 512-byte value", async () => {
    const { keyring, signer } = await readyKeyring("activated", 4096);
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const sig = await signer.signA006(request.toBeSigned);
    expect(sig).toHaveLength(512);
    await expect(veu.submitSignature(request, Uint8Array.from([0, ...sig]))).resolves.toMatchObject({ sent: true });
    expect(r.signs).toHaveLength(1);
    expect(Buffer.from(r.signs[0]?.signature ?? []).equals(Buffer.from(sig))).toBe(true);
  });

  test("2048 bits, a 255-byte signature (leading zero dropped): handed to the runner left-padded to 256 bytes", async () => {
    const { keyring, signer } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    let sig = await signer.signA006(digest);
    for (let n = 0; sig[0] !== 0; n++) {
      if (n > 20_000) throw new Error("no signature with a leading zero byte");
      sig = await signer.signA006(digest);
    }
    await expect(veu.submitSignature(request, sig.subarray(1))).resolves.toMatchObject({ sent: true });
    expect(r.signs[0]?.signature).toHaveLength(256);
    expect(Buffer.from(r.signs[0]?.signature ?? []).equals(Buffer.from(sig))).toBe(true);
  });

  test("a signature of k + 1 bytes not starting with 0, or k + 2 bytes: invalid_signature, sent: false, no runner", async () => {
    const { keyring, signer } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const sig = await signer.signA006(digest);
    for (const bad of [Uint8Array.from([1, ...sig]), Uint8Array.from([0, 0, ...sig])]) {
      await expect(veu.submitSignature(request, bad)).rejects.toMatchObject({ code: "invalid_signature", sent: false });
    }
    expect(r.created).toHaveLength(0);
  });

  test("a signature that is not a Uint8Array is invalid_signature", async () => {
    const { keyring } = await readyKeyring();
    const veu = veuWith(recordingRunner())(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    for (const bad of [undefined, "AAAA", [1, 2, 3]]) {
      await expect(veu.submitSignature(request, bad as unknown as Uint8Array)).rejects.toMatchObject({ code: "invalid_signature", sent: false });
    }
  });

  test("bank keys not activated: refused after verification, before the runner", async () => {
    const { keyring, signer } = await readyKeyring("none");
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    await expect(veu.submitSignature(request, await signer.signA006(digest))).rejects.toMatchObject({ code: "bank_keys_not_activated", sent: false });
    await expect(veu.list()).rejects.toMatchObject({ code: "bank_keys_not_activated", sent: false });
    expect(r.created).toHaveLength(0);
  });

  test("options: an unknown key or an aborted signal is refused before the runner", async () => {
    const { keyring, signer } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const request = veu.prepareSignature({ ...ref, dataDigest: digest });
    const sig = await signer.signA006(digest);
    await expect(veu.submitSignature(request, sig, { retries: 3 } as never)).rejects.toMatchObject({ code: "invalid_options", sent: false });
    await expect(veu.submitSignature(request, sig, { signal: AbortSignal.abort() })).rejects.toMatchObject({ code: "aborted", sent: false });
    expect(r.created).toHaveLength(0);
  });

  test("a runner failure keeps its sent; a foreign throw becomes transport_failed, sent: true; never retried", async () => {
    const { keyring, signer } = await readyKeyring();
    for (const [thrown, expected] of [
      [new TechnicalError("091002", "[EBICS_INVALID_USER_OR_USER_STATE]", { phase: "initialisation" }), { kind: "technical", sent: true }],
      [new TransportError("connect_failed", "refused", false), { code: "connect_failed", sent: false }],
      [new Error("bug"), { code: "transport_failed", sent: true }],
    ] as const) {
      const r = recordingRunner({ sign: () => Promise.reject(thrown) });
      const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
      const request = veu.prepareSignature({ ...ref, dataDigest: digest });
      const err = await veu.submitSignature(request, await signer.signA006(digest)).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(EbicsError);
      expect(err).toMatchObject(expected);
      expect(r.signs).toHaveLength(1);
    }
  });
});

describe("list / status / details / originalFile over a scripted runner", { timeout: T }, () => {
  test("list: HVZ by default, HVU when not detailed, the filter copied; no data is []", async () => {
    const { keyring } = await readyKeyring();
    const r = recordingRunner({ download: (p) => (p.params.order === "HVU" ? null : new Uint8Array([1])) });
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    expect(await veu.list()).toEqual([{ source: "HVZ" }]);
    expect(await veu.list({ detailed: false })).toEqual([]);
    await veu.list({ serviceFilter: [{ service: "SDD", msgName: "pain.008", container: "XML" }] });
    expect(r.downloads.map((d) => d.params)).toEqual([
      { order: "HVZ", serviceFilter: [] },
      { order: "HVU", serviceFilter: [] },
      { order: "HVZ", serviceFilter: [{ service: "SDD", msgName: "pain.008", container: "XML" }] },
    ]);
  });

  test("list refuses bad options before the runner", async () => {
    const { keyring } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    for (const bad of [{ detailed: "yes" }, { serviceFilter: "SCT" }, { serviceFilter: [{ service: "sct" }] }, { serviceFilter: [{ nope: 1 }] }, { other: 1 }, 5]) {
      await expect(veu.list(bad as never), JSON.stringify(bad)).rejects.toMatchObject({ code: "invalid_options", sent: false });
    }
    expect(r.created).toHaveLength(0);
  });

  test("status / details / originalFile: the HVD / HVT parameters; 090005 is a FunctionalError", async () => {
    const { keyring } = await readyKeyring();
    let empty = false;
    const r = recordingRunner({ download: () => (empty ? null : new Uint8Array([9, 8])) });
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    expect(await veu.status(ref)).toEqual({ order: ref });
    expect(await veu.details(ref)).toMatchObject({ page: { offset: 0, limit: 100 } });
    expect(await veu.details(ref, { offset: 200, limit: 0 })).toMatchObject({ page: { offset: 200, limit: 0 } });
    expect(Array.from(await veu.originalFile(ref))).toEqual([9, 8]);
    expect(r.downloads.map((d) => d.params)).toEqual([
      { order: "HVD", ref },
      { order: "HVT", ref, completeOrderData: false, fetchLimit: 100, fetchOffset: 0 },
      { order: "HVT", ref, completeOrderData: false, fetchLimit: 0, fetchOffset: 200 },
      { order: "HVT", ref, completeOrderData: true, fetchLimit: 0, fetchOffset: 0 },
    ]);
    empty = true;
    for (const call of [() => veu.status(ref), () => veu.details(ref), () => veu.originalFile(ref)]) {
      const err = await call().catch((e: unknown) => e);
      expect(err).toBeInstanceOf(FunctionalError);
      expect((err as FunctionalError).returnCode).toBe("090005");
    }
  });

  test("a bad order reference or page is invalid_options before the runner", async () => {
    const { keyring } = await readyKeyring();
    const r = recordingRunner();
    const veu = veuWith(r)(clientOptions(keyring, countingTransport()));
    const bads: unknown[] = [
      null,
      { ...ref, orderId: "a001" },
      { ...ref, orderId: "A0001" },
      { ...ref, partnerId: "" },
      { ...ref, service: { kind: "btf", service: "SCT" } },
      { ...ref, service: { kind: "orderType", orderType: "CCT" } },
      { ...ref, service: { ...ref.service, signatureFlag: "present" } },
    ];
    for (const bad of bads) {
      await expect(veu.status(bad as VeuOrderRef), JSON.stringify(bad)).rejects.toMatchObject({ code: "invalid_options", sent: false });
      expect(() => veu.prepareSignature({ ...(bad as VeuOrderRef), dataDigest: digest }), JSON.stringify(bad)).toThrow(ClientError);
    }
    for (const page of [{ offset: -1, limit: 1 }, { offset: 0 }, { offset: 0, limit: 1.5 }, { offset: 0, limit: 1, x: 1 }]) {
      await expect(veu.details(ref, page as never), JSON.stringify(page)).rejects.toMatchObject({ code: "invalid_options", sent: false });
    }
    expect(r.created).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------------------------
// createVeuClient: option validation equals the core client's
// ---------------------------------------------------------------------------------------------

describe("createVeuClient validates options like createClient", { timeout: T }, () => {
  test("one table of bad options: same error class, code and issues from both", async () => {
    const signer = await externalSigner();
    const { assembleSignatureCertificate, signatureCertificateTbs } = await import("../index.js");
    const tbs = signatureCertificateTbs({ publicKey: signer.spki, subject: { commonName: "USER0001" } });
    const keyring = await createKeyring({
      passphrase: "vq",
      externalSignatureKey: { publicKey: signer.spki, certificate: assembleSignatureCertificate(tbs, await signer.signPkcs1(tbs)) },
      generate: { bits: 2048 },
    });
    const base = clientOptions(keyring, countingTransport());
    const createVeuClient = createVeuClientFactory(realVeuClientDeps());
    const variants: Record<string, unknown>[] = [
      { host: { url: "http://bank.invalid/ebics", hostId: "HOSTID01" } },
      { host: { url: "https://u:p@bank.invalid/ebics", hostId: "HOSTID01" } },
      { host: { url: "https://bank.invalid/ebics", hostId: "" } },
      { subscriber: { partnerId: "PARTNER1" } },
      { subscriber: { partnerId: "PARTNER1", userId: "USER0001", systemId: "a b" } },
      { keyring: {} },
      { onKeyringChange: undefined },
      { onEvent: 1 },
      { transport: {} },
      { rng: {} },
      { clock: {} },
      { product: { name: "", language: "english" } },
      { unpackLimits: { maxFiles: 0, nope: 1 } },
      { profile: { ...veuTestProfile, protocols: [] } },
      { profile: { ...veuTestProfile, protocols: ["H004"], keyManagement: { H004: "rsa-key-value" }, letter: { hash: { H004: "public-key" }, langs: ["en"] } } },
    ];
    for (const v of variants) {
      const opts = { ...base, ...v } as unknown as ClientOptions<typeof veuTestProfile> & { protocol: "H005" };
      const a = (() => {
        try {
          createClient(opts);
        } catch (e) {
          return e;
        }
        return undefined;
      })();
      const b = (() => {
        try {
          createVeuClient(opts);
        } catch (e) {
          return e;
        }
        return undefined;
      })();
      const label = JSON.stringify(v);
      if (a === undefined) {
        // The core client accepts it (e.g. the binding is not yet set): so must the VEU client.
        expect(b, label).toBeUndefined();
        continue;
      }
      expect(b, label).toBeInstanceOf((a as object).constructor);
      expect((b as ClientError).code, label).toBe((a as ClientError).code);
      expect((b as ClientError).issues, label).toEqual((a as ClientError).issues);
      expect((b as ClientError).sent, label).toBe(false);
    }
  });

  test("protocol H004 is refused: invalid_options, sent: false", async () => {
    const { keyring } = await readyKeyring();
    const err = (() => {
      try {
        createVeuClientFactory(realVeuClientDeps())({ ...clientOptions(keyring, countingTransport()), protocol: "H004" as "H005" });
      } catch (e) {
        return e;
      }
      return undefined;
    })();
    expect(err).toBeInstanceOf(ClientError);
    expect([(err as ClientError).code, (err as ClientError).sent]).toEqual(["invalid_options", false]);
    expect((err as ClientError).issues.join()).toMatch(/protocol: must be "H005"/);
  });

  test("a keyring package without the VEU members is refused (never the private-key path)", () => {
    const keyring: Keyring = { state: {} as KeyringState, seal: () => Promise.resolve(new Uint8Array()) };
    attachKeyringInternals(keyring, { binding: () => null, subscriberKeys: () => null } as unknown as KeyringInternals);
    expect(() => createVeuClientFactory(realVeuClientDeps())(clientOptions(keyring, countingTransport()))).toThrow(
      expect.objectContaining({ code: "veu_needs_external_signer", sent: false }) as Error,
    );
  });
});

// ---------------------------------------------------------------------------------------------
// F3 — INI order data from an external key's public facts
// ---------------------------------------------------------------------------------------------

describe("F3: iniOrderDataFromPublicKey", { timeout: T }, () => {
  test("byte-equal to iniOrderData for a key with the same public key and certificate, for every form", async () => {
    const km = createKeyManagementOrders({ crypto: realCrypto(), xml: realXml(), keys: realKeyStore() });
    const keys = await realKeyStore().generateSubscriberKeys({ bits: 2048, certificates: true, subject: { commonName: "USER0001" }, validityDays: 365 });
    const sig = keys.signature;
    const ext: ExternalSignatureKeyRecord = { version: "A006", publicKey: sig.publicKey, certificate: sig.certificate ?? new Uint8Array(), external: true };
    for (const [protocol, form] of [
      ["H005", "x509-self-signed"],
      ["H004", "rsa-key-value"],
      ["H004", "x509"],
    ] as const) {
      const input = { protocol, form, partnerId: "PARTNER1", userId: "USER0001", timestamp: new Date("2026-03-04T05:06:07Z") };
      const a = km.iniOrderData(input, sig);
      const b = km.iniOrderDataFromPublicKey(input, ext);
      expect(Buffer.from(b).equals(Buffer.from(a)), `${protocol} ${form}`).toBe(true);
    }
    expect(typeof km.iniOrderDataFromPublicKey).toBe("function");
  });
});

// ---------------------------------------------------------------------------------------------
// F9 — HTD reports the VEU orders
// ---------------------------------------------------------------------------------------------

const H5 = "urn:org:ebics:H005";
const htd = (users: string) => `<HTDResponseOrderData xmlns="${H5}">
  <PartnerInfo>
    <BankInfo><HostID>HOSTID01</HostID></BankInfo>
    <OrderInfo><AdminOrderType>BTD</AdminOrderType><Service><ServiceName>EOP</ServiceName><MsgName>camt.053</MsgName></Service></OrderInfo>
    <OrderInfo><AdminOrderType>HVZ</AdminOrderType></OrderInfo>
    <OrderInfo><AdminOrderType>HVE</AdminOrderType></OrderInfo>
    <OrderInfo><AdminOrderType>HVU</AdminOrderType></OrderInfo>
  </PartnerInfo>
  ${users}
</HTDResponseOrderData>`;
const user = (id: string, perms: string) => `<UserInfo><UserID Status="1">${id}</UserID>${perms}</UserInfo>`;
const perm = (type: string, level?: string) => `<Permission${level ? ` AuthorisationLevel="${level}"` : ""}><AdminOrderType>${type}</AdminOrderType></Permission>`;

describe("F9: HTD / HKD list the VEU orders", () => {
  const admin = createAdminOrders({ xml: realXml() });
  const enc = (s: string) => new TextEncoder().encode(s);

  test("HTD: every VEU order of OrderInfo and Permission, once, with the user's strongest level", () => {
    const info = admin.get("HTD").parse("H005", enc(htd(user("USER0001", perm("HVE", "B") + perm("HVE", "E") + perm("HVZ") + perm("HVD", "A") + perm("BTD", "T")))));
    expect(info.veuOrders).toEqual([{ type: "HVZ" }, { type: "HVE", authorisationLevel: "E" }, { type: "HVU" }, { type: "HVD", authorisationLevel: "A" }]);
    // The VEU orders stay out of `orders`, as before.
    expect(info.orders.some((o) => o.spec.kind === "admin" && (o.spec.type as string).startsWith("HV"))).toBe(false);
  });

  test("HKD with several users: the orders, no levels; none listed: an empty list", () => {
    const hkd = (u: string) => htd(u).replace(/HTDResponseOrderData/g, "HKDResponseOrderData");
    const info = admin.get("HKD").parse("H005", enc(hkd(user("USER0001", perm("HVE", "E")) + user("USER0002", perm("HVS", "A")))));
    expect(info.veuOrders).toEqual([{ type: "HVZ" }, { type: "HVE" }, { type: "HVU" }, { type: "HVS" }]);
    const none = admin.get("HTD").parse("H005", enc(htd(user("USER0001", perm("BTD", "T"))).replace(/<OrderInfo><AdminOrderType>HV.<\/AdminOrderType><\/OrderInfo>/g, "")));
    expect(none.veuOrders).toEqual([]);
  });
});
