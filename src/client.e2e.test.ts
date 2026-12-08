/**
 * Package Q acceptance: the examples' flows through the public client against the mock bank,
 * for the profiles `de` and `ch` × protocols H005 and H004 —
 * keys → HEV → INI / HIA → letter → (bank releases) → HPB → activation with the bank's hashes →
 * info → download with receipt → upload with transport signature → reopen the persisted keyring.
 *
 * The client is built exactly as `src/internal/wire.ts` will build it: real crypto (A), xml (B),
 * key store (C), letter (G), H005 kit (J, K), key-management + admin orders (L) and the unpacker
 * (Q), the transaction runner (O) and the H004 kit (P). There is no stand-in for any of them: the
 * facade is proven only against the real packages. On a package branch where O or P is still a P0
 * stub, the combinations that need it are skipped with the reason in their name; at Int-3 both are
 * real and every combination runs (the guard test below fails if the flags say otherwise while the
 * suite is run with `EBICSKIT_E2E_REQUIRED=1`).
 */
import { randomBytes } from "node:crypto";
import { describe, expect, test } from "vitest";
import { EbicsError } from "./errors.js";
import { createClientFactory } from "./client.js";
import { createCrypto } from "./crypto/index.js";
import { NotImplementedError, type ClientDeps, type ProtocolKit, type TransactionDeps } from "./internal/contracts.js";
import { createKeyStore } from "./keys/index.js";
import { createLetterRenderer } from "./letter/index.js";
import { createAdminOrders } from "./orders/admin.js";
import { createKeyManagementOrders } from "./orders/keymgmt.js";
import { profiles } from "./profiles/index.js";
import type { Profile } from "./profiles/schema.js";
import { createH004RequestBuilder, createH004ResponseReader, createH004UserSignature } from "./protocol/h004/index.js";
import { createH005RequestBuilder } from "./protocol/h005/request.js";
import { createH005ResponseReader } from "./protocol/h005/response.js";
import { createH005UserSignature } from "./protocol/h005/user-signature.js";
import { createTransactionRunner } from "./transaction/index.js";
import type { Clock, DownloadedFile, KeyringState, ProtocolVersion, Rng } from "./types.js";
import { createUnpacker } from "./unpack.js";
import { createXmlCodec } from "./xml/index.js";
import { createKeyring, openKeyring } from "./internal/wire.js";
import { createMockBank } from "../test/mock-bank/index.js";
import type { MockBankScenario } from "../test/harness/mock-bank.js";

// ---------------------------------------------------------------------------------------------
// Which collaborators are real yet
// ---------------------------------------------------------------------------------------------

const isStub = (f: () => unknown): boolean => {
  try {
    f();
    return false;
  } catch (e) {
    return e instanceof NotImplementedError;
  }
};
const RUNNER_IS_STUB = isStub(() => createTransactionRunner({} as TransactionDeps));
const H004_IS_STUB = isStub(() => createH004RequestBuilder({} as never));

/** Why a combination cannot run on this branch, or null: never a stand-in, only a skip. */
function skipReason(protocol: ProtocolVersion): string | null {
  if (RUNNER_IS_STUB) return "src/transaction (package O) is a stub";
  if (protocol === "H004" && H004_IS_STUB) return "src/protocol/h004 (package P) is a stub";
  return null;
}

describe("the e2e runs only against the real packages", () => {
  test("the client is built with package O's runner, never a stand-in", () => {
    expect(deps().createTransactionRunner).toBe(createTransactionRunner);
  });

  test.runIf(process.env.EBICSKIT_E2E_REQUIRED === "1")("at integration no combination is skipped", () => {
    expect({ runner: RUNNER_IS_STUB, h004: H004_IS_STUB }).toEqual({ runner: false, h004: false });
  });
});

// ---------------------------------------------------------------------------------------------
// Deps as the wiring builds them
// ---------------------------------------------------------------------------------------------

const rng: Rng = { randomBytes: (n) => new Uint8Array(randomBytes(n)) };
const clock: Clock = { now: () => new Date() };

function deps(): ClientDeps {
  const crypto = createCrypto({ rng });
  const xml = createXmlCodec();
  const keyStore = createKeyStore({ crypto, rng, clock });
  const h005: ProtocolKit = {
    request: createH005RequestBuilder({ crypto, xml }),
    response: createH005ResponseReader({ crypto, xml }),
    userSignature: createH005UserSignature({ crypto, xml }),
  };
  let h004: ProtocolKit | undefined;
  return {
    crypto,
    xml,
    keyStore,
    protocols: {
      H005: h005,
      get H004(): ProtocolKit {
        return (h004 ??= {
          request: createH004RequestBuilder({ crypto, xml }),
          response: createH004ResponseReader({ crypto, xml }),
          userSignature: createH004UserSignature({ crypto, xml }),
        });
      },
    },
    keyManagement: createKeyManagementOrders({ crypto, xml, keys: keyStore }),
    adminOrders: createAdminOrders({ xml }),
    letter: createLetterRenderer(),
    unpacker: createUnpacker(),
    createTransactionRunner,
    createDefaultTransport: () => {
      throw new Error("the e2e test always injects the mock bank's transport");
    },
    defaultRng: rng,
    defaultClock: clock,
    version: "0.0.0-test",
  };
}

// ---------------------------------------------------------------------------------------------
// The flows
// ---------------------------------------------------------------------------------------------

const enc = new TextEncoder();
const PAYMENT = enc.encode('<?xml version="1.0" encoding="UTF-8"?><Document><CstmrCdtTrfInitn><GrpHdr><MsgId>E2E-1</MsgId></GrpHdr></CstmrCdtTrfInitn></Document>');
const STATEMENT_A = '<Document><BkToCstmrStmt><Stmt><Id>A</Id></Stmt></BkToCstmrStmt></Document>';
const STATEMENT_B = '<Document><BkToCstmrStmt><Stmt><Id>B</Id></Stmt></BkToCstmrStmt></Document>';

interface Case {
  readonly profile: Profile;
  readonly protocol: ProtocolVersion;
  readonly statement: string;
  readonly payment: string;
}
const cases: Case[] = [
  { profile: profiles.de, protocol: "H005", statement: "statement.camt053", payment: "payment.sepa" },
  { profile: profiles.de, protocol: "H004", statement: "statement.camt053", payment: "payment.sepa" },
  { profile: profiles.ch, protocol: "H005", statement: "statement.camt053", payment: "payment.mixed" },
  { profile: profiles.ch, protocol: "H004", statement: "statement.camt053", payment: "payment.mixed" },
];

function matchOf(profile: Profile, role: string, protocol: ProtocolVersion) {
  const r = profile.roles[role];
  if (!r) throw new Error(role);
  if (protocol === "H004") return { orderType: r.h004?.orderType ?? "" };
  const { container: _c, signatureFlag: _s, ...btf } = r.h005 ?? { service: "", msgName: "" };
  return { btf };
}

function scenario(c: Case): MockBankScenario {
  return {
    format: "ebicskit-mock-bank/1",
    name: `q-e2e-${c.profile.id}-${c.protocol}`,
    description: "Package Q: the examples' flow through the public client",
    protocols: ["H005", "H004"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
    downloads: [
      {
        order: matchOf(c.profile, c.statement, c.protocol),
        files: [
          { zip: [{ name: "stmt-a.xml", payload: { text: STATEMENT_A } }, { name: "stmt-b.xml", payload: { text: STATEMENT_B } }] },
          { zip: [{ name: "stmt-c.xml", payload: { fixture: "payloads/camt053-large.xml" } }] },
        ],
        segmentSize: 1001,
      },
    ],
    uploads: [{ order: matchOf(c.profile, c.payment, c.protocol), orderId: "B001" }],
  };
}

describe.each(cases)("$profile.id × $protocol: the examples' flow against the mock bank", (c) => {
  test.skipIf(skipReason(c.protocol) !== null)("keys → INI/HIA → letter → HPB → activate → info → download → upload → reopen", async () => {
    const bank = await createMockBank(scenario(c));
    const passphrase = "correct horse battery staple";
    const keyring = await createKeyring({ passphrase });
    const persisted: { sealed: Uint8Array; state: KeyringState }[] = [];
    const events: string[] = [];
    const client = createClientFactory(deps())({
      host: { url: bank.url, hostId: bank.hostId },
      subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
      protocol: c.protocol,
      profile: c.profile,
      keyring,
      transport: bank.transport,
      onKeyringChange: (sealed, state) => {
        persisted.push({ sealed, state });
      },
      onEvent: (e) => events.push(e.type),
    });

    // HEV needs no keys.
    const v = await client.versions();
    expect(v.clientProtocolSupported).toBe(true);
    expect(v.supported.map((x) => x.protocol)).toContain(c.protocol);

    // Keys, INI, HIA — each change persisted before the next step.
    await client.keys.generate({ bits: 2048 });
    expect(persisted).toHaveLength(1);
    expect(persisted[0]?.state.binding).toEqual({ hostId: "HOSTID01", partnerId: "PARTNER1", userId: "USER0001" });
    await client.keys.sendIniHia();
    expect(persisted.length).toBe(3);
    expect(client.keys.state().subscriber.iniSentAt).not.toBeNull();
    expect(client.keys.state().subscriber.hiaSentAt).not.toBeNull();
    expect(bank.subscriberState("PARTNER1", "USER0001")).toBe("initialised");
    await expect(client.keys.sendIni()).rejects.toMatchObject({ code: "already_initialised", sent: false });

    // The letter prints the keyring's hashes in the profile's form.
    const letter = await client.keys.letter({ lang: "de" });
    const form = c.profile.letter.hash[c.protocol];
    const sub = client.keys.state().subscriber;
    const expected = form === "certificate" ? sub.signature?.certificateHash : sub.signature?.publicKeyHash;
    expect(letter.hashes.signature).toBe(expected);
    expect(letter.pdf.length).toBeGreaterThan(1000);

    // Before release, HPB is refused by the bank.
    await expect(client.keys.fetchBankKeys()).rejects.toBeInstanceOf(EbicsError);
    bank.release("PARTNER1", "USER0001");

    // HPB → pending; authenticated orders wait for activation.
    const pending = await client.keys.fetchBankKeys();
    expect(client.keys.state().bank.status).toBe("pending");
    expect(client.keys.pendingBankKeyHashes()).toEqual(pending.hashes);
    await expect(client.info()).rejects.toMatchObject({ code: "bank_keys_not_activated", sent: false });
    const it0 = client.download(c.statement)[Symbol.asyncIterator]();
    await expect(it0.next()).rejects.toMatchObject({ code: "bank_keys_not_activated", sent: false });

    // The person types what the bank's letter says.
    const fromBank = (k: "authentication" | "encryption") =>
      (form === "certificate" ? bank.bankKeys[k].certificateHash : bank.bankKeys[k].publicKeyHash) ?? "";
    await expect(client.keys.activateBankKeys({ authentication: "00".repeat(32), encryption: fromBank("encryption") })).rejects.toMatchObject({
      code: "bank_key_hash_mismatch",
    });
    expect(client.keys.state().bank.status).toBe("pending");
    const typed = { authentication: fromBank("authentication").toUpperCase(), encryption: fromBank("encryption") };
    expect(pending.hashes).toEqual({ authentication: fromBank("authentication"), encryption: fromBank("encryption") });
    await client.keys.activateBankKeys(typed);
    expect(client.keys.state().bank.status).toBe("activated");

    // info(): every part is its own transaction.
    const info = await client.info();
    expect(Object.keys(info).sort()).toEqual(["HAA", "HKD", "HPD", "HTD"]);
    for (const k of ["HAA", "HTD", "HKD", "HPD"] as const) expect(info[k]?.ok, k).toBe(true);
    expect(info.HTD?.ok && info.HTD.parsed.orders.length).toBeGreaterThan(0);

    // Download: two files, each acknowledged by the caller after "storing" it.
    const stored: DownloadedFile[] = [];
    for await (const file of client.download(c.statement)) {
      stored.push(file);
      expect(file.role).toBe(c.statement);
      expect(file.acknowledged).toBeNull();
      await file.acknowledge(true);
    }
    expect(stored).toHaveLength(2);
    expect(stored[0]?.members.map((m) => m.name)).toEqual(["stmt-a.xml", "stmt-b.xml"]);
    expect(new TextDecoder().decode(stored[0]?.members[1]?.data)).toBe(STATEMENT_B);
    expect(stored[1]?.segments).toBeGreaterThan(1);
    expect(stored.every((f) => f.acknowledged?.positive === true)).toBe(true);
    // Everything was confirmed: nothing more.
    const again: DownloadedFile[] = [];
    for await (const f of client.download(c.statement)) again.push(f);
    expect(again).toHaveLength(0);

    // Upload: the bytes the bank decrypted are the caller's, the transport signature verified.
    const up = await client.upload(c.payment, PAYMENT, { fileName: "payment.xml" });
    expect(up.sent).toBe(true);
    expect(up.orderId).toBe("B001");
    const done = bank.log.filter((x) => x.upload);
    expect(done).toHaveLength(1);
    expect(Buffer.from(done[0]?.upload?.data ?? []).equals(Buffer.from(PAYMENT))).toBe(true);
    expect(done[0]?.upload?.signatureValid).toBe(true);
    // Every authenticated request carried a valid signature.
    expect(bank.log.filter((x) => x.clientSignatureValid === false)).toHaveLength(0);

    // The last persisted keyring opens to the same state.
    const last = persisted.at(-1);
    if (!last) throw new Error("nothing persisted");
    const reopened = await openKeyring(last.sealed, { passphrase });
    expect(reopened.state).toEqual(client.keys.state());
    expect(events).toContain("keyring");
  }, 60_000);
});

describe("an abandoned download sends a negative receipt and the bank keeps the file", () => {
  test.skipIf(skipReason("H005") !== null)("break before acknowledging → the next run gets the same file again", async () => {
    const c = cases[0];
    if (!c) throw new Error("no case");
    const bank = await createMockBank(scenario(c));
    const keyring = await createKeyring({ passphrase: "x" });
    const client = createClientFactory(deps())({
      host: { url: bank.url, hostId: bank.hostId },
      subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
      protocol: "H005",
      profile: profiles.de,
      keyring,
      transport: bank.transport,
      onKeyringChange: () => undefined,
    });
    await client.keys.generate({ bits: 2048 });
    await client.keys.sendIniHia();
    bank.release("PARTNER1", "USER0001");
    const p = await client.keys.fetchBankKeys();
    await client.keys.activateBankKeys(p.hashes);

    let first: string | undefined;
    for await (const f of client.download("statement.camt053")) {
      first = f.sha256;
      break;
    }
    expect(bank.log.filter((x) => x.receiptPositive === false)).toHaveLength(1);
    const again = client.download("statement.camt053", { maxFiles: 1 })[Symbol.asyncIterator]();
    const r = await again.next();
    expect(r.done).toBe(false);
    expect((r.value as DownloadedFile).sha256).toBe(first);
    await (r.value as DownloadedFile).acknowledge(true);
    expect((await again.next()).done).toBe(true);
  }, 60_000);
});
