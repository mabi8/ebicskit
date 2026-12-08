/**
 * Int-3: the public `createClient` of `src/index.ts` is the wired one — Q's facade over O's
 * transaction runner, the H005 kit (J, K) and the H004 kit (P), with the unpacker (Q). No
 * dependency is injected here except the mock bank's transport: everything else is what
 * `src/internal/wire.ts` builds for a user.
 *
 * Also closes the seam left open in `seams.test.ts`: a file the bank cuts at 1001 characters
 * (not a multiple of 4) reaches the caller whole, through the public client, in both protocols.
 */
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { ClientError, createClient, createKeyring, profiles, type DownloadedFile, type ProtocolVersion } from "../../src/index.js";
import { NotImplementedError } from "../../src/internal/contracts.js";
import { LIBRARY_VERSION, realClientDeps, realH004Kit, realH005Kit, realUnpacker } from "../../src/internal/wire.js";
import { createTransactionRunner } from "../../src/transaction/index.js";
import { createMockBank } from "../mock-bank/index.js";
import type { MockBankScenario } from "../harness/mock-bank.js";
import type { Profile } from "../../src/profiles/schema.js";

const STATEMENT = "<Document><BkToCstmrStmt><Stmt><Id>INT3</Id></Stmt></BkToCstmrStmt></Document>";
/** Large enough that the bank's base64 text spans several 1001-character segments. */
const BIG = "<Document><BkToCstmrStmt>" + Array.from({ length: 400 }, (_, i) => `<Ntry><Id>${(i * 7919) % 100_003}</Id></Ntry>`).join("") + "</BkToCstmrStmt></Document>";

function scenario(protocol: ProtocolVersion): MockBankScenario {
  const de: Profile = profiles.de;
  const role = de.roles["statement.camt053"];
  if (!role) throw new Error("de has no statement.camt053");
  const order =
    protocol === "H004"
      ? { orderType: role.h004?.orderType ?? "" }
      : (() => {
          const { container: _c, signatureFlag: _s, ...btf } = role.h005 ?? { service: "", msgName: "" };
          return { btf };
        })();
  return {
    format: "ebicskit-mock-bank/1",
    name: `int3-${protocol}`,
    description: "Int-3: the wired public client against the mock bank",
    protocols: ["H005", "H004"],
    hostId: "HOSTID01",
    bankKeys: { authentication: { vectorKey: "rsa-2048-d" }, encryption: { vectorKey: "rsa-2048-e" } },
    subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
    downloads: [{ order, files: [{ zip: [{ name: "s.xml", payload: { text: STATEMENT } }, { name: "big.xml", payload: { text: BIG } }] }], segmentSize: 1001 }],
    uploads: [],
  };
}

describe("wire (Int-3)", () => {
  test("createClient is wired: bad options are a ClientError, never NotImplementedError", () => {
    let thrown: unknown;
    try {
      createClient({} as never);
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeInstanceOf(ClientError);
    expect(thrown).not.toBeInstanceOf(NotImplementedError);
    expect((thrown as ClientError).sent).toBe(false);
  });

  test("the client's deps are the real objects, built once", () => {
    const d = realClientDeps();
    expect(realClientDeps()).toBe(d);
    expect(d.protocols.H005).toBe(realH005Kit());
    expect(d.protocols.H004).toBe(realH004Kit());
    expect(Object.keys(realH004Kit()).sort()).toEqual(["request", "response", "userSignature"]);
    expect(d.unpacker).toBe(realUnpacker());
    expect(d.createTransactionRunner).toBe(createTransactionRunner);
  });

  test("the default Product version equals package.json's version", () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string };
    expect(LIBRARY_VERSION).toBe(pkg.version);
    expect(realClientDeps().version).toBe(pkg.version);
  });

  test.each(["H005", "H004"] as const)("%s: key setup, then a file cut at 1001 characters arrives whole through the public client", async (protocol) => {
    const bank = await createMockBank(scenario(protocol));
    const keyring = await createKeyring({ passphrase: "int3" });
    const client = createClient({
      host: { url: bank.url, hostId: bank.hostId },
      subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
      protocol,
      profile: profiles.de,
      keyring,
      transport: bank.transport,
      onKeyringChange: () => undefined,
    });
    await client.keys.generate({ bits: 2048 });
    await client.keys.sendIniHia();
    bank.release("PARTNER1", "USER0001");
    const pending = await client.keys.fetchBankKeys();
    await client.keys.activateBankKeys(pending.hashes);

    const files: DownloadedFile[] = [];
    for await (const f of client.download("statement.camt053")) {
      files.push(f);
      await f.acknowledge(true);
    }
    expect(files).toHaveLength(1);
    expect(files[0]?.segments).toBeGreaterThan(1);
    const text = (name: string) => new TextDecoder().decode(files[0]?.members.find((m) => m.name === name)?.data);
    expect(text("s.xml")).toBe(STATEMENT);
    expect(text("big.xml")).toBe(BIG);
    expect(bank.log.filter((x) => x.receiptPositive === true)).toHaveLength(1);
    expect(bank.log.filter((x) => x.clientSignatureValid === false)).toHaveLength(0);
  }, 60_000);
});
