/**
 * Acceptance of package R's examples (plan section 12.1, "every example runs in CI against the
 * mock bank"): the flows of examples/ run end to end for the shipped profiles and both protocols.
 *
 * Until package Q's client is wired, `createClient` throws NotImplementedError; the end-to-end
 * tests then skip, saying so, and nothing else may be the reason for a skip.
 */
import { readFile, readdir } from "node:fs/promises";
import { describe, expect, test } from "vitest";
import { createClient, createKeyring, profiles } from "ebicskit";
import type { ProtocolVersion } from "ebicskit";
import { runAll } from "./run-mock.js";
import { startMockBank } from "./mock-bank.js";
import { checkReport } from "../compat/report.js";

async function clientIsWired(): Promise<boolean> {
  const keyring = await createKeyring({ passphrase: "probe" });
  try {
    createClient({
      host: { url: "https://bank.invalid/ebics", hostId: "HOSTID01" },
      subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
      protocol: "H005",
      profile: profiles.de,
      keyring,
      onKeyringChange: () => undefined,
    });
    return true;
  } catch (error) {
    if (error instanceof Error && error.name === "NotImplementedError") return false;
    throw error;
  }
}

const wired = await clientIsWired();
const inCi = (process.env.CI ?? "") !== "" && process.env.CI !== "false";
if (!wired) process.stderr.write("examples: createClient is not wired yet (package Q); the end-to-end tests are skipped\n");

// Locally a stub client skips the end-to-end runs; in CI it fails them, so "every example runs in
// CI against the mock bank" cannot pass by skipping.
test.runIf(!wired && inCi)("in CI, the end-to-end examples may not be skipped: createClient must be wired", () => {
  expect.fail("createClient throws NotImplementedError (package Q not wired); the examples did not run");
});

const combos: [("de" | "ch"), ProtocolVersion][] = [
  ["de", "H005"],
  ["de", "H004"],
  ["ch", "H005"],
  ["ch", "H004"],
];

describe.skipIf(!wired).each(combos)("examples against the mock bank: %s / %s", (profile, protocol) => {
  test("setup, statements, upload and doctor", { timeout: 120_000 }, async () => {
    const { io, stored, upload, report, bank } = await runAll(profile, protocol, { bits: 2048 });

    // Setup: the letter was written and the bank keys are active.
    expect(io.files.get("ini-letter.pdf")?.length).toBeGreaterThan(1000);
    expect(io.lines.some((l) => l.includes("Bank keys: activated"))).toBe(true);

    // Statements: both ZIP members stored, and the receipt was positive and came last.
    expect(stored.sort()).toEqual(["camt053-a.xml", "camt053-b.xml"]);
    // The doctor's HAA and HTD are admin downloads with their own receipts; count the statements'.
    const receipts = bank.log.filter((e) => e.phase === "receipt" && e.order !== "HAA" && e.order !== "HTD");
    expect(receipts).toHaveLength(1);
    expect(receipts[0]?.receiptPositive).toBe(true);

    // Upload: transport-signed only, accepted.
    expect(upload.sent).toBe(true);
    const sent = bank.log.find((e) => e.upload);
    expect(sent?.upload?.signatureValid).toBe(true);
    expect(sent?.upload?.signatureClass).toBe("T"); // EBICS signature class T: transport signature

    // Doctor: four steps, ids hashed, no raw ID anywhere.
    expect(report.steps.map((s) => s.step)).toEqual(["HEV", "HPB", "HTD", "HAA"]);
    expect(report.steps.find((s) => s.step === "HEV")?.result).toBe("ok");
    const text = JSON.stringify(report);
    for (const id of ["HOSTID01", "PARTNER1", "USER0001"]) expect(text).not.toContain(id);
  });
});

describe.each(combos)("the mock-bank setup for the examples: %s / %s", (profile, protocol) => {
  test("the scenario is accepted and the bank's letter hashes are lower-case hex", async () => {
    const mock = await startMockBank(profile, protocol);
    expect(mock.bank.subscriberState("PARTNER1", "USER0001")).toBe("new");
    expect(mock.bankLetterHashes().authentication).toMatch(/^[0-9a-f]{64}$/);
    expect(mock.bankLetterHashes().encryption).toMatch(/^[0-9a-f]{64}$/);
    expect(mock.options.protocol).toBe(protocol);
  });
});

describe("the examples are what the compatibility reports claim", () => {
  test("every mock-bank report in compat/ is one of the combinations the examples run, with the example roles", async () => {
    const dir = new URL("../compat/", import.meta.url);
    const files = (await readdir(dir)).filter((f) => f.startsWith("mock-bank-") && f.endsWith(".json")).sort();
    expect(files).toHaveLength(combos.length);
    const { EXAMPLE_ROLES } = await import("./mock-bank.js");
    for (const [profile, protocol] of combos) {
      const report = JSON.parse(await readFile(new URL(`mock-bank-${profile}-${protocol.toLowerCase()}.json`, dir), "utf8")) as Record<string, unknown>;
      expect(checkReport(report)).toEqual([]);
      expect(report.roles).toEqual({ [EXAMPLE_ROLES[profile].statement]: "works", [EXAMPLE_ROLES[profile].payment]: "works" });
    }
  });
});
