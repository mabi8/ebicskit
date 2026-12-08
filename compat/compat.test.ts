/**
 * Acceptance of package R's compatibility matrix generator and doctor report:
 * - docs/compatibility.md is exactly what compat/*.json generate (like the flow doc of the plan);
 * - the validator refuses what a report must never carry;
 * - the doctor report hashes IDs, leaves out messages, and maps HTD / HAA orders to roles.
 */
import { readFile } from "node:fs/promises";
import { describe, expect, test } from "vitest";
import { profiles } from "ebicskit";
import type { EbicsClient, KeyringState, OrderSpec } from "ebicskit";
import { ClientError, TransportError } from "ebicskit";
import { MATRIX_PATH, generateMatrix, loadReports } from "./generate.js";
import { checkReport, renderMatrix, type CompatReport } from "./report.js";
import { hashId, roleMatches, runDoctor } from "./doctor.js";

const good: CompatReport = {
  format: "ebicskit-compat/1",
  kind: "bank",
  bank: "Example Bank | AG",
  country: "DE",
  protocol: "H005",
  profile: "de",
  libraryVersion: "0.1.0",
  date: "2027-01-31",
  reporter: "someone",
  roles: { "statement.camt053": "works", "payment.sepa": "fails" },
  failures: { "payment.sepa": { returnCode: "090003", phase: "initialisation" } },
};

describe("compat matrix", () => {
  test("docs/compatibility.md equals the generated matrix", async () => {
    expect(await readFile(MATRIX_PATH, "utf8")).toBe(await generateMatrix());
  });

  test("every committed report is valid", async () => {
    const reports = await loadReports();
    expect(reports.length).toBeGreaterThan(0);
    for (const { file, report } of reports) expect(checkReport(report), file).toEqual([]);
  });

  test("with no real bank the page says so, and a real bank removes the sentence", () => {
    const mock: CompatReport = { ...good, kind: "mock", bank: "ebicskit mock bank", country: "ZZ" };
    expect(renderMatrix([mock])).toContain("No real bank is on this matrix yet");
    const text = renderMatrix([mock, good]);
    expect(text).not.toContain("No real bank");
    expect(text).toContain("Example Bank \\| AG");
  });

  test("untested is the profile's roles the report does not mention", () => {
    const total = Object.keys(profiles.de.roles).length;
    expect(renderMatrix([good])).toContain(`works: \`statement.camt053\`; fails: \`payment.sepa\`; untested: ${total - 2}`);
  });

  test("rendering is deterministic and independent of input order", () => {
    const other: CompatReport = { ...good, bank: "A Bank", protocol: "H004" };
    expect(renderMatrix([good, other])).toBe(renderMatrix([other, good]));
  });

  test("the validator refuses payload-ish and wrong data", () => {
    expect(checkReport(good)).toEqual([]);
    const bad = (patch: Record<string, unknown>) => checkReport({ ...good, ...patch });
    expect(bad({ format: "x" })).toHaveLength(1);
    expect(bad({ country: "Germany" })).toHaveLength(1);
    expect(bad({ date: "2027-02-30x" })).toHaveLength(1);
    expect(bad({ roles: {}, failures: undefined })).toHaveLength(1);
    expect(bad({ roles: { "no.such-role": "works" }, failures: undefined })).toHaveLength(1);
    expect(bad({ roles: { "statement.camt053": "maybe" }, failures: undefined })).toHaveLength(1);
    expect(bad({ failures: { "payment.sepa": { returnCode: "090003", message: "Account DE00 ..." } } })[0]).toMatch(/no payload/);
    expect(bad({ failures: { "payment.sepa": { returnCode: "9" } } })).toHaveLength(1);
    expect(bad({ failures: { "statement.camt053": { returnCode: "090003" } } })).toHaveLength(1);
    expect(bad({ extra: 1 })).toHaveLength(1);
  });
});

// A fake client: only what runDoctor calls. Typed through the public interface.
function fakeClient(options: {
  activated: boolean;
  hev?: "ok" | Error;
  info?: "ok" | "htd-fails";
  hpb?: "ok" | Error;
  orders?: OrderSpec[];
}): EbicsClient {
  const key = { version: "X002" as const, bits: 2048, publicKeyHash: "aa", certificateHash: null };
  const state = {
    formatVersion: 1,
    binding: null,
    subscriber: { signature: null, authentication: null, encryption: null, iniSentAt: null, hiaSentAt: null },
    bank: options.activated
      ? { status: "activated", authentication: key, encryption: { ...key, version: "E002" }, fetchedAt: null, activatedAt: null }
      : { status: "none", authentication: null, encryption: null, fetchedAt: null, activatedAt: null },
  } as unknown as KeyringState;
  const orders = options.orders ?? [];
  return {
    protocol: "H005",
    profile: profiles.de,
    keys: {
      state: () => state,
      fetchBankKeys: () => (options.hpb instanceof Error ? Promise.reject(options.hpb) : Promise.resolve({ hashes: { authentication: "a", encryption: "e" }, authentication: key, encryption: { ...key, version: "E002" } })),
    },
    versions: () => (options.hev instanceof Error ? Promise.reject(options.hev) : Promise.resolve({ supported: [{ protocol: "H005", version: "03.00" }], clientProtocolSupported: true })),
    info: () =>
      Promise.resolve({
        HTD:
          options.info === "htd-fails"
            ? { ok: false as const, error: new ClientError("invalid_options", "Account DE00 0000 secret text", { sent: false }) }
            : { ok: true as const, raw: new Uint8Array(), parsed: { accounts: [], orders: orders.map((spec) => ({ spec })) } },
        HAA: { ok: true as const, raw: new Uint8Array(), parsed: { orders: [] } },
      }),
  } as unknown as EbicsClient;
}

const ids = { hostId: "HOSTID01", partnerId: "PARTNER1", userId: "USER0001" };
const opts = { libraryVersion: "9.9.9", now: () => new Date("2027-01-01T00:00:00Z") };

describe("doctor report", () => {
  test("ids are hashed per field and never appear", async () => {
    const report = await runDoctor(fakeClient({ activated: true }), ids, opts);
    const text = JSON.stringify(report);
    for (const id of Object.values(ids)) expect(text).not.toContain(id);
    expect(hashId("hostId", "X")).not.toBe(hashId("userId", "X"));
    expect(report.ids.hostId).toMatch(/^[0-9a-f]{16}$/);
    expect(report.generatedAt).toBe("2027-01-01T00:00:00.000Z");
  });

  test("steps are in the documented order; without activated keys HTD and HAA are skipped with a reason", async () => {
    const report = await runDoctor(fakeClient({ activated: false }), ids, opts);
    expect(report.steps.map((s) => `${s.step}:${s.result}`)).toEqual(["HEV:ok", "HPB:ok", "HTD:skipped", "HAA:skipped"]);
    expect(report.steps[2]?.reason).toBe("bank-keys-not-activated");
    expect(report.bankKeysMatchActivated).toBeNull();
    expect(report.roles).toBeUndefined();
  });

  test("a failure keeps kind, code, phase, sent and the six-digit return code, and never the message", async () => {
    const err = new TransportError("connect_failed", "could not reach https://secret.example/ebics", false, { phase: "key-management", order: "HEV" });
    const report = await runDoctor(fakeClient({ activated: true, hev: err, info: "htd-fails" }), ids, opts);
    const hev = report.steps[0];
    expect(hev).toMatchObject({ step: "HEV", result: "failed", kind: "transport", code: "connect_failed", sent: false });
    expect(JSON.stringify(report)).not.toMatch(/secret|DE00|example/);
    expect(report.steps[2]).toMatchObject({ step: "HTD", result: "failed", kind: "client" });
  });

  test("an unexpected error is reported as such, without its text", async () => {
    const report = await runDoctor(fakeClient({ activated: true, hpb: new Error("boom with secrets") }), ids, opts);
    expect(report.steps[1]).toEqual({ step: "HPB", result: "failed", kind: "unexpected" });
  });

  test("roles are matched against the bank's orders; role fields left out are not compared", async () => {
    const orders: OrderSpec[] = [
      { kind: "btf", service: "EOP", scope: "DE", msgName: "camt.053", container: "ZIP" },
      { kind: "orderType", orderType: "CTV" },
    ];
    const report = await runDoctor(fakeClient({ activated: true, orders }), ids, opts);
    expect(report.roles?.["statement.camt053"]).toBe("offered");
    expect(report.roles?.["payment.sepa-vop"]).toBe("offered");
    expect(report.roles?.["notification.camt054"]).toBe("not-offered");
    expect(report.profile).toBe("de");
    expect(roleMatches(profiles.de.roles["statement.camt053"], { kind: "btf", service: "EOP", scope: "CH", msgName: "camt.053" })).toBe(false);
  });
});
