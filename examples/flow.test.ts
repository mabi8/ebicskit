/**
 * The examples' own logic, against a scripted fake client (the public interface, nothing more).
 * This does not replace the end-to-end run in examples.test.ts; it pins the rules the examples
 * teach, so they hold even while the real client is not wired: acknowledge only after the file is
 * stored, never send a positive receipt after a failed save, report `sent` truthfully.
 */
import { describe, expect, test } from "vitest";
import { ClientError, TransportError } from "ebicskit";
import type { DownloadedFile, EbicsClient, KeysApi } from "ebicskit";
import { fetchStatements } from "./fetch-statements.js";
import { memoryIo, type Io } from "./lib.js";
import { activate, initialise } from "./setup-subscriber.js";
import { uploadPayment } from "./upload-payment.js";
import { myBankProfile, describeProblems } from "./write-a-profile.js";

function fakeFile(events: string[], name: string): DownloadedFile {
  const data = new Uint8Array([1, 2, 3]);
  return {
    role: "statement.camt053",
    spec: { kind: "orderType", orderType: "C53" },
    transactionId: "TX1",
    orderId: null,
    segments: 1,
    data,
    sha256: "ab".repeat(32),
    members: [{ name, data, sha256: "cd".repeat(32) }],
    acknowledged: null,
    acknowledge: (positive) => {
      events.push(`ack:${String(positive)}`);
      return Promise.resolve({ positive, returnCode: "000000" });
    },
  };
}

function downloadClient(events: string[], files: DownloadedFile[]): EbicsClient {
  return {
    download: async function* () {
      for (const f of files) yield f;
      await Promise.resolve();
    },
  } as unknown as EbicsClient;
}

describe("fetch-statements", () => {
  test("the file is saved first, the positive receipt comes after", async () => {
    const events: string[] = [];
    const io: Io = { log: () => undefined, save: (name) => (events.push(`save:${name}`), Promise.resolve()) };
    const stored = await fetchStatements(downloadClient(events, [fakeFile(events, "a.xml")]), io);
    expect(events).toEqual(["save:abababababab/a.xml", "ack:true"]);
    expect(stored).toEqual(["a.xml"]);
  });

  test("a failed save never sends a positive receipt, and the error reaches the caller", async () => {
    const events: string[] = [];
    const io: Io = { log: () => undefined, save: () => Promise.reject(new Error("disk full")) };
    await expect(fetchStatements(downloadClient(events, [fakeFile(events, "a.xml")]), io)).rejects.toThrow("disk full");
    expect(events).not.toContain("ack:true");
  });
});

describe("upload-payment", () => {
  const failing = (error: Error): EbicsClient => ({ upload: () => Promise.reject(error) }) as unknown as EbicsClient;

  test("says retry is safe only when sent is false", async () => {
    const io = memoryIo();
    await expect(uploadPayment(failing(new TransportError("connect_failed", "x", false)), io, "payment.sepa", new Uint8Array(1))).rejects.toBeInstanceOf(TransportError);
    expect(io.lines.join("\n")).toMatch(/safe to try again/);

    const io2 = memoryIo();
    await expect(uploadPayment(failing(new TransportError("timeout", "x", true)), io2, "payment.sepa", new Uint8Array(1))).rejects.toBeInstanceOf(TransportError);
    expect(io2.lines.join("\n")).toMatch(/may already have the file/);
    expect(io2.lines.join("\n")).not.toMatch(/safe to try again/);
  });

  test("an error that is not ours is rethrown without a claim about sent", async () => {
    const io = memoryIo();
    await expect(uploadPayment(failing(new RangeError("boom")), io, "payment.sepa", new Uint8Array(1))).rejects.toBeInstanceOf(RangeError);
    expect(io.lines).toEqual([]);
  });
});

describe("setup-subscriber", () => {
  test("initialise sends INI and HIA before it writes the letter; activate passes the typed hashes through", async () => {
    const calls: string[] = [];
    const hashes = { signature: "s", authentication: "a", encryption: "e" };
    const keys = {
      generate: () => (calls.push("generate"), Promise.resolve({})),
      sendIniHia: () => (calls.push("sendIniHia"), Promise.resolve()),
      letter: () => (calls.push("letter"), Promise.resolve({ pdf: new Uint8Array(3), text: "", hashes, lang: "en" })),
      fetchBankKeys: () => (calls.push("fetch"), Promise.resolve({ hashes: { authentication: "A", encryption: "E" } })),
      activateBankKeys: (typed: unknown) => (calls.push(`activate:${JSON.stringify(typed)}`), Promise.resolve({ bank: { status: "activated" } })),
    } as unknown as KeysApi;
    const client = { keys } as unknown as EbicsClient;
    const io = memoryIo();

    await initialise(client, io, { bits: 2048 });
    expect(calls).toEqual(["generate", "sendIniHia", "letter"]);
    expect(io.files.has("ini-letter.pdf")).toBe(true);

    calls.length = 0;
    await activate(client, io, { authentication: "typed-a", encryption: "typed-e" });
    expect(calls).toEqual(["fetch", 'activate:{"authentication":"typed-a","encryption":"typed-e"}']);
  });

  test("a bank-key mismatch is not swallowed", async () => {
    const keys = {
      fetchBankKeys: () => Promise.resolve({ hashes: { authentication: "A", encryption: "E" } }),
      activateBankKeys: () => Promise.reject(new ClientError("bank_key_hash_mismatch", "no", { sent: false })),
    } as unknown as KeysApi;
    await expect(activate({ keys } as unknown as EbicsClient, memoryIo(), { authentication: "x", encryption: "y" })).rejects.toMatchObject({ code: "bank_key_hash_mismatch" });
  });
});

describe("write-a-profile", () => {
  test("the example profile is valid and keeps the shipped roles", () => {
    const profile = myBankProfile();
    expect(profile.id).toBe("de-example");
    expect(profile.roles["statement.daily"]?.status).toBe("unverified");
    expect(profile.roles["statement.camt053"]).toBeDefined();
  });

  test("a broken profile is described, not thrown", () => {
    const problems = describeProblems({ id: "x" });
    expect(problems.length).toBeGreaterThan(0);
  });
});
