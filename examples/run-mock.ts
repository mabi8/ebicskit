/**
 * Runs every example against the in-process mock bank, start to finish:
 *
 *   npx tsx examples/run-mock.ts [de|ch] [H005|H004]
 *
 * This is also what CI runs (see examples.test.ts).
 */
import { readFile } from "node:fs/promises";
import { activate, initialise } from "./setup-subscriber.js";
import { fetchStatements } from "./fetch-statements.js";
import { uploadPayment } from "./upload-payment.js";
import { connect, isMain, memoryIo } from "./lib.js";
import { doctor } from "./doctor.js";
import { EXAMPLE_ROLES, startMockBank, type ShippedProfile } from "./mock-bank.js";
import type { ProtocolVersion } from "ebicskit";

const PAYMENT_FILE = new URL("../test/fixtures/payloads/pain001-single.xml", import.meta.url);

/** The whole flow for one profile and protocol. Returns what each step did, for tests and for you. */
export async function runAll(profile: ShippedProfile, protocol: ProtocolVersion, options: { bits?: number } = {}) {
  const mock = await startMockBank(profile, protocol);
  const io = memoryIo();
  const client = await connect(mock.options);

  await initialise(client, io, options);
  mock.release(); // in real life: the bank checks your signed letter, days later
  await activate(client, io, mock.bankLetterHashes());

  const stored = await fetchStatements(client, io, { role: EXAMPLE_ROLES[profile].statement });
  const upload = await uploadPayment(client, io, EXAMPLE_ROLES[profile].payment, new Uint8Array(await readFile(PAYMENT_FILE)));
  const report = await doctor(mock.options);
  return { io, stored, upload, report, bank: mock.bank };
}

if (isMain(import.meta.url)) {
  const profile = (process.argv[2] ?? "de") as ShippedProfile;
  const protocol = (process.argv[3] ?? "H005") as ProtocolVersion;
  const { io, report } = await runAll(profile, protocol, { bits: 2048 });
  for (const line of io.lines) process.stdout.write(`${line}\n`);
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}
