/**
 * Example 5: `doctor`. Checks that your subscriber can talk to its bank and prints a report you
 * can paste into a compatibility issue. Read-only: it never writes your keyring and never
 * downloads or uploads a file. See docs/doctor.md.
 *
 *   npx tsx examples/doctor.ts
 */
import { readFile } from "node:fs/promises";
import { connect, isMain, optionsFromEnv, type ConnectOptions } from "./lib.js";
import { runDoctor, type DoctorReport } from "../compat/doctor.js";

const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8")) as { version: string };

/** Runs the checks for a connection; the keyring is read, never written. */
export async function doctor(options: ConnectOptions): Promise<DoctorReport> {
  const readOnly = { ...options, store: { load: () => options.store.load(), save: () => Promise.resolve() } };
  const client = await connect(readOnly);
  return runDoctor(client, { ...options.host, ...options.subscriber }, { libraryVersion: pkg.version });
}

if (isMain(import.meta.url)) {
  process.stdout.write(`${JSON.stringify(await doctor(optionsFromEnv()), null, 2)}\n`);
}
