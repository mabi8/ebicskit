/**
 * Example 2: fetch account statements. The receipt is yours to send, and you send it after the
 * file is safe.
 *
 *   npx tsx examples/fetch-statements.ts [from to]       dates as YYYY-MM-DD
 */
import type { EbicsClient } from "ebicskit";
import { directoryIo, connect, isMain, optionsFromEnv, type Io } from "./lib.js";

export interface FetchOptions {
  /** A role of the client's profile. Default: the end-of-day statement. */
  role?: string;
  from?: string;
  to?: string;
}

/** Stores every member of every file, then tells the bank so. Returns the names stored. */
export async function fetchStatements(client: EbicsClient, io: Io, options: FetchOptions = {}): Promise<string[]> {
  const stored: string[] = [];
  const range = options.from && options.to ? { from: options.from, to: options.to } : {};

  for await (const file of client.download(options.role ?? "statement.camt053", range)) {
    for (const member of file.members) {
      // A failure here propagates out of the loop. Leaving the loop early sends a negative
      // receipt, so the bank keeps the file and offers it again next time.
      await io.save(`${file.sha256.slice(0, 12)}/${member.name}`, member.data);
      stored.push(member.name);
    }

    // Only now is the file safe. A positive receipt tells the bank it may stop offering it.
    await file.acknowledge(true);
    io.log(`stored ${file.members.length} file(s) from transaction ${file.transactionId}`);
  }
  return stored;
}

if (isMain(import.meta.url)) {
  const [from, to] = process.argv.slice(2);
  const client = await connect(optionsFromEnv());
  await fetchStatements(client, directoryIo(process.env.EBICS_OUT ?? "out"), {
    ...(from && to ? { from, to } : {}),
  });
}
