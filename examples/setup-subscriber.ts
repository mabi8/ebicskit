/**
 * Example 1: set up a subscriber. Two steps, days apart in real life:
 *
 *   npx tsx examples/setup-subscriber.ts init      generate keys, send INI + HIA, write the letter
 *   (post the signed letter to the bank; wait until the bank tells you it is released)
 *   npx tsx examples/setup-subscriber.ts activate <authHash> <encHash>
 *                                                 fetch the bank's keys, check them, activate
 */
import type { BankKeyHashes, EbicsClient, Letter } from "ebicskit";
import { directoryIo, connect, isMain, optionsFromEnv, type Io } from "./lib.js";

/** Step 1: your keys go to the bank, and you get the letter the bank wants signed. */
export async function initialise(client: EbicsClient, io: Io, options: { bits?: number } = {}): Promise<Letter> {
  await client.keys.generate({ bits: options.bits ?? 3072 });
  await client.keys.sendIniHia();

  const letter = await client.keys.letter({ lang: "en" });
  await io.save("ini-letter.pdf", letter.pdf);
  io.log("Letter written to ini-letter.pdf. Print it, sign it, send it to the bank.");
  io.log(`Hashes printed on it: signature ${letter.hashes.signature}`);
  return letter;
}

/**
 * Step 2: the bank has released the subscriber. Fetch the bank's keys and activate them only when
 * the hashes the bank gave you (on its own letter, or by phone) are the ones that arrived.
 */
export async function activate(client: EbicsClient, io: Io, typed: BankKeyHashes): Promise<void> {
  const pending = await client.keys.fetchBankKeys();
  io.log(`The bank sent authentication key ${pending.hashes.authentication}`);
  io.log(`The bank sent encryption key ${pending.hashes.encryption}`);

  // Throws, and activates nothing, when either typed hash differs from what arrived.
  const state = await client.keys.activateBankKeys(typed);
  io.log(`Bank keys: ${state.bank.status}`);
}

if (isMain(import.meta.url)) {
  const client = await connect(optionsFromEnv());
  const io = directoryIo(process.env.EBICS_OUT ?? "out");
  const [step, authentication, encryption] = process.argv.slice(2);
  if (step === "init") {
    await initialise(client, io);
  } else if (step === "activate" && authentication && encryption) {
    await activate(client, io, { authentication, encryption });
  } else {
    throw new Error("usage: setup-subscriber.ts init | activate <authentication hash> <encryption hash>");
  }
}
