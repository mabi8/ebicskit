/**
 * Example 3: upload a payment file you built yourself (ebicskit moves bytes, it does not build
 * pain.001).
 *
 *   npx tsx examples/upload-payment.ts payment.sepa-vop my-pain001.xml
 *
 * The upload carries the subscriber's A006 signature, declared as authorised outside EBICS. For a
 * class-T subscriber the bank holds the order until the people who may release it have done so in
 * the bank's own channel. What the signature authorises is the bank's class for the subscriber, not
 * this code's: check HTD's authorisationLevel (docs/uploads.md).
 */
import { readFile } from "node:fs/promises";
import { isEbicsError } from "ebicskit";
import type { EbicsClient, UploadResult } from "ebicskit";
import { connect, isMain, optionsFromEnv, type Io } from "./lib.js";

/** Uploads `data` under `role`; says plainly whether the bank may have it if something fails. */
export async function uploadPayment(
  client: EbicsClient,
  io: Io,
  role: string,
  data: Uint8Array,
  fileName = "payment.xml",
): Promise<UploadResult> {
  try {
    const result = await client.upload(role, data, { fileName });
    io.log(`accepted as order ${result.orderId} (return code ${result.returnCode}); sha256 ${result.sha256}`);
    return result;
  } catch (error) {
    if (isEbicsError(error)) {
      // `sent` is the line between "retry" and "look first".
      io.log(
        error.sent
          ? `FAILED (${error.code}); the bank may already have the file: check the order status before sending again`
          : `FAILED (${error.code}); nothing left this machine: safe to try again`,
      );
    }
    throw error;
  }
}

if (isMain(import.meta.url)) {
  const [role, path] = process.argv.slice(2);
  if (!role || !path) throw new Error("usage: upload-payment.ts <role> <file>");
  const client = await connect(optionsFromEnv());
  const io = { log: (line: string) => process.stdout.write(`${line}\n`), save: () => Promise.resolve() };
  await uploadPayment(client, io, role, new Uint8Array(await readFile(path)), path.split("/").pop());
}
