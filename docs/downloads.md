# Downloads and the receipt

`client.download(role, options)` is an async iterable: one `DownloadedFile` per EBICS transaction.

```ts
import type { EbicsClient } from "ebicskit";
import { writeFile } from "node:fs/promises";

export async function fetchStatements(client: EbicsClient, from: string, to: string): Promise<number> {
  let stored = 0;
  for await (const file of client.download("statement.camt053", { from, to })) {
    for (const member of file.members) {
      await writeFile(`${file.sha256.slice(0, 12)}-${member.name}`, member.data);
      stored += 1;
    }
    await file.acknowledge(true);
  }
  return stored;
}
```

## The receipt rule

The EBICS receipt tells the bank "I have this file; stop offering it". After a positive receipt the bank may
delete the file from its side. So the library makes the receipt **your** act, and it makes one thing impossible:
sending the receipt before the file is safe.

- Store the file where it will survive a crash (written and flushed, or committed in a database), **then** call
  `acknowledge(true)`.
- `acknowledge(false)` tells the bank to keep the file. Iteration then ends, because the bank would deliver the
  same file again.
- If you leave the loop with a file not acknowledged (`break`, `return`, a thrown error), the client sends a
  **negative** receipt for it. A crash in your code between "stored" and "acknowledged" costs you a second
  delivery, never a lost file.
- Asking for the next file while the current one is unacknowledged sends a negative receipt and rejects with
  `ClientError` `unacknowledged_file`. Calling `acknowledge` twice is `already_acknowledged`.

Because the file may arrive twice, **store by content**. `file.sha256` is the hash of the whole download;
each member has its own. The example above names files by hash for that reason.

## What a file is

| Field | Meaning |
|---|---|
| `data` | the bytes as the bank sent them (decrypted and decompressed) |
| `members` | for a ZIP container, the unzipped files with names and SHA-256; for anything else, one member |
| `sha256` | SHA-256 of `data` |
| `transactionId`, `orderId` | the bank's identifiers, useful in a conversation with the bank |
| `role`, `spec` | the profile role and the exact order that was sent |

Container unpacking has limits (member count, sizes, compression ratio) that you can tighten with
`unpackLimits` in the client options. A bank file that breaks them is `VerificationError`
`container_rejected`, never a partial result. The library does not read what is inside the files: camt is yours.

## Date ranges, and "no data"

`{ from, to }` are `YYYY-MM-DD`. Without them you get what the bank has not yet delivered. When the bank has
nothing, the loop ends without an error (return code 090005 is not a failure). What a date range does to files you
already acknowledged is up to the bank; some redeliver them, so store by content.

## Orders the profile does not name

Your bank is the authority on what it offers. `client.info()` returns HTD and HAA (what the bank says this
subscriber may use); `downloadRaw` takes any order spelled out as data.

```ts
import type { EbicsClient } from "ebicskit";

export async function fetchWhatTheBankOffers(client: EbicsClient): Promise<number> {
  const info = await client.info({ include: ["HTD"] });
  const htd = info.HTD;
  if (!htd?.ok) throw new Error("HTD could not be read");

  let files = 0;
  for (const offered of htd.parsed.orders) {
    if (offered.direction !== "download" || offered.spec.kind !== "btf") continue;
    for await (const file of client.downloadRaw(offered.spec, { maxFiles: 1 })) {
      files += 1;
      await file.acknowledge(false); // look, do not take
    }
  }
  return files;
}
```

`info` fetches each administrative order in its own transaction, so one failing does not fail the others: look
at `ok` on each part.

Runnable: [`examples/fetch-statements.ts`](../examples/fetch-statements.ts).
