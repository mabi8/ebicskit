# Getting started

You need three things from your bank: the URL of its EBICS host, the host ID, and a partner ID and user ID for
you. The bank also needs your signed key letter before it lets you in (see [key setup](key-setup.md)).

## Install

```sh
npm install ebicskit
```

Node 22 or later. The package is ESM only.

## A client

A client is one subscriber at one bank, speaking one protocol with one [profile](profiles.md). Creating it
validates everything and sends nothing.

```ts
import { createClient, createKeyring, profiles } from "ebicskit";
import { writeFile } from "node:fs/promises";

const keyring = await createKeyring({ passphrase: "choose a long passphrase" });

export const client = createClient({
  host: { url: "https://ebics.example-bank.invalid/ebics", hostId: "EBIXHOST" },
  subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
  protocol: "H005",
  profile: profiles.de,
  keyring,
  // Called, and awaited, whenever the keyring changes. Store the bytes durably.
  onKeyringChange: (sealed) => writeFile("keyring.bin", sealed),
});
```

Three choices in that block deserve a sentence each.

- **`protocol`** is `"H005"` (EBICS 3.0) or `"H004"` (EBICS 2.5). Ask the bank, or call `client.versions()`,
  which needs no keys.
- **`profile`** is `profiles.de` or `profiles.ch`, or your own object. It decides which order each role name
  (`"statement.camt053"`) is at the bank. See [profiles](profiles.md).
- **`onKeyringChange`** is how the keyring leaves the library. The library never writes to disk and never
  logs key material. If your store fails, the promise you return rejects and the operation stops there.

## Which bank do you talk to

`client.versions()` asks the host which protocol versions it supports. It needs no keys and changes nothing.

```ts
import type { EbicsClient } from "ebicskit";

export async function supported(client: EbicsClient): Promise<string[]> {
  const result = await client.versions();
  if (!result.clientProtocolSupported) throw new Error("the host does not speak the protocol this client is set to");
  return result.supported.map((v) => `${v.protocol} ${v.version}`);
}
```

## The order of things

1. [Key setup](key-setup.md): generate keys, send them (INI, HIA), post the signed letter, wait for the bank,
   fetch the bank's keys (HPB), compare their hashes to the bank's own, activate.
2. [Downloads](downloads.md): statements and other files. You store, then acknowledge.
3. [Uploads](uploads.md): your own payment files, signed for transport.

Every example in this documentation is type-checked against the library, and the runnable ones in
[`examples/`](../examples/README.md) run in CI against the [mock bank](mock-bank.md).
