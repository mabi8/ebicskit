# Key setup

A new subscriber is introduced to the bank in two steps that are days apart. The first step cannot be hurried:
the bank must receive your signed letter and release you.

| Step | Who | Call |
|---|---|---|
| 1. Make keys | you | `client.keys.generate()` |
| 2. Send them | you | `client.keys.sendIniHia()` |
| 3. Print, sign and post the letter | you and the bank | `client.keys.letter({ lang })` |
| 4. The bank releases you | the bank | (nothing to call) |
| 5. Fetch the bank's keys | you | `client.keys.fetchBankKeys()` |
| 6. Compare hashes, activate | you | `client.keys.activateBankKeys({ ... })` |

The keyring changes at steps 1, 2 and 5. Each change reaches `onKeyringChange` before the call returns, so a crash
between two steps loses nothing.

## Steps 1 to 3: your keys go to the bank

```ts
import type { EbicsClient } from "ebicskit";
import { writeFile } from "node:fs/promises";

export async function initialise(client: EbicsClient): Promise<void> {
  await client.keys.generate({ bits: 3072 });
  await client.keys.sendIniHia();

  const letter = await client.keys.letter({ lang: "en" });
  await writeFile("ini-letter.pdf", letter.pdf);
  process.stdout.write(`${letter.text}\n`);
}
```

`generate` makes three RSA keys (signature A006, authentication X002, encryption E002) and, for H005, self-signed
certificates. It refuses when the keyring already has subscriber keys (`keys_exist`); it never overwrites a key
you may have already sent. `sendIniHia` sends INI and then HIA, and skips whichever the bank already accepted, so
it is safe to call again after a failure.

The letter lists the hashes of your keys, in the form your profile says the bank checks (public key hash or
certificate hash). The bank compares them with what it received. **Check the hashes on the printed letter match
what you sent before you sign it**: the PDF and the text carry the same hashes, and `letter.hashes` has them
as data.

The PDF has two pages: the INI letter (signature key) and the HIA letter (authentication and encryption keys),
each with your IDs, the hashes and a signature line. Letters come in `de`, `en` and `fr`; a language the
profile does not offer is `ClientError` `letter_language`. If your bank insists on its own form, send theirs:
the hashes are what the bank checks.

## Step 5 and 6: the bank's keys come to you

After the bank has released you, fetch its keys. They are held as **pending**; nothing is trusted yet.

```ts
import type { BankKeyHashes, EbicsClient } from "ebicskit";

export async function activate(client: EbicsClient, fromTheBank: BankKeyHashes): Promise<void> {
  const pending = await client.keys.fetchBankKeys();
  process.stdout.write(`arrived: ${pending.hashes.authentication} / ${pending.hashes.encryption}\n`);

  // Throws, and changes nothing, unless BOTH typed hashes equal the hashes of the keys that arrived.
  await client.keys.activateBankKeys(fromTheBank);
}
```

`fromTheBank` must come from the bank, on its own letter or over a channel it controls, **not** from
`pending.hashes` and not from `client.keys.pendingBankKeyHashes()`. Typing the hashes yourself is the check: it is
what stops someone who can tamper with your connection from handing you their keys. A mismatch is
`ClientError` with code `bank_key_hash_mismatch`.

If the bank later rotates its keys, `fetchBankKeys()` makes the new ones pending again and authenticated
orders stop until you activate them, again by typed hash.

## Importing keys you already have

A subscriber that was initialised elsewhere can bring its keys with `importKeyring`, which takes PKCS#8
private keys and optional certificates, and the bank's keys if you hold them. See the
`ImportKeyringOptions` type. Import does not send INI or HIA.

## Persisting the keyring

`onKeyringChange` gets `(sealed, state)`: the sealed bytes (AES-256-GCM, key from scrypt) and a summary with no
secrets. Write the bytes to a temporary file and rename it, with permissions only for the service account, as
[`examples/lib.ts`](../examples/lib.ts) does. Open it again with `openKeyring(bytes, { passphrase })`. A wrong
passphrase and a tampered file give the same error, `keyring_unlock_failed`, by design; bytes that are not
a sealed keyring at all are `keyring_format`.

Runnable: [`examples/setup-subscriber.ts`](../examples/setup-subscriber.ts).
