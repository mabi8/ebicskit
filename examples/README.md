# Examples

Runnable examples of ebicskit. Each one is a module you can read top to bottom and copy from; every one runs in
CI against the in-process [mock bank](../docs/mock-bank.md), so none needs a bank account or a network.

| File | Shows | Docs |
|---|---|---|
| [`setup-subscriber.ts`](setup-subscriber.ts) | generate keys, INI and HIA, the letter, fetching and activating the bank's keys | [Key setup](../docs/key-setup.md) |
| [`fetch-statements.ts`](fetch-statements.ts) | download, store, then acknowledge | [Downloads](../docs/downloads.md) |
| [`upload-payment.ts`](upload-payment.ts) | upload your own file; what `sent` tells you | [Uploads](../docs/uploads.md) |
| [`write-a-profile.ts`](write-a-profile.ts) | spread a shipped profile, add a role, validate | [Profiles](../docs/profiles.md) |
| [`doctor.ts`](doctor.ts) | the read-only report for a compatibility issue | [Reporting a bank](../docs/doctor.md) |
| [`run-mock.ts`](run-mock.ts) | all of the above against the mock bank | |
| [`veu-external-signer.ts`](veu-external-signer.ts) | **experimental, not run against a bank:** list an order waiting for a signature, let a WebCrypto signer (`veu-signer.ts`) sign it, forward the signature | [VEU](../docs/veu.md) |

## Against the mock bank

```sh
npm install
npx tsx --tsconfig examples/tsconfig.json examples/run-mock.ts de H005   # or ch, H004
```

`--tsconfig` is what lets the examples write `import ... from "ebicskit"` the way your code will. It prints what
each step did and the doctor report.

## Against your own bank

The same files, with the connection in the environment (see `lib.ts`). Keys take days; do it in order.

```sh
export EBICS_URL=... EBICS_HOST_ID=... EBICS_PARTNER_ID=... EBICS_USER_ID=...
export EBICS_PROTOCOL=H005 EBICS_PROFILE=de EBICS_KEYRING=./keyring.bin EBICS_PASSPHRASE=...

npx tsx --tsconfig examples/tsconfig.json examples/setup-subscriber.ts init
# post the letter, wait for the bank, then type the hashes the bank gave you:
npx tsx --tsconfig examples/tsconfig.json examples/setup-subscriber.ts activate <authentication hash> <encryption hash>
npx tsx --tsconfig examples/tsconfig.json examples/fetch-statements.ts 2027-01-01 2027-01-31
```

Put the passphrase in a secret store, not in your shell history. **Nothing here has been run against a real bank.**

The VEU example has its own command, because it needs the `ebicskit/veu` path as well:

```sh
npx tsx --tsconfig examples/tsconfig.json examples/veu-external-signer.ts
```

It runs against the mock bank only. The signer is `veu-signer.ts`, which does not import ebicskit: it stands for
whatever holds your A006 key (a browser, a token, another service). The library gets the public key, the
certificate and, per order, one signature. It never gets the key.
