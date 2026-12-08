# Reporting a bank (doctor)

`doctor` answers one question: **can this subscriber talk to this bank with ebicskit, and which roles does the
bank offer?** It runs four read-only calls, prints a report that is safe to paste into a public issue, and
changes nothing. This page is its specification.

## What it does

For a subscriber that is already set up (keys sent, bank released, bank keys activated, see [key setup](key-setup.md)):

| Step | Call | Tells you |
|---|---|---|
| `HEV` | `client.versions()` | the host answers, and which protocol versions it supports |
| `HPB` | `client.keys.fetchBankKeys()` | the bank's keys can be fetched; whether they are the ones you activated |
| `HTD` | `client.info()` | which orders the bank lists for this subscriber |
| `HAA` | the same call | which orders the bank lists in total |

Rules the implementation follows, each with a test (`compat/compat.test.ts`):

- **Read-only.** It downloads and uploads no file. It never writes the user's keyring: it builds its client with an
  `onKeyringChange` that discards what it receives. This matters, because HPB leaves the fetched keys pending, and
  if a bank has rotated its keys, pending keys stop authenticated orders until activated.
- **HPB runs last**, so pending keys can never get in the way of HTD and HAA. The report lists the steps in the
  order above.
- **HTD and HAA are `skipped`** with reason `bank-keys-not-activated` when the keyring holds no activated bank keys.
- **Every step ends in `ok`, `failed` or `skipped`.** For a failure the report keeps the error's `kind`, `code`,
  `phase`, `sent` and, if the bank sent one, the six-digit return code. **It never keeps the message**, which
  could contain a URL or an identifier, or any response content.
- **No identifiers in the clear.** Host ID, partner ID and user ID appear as hashes. The hash is
  `sha256("ebicskit-doctor/1:<field>:<value>")`, first 16 hex digits. It lets a maintainer tell that two reports come
  from the same subscriber; it does **not** make an ID secret from someone who can guess it, and it is not meant to.
- **The profile is named only when it is shipped** (`de`, `ch`); anything else is `custom`, because a custom id
  might name the bank.
- **No payload.** No file, account, amount, key, certificate or bank name is in the report.

## The report

```json
{
  "format": "ebicskit-doctor/1",
  "libraryVersion": "0.1.0",
  "generatedAt": "2027-01-31T10:00:00.000Z",
  "protocol": "H005",
  "profile": "de",
  "ids": { "hostId": "0123456789abcdef", "partnerId": "fedcba9876543210", "userId": "00112233445566ff" },
  "supportedVersions": ["H005 03.00", "H004 02.50"],
  "bankKeysMatchActivated": true,
  "steps": [
    { "step": "HEV", "result": "ok" },
    { "step": "HPB", "result": "ok" },
    { "step": "HTD", "result": "ok" },
    { "step": "HAA", "result": "failed", "kind": "technical", "code": "090003", "phase": "initialisation", "sent": true, "returnCode": "090003" }
  ],
  "roles": { "statement.camt053": "offered", "payment.sepa-vop": "not-offered" }
}
```

`roles` appears when HTD or HAA could be read. A role is `offered` when the bank lists an order that matches the
profile's role: the same service and message name (and scope and option, where the role names them) for H005, the same
order type for H004. `offered` means the bank **lists** it. It does not mean it works: that takes a real download or
upload, which the report's author does and then states in the compatibility report.

## Running it

The reference implementation is [`compat/doctor.ts`](../compat/doctor.ts) (`runDoctor`) and the script
[`examples/doctor.ts`](../examples/doctor.ts):

```sh
EBICS_URL=... EBICS_HOST_ID=... EBICS_PARTNER_ID=... EBICS_USER_ID=... \
EBICS_PROTOCOL=H005 EBICS_PROFILE=de EBICS_KEYRING=keyring.bin EBICS_PASSPHRASE=... \
  npx tsx --tsconfig examples/tsconfig.json examples/doctor.ts
```

A packaged `npx ebicskit doctor` is planned to wrap the same function; it is not shipped yet.

As a function:

```ts
import { runDoctor } from "../compat/doctor.js";
import type { EbicsClient } from "ebicskit";

export async function check(client: EbicsClient) {
  const report = await runDoctor(client, { hostId: "EBIXHOST", partnerId: "PARTNER1", userId: "USER0001" }, { libraryVersion: "0.1.0" });
  return JSON.stringify(report, null, 2);
}
```

## Putting your bank on the matrix

1. Run `doctor`, and paste its report into the "Compatibility report" issue form.
2. Say which roles you actually ran (a statement download, a payment upload) and whether each did what the
   profile says. For a failure give only the EBICS return code and the phase.
3. Never attach captured traffic, keys, certificates or account data. A report that contains them will be removed.

A maintainer turns that into a file in `compat/` (format `ebicskit-compat/1`, checked by `compat/report.ts`) and
regenerates the [matrix](compatibility.md):

```json
{
  "format": "ebicskit-compat/1",
  "kind": "bank",
  "bank": "Example Bank",
  "country": "DE",
  "protocol": "H005",
  "profile": "de",
  "libraryVersion": "0.1.0",
  "date": "2027-01-31",
  "reporter": "your-github-login",
  "roles": { "statement.camt053": "works", "payment.sepa-vop": "fails" },
  "failures": { "payment.sepa-vop": { "returnCode": "090003", "phase": "initialisation" } }
}
```

A report that changes a role's order (BTF or order type) arrives as a pull request to the profile file, with the
bank's own public format sheet as the source; the role's status moves to `bank-confirmed` with the report linked.

```sh
npx tsx --tsconfig examples/tsconfig.json compat/generate.ts
```
