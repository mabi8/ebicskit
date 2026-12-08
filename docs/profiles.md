# Profiles

A profile is data: for one market, which **roles** exist (`"statement.camt053"`, `"payment.sepa"`) and which EBICS
order each role is at the bank, as a BTF for EBICS 3.0 and an order type for EBICS 2.5. The protocol code
never asks which country it is in; it asks the profile.

Two ship with the library, with one page each listing every role, its source and its status:

- [`de`](profiles/de.md): Germany, the DK rules.
- [`ch`](profiles/ch.md): Switzerland, the SIX rules.

## Status of a role

| Status | Means |
|---|---|
| `spec` | the mapping is written in the market's published specification, cited by page |
| `unverified` | believed, but not found in a primary document, or the document contradicts itself |
| `bank-confirmed` | a real bank delivered or accepted it, and a [compatibility report](compatibility.md) is linked |

Today nothing is `bank-confirmed`. A role with no source is refused when the profile is validated.

## The bank wins over the profile

A profile is the default and the documentation, not the authority. `client.info()` returns what the bank says
it offers this subscriber; `downloadRaw` and `uploadRaw` take that order directly. If your bank's list differs
from the profile, believe your bank and tell us through a [report](doctor.md).

## Writing your own

Spread a shipped profile and add or replace roles, then validate.

```ts
import { profiles, validateProfile } from "ebicskit";

export const myProfile = validateProfile({
  ...profiles.de,
  id: "de-mybank",
  label: "My bank, from the German profile",
  roles: {
    ...profiles.de.roles,
    "statement.daily": {
      direction: "download",
      description: "The daily statement, under the name my code uses.",
      h005: { service: "EOP", scope: "DE", msgName: "camt.053", container: "ZIP" },
      h004: { orderType: "C53" },
      status: "unverified",
      source: { ref: "dk-anlage3", locator: "same mapping as statement.camt053" },
    },
  },
});
```

`validateProfile` throws `ClientError` `invalid_profile` listing every problem. To list them without throwing,
use `checkProfile`:

```ts
import { checkProfile, profiles } from "ebicskit";

const broken = { ...profiles.de, roles: { "statement.daily": { direction: "download" } } };
for (const issue of checkProfile(broken)) process.stdout.write(`${issue.path}: ${issue.message}\n`);
```

Pass the result as `profile` to `createClient`; the client validates it again.


## Quirks

A behaviour difference that cannot be written as data is a named quirk from a closed list, each with a test in the
library: today only `segment-count-absent`. There is no `if (profile.id === ...)` in the protocol code, and
there will not be.

## Adding a country

A new country is a pull request that adds one data file under `src/profiles/`, its sources, its page under
`docs/profiles/`, and its [mock-bank](mock-bank.md) scenario. Nothing under `src/protocol/` changes. The rules
are in `CONTRIBUTING.md`. A role that you cannot source from a primary document stays `unverified`.

Runnable: [`examples/write-a-profile.ts`](../examples/write-a-profile.ts).
