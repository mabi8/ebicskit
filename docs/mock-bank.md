# The mock bank

The repository holds an in-process EBICS server for tests and examples: `test/mock-bank/`. It is intended to be
published later as `@ebicskit/mock-bank`; the examples and this page already import it under that name.

It speaks H005 and H004, handles HEV, INI, HIA, HPB, downloads and uploads with segmentation and receipts, and
holds its own bank keys. Its cryptography and XML are separate code from the library's, on purpose: **a bug the
library and the bank both had could make them agree**, so the mock never imports the library's crypto, XML,
key or protocol modules.

It is not a bank. It does what the specification says, and a real bank does what it does.

## Using it

A scenario is plain data. The bank answers through a `Transport`, so there is no network and no port.

```ts
import { createMockBank } from "@ebicskit/mock-bank";
import { createClient, createKeyring, profiles } from "ebicskit";

const bank = await createMockBank({
  format: "ebicskit-mock-bank/1",
  name: "docs",
  description: "one new subscriber, one statement",
  protocols: ["H005"],
  hostId: "HOSTID01",
  bankKeys: { authentication: { generate: { bits: 2048 } }, encryption: { generate: { bits: 2048 } } },
  subscribers: [{ partnerId: "PARTNER1", userId: "USER0001", state: "new" }],
  downloads: [
    {
      order: { btf: { service: "EOP", msgName: "camt.053" } },
      files: [{ zip: [{ name: "statement.xml", payload: { text: "<Document/>" } }] }],
    },
  ],
});

export const client = createClient({
  host: { url: bank.url, hostId: bank.hostId },
  subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
  protocol: "H005",
  profile: profiles.de,
  keyring: await createKeyring({ passphrase: "test" }),
  onKeyringChange: () => undefined,
  transport: bank.transport,
});

// After INI and HIA the subscriber is `initialised`; the bank "checks the letter" when you say so.
bank.release("PARTNER1", "USER0001");
```

## VEU

A scenario with a `veu` section gives the bank a queue of orders waiting for signatures, answers HVU, HVZ, HVD
and HVT, and verifies every HVE signature with its **own** cryptography against the digest it stored when the
order entered the queue and the public key it registered for the signer. It never accepts a signature because the
client said so, and it has scripted faults for a duplicate or failed signature, an unknown order, a signer without
rights and a wrong digest. Its reading of the HVE wire form is its own and **unverified**
([VEU](veu.md#what-is-not-verified)); `bank.veu.wireReading` says which one it ran with. The scenario types are in
`test/harness/mock-bank-veu.d.ts`, and [`examples/veu-external-signer.ts`](../examples/veu-external-signer.ts) uses
them.

## Subscriber states

| State | The bank |
|---|---|
| `new` | knows the subscriber, no keys: accepts INI and HIA |
| `initialised` | has INI and HIA: HPB answers `091002` until `release()` is called |
| `ready` | released: everything the subscriber's permissions allow |
| `locked` | answers `091002` to every request |

## Faults

A scenario can script what goes wrong, and when: the n-th request, a given order, a phase or a segment.

```ts
import type { MockBankScenarioExt } from "@ebicskit/mock-bank";

export const faults: MockBankScenarioExt["faults"] = [
  { when: { order: "HPB" }, fault: { kind: "bad-signature" } },
  { when: { phase: "transfer", segment: 2 }, fault: { kind: "replayed-segment" } },
  { when: { phase: "initialisation" }, fault: { kind: "drop-after-request" } },
];
```

The list covers a bad or missing signature, a wrong digest, a missing return code, an HTML page, any HTTP status,
a wrong, absent or mismatched segment count, a replayed segment, truncated base64, a response for another
transaction, broken key padding, any return code, a refused connection, a connection dropped after the request,
and a delay. `refuse-connection` and `drop-after-request` are how the `sent` line is tested: the first must give
`sent: false`, the second `sent: true`.

`bank.log` records every exchange (order, phase, segment, whether the client's signature verified, the receipt, the
upload's order data and whether its transport signature verified), with no key material.

## Writing your own scenario for a new profile

Each new profile arrives with a scenario for its roles, so that a role the profile names is exercised
end to end: see `examples/mock-bank.ts` for the pattern (one download, one upload, per protocol) and the
[profiles](profiles.md) page.
