# ebicskit: EBICS client for Node.js and TypeScript

[![CI](https://github.com/mabi8/ebicskit/actions/workflows/ci.yml/badge.svg)](https://github.com/mabi8/ebicskit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)
[![Agents welcome](https://img.shields.io/badge/agents-welcome-8A2BE2.svg)](AGENTS.md)

An open-source EBICS client for Node.js, written in TypeScript. It sets up a subscriber's keys (INI, HIA, HPB), downloads
statements and other files, and uploads payment files, for EBICS 3.0 (H005) and EBICS 2.5 (H004). It uses
`node:crypto` and a small set of runtime dependencies, and every authenticated response from the bank has its
signature checked: **the bank's signature is always verified**, and there is no option to turn that off. Four
answers carry no bank signature by the protocol's design: HEV (version query), INI and HIA (your key
submissions) and HPB (the bank's keys). For those the trust anchor is the hashes you type from the bank's own
letter: HPB's keys stay pending until you activate them with those hashes.

Maintained by B8N Pty Ltd. MIT licensed. ebicskit is not affiliated with, endorsed by or certified by EBICS SCRL,
the organisation that publishes the EBICS specification.

## Status: pre-1.0, not externally reviewed

- **Pre-1.0.** The API can still change in a minor version; the changelog will say how.
- **Run against one bank family so far.** Since 2026-12-09 ebicskit is the production EBICS client for four
  customer IDs at a Volksbank (Volksbanken Raiffeisenbanken, Atruvia platform), EBICS 3.0, with a class-T user:
  HPB and key activation, daily camt.053 / camt.052 / camt.054 downloads, the HAC and VoP reports, and pain.001
  uploads that the bank accepts and holds in its VEU for release. The [compatibility matrix](docs/compatibility.md)
  says what that run covered. No other bank, no EBICS 2.5 (H004) and no Swiss profile has been run against a
  bank yet; there, everything is tested only against the repository's own mock bank and against golden vectors
  produced by a second implementation (see [How it is tested](docs/testing.md)). The mock bank shares no code
  with the library, but it is not a bank: real banks differ in ways only a real bank can show.
- **Not externally reviewed.** The cryptography has had no review by people outside this project. An external
  review is a condition for 1.0. Until then, treat it as software you read before you trust it with a
  production subscriber, and see [the security model](docs/security-model.md) for what it does and does not defend.
- **Every bank role is a claim until a report says otherwise.** The shipped profiles (`de`, `ch`) map each role to
  an order from a public specification; each entry says whether it comes from the specification (`spec`) or is
  `unverified`. Nothing is `bank-confirmed` yet.

## What it does, and what it deliberately does not

- Key setup with the letter the bank wants (PDF, German, English, French), bank key activation by typed hash.
- Downloads: any order a profile names, or any order you spell out. You store the file, then send the receipt.
- Uploads: your bytes, with the subscriber's A006 signature, declared as authorised outside EBICS by default.
  **Whether an upload can release a payment is the bank's class for the subscriber, not the library's**: for a
  class-T subscriber the bank holds the order until the people allowed to release it have done so in its own
  channel; a subscriber with E / A / B rights may release with `signatureFlag` set. Check HTD's level first
  ([uploads](docs/uploads.md)).
- Every error says whether the request left your process (`sent`), which is the line between "safe to retry"
  and "look first".
- Runs on current Node (22 and later) with no `--security-revert` flag. Recent Node versions refuse
  RSA PKCS#1 v1.5 decryption (CVE-2023-46809), which EBICS needs for E002. ebicskit removes that padding
  itself, strictly and in constant time, so you do not have to turn the protection back off.
- The keyring is a value, not a path. The library never writes to disk; it hands you sealed bytes.
- No ISO 20022: it does not build pain.001 or read camt. It moves the bytes and unzips containers.
- VEU (distributed signatures) is **experimental and not run against a bank**: the subpath
  [`ebicskit/veu`](docs/veu.md) lists the orders that wait for a signature and forwards a signature made
  somewhere else. **The library never signs a release**: it works only with a keyring whose signature key is
  external, and such a keyring cannot sign anything. It does not cancel orders.

## Quick start

```sh
npm install ebicskit
```

Download a month of statements. The keyring comes from key setup, [described here](docs/key-setup.md).

```ts
import { readFile, writeFile } from "node:fs/promises";
import { createClient, openKeyring, profiles } from "ebicskit";

const keyring = await openKeyring(new Uint8Array(await readFile("keyring.bin")), { passphrase: process.env["KEYRING_PASSPHRASE"] ?? "" });
const client = createClient({
  host: { url: "https://ebics.example-bank.invalid/ebics", hostId: "EBIXHOST" },
  subscriber: { partnerId: "PARTNER1", userId: "USER0001" },
  protocol: "H005",
  profile: profiles.de,
  keyring,
  onKeyringChange: (sealed) => writeFile("keyring.bin", sealed),
});
for await (const file of client.download("statement.camt053", { from: "2027-01-01", to: "2027-01-31" })) {
  for (const member of file.members) await writeFile(member.name, member.data); // store first
  await file.acknowledge(true); // then tell the bank it may stop offering it
}
```

Runnable versions of every step, against the mock bank and needing no bank account, are in
[`examples/`](examples/README.md):

```sh
npm install
npx tsx --tsconfig examples/tsconfig.json examples/run-mock.ts de H005
```

## Documentation

[Getting started](docs/getting-started.md), [key setup](docs/key-setup.md), [downloads](docs/downloads.md),
[uploads](docs/uploads.md), [profiles](docs/profiles.md), [the mock bank](docs/mock-bank.md),
[the security model](docs/security-model.md), [protocol notes](docs/protocol-notes.md), [FAQ](docs/faq.md).

## Compatibility

The [compatibility matrix](docs/compatibility.md) is generated from `compat/*.json`, one file per bank, protocol and
profile. **If you hold an EBICS contract, ten minutes of `doctor` puts your bank on the matrix**: it runs four
read-only calls and prints a report with no payload and no identifiers in the clear. See
[Reporting a bank](docs/doctor.md).

## Built with agents, reviewed by maintainers

ebicskit is an agent-first project. Most of its code was written by coding agents working test-first against a
written plan, each in the paths it owns, and checked against an independent mock bank and a second
implementation. **Contributions from people and from their agents are welcome**: bank profiles from public
documents, mock-bank scenarios, docs, examples, and the companion packages on the [roadmap](ROADMAP.md) (an MCP
server, a CLI, ISO 20022 helpers). Start with [AGENTS.md](AGENTS.md) and the issues labelled `agent-ready`.

The maintainers own QA. Every pull request goes through CI (types, lint, tests, the clean-room scan) and a
maintainer's review, and a human signs off every commit. Nobody merges their own work.

Looking for a library in another language? See [EBICS libraries compared](docs/alternatives.md).

## Provenance and contributing

ebicskit is a clean-room implementation. [PROVENANCE.md](PROVENANCE.md) lists every source it may be derived
from; [CONTRIBUTING.md](CONTRIBUTING.md) states the rule contributors sign up to. Report vulnerabilities as
[SECURITY.md](SECURITY.md) says, privately.

ebicskit builds on the work of [ebics-client-php](https://github.com/ebics-api/ebics-client-php) (MIT), which
its tests compare against, and of [`@kage0x3b/ebics-client`](https://github.com/Kage0x3B/node-ebics-client) (MIT),
whose transaction tests were a checklist. Thank you.

## Dependencies

One runtime dependency: [`pdf-lib`](https://github.com/Hopding/pdf-lib) (MIT), which writes the PDF of the key
letter. Cryptography is `node:crypto`; the XML reader and writer, the canonicalisation and the ZIP reader are
in this repository, small and tested against hostile input. Node 22 or later.
