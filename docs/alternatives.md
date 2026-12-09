# EBICS libraries compared

You need an EBICS client library and want to know what exists. This page lists the open-source options by
language, with their licence and when they were last worked on, so you can choose. It was checked on
2026-12-09. If something is out of date, open a pull request.

## Open-source EBICS clients

| Library | Language | Licence | EBICS versions | Last activity |
|---|---|---|---|---|
| **ebicskit** (this one) | TypeScript / Node.js 22+ | MIT | H004 (2.5), H005 (3.0) | active |
| [ebics-client-php](https://github.com/ebics-api/ebics-client-php) | PHP | MIT | 2.4, 2.5, 3.0 | active |
| [epics](https://github.com/railslove/epics) | Ruby | LGPL-3.0 | 2.4, 2.5, 3.0 | active |
| [ebics-java-client](https://github.com/ebics-java/ebics-java-client) | Java | LGPL-2.1 | up to 3.0 (DE, FR, CH) | active |
| [libfintx](https://github.com/libfintx/libfintx) | C# / .NET | LGPL-3.0 | H004, H005, plus FinTS/HBCI | active |
| [node-ebics-client](https://github.com/node-ebics/node-ebics-client) | JavaScript / Node.js | MIT | H004 | last push 2025-04 |
| [@kage0x3b/ebics-client](https://github.com/Kage0x3B/node-ebics-client) | TypeScript | MIT | H004, H005 (beta) | last push 2026-09 |

Commercial libraries exist for .NET, Python, Java and mobile platforms. They are licensed per installation or
per EBICS user, and their source is closed or only partly open. They are not compared here.

## When ebicskit fits

- You write **TypeScript or JavaScript** and want the client to run in your own process, not as a sidecar in
  another language.
- You run **current Node** and do not want to start it with `--security-revert=CVE-2023-46809`. Some Node EBICS
  clients need that flag to decrypt E002 since Node disabled RSA PKCS#1 v1.5 decryption. ebicskit removes the
  padding itself, in constant time.
- You need **EBICS 3.0 (H005)** with BTD/BTU, as German and Swiss banks now expect.
- You want **MIT**, with no per-user licence and nothing you cannot read.
- You want the dangerous parts to be impossible rather than merely discouraged. The bank's signature is always
  verified, and bank keys activate only on hashes you type from the bank's letter. Uploads carry a transport
  signature by default; whether one can release a payment is the subscriber's class at the bank, which HTD shows. The experimental VEU subpath forwards a signature made
  elsewhere and never signs one itself.
- You work with **coding agents**. The repository is written for them ([AGENTS.md](../AGENTS.md)), the API
  is typed end to end, and every error says whether the request left your process.

## When something else fits better

- **You need a library that has been run against real banks for years.** ebicskit is pre-1.0 and has been run against
  one bank family so far ([status](../README.md#status-pre-10-not-externally-reviewed)). The PHP, Ruby and Java
  clients have years of use behind them.
- **You need VEU (distributed signatures) with a track record at real banks**, or EBICS 2.4. ebicskit's
  [VEU subpath](veu.md) is experimental and not run against a bank, and it does not do EBICS 2.4.
- **You need pain.001 builders or camt parsers bundled in.** ebicskit moves bytes. Pair it with an ISO 20022
  library ([FAQ](faq.md)).
- **You work in PHP, Ruby, Java or .NET.** Use the library for your language from the table above.

## How ebicskit relates to the others

ebicskit is a clean-room implementation. Its differential tests compare its requests and signatures against
ebics-client-php, byte for byte or after canonicalisation. The tests of @kage0x3b/ebics-client served as a
checklist of transactions to cover. Both are MIT, and [PROVENANCE.md](../PROVENANCE.md) lists every source
ebicskit may be derived from.
