# Provenance

ebicskit is a clean-room implementation. This file lists **every source** its code, tests, fixtures
and documentation may be derived from. Nothing else is used. A contribution that needs a source not
listed here adds a row to this file in the same pull request, with URL and version.

## The rule

- **Allowed:** the sources in the tables below — the EBICS specification and its XML schemas, the
  German (DK) and Swiss (SIX) public guidelines, the RFCs, PKCS and W3C recommendations named, and
  the two MIT-licensed EBICS clients at the pinned commits.
- **Not allowed, in code, tests, fixtures, docs, issues or commit messages:** anything read from or
  produced by any other EBICS implementation — in particular any proprietary or source-unavailable
  EBICS library (its code, stubs, docstrings, key-file layouts, request shapes or observed
  behaviour); any real bank's host ID, partner ID, user ID, account number, certificate, key, request
  or response — redacted or not.
- **Fixtures are synthetic.** Every fixture is produced by a script in this repository, and the
  script is committed next to it. Golden vectors are produced by the oracle in `test/oracle/` from
  the pinned reference below and committed with the command that regenerates them.
- **Adapted code names its source.** A file ported from `ebics-client-php` names the PHP file(s) in
  its header comment. A test adapted from `@kage0x3b/ebics-client` names the source test file.
- **Contributors** confirm this rule with a DCO sign-off (see `CONTRIBUTING.md`).

## Specifications

| Source | Publisher | URL | Version / date read | Used for |
|---|---|---|---|---|
| EBICS specification 3.0 (H005), incl. annexes (return codes, BTF lists) | EBICS SCRL | https://www.ebics.org/en/technical-information/ebics-specification | 3.0.x, version recorded per use in `src/profiles/*.ts` `sources` | protocol, orders, BTF, return codes |
| EBICS XML schemas H005 / S002 / H000 | EBICS SCRL | https://www.ebics.org/en/technical-information/ebics-schema | as published; the copies under `test/fixtures/xsd/` and their SHA-256 are in `SOURCES.json` — **see "XSD copies" below** | request / response structure, XSD validation in tests |
| EBICS specification 2.5 (H004) | EBICS SCRL | https://www.ebics.org/en/technical-information/archive-ebics/specification | 2.5 | protocol H004, order types |
| EBICS XML schemas H004 / S001 | EBICS SCRL | https://www.ebics.org/en/technical-information/archive-ebics/schema | 2.5 | as for H005 |
| DFÜ-Abkommen, Anlage 3 (data formats) and the DK BTF / order-type mapping | Deutsche Kreditwirtschaft, via ebics.de | https://www.ebics.de/de/datenformate | version recorded per use in `src/profiles/de.ts` | profile `de` |
| EBICS in Germany (DK specification pages) | Deutsche Kreditwirtschaft, via ebics.de | https://www.ebics.de/de/ebics-standard | as published | profile `de`, key management, letter |
| Swiss Payment Standards — EBICS and ISO 20022 implementation guidelines | SIX Interbank Clearing | https://www.six-group.com/en/products-services/banking-services/payment-standardization/standards/ebics.html | version recorded per use in `src/profiles/ch.ts` | profile `ch` |
| Swiss Payment Standards — ISO 20022 overview (message names only; no ISO 20022 builders or parsers ship) | SIX Interbank Clearing | https://www.six-group.com/en/products-services/banking-services/payment-standardization/standards/iso-20022.html | as published | profile `ch` role names |

## Cryptography and encoding standards

| Source | URL | Used for |
|---|---|---|
| RFC 8017 — PKCS #1 v2.2: RSA Cryptography Specifications | https://www.rfc-editor.org/rfc/rfc8017 | A006 (RSASSA-PSS), X002 (RSASSA-PKCS1-v1_5), E002 (RSAES-PKCS1-v1_5, strict unpadding) |
| NIST SP 800-38A — Block cipher modes (CBC) | https://csrc.nist.gov/pubs/sp/800/38/a/final | AES-128-CBC of E002 |
| NIST SP 800-38D — GCM | https://csrc.nist.gov/pubs/sp/800/38/d/final | keyring sealing (AES-256-GCM) |
| RFC 7914 — scrypt | https://www.rfc-editor.org/rfc/rfc7914 | keyring passphrase key derivation |
| RFC 5280 — X.509 certificates and CRL profile | https://www.rfc-editor.org/rfc/rfc5280 | self-signed certificates, certificate parsing |
| RFC 3279 — algorithms and identifiers for X.509 (RSA keys) | https://www.rfc-editor.org/rfc/rfc3279 | RSA public key encoding |
| RFC 5208 / RFC 5958 — PKCS #8 private-key info | https://www.rfc-editor.org/rfc/rfc5958 | key import / export |
| RFC 1950 — ZLIB compressed data format | https://www.rfc-editor.org/rfc/rfc1950 | order-data compression |
| RFC 4648 — Base64 | https://www.rfc-editor.org/rfc/rfc4648 | order data and signatures in XML |
| W3C Canonical XML 1.0 | https://www.w3.org/TR/2001/REC-xml-c14n-20010315 | inclusive C14N of `AuthSignature` content |
| W3C XML Signature Syntax and Processing | https://www.w3.org/TR/xmldsig-core1/ | `AuthSignature` structure |
| W3C XML 1.0 and Namespaces in XML 1.0 | https://www.w3.org/TR/xml/ · https://www.w3.org/TR/xml-names/ | parser and serializer |
| ZIP file format (PKWARE APPNOTE) | https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT | unpacking ZIP containers |

## Reference implementations (MIT)

| Source | URL | Pinned commit | Licence | Used for |
|---|---|---|---|---|
| ebics-client-php 3.2.1 | https://github.com/ebics-api/ebics-client-php | `6f6d430c4adb2d93fd485abe36f20767bc8444bd` (2026-11-27) | MIT, © 2019-2020 EBICS API — text in `NOTICE` | protocol logic ported to TypeScript (file headers name the PHP files); the differential test oracle (`test/oracle/`, one patch file for a fixed nonce); its copies of the EBICS XSDs (`doc/schema/`): the **only** source of the copies under `test/fixtures/xsd/` (see "XSD copies" below) |
| @kage0x3b/ebics-client 6.0.0-beta.4 (node-ebics-client) | https://github.com/Kage0x3B/node-ebics-client | `bd2608142f266f8128c53d1b531af6e5c406ce93` (2026-09-29) | MIT, © 2022 Dimitar Nanov — text in `NOTICE` | test cases only (transaction, response parsing, key handling checklists), credited per test; no library code |

A newer commit of either reference may replace the pinned one; the row is updated in the same
commit, and for `ebics-client-php` the golden vectors are regenerated and the diff reviewed.

## XSD copies — unresolved, a blocker before the repository is public

The EBICS schemas under `test/fixtures/xsd/` were taken from `ebics-client-php`'s `doc/schema/` at the
pinned commit, which states they are the ebics.org originals. They have **not** been compared with the
ZIPs on ebics.org (those downloads sit behind a terms-of-use form), and whether EBICS SCRL permits
redistributing its schemas in a public MIT repository is **not settled**. `test/fixtures/xsd/SOURCES.json`
→ `status` records both (`comparedWithEbicsOrg`, `redistribution`). The release workflow refuses to run
while either is open, and the repository must not be made public before both are resolved — by
recording the SHA-256 comparison and the licence answer there, or by removing the copies and fetching
the schemas at test time.

## Tooling (not a source of protocol knowledge)

Build and test tools (TypeScript, Vitest, ESLint, the PHP 8.5 container image of the oracle) are
dependencies, listed in `package.json` and `test/oracle/`. They contribute no EBICS knowledge.
