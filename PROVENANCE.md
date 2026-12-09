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

## XSD copies — vendored from ebics-client-php

The EBICS XML schemas under `test/fixtures/xsd/` are **vendored unmodified, the way
`ebics-client-php` vendors them**: they are the files of its `doc/schema/` at commit
`6f6d430c4adb2d93fd485abe36f20767bc8444bd` (MIT repository; it states they are the ebics.org
originals). The schemas themselves are EBICS SCRL property and are redistributed as published. They
are used by the tests only (XSD validation) and are not part of the npm package.

`test/fixtures/xsd/SOURCES.json` records each file's raw GitHub URL at that commit and its SHA-256;
`node scripts/gen-fixtures.mjs --verify-xsd` checks the committed copies against it (the release
workflow runs it), `--fetch-xsd` re-downloads and verifies.

| File | Bytes | SHA-256 |
|---|---|---|
| `H000/ebics_hev.xsd` | 6378 | `c1bf074d7d71da2876cca691704a4dde988379633ab035f087307e1e279ebc6a` |
| `H004/ebics_H004.xsd` | 929 | `b1040fd5d69efeec86bdbce3ca6d251fbabc9f74d29b298c8a8eeb001b7478d3` |
| `H004/ebics_keymgmt_request_H004.xsd` | 23196 | `f878165b0acf4c19997f944aa8e042eb1e9e7d4dac292f0fcbfe7af1163106b5` |
| `H004/ebics_keymgmt_response_H004.xsd` | 5712 | `657be87838fd3b0b8c759f6e19f4f0f5b3fbf2ee95fda355c04b21d6918df8a2` |
| `H004/ebics_orders_H004.xsd` | 88992 | `5ffe510d7e50849bd8e98439bfd530117950914614f1385a367e6ee984b2b949` |
| `H004/ebics_request_H004.xsd` | 17710 | `40591a1037caf496f85c8a70365ce72ece305b5d8e4f509dd998aaa6acfbbdd5` |
| `H004/ebics_response_H004.xsd` | 8837 | `8166079248c768732b8f45ff1c34c094b2a1237f00d35be2ab505b197067fdc1` |
| `H004/ebics_signature_S001.xsd` | 9736 | `539f07a31acdbf35bd51f1e75066bcb165abe3b954ed41f46842f3144176fd32` |
| `H004/ebics_types_H004.xsd` | 85550 | `aaa3c8e86d8fe9d9a1678098f6ba9883e181047f94168dea89933201444dd320` |
| `H004/xmldsig-core-schema.xsd` | 10267 | `31b21f230eaf0e355544507bee9c9a50218fe156d4d5086c1f15777dd5bdcd79` |
| `H005/ebics_H005.xsd` | 929 | `5a9e5a734a89c8860b37b861a24adce10a4eee131c2eaa74419ad5621cb22844` |
| `H005/ebics_keymgmt_request_H005.xsd` | 22335 | `a8cbac547279a0c7949ab18996502e0e029cd94eb3f98c662c5ccdc127c121b1` |
| `H005/ebics_keymgmt_response_H005.xsd` | 5699 | `fc7f09820d145ed378303aa00517529e95bc6cecc1abb495dbf9eed59f2ae4e4` |
| `H005/ebics_orders_H005.xsd` | 102431 | `a72d1ab70654b05544686e2d02b03d89870557f3d8d3f0ae7263726e4eb33579` |
| `H005/ebics_request_H005.xsd` | 17531 | `12b883c7d4ab25d493a3263caeac76baacea207c6399720462537820f560ef9b` |
| `H005/ebics_response_H005.xsd` | 8985 | `69498c2666fe4f8bf9478db99a4c52ce331de9cbb9b179ceb1d8792f55d82e28` |
| `H005/ebics_signature_S002.xsd` | 8166 | `e9daabbcc744c45d84fced1221e49bc31d3529734b6aa84d45b04fecf8b49cf1` |
| `H005/ebics_types_H005.xsd` | 66425 | `8be6e2b1b79a7eefd53e60d08c9317e5bc96b60779892bcf7662db1a37cb902a` |
| `H005/xmldsig-core-schema.xsd` | 10267 | `31b21f230eaf0e355544507bee9c9a50218fe156d4d5086c1f15777dd5bdcd79` |

**TODO (open, not a release gate):** compare these SHA-256 values with the files in the ebics.org
schema ZIPs (the download sits behind the site's terms-of-use form) and record the result in
`SOURCES.json` → `status.comparedWithEbicsOrg`. Until then the copies are what `ebics-client-php`
ships, and nothing here claims more.

## VEU facts (H005) — what each claim of `ebicskit/veu` rests on

Checked by the VEU contracts package (V0) on 2026-12-09 against the files below. Tags: **[XSD]** the
vendored schema (`test/fixtures/xsd/H005/`, line numbers of those copies); **[code]** this
repository or ebics-client-php at the pinned commit above; **[spec]** the EBICS 3.0 specification
itself; **[bank]** only a test against a bank can settle it. **No copy of the EBICS 3.0
specification was available when this table was written**: every [spec] cell below is
**unresolved**, and code that depends on one says so in its header (`unverified`). Rows marked
*indicative* record evidence from a neighbouring case; they are not a source for the fact and
nothing may be built on them as if they were.

| # | Fact | Status | Source checked |
|---|---|---|---|
| 1 | A006 = RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32; the PSS message is the 32-byte SHA-256 of the order data (SHA-256 twice in total) | **[code] resolved**; [spec] unresolved; [bank] open (consumer test T1) | `src/crypto/rsa.ts` `signA006`, `src/protocol/h005/user-signature.ts`; ebics-client-php `src/Services/CryptService.php` l. 130 (`encrypt`, A006 branch: PSS, `setHash('sha256')`, `setMGFHash('sha256')`; salt = phpseclib's PSS default, the hash length 32 — not set explicitly), l. 160–172 (`verify`), fed by `src/Handlers/UserSignatureHandlerV3.php` l. 46–51 with the order digest; golden vectors in `test/vectors/` cross-verify both ways |
| 2 | No CR / LF / Ctrl-Z stripping before hashing A006 order data | **[code] resolved** for this library (it hashes the caller's bytes as given); [spec] unresolved | ebics-client-php `src/Models/XmlData.php` l. 27–33 strips `\r\n` from XML it serialised **itself** (its own formatting, not a protocol rule); binary uploads are hashed as given |
| 3 | Upload initialisation carries `DataDigest SignatureVersion="A006"` = base64 SHA-256 of the order data | **[XSD] resolved** | orders XSD `DataTransferRequestType` l. 332–400 (`DataDigest` l. 373, "Hashvalue of the order data"); types XSD `DataDigestType` l. 1546–1557 (`SignatureVersion` required, `A\d{3}`, l. 34–42); `src/protocol/h005/request.ts` `uploadInit` |
| 4 | HVZ / HVU request: `AdminOrderType` + `HVZOrderParams` / `HVUOrderParams` with optional repeated `ServiceFilter` (`ServiceType`, every field optional) | **[XSD] resolved** | orders XSD l. 182–193, 1232–1260; `ServiceType` l. 1976 |
| 5 | HVZ answer per order: `Service`, `OrderID`, `DataDigest`, `OrderDataAvailable`, `OrderDataSize`, `OrderDetailsAvailable`, optional payment group (`TotalOrders`, `TotalAmount@isCredit`, `Currency`, `FirstOrderInfo`), `SigningInfo` (`readyToBeSigned`, `NumSigRequired` ≥ 1, `NumSigDone` ≥ 0), `SignerInfo*`, `OriginatorInfo`, `AdditionalOrderInfo?` | **[XSD] resolved** | orders XSD `HVZResponseOrderDataType` l. 1309, `HVZOrderDetailsType` l. 1327–1399, `HVZPaymentOrderDetailsStructure` l. 1400–, `HVUSigningInfoType` l. 1261–1280, `HVUOriginatorInfoType` l. 1281, `SignerInfoType` l. 1545 (`Permission@AuthorisationLevel`, attribute group l. 256) |
| 5a | **HVU answer carries no `DataDigest`** (nor `OrderDataAvailable`, `OrderDetailsAvailable`, totals) | **[XSD] resolved** — differs from the plan's "HVU, same code path": `VeuOrder.dataDigest` is `null` for HVU | orders XSD `HVUOrderDetailsType` l. 1181–1231 |
| 6 | HVD / HVT / HVE / HVS params: `PartnerID` (of the order's submitter), `Service` (`RestrictedServiceType`), `OrderID` (`[A-Z][A-Z0-9]{3}`); HVT adds `OrderFlags` (`completeOrderData`, `fetchLimit`, `fetchOffset`, all required) | **[XSD] resolved** | orders XSD `HVRequestStructure` l. 201–230, l. 937–966, `HVTOrderFlagsType` l. 1102–1136, `HVTOrderParamsType` l. 1137–1163; types XSD `OrderIDType` l. 971 |
| 7 | HVD answer: `DataDigest`, `DisplayFile` (base64), `OrderDataAvailable`, `OrderDataSize`, `OrderDetailsAvailable`, `SignerInfo*` (`BankSignature` has `maxOccurs="0"`) | **[XSD] resolved** | orders XSD l. 886–936 |
| 8 | HVT answer (`completeOrderData=false`): `NumOrderInfos`, `OrderInfo+` (`MsgName?`, 2–3 `AccountInfo`, `ExecutionDate?`, `Amount@isCredit@Currency`, ≤ 4 `Description@Type`) | **[XSD] resolved** | orders XSD l. 982–1101 |
| 9 | HVS order data: `HVSRequestOrderData` / `CancelledDataDigest` | **[XSD] resolved** | orders XSD l. 109, 967–981 |
| 10 | **HVE on the wire**: an upload initialisation that carries only `SignatureData`; whether `NumSegments` is 0, whether a transfer phase follows, what the initialisation's `DataDigest` holds | **[spec] unresolved**, then [bank] | Not settled by any source at hand. *Indicative only*: (a) types XSD `NumSegmentsType` l. 997–1004 is `nonNegativeInteger` (0 is schema-valid; `SegmentNumberType` is positive), request XSD l. 267–272 "`NumSegments` … mandatory for uploads only"; (b) orders XSD l. 340–347 documents the upload initialisation as "transfer of signature data (ESs) and transaction key"; (c) ebics-client-php's **SPR** (a different, signature-only order) sends `NumSegments` 0 (`src/Models/EmptyOrderData.php` l. 50 `getNumChunks()` = 0), a `DataDigest` over its own one-space placeholder data (`src/Orders/SPR.php` l. 49), and no transfer phase when `NumSegments` is 0 (`src/EbicsClient.php` l. 935); (d) ebics-client-php `doc/ebics-errors.md` l. 42 cites, for 091113, "IZV upload with UZHNN requires `NumSegments = 0`" — an EBICS 2.x signature-only upload. ebics-client-php has no HVE; `@kage0x3b/ebics-client` is a tests-only source and is not an oracle |
| 11 | What the HVE signature covers: the order's `DataDigest` as HVZ / HVD report it, signed like an upload's (A006 over the 32-byte digest) | **[spec] unresolved**, [bank] T1 + T4 | *Indicative*: HVZ / HVD document `DataDigest` as "Hash value of the order data" (orders XSD l. 1344, 892), and an upload's A006 signature is over the SHA-256 of the order data (row 1) — consistent, not proof |
| 12 | What the HVS signature covers (the hash of `HVSRequestOrderData`, or the cancelled digest) | **[spec] unresolved** | nothing at hand; HVS stays unbuilt (P2) until cited |
| 13 | VEU return codes: 090006 `EBICS_UNSUPPORTED_REQUEST_FOR_ORDER_INSTANCE` (e.g. HVT details not offered), 091007 `EBICS_DISTRIBUTED_SIGNATURE_AUTHORISATION_FAILED`, 091112 `EBICS_INVALID_ORDER_PARAMS` (e.g. HVT `fetchOffset` beyond `NumOrderInfos`), 091113 `EBICS_INVALID_REQUEST_CONTENT`, 091114 `EBICS_ORDERID_UNKNOWN` (HVE / HVS / HVD / HVT), 091115 `EBICS_ORDERID_ALREADY_EXISTS`, 091301 `EBICS_SIGNATURE_VERIFICATION_FAILED`, 091304 `EBICS_SIGNER_UNKNOWN`, 091305 `EBICS_INVALID_SIGNER_STATE`, 091306 `EBICS_DUPLICATE_SIGNATURE` | **[code] resolved** for code ↔ name and short meaning; [spec] annex text unresolved; which ones a bank actually sends: [bank] | ebics-client-php `doc/ebics-errors.md` l. 22, 30, 41–45, 70–75 and `src/Exceptions/EbicsErrorCodeMapping.php` l. 30, 39, 40, 52, 55, 56, 76, 79–81; all ten are in `src/errors.ts` `RETURN_CODES` with the same names |
| 14 | H005 INI carries the signature key as `ds:X509Data` with a self-signed certificate signed `sha256WithRSAEncryption`; INI / HIA are unsecured requests and need no signature by the key they register | **[code] resolved** | `src/keys/certificate.ts`, `src/orders/keymgmt.ts` |
| 15 | The VoP report is an ordinary download role, not a VEU order | **[code] resolved** — nothing to build | `src/profiles/de.ts` (DK annex) |

**Open, for whoever obtains the specification** (the PDF sits behind ebics.org's terms form): the
A006 appendix (rows 1–2), the HVE chapter (rows 10–11), the HVS chapter (row 12), the return-code
annex (row 13). Each answer replaces its *unresolved* cell here, in the same pull request as the
code that relies on it.

## Tooling (not a source of protocol knowledge)

Build and test tools (TypeScript, Vitest, ESLint, the PHP 8.5 container image of the oracle) are
dependencies, listed in `package.json` and `test/oracle/`. They contribute no EBICS knowledge.
