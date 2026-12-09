# Changelog

All notable changes to ebicskit. Semantic versioning; before 1.0 a minor version may break the API,
and this file says how.

## Unreleased

**First bank.** Since 2026-12-09, 0.1.0 is the production EBICS client for four customer IDs at a Volksbank
(Volksbanken Raiffeisenbanken, Atruvia platform), H005, class-T user: HPB, daily camt.053 / 052 / 054, HAC and
the VoP report, and pain.001 uploads held in the bank's VEU for release. Found there: the ES hash must leave out
CR, LF and Ctrl-Z (DS0B otherwise; fixed in af4f696, PR #2), and a class-T upload needs SignatureFlag `requestEDS` (091005
otherwise). See [compatibility](docs/compatibility.md) and [testing](docs/testing.md).

### VEU — experimental, not run against a bank

Tested against the mock bank and golden vectors only.

### Added

- `ebicskit/veu` — VEU (distributed signatures) with an **external signer**. `createVeuClient` lists the
  orders waiting for a signature (HVU / HVZ), reads one (HVD, HVT: digest, display file, signers, original
  file), prepares a signature request and sends a signature made elsewhere (HVE). The private A006 key never
  enters the library: the VEU client refuses a keyring that holds one (`veu_needs_external_signer`), and a
  signature is verified under the keyring's external public key before anything is sent
  (`invalid_signature`, `sent: false`). It is sent in exactly the modulus length. See [docs/veu.md](docs/veu.md).
- Keyring version 2 with an external A006 signature key (public key + certificate only). Such a keyring
  cannot `upload` (`external_signature_key`), `generate`, or export a private key. Version-1 keyrings are
  unchanged byte for byte.
- `signatureCertificateTbs` / `assembleSignatureCertificate`: a self-signed A006 certificate in two steps,
  with the signature made by the external signer. Assembly verifies it and accepts only a TBS that
  re-encodes identically. INI works from a public key and certificate alone.
- Mock bank: a VEU queue that judges HVE with its own cryptography; WebCrypto A006 vectors and synthetic
  HVx order data.

### Changed

- The security claim is narrowed. An A006 signature carries no class: with a private-key keyring, an upload
  with `signatureFlag` set may release an order if the subscriber has E / A / B rights at the bank (check
  HTD's `authorisationLevel`). Only a keyring with an external signature key cannot sign at all. README,
  security model, uploads, FAQ and AGENTS.md now say so, and a docs test rejects the older phrasings.

### Not done / unverified

- The HVE wire form (NumSegments 0, no transfer phase, DataDigest = the order digest) follows the mock
  bank's reading, not the EBICS 3.0 specification (PROVENANCE rows 10–11). The mock bank shares that reading.
- HVS (cancel) is not built.

## 0.1.0 — 2026-12-08

First tagged version. Private git tag only: nothing is published to npm.

**Not yet run against a bank.** Everything below is tested against the repository's own mock bank and
against golden vectors from a second, independent implementation (the PHP oracle). Not externally reviewed.

### Added

- EBICS 3.0 (H005) and EBICS 2.5 (H004) clients behind one public API: `createClient`, `createKeyring`,
  `openKeyring`, `importKeyring`, `createHttpsTransport`, `profiles`, `validateProfile`, `checkProfile`
  and the error classes.
- Key management: HEV, INI, HIA, HPB; the INI / HIA letter as PDF (de / en / fr) with the hashes in the
  profile's form; bank keys stay pending until activated with the hashes typed from the bank's letter.
- Sealed keyring (AES-256-GCM, scrypt), PKCS#8 / X.509 import and export, self-signed certificates.
- Crypto on `node:crypto`: A006 user signatures (H005 and H004), X002 authentication, E002 encryption.
  The bank's signature on every authenticated response is always verified; there is no switch to skip it.
- Downloads (BTD / order types) with segmentation and an explicit, caller-sent receipt; an abandoned
  download sends a negative receipt so the bank offers the file again. Container unpacking with limits
  (size, ratio, member count, path traversal).
- Uploads (BTU / order types) signed as transport (class T), with segmentation. The library cannot
  release a payment on its own.
- Admin orders: HAA, HTD, HKD, HPD, HAC.
- Profiles `de` and `ch` as data, each role with its source and a status (`spec` / `unverified`).
- Every error carries `sent`: whether the request left the process.
- Mock bank (H005 + H004) for tests, runnable examples, docs and a compatibility-report format.
