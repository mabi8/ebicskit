# Changelog

All notable changes to ebicskit. Semantic versioning; before 1.0 a minor version may break the API,
and this file says how.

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
