# How it is tested

ebicskit has been run against **one bank family**: Volksbanken Raiffeisenbanken (Atruvia platform), EBICS 3.0,
class-T user, in production since 2026-12-09 ([compatibility matrix](compatibility.md)). No other bank, no
EBICS 2.5 (H004) and no Swiss profile has been run against a bank. This page says what is proven offline, what
the first bank showed, and what is still open.

## What is proven offline

| Layer | Method | Shows |
|---|---|---|
| Request signature (X002), digest values, canonicalisation of header and signed info | byte-for-byte equal to the output of the reference implementation `ebics-client-php` for the same inputs, as committed golden vectors | our requests are the bytes a widely deployed client produces |
| Key hashes, certificate fingerprints, INI and HIA order data, letter hashes | byte-equal to the reference | the hashes on your letter are the hashes a bank computes |
| Order signature (A006, PSS) | cross-verified in both directions with the reference, at 2048, 3072 and 4096 bits | a signature made here verifies there, and the reverse |
| Order data encryption (E002) | cross-decrypted in both directions; AES, zlib and padding byte-equal for a fixed transaction key | the same |
| Request shape per order | validated against the EBICS XML schemas, and structurally equal to the reference after canonicalisation | requests are schema-valid |
| Responses, segmentation, receipts, broken exchanges | the repository's [mock bank](mock-bank.md), which holds its own keys and does the bank side of the crypto with its own code | the client's parser rejects bad signatures, wrong digests, missing return codes, HTML pages, segment mismatches, replays, truncated data |
| End to end | key setup, download with receipt and upload per profile (`de`, `ch`) and protocol (`H005`, `H004`) against the mock bank | the flows in [`examples/`](../examples/README.md) work |

The golden vectors are committed and checked by `npm test`. The oracle that produces them runs in a PHP container
and is **not** part of the normal test run: `npm run test:ebics-oracle`.

Everything is synthetic. No fixture, vector or test contains a real bank's identifiers, keys, account numbers
or traffic, and every generated file has its generator in the repository ([PROVENANCE.md](../PROVENANCE.md)).

## What the first bank showed

Volksbanken Raiffeisenbanken, H005, `de` profile, library 0.1.0, four customer IDs, class-T user:

- **Keys.** HPB returned the bank keys whose hashes a person had confirmed from the bank's letter, and activation
  by typed hash worked. INI and HIA were sent by an earlier client and the keys imported; ebicskit's own INI / HIA
  has not been sent to a bank yet.
- **Downloads.** camt.053, camt.052 and camt.054 arrive daily, with the receipt sent; HAC (pain.002) and the VoP
  report are read. The PDF statement was requested; the bank has delivered none yet.
- **Uploads.** A pain.001 by BTU was accepted, the VoP report came back, and the order went into the bank's VEU
  (DS06) to wait for a signature by an E / A user. With a class-T user the bank requires the SignatureFlag
  `requestEDS`; without one it answers 091005 (order identifier inadmissible), because "no flag" means release by
  a paper accompanying note.
- **A bug the mock bank did not catch.** An order file with a trailing newline failed the bank's ES check
  (DS0B). The ES hash and `DataDigest` must leave out CR, LF and Ctrl-Z (EBICS 3.0 § 14); fixed in af4f696 (PR #2), after 0.1.0.
- **Not covered:** release of an order, booking, segmentation of a large file, recovery after a broken transaction,
  the experimental VEU subpath (`ebicskit/veu`), H004, and any other bank.

## What cannot be proven without a bank

- That a bank accepts our certificates, the product string, the signature flag combination and the spelling of
  an order.
- Real segmentation behaviour, and what a bank does with a date-range request.
- The transport signature at class T, and that the order lands in the bank's app with nothing executing.
- Bank-specific return-code usage, report layouts, and every format that is a bank's own.
- Recovery after a broken transaction at a particular host.

These are bank facts, not engine facts, and they are what the [compatibility matrix](compatibility.md) is for.
Until a row on it says otherwise, every `spec` or `unverified` role in a [profile](profiles.md) is a claim from
a document, not an observation.

## External review

Version 1.0 waits for an external review of the cryptography and for its findings to be closed. Until then
there is none, and this documentation will not say otherwise.

## The documentation is tested too

Every code block in this documentation and in the README is extracted and type-checked against the library's
types (`docs/docs.test.ts`). Every file in `examples/` runs against the mock bank in CI. The compatibility
matrix is regenerated from `compat/*.json` and compared with the committed page.
