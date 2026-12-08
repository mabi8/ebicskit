# How it is tested

ebicskit has **not been run against a bank**. This page says what has been done instead, and what that does and
does not show.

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
