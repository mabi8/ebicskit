# The PHP oracle and the golden vectors

ebicskit is tested differentially against **ebics-client-php** (MIT, © EBICS API), pinned to commit
`6f6d430c4adb2d93fd485abe36f20767bc8444bd` (branch 3.x, release 3.2.1). This directory builds that
library into a Docker image with a small JSON CLI, and generates the **golden vectors** under
`test/vectors/` that the normal test suite checks the library against.

The protocol (commands, inputs, outputs, error envelope) is fixed in `test/harness/oracle.d.ts`; the
vector file format in `test/harness/vectors.d.ts`.

## Rerun

```sh
npm run test:ebics-oracle                           # check: regenerate twice, compare with the committed tree
EBICS_ORACLE_UPDATE=1 npm run test:ebics-oracle     # accept: replace test/vectors/ with the fresh output
```

Needs Docker (any recent engine; the image is built on first use, about a minute, with network
access for Debian packages, Composer and GitHub). The suite takes about 7 minutes. It is **not** part of
`npm test`; `npm test` only reads the committed vectors (`test/vectors/vectors.test.ts` checks them
against `node:crypto`, without PHP).

What `npm run test:ebics-oracle` runs:

| File | Checks |
|---|---|
| `vectors.oracle.test.ts` | generates the whole vector tree **twice** into `test/oracle/.work/`, requires the two runs to be byte-identical, and requires the committed `test/vectors/` to equal them byte for byte (with `EBICS_ORACLE_UPDATE=1` it first copies the fresh tree over the committed one) |
| `cross.oracle.test.ts` | live, unseeded, at 2048 / 3072 / 4096 bits: `node:crypto` PSS signatures (salt 32) are accepted by `verify-a006` and tampered ones refused; PHP's A006 signatures verify in `node:crypto`; PHP's X002 equals `node:crypto` byte for byte; E002 wrap / unwrap both ways; every signed `build-request` vector re-checked (SignatureValue with `node:crypto`, DigestValue against the oracle's `c14n`) |
| `veu.oracle.test.ts` | VEU (package VE), live and unseeded: fresh WebCrypto A006 signatures (`crypto.subtle`, RSA-PSS, salt 32) over the VEU order digests accepted by `verify-a006` at all three sizes, also from a non-extractable WebCrypto key; flipped bit, salt 20 / 0 and a signature over the order file refused; the external certificates pass `openssl verify -check_ss_sig`, PHP `openssl_x509_verify` and INI; pending VA: the same for the library's two-step certificate |
| `protocol.oracle.test.ts` | the CLI protocol: exit codes 0 / 1 / 2, the four error codes, determinism of `build-request`, the seeded mode, `--network none`, the pins (base image digest, reference commit, only the three patched files differ) |

## Files

| Path | What |
|---|---|
| `docker/Dockerfile` | `php:8.5-cli` **by digest** (`sha256:e33c9c49…`, PHP 8.5.13, Debian 13), extensions `bcmath` + `zip`, Composer (image by digest), `ebics-api/ebics-client-php: 3.x-dev#6f6d430c…` installed **from source** (the dist archive omits `doc/schema/`, the XSDs every built request is validated against); the build fails if the installed commit is not the pinned one |
| `docker/ebics-client-php.patch` | the **one patch**: test-only hooks, inert unless `oracle.php` sets them (see below) |
| `docker/oracle.php` | the CLI: one JSON request on stdin, one JSON response on stdout |
| `docker/cert.cnf` | OpenSSL config for the self-signed test certificates |
| `oracle.ts` | `runOracle` (the `RunOracle` of the harness: one `docker run --rm -i --network none` per call) and `startOracle` (one container, `docker exec` per call); builds the image on demand, tagged by a hash of `docker/` |
| `vectors.ts` | `loadVectors` (the `LoadVectors` of the harness), `loadKeyIndex`, `loadKeyPem` — file reads only, usable from `npm test` |
| `generate.ts` | the vector generator |
| `det.ts` | deterministic Node-side inputs (fixed-salt PSS, fixed-padding PKCS#1 v1.5, EBICS AES padding) — test tooling, each result checked by `node:crypto` |
| `veu.ts` | VEU test tooling: a WebCrypto signer over the seed-derived test keys (or a fresh non-extractable key), and an X.509 encoder for an external A006 key's self-signed certificate that shares no code with `src/keys/` (RFC 5280 / X.690); the format of `test/vectors/veu/external-certificates.json` |
| `test-keys.ts` | the 15 RSA test keys, derived from seeds at run time (`testKeyPem`, `materializeTestKeys`); none is committed |

### The patch

`ebics-client-php.patch` touches three files and changes no behaviour while its hooks are unset:

- `RandomService::$oracleNonce` — `CryptService::generateNonce()` returns it when set. The plan's
  "fixed nonce" (§ 8.1): `StaticBuilder::addTimestamp` already takes the time as a parameter; the
  nonce had no such door.
- `RandomService::$oracleTransactionKey` — `CryptService::generateTransactionKey()` returns it when
  set, so the symmetric part of an upload is comparable.
- `RandomService::oracleRandomBytes()` replaces the two `openssl_random_pseudo_bytes()` calls in
  `Models/Crypt/RSA.php` (PSS salt, PKCS#1 v1.5 encryption padding). Unseeded it **is**
  `openssl_random_pseudo_bytes()`. Seeded (env `EBICS_ORACLE_DETERMINISTIC=1`, seed = SHA-256 of the
  request) it is a SHA-256 counter stream. Only the generator uses the seeded mode, so that the
  committed A006 signatures and E002 ciphertexts regenerate byte-identically; they are still
  compared by **verification**, never byte equality, because the library cannot reproduce PHP's
  salt. The cross tests run unseeded.

## Commands (what the CLI does in PHP terms)

| Command | ebics-client-php |
|---|---|
| `hash` | `sha256`: `CryptService::hash`; `public-key`: `CryptService::calculatePublicKeyDigest` (SHA-256 of `"<e hex> <n hex>"`, leading zeros stripped); `certificate`: `CryptService::calculateCertificateFingerprint` |
| `sign-x002` | `CryptService::encrypt(key, "", "X002", sha256(data))` — exactly what `AuthSignatureHandler` does with the canonical `SignedInfo` (DigestInfo + RSA block type 1 = RSASSA-PKCS1-v1_5) |
| `verify-x002` / `verify-a006` | `CryptService::verify(…, "X002" / "A006")` |
| `sign-a006` | `CryptService::encrypt(key, "", "A006", data)` — RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32, PSS over `data` |
| `wrap-e002` | optional `ZipCompressor::compress` (zlib), `CryptService::encryptByKey` (AES-128-CBC, zero IV, X9.23 padding), `CryptService::encryptTransactionKey` |
| `unwrap-e002` | `RSA::decrypt` (the vendored RSA: lenient about the PKCS#1 block type — the library must be stricter, see `Crypto.decryptTransactionKey`), `CryptService::decryptByKey`, optional `ZipCompressor::uncompress` |
| `c14n` | `document`: `DOMDocument::C14N(false, false)`; `authenticate`: the library's `C14NTrait::canonicalizeNodeSet` over `//*[@authenticate='true']` |
| `build-request` | an `EbicsClient` with a refusing HTTP client and XSD validation on; the order classes (`HEV INI HIA HPB HAA HTD HKD HPD HAC BTD BTU`) or `RequestFactory::createTransfer{Download,Upload}` / `createTransferReceipt`; output = `Request::getContent()` plus `DigestValue`, `SignatureValue` and the C14N of `SignedInfo`, self-checked (digest against the authenticated nodes, signature with the X002 key) before they are returned |

Key references (`"rsa-2048-a"`) resolve to `/vectors/keys/<name>.pem`, mounted read-only. With H005
a KeyRef's certificate is the committed one from `keys/index.json`; with H004 a certificate is used
only when given explicitly (otherwise the `RSAKeyValue` form). An H005 bank key may also be given as
a certificate PEM.

### Where the reference cannot express an input

- **EBICS 2.5 business orders.** ebics-client-php 3.2.1 has `BTD` / `BTU` only for 3.0, and for 2.5
  only the French `FDL` / `FUL`. `build-request` with `protocol: "H004"`, `order: "BTD" | "BTU"` and
  `params.orderType` is therefore assembled in `oracle.php` (`OracleH004Download`,
  `OracleH004Upload`) from the library's own builders, exactly as its `HAC` and `FUL` orders are, with
  `StandardOrderParams` (+ `DateRange`) in place of `FULOrderParams`. These requests pass the H004
  XSD, but they are our assembly, not the reference's — treat a disagreement there with suspicion on
  both sides.
- `subscriber.systemId` → `unsupported` (the reference never writes `SystemID`).
- `params.btf.signatureFlag: "present"` → `unsupported` (the reference writes `SignatureFlag` only
  with `requestEDS="true"`); `container` on an upload → `unsupported`.

## VEU (package VE)

The oracle has no HVx order (ebics-client-php's `src/Orders/` ends at BTD … SPR), so it can only
check the parts VEU shares with what it has. Three suites and one file of our own format:

| File | What |
|---|---|
| `verify-a006/webcrypto.json` | A006 signatures made with **WebCrypto** over the 32-byte DataDigests of the synthetic VEU orders (`test/fixtures/veu/orders/`), PHP's verdicts: valid at 2048 / 3072 / 4096; invalid for a flipped bit, another key, a signature over the order file instead of its digest, a pre-hashed digest (SHA-256 three times), salt 20 and salt 0 |
| `veu/external-certificates.json` | self-signed certificates of the `a` keys made outside the library: TBS by `veu.ts`, `sha256WithRSAEncryption` by WebCrypto; each passed `openssl verify -check_ss_sig` and PHP `openssl_x509_verify` in the image when generated |
| `hash/veu-certificates.json` | the oracle's certificate hash and EBICS public-key hash (from WebCrypto's SPKI) of those certificates |
| `build-request/veu-ini.json` | H005 INI built by ebics-client-php with those certificates (the oracle needs the private key for its `Signature` object; INI uses only the certificate). The library's INI from a keyring holding only the public key and certificate must match it byte for byte (`test/vectors/vectors.test.ts`, pending VA + VQ) |

**WebCrypto cannot be seeded.** `subtle.sign` draws the PSS salt itself, so the WebCrypto
signatures in `verify-a006/webcrypto.json` are *inputs pinned by the committed file*: the generator
reuses a committed signature as long as WebCrypto still verifies it for the same key, message and
salt length, and makes a fresh one otherwise (within one process, the first one it made). That is
what keeps two runs and the committed tree byte-identical; `veu.oracle.test.ts` checks fresh,
unpinned WebCrypto signatures on every run. The PKCS#1 v1.5 certificate signatures need no pin.

The HVE initialisation is compared with this oracle's **BTU** initialisation (`build-request/h005.json`,
`h005-btu-sct-2048`) where the schema is common — header (except `OrderDetails` and `NumSegments`),
`AuthSignature` algorithms, the `DataTransfer` frame — by `test/vectors/vectors.test.ts` (pending VB + VC). What
HVE puts in `NumSegments` and `DataDigest` is **[spec] unverified** (PROVENANCE.md "VEU facts" row 10);
nothing here settles it.

## Things a consumer of the vectors should know

- **What PHP adds that is not EBICS.** `Product` defaults to `Ebics client PHP` / `en` (settable per
  case through `product`); the root carries `xsi:schemaLocation="http://www.ebics.org/H005 …"` (also
  for the `urn:org:ebics:H005` namespace). Neither is in the authenticated node-set, so DigestValue
  and SignatureValue do not depend on them; a `structural` comparison of the whole request does.
- **Upload segmentation in the reference** splits the *uncompressed* order data into 1 MiB chunks
  and compresses and encrypts **each chunk on its own** (`DataTransferBuilder::addOrderData`). The
  EBICS specification compresses and encrypts the whole order data, then splits it. For one segment
  the two agree; `TRANSFER_UPLOAD` vectors are single-segment for that reason, and the library must
  follow the specification, not the reference, for more.
- **A006 user signature in a `BTU`** is made by `UserSignatureHandler` over the 32-byte
  `SHA-256(order data)` as the PSS *message* (PSS then hashes it again). `sign-a006` signs `data` as
  given, so the vectors cover both readings; which one the bank expects is a protocol question for
  the request builder, not for the oracle.
- **`unwrap-e002` in PHP is lenient** (block type ≤ 2, any length left); the library's strict
  unpadding is checked by its own negative tests, not by the oracle.
- PSS in the vendored RSA uses `emBits = 8k − 1`; for the committed key sizes (multiples of 8 bits)
  that is RFC 8017 exactly.

## Test keys

Fifteen synthetic RSA keys (e = 65537), named `rsa-{2048,3072,4096}-{a..e}`, used for nothing else.
Letters by role: **a** user A006, **b** user X002, **c** user E002, **d** bank X002, **e** bank E002.

**No private key is committed.** Each key is derived at run time from its seed
`ebicskit-test-key/<name>` by `syntheticKeyPem(seed, bits)` of `scripts/gen-fixtures.mjs` (a
deterministic prime search over SHA-256 counter bytes; about 0.1 / 0.3 / 0.6 s per key at 2048 /
3072 / 4096 bits). `keys/index.json` records each key's seed and its public data; the normal suite
re-derives every key and checks it against the index. For the container, `materializeTestKeys()`
writes the PEMs into the git-ignored `test/oracle/.work/` (the root `.gitignore` ignores `*.pem`).
Same seed, same key, on every machine — so the vectors regenerate byte-identically without a key
in the repository, and no pre-commit hook needs an exception.

Each key's self-signed certificate (in `keys/index.json`) is made by `openssl req -x509` in the
oracle image with `docker/cert.cnf`, subject `O=ebicskit test keys, CN=<name>`, a serial derived
from the name and validity 2026-01-01 … 2046-01-01, so it regenerates byte-identically.

## Provenance

Sources: ebics-client-php at the pinned commit (MIT; `NOTICE` carries its licence) and its copies of
the EBICS XSDs; RFC 8017 for the Node-side encodings in `det.ts`. All IDs are synthetic
(`HOSTID01`, `PARTNER1`, `USER0001`); no fixture or vector contains a real bank's identifier, key,
request or response. Nonces are chosen so that none looks like an iban to a naive grep.
