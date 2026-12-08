# Test harness contracts

These declaration files fix the formats that tie the test infrastructure together. They are owned by
the contracts package (P0); the packages that implement them may not change them on their own — a
change goes through the integration step like any change to `src/internal/contracts.ts`.

| File | Implemented by | What it fixes |
|---|---|---|
| `oracle.d.ts` | D — `test/oracle/**` | The oracle CLI protocol: one JSON request on stdin, one JSON response on stdout, per command (`hash`, `sign-x002`, `verify-x002`, `sign-a006`, `verify-a006`, `wrap-e002`, `unwrap-e002`, `c14n`, `build-request`). Encodings, determinism, error envelope. |
| `vectors.d.ts` | D — `test/vectors/**` | The golden-vector file format and layout, the seed-derived test keys (no private key committed), how each case is compared (`byte-equal`, `verify`, `structural`). |
| `mock-bank.d.ts` | E — `test/mock-bank/**` | The mock bank's scenario format (subscribers, bank keys, downloads, uploads, scripted faults), its exchange log and its factory. |

## How the pieces run

- **`npm test`** — the normal suite. Never starts the PHP container, never touches a network host.
  It reads the golden vectors committed under `test/vectors/` and talks to the in-process mock bank.
- **`npm run test:ebics-oracle`** — runs `test/oracle/vitest.config.ts` (provided by D): builds or
  pulls the oracle image, regenerates the vectors and cross-verifies the random outputs (A006, the
  RSA part of E002) in both directions. Needs Docker. Not part of `npm test`.

## Rules for everything under `test/`

- **Synthetic only** (see `PROVENANCE.md`). IDs look like `HOSTID01`, `PARTNER1`, `USER0001`. No
  real bank's host ID, partner, user, account number, key, request or response — redacted or not.
- **No fixture without its generator.** Fixtures are produced by `scripts/gen-fixtures.mjs` (package
  I); vectors by the oracle (package D). Both regenerate byte-identically.
- **The mock bank does its own crypto.** `test/mock-bank/**` must not import `src/crypto`,
  `src/xml`, `src/keys` or any `src/protocol` module; it may import types from `src/types.ts` and
  helpers from `src/internal/contracts.ts` only. A shared bug must not let both sides agree.
- **Adapted test cases name their source** (a test adapted from `@kage0x3b/ebics-client` names the
  source test file in a comment).

## Dependencies

A package that needs a runtime or dev dependency (an XML parser, a ZIP reader, a PDF writer,
`xmllint-wasm` for XSD validation, …) names it and its justification in its report; the integration
step adds it to `package.json`, which only P0 and the integration step edit.
