# Ownership amendments

The build plan's package table (section 12.1) says which package owns which paths; "owns" is
exclusive. These paths were missing from it or are shared seams. This file amends that table; the
integration agent's ownership check reads both.

| Path | Owner | Why |
|---|---|---|
| `package-lock.json` | P0 | follows `package.json`; a package that adds a dependency lists it in its report and integration reconciles both files |
| `test/contracts/**` | P0 | contract-level tests (public API types, profile schema, provenance, repo seams); QA findings on contracts are fixed here by the fix round |
| `src/internal/wire.ts` | Int | the only place real objects are wired together; no package imports another package's module |
| `scripts/provenance-baseline.json` | H | reviewed history findings of `scripts/provenance-check.mjs`; changed only in a reviewed pull request |
| `OWNERSHIP.md` | Int | amended by integration when a path has no owner |
| `test/profiles/**` | F | F's acceptance test; 12.1 gives F no test path (Int-1) |
| `test/integration/**` | Int | tests of the wiring in `src/internal/wire.ts` (Int-1) |
| `src/protocol/h005/request.test.ts` | J | J's acceptance test; 12.1 gives J no test path (Int-2) |
| `src/protocol/h005/response.test.ts` | K | K's acceptance test; 12.1 gives K no test path (Int-2) |
| `src/orders/keymgmt.test.ts`, `src/orders/admin.test.ts` | L | L's acceptance tests; 12.1 gives L no test path (Int-2) |
| `src/client.test.ts`, `src/client.e2e.test.ts`, `src/unpack.test.ts` | Q | Q's acceptance tests; 12.1 gives Q no test path (Int-3) |
| `src/transaction/transaction.test.ts` | O | inside O's `src/transaction/**`; listed for completeness (Int-3) |
| `docs/tools/**`, `docs/vitest.config.ts`, `docs/*.test.ts` | R | R's docs tooling and acceptance tests, under its `docs/**` (Int-3) |

## VEU run (veu-plan § 6)

The VEU plan's package table says who owns what in this run (V0 contracts · VA keys · VB requests
· VC order data · VD mock bank · VE vectors + fixtures · VF transaction · VQ client · VR docs · Int).
These rows amend it. A path listed in the plan's table and not here keeps the plan's owner.

| Path | Owner | Why |
|---|---|---|
| `src/veu/types.ts` | V0 | the public VEU types; changed only as a contracts change, like `src/types.ts` |
| `test/harness/mock-bank-veu.d.ts` | V0 | the mock bank's VEU scenario API; VD implements it, never changes it |
| `test/contracts/veu-*.ts` | V0 | the § 1 contract tests and their helper; an owner may only flip its own `pending(...)` to `test(...)` (see `veu-helpers.ts`), nothing else |
| `src/keys/external-certificate.ts` | VA | F2; inside VA's `src/keys/**`; V0 wrote it as a stub with the contract's exports |
| `src/protocol/h005/veu-request.ts`, `src/protocol/h005/veu-request.test.ts` | VB | as in the plan; V0 wrote the module as a stub; the plan gives VB no test path |
| `src/orders/veu.ts`, `src/orders/veu.test.ts` | VC | as in the plan; V0 wrote the module as a stub |
| `src/transaction/veu.ts` | VF | inside VF's `src/transaction/**`; V0 wrote it as a stub |
| `src/veu/client.ts`, `src/veu/index.ts` | VQ | as in the plan; V0 wrote both as stubs so the `./veu` export compiles. `index.ts` re-exports `createVeuClient` from `src/internal/wire.ts`; VQ implements `createVeuClientFactory` in `client.ts` and keeps `index.ts` a re-export |
| `src/internal/wire.ts` | Int | V0 added the VEU lines ahead of Int (`veuCrypto`, `veuProtocolKit`, lazy `realVeuClientDeps`, `createVeuClient`) so VQ's contract tests can pass in wave 2 without VQ importing VB / VC / VF; nothing else changed, Int keeps the file |
| `src/keys/material.ts` | VA | V0 widened only `keyInfo`'s parameter to accept `SignaturePublicKey` (the contract's `KeyringInternals.keyInfo`, needed for the F3 letter); VA owns the file |
| `src/index.ts` | VQ | V0 added only the two F2 export lines (`signatureCertificateTbs`, `assembleSignatureCertificate`) so that the export list equals `EbicskitApi`; VQ owns the file |
| `src/orders/keymgmt.ts`, `src/orders/keymgmt.test.ts` | VQ | **F3** (INI from an external key) had no owner: VQ implements `KeyManagementOrders.iniOrderDataFromPublicKey` there, next to its INI call site in `src/client.ts`; nothing else in the file changes |
| `src/veu/**/*.test.ts` | VQ | VQ's acceptance tests; the plan gives VQ no test path |
| `docs/tools/**` | VR | docs blocks and the example that import `ebicskit/veu` need an alias next to the existing `ebicskit` one in `docs/tools/vitest-r.js` (already VR's under `docs/**`; listed so nobody else adds it) |

**Optional members, required at integration.** To keep the V0 base compiling while wave 1 runs,
the VEU additions to existing interfaces in `src/internal/contracts.ts` are optional:
`KeyringInternals.signatureKeyKind?`, `.externalSignatureKey?`, `.transportKeys?` (VA implements)
and `KeyManagementOrders.iniOrderDataFromPublicKey?` (VQ implements). Integration removes the `?`
in one contracts commit once VA and VQ are merged; until then a caller treats an absent member as
"not available" and refuses (never falls back to the private-key path). **Done in Int-2:** the four members are
required and the callers' optional chains are gone; a keyring's internals only ever come from the
key store's module-private map, which always has them.

**`subscriberKeys()` is `null` for an external keyring — the `transportKeys()` switch (F3).**
Every core path that today calls `subscriberKeys()` only for X002 / E002 or for the A006 key's
public facts must move, or an external keyring fails it with `keys_missing`:

- **VQ, `src/client.ts`:** `requireReady`, `sendIni` (via `iniOrderDataFromPublicKey` with
  `externalSignatureKey()`), `sendHia`, `letter` (`letterKey` over `SignaturePublicKey`; `keyInfo`
  accepts it), `fetchBankKeys`, `sendIniHia`; `generate` refuses (`keys_exist`) when
  `signatureKeyKind() !== "none"`. `upload` / `uploadRaw` refuse `external_signature_key` first.
- **VF, `src/transaction/**`:** `fetchHpb` and `download.ts` (both `Operation.subscriberKeys()`
  sites, l. 136 / 283) take X002 / E002 from `transportKeys()`. **`upload.ts` stays on
  `subscriberKeys()`** — its `keys_missing` on an external keyring is the backstop behind § 1.2.
- Contract tests: `veu-rule.test.ts` "F3" (letter, INI with the external certificate, HIA, HPB,
  download readiness).

**VQ creates VF's runner lazily.** `createVeuClient` must refuse (§ 1.1) and `prepareSignature`
must work without calling `createVeuTransactionRunner`: VF builds in parallel and its runner is a
stub in VQ's worktree. **VEU code gets no signing member:** `VeuClientDeps` / `VeuTransactionDeps`
carry `VeuCrypto` (no `signA006`) and `VeuProtocolKit` (no `userSignature`), built without those
members by the wiring; the static scan of § 1.3 covers `src/veu/**`, `src/orders/veu.ts`,
`src/transaction/veu.ts` (privateKey allowed there for E002 decryption) and `veu-request.ts`.

**Pending contract tests.** `[VEU-PENDING <owner>]` tests run as `test.fails` by default and as
plain tests with `VEU_STRICT=1` (see `test/contracts/veu-helpers.ts`). Each owner flips its own;
after integration none remains and `VEU_STRICT=1 npm test` equals `npm test`.
