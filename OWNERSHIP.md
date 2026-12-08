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
