# Profile `ch` (Switzerland, SIX)

Generated from `src/profiles/ch.ts`; every row is data. Statuses are `spec` because each row is in the SIX BTF-AA list.

## Sources

- `six-btf-aa`: SIX: EBICS 3.0 BTF-AA list for Switzerland (spreadsheet, sheet 'BTF and Mapping List'; locators are sheet row numbers), English edition, spreadsheet last modified 2025-12-09 (file metadata) - <https://www.six-group.com/dam/download/banking-services/standardization/ebics/ebics3.0-bft-aa-list-en.xlsx>
- `six-mpg-3.0`: SIX: Swiss Market Practice Guidelines EBICS 3.0, v1.3, valid from 22 November 2025 - <https://www.six-group.com/dam/download/banking-services/standardization/ebics/market-practice-guidelines-ebics3.0-v1.3-en.pdf>

## Roles

| Role | Dir | H005 BTF (service/scope/option/msg/container) | H004 | Status | Source locator |
|---|---|---|---|---|---|
| `statement.camt053` | download | EOP/CH//camt.053/ZIP | Z53 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 42, 154 |
| `statement.camt053-debit-details` | download | EOP/CH/XDBT/camt.053/ZIP | - | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 51, 156 |
| `statement.camt053-credit-details` | download | EOP/CH/XCDT/camt.053/ZIP | - | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 52, 155 |
| `statement.camt053-debit-credit-details` | download | EOP/CH/XDCI/camt.053/ZIP | - | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 53, 157 |
| `statement.camt052` | download | STM/CH//camt.052/ZIP | Z52 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 50, 158 |
| `statement.camt052-debit-credit-details` | download | STM/CH/XDCI/camt.052/ZIP | - | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 117, 159 |
| `notification.camt054` | download | REP/CH//camt.054/ZIP | Z54 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 27, 174 |
| `notification.camt054-eop` | download | EOP/CH//camt.054/ZIP | ZS4 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 32, 169 |
| `notification.camt054-intraday` | download | STM/CH//camt.054/ZIP | ZS7 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 37, 184 |
| `documents.zip` | download | DAR/CH//documents/ZIP | ZDF | spec | six-btf-aa: sheet 'BTF and Mapping List', row 92 |
| `payment.mixed` | upload | MCT/CH//pain.001/ | XE2 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 2, 160 |
| `payment.sepa` | upload | SCT/GLB//pain.001/ | XET | spec | six-btf-aa: sheet 'BTF and Mapping List', row 4 |
| `debit.sepa-ch` | upload | SDD/CH//pain.008/ | - | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 12, 164 |
| `debit.sepa-ch-core` | upload | SDD/CH/XCOR/pain.008/ | XE3 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 150, 168 |
| `debit.sepa-ch-b2b` | upload | SDD/CH/XB2B/pain.008/ | XE4 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 13, 166 |
| `debit.sepa-core` | upload | SDD/GLB/COR/pain.008/ | CDD | spec | six-btf-aa: sheet 'BTF and Mapping List', row 14 |
| `debit.sepa-b2b` | upload | SDD/GLB/B2B/pain.008/ | SDD | spec | six-btf-aa: sheet 'BTF and Mapping List', row 61 |
| `status.pain002` | download | PSR/CH//pain.002/ZIP | Z01 | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 15, 161 |
| `status.pain002-update` | download | PSR/CH/XUPD/pain.002/ | - | spec | six-btf-aa: sheet 'BTF and Mapping List', rows 116, 162 |
| `status.pain002-sepa` | download | PSR/GLB//pain.002/ZIP | - | spec | six-btf-aa: sheet 'BTF and Mapping List', row 17 |
| `status.pain002-sepa-dd` | download | PSR/GLB/SDD/pain.002/ZIP | CDZ | spec | six-btf-aa: sheet 'BTF and Mapping List', row 18 |

## Notes

- The BTF mapping is the SIX BTF-AA list. Each locator is a row in sheet "BTF and Mapping List": the first row is the entry with its EBICS 2.5 order type, the second the version-less entry (message version "-"). `documents.zip` has one row only (row 92), which carries both.
- Message versions (`MsgName@version`) are not set. The list carries rows both with and without a version, and SIX Swiss Market Practice Guidelines EBICS 3.0 v1.3 § 5.4.1 (page 15) says Swiss banks accept both. The H004 order types (XE2, Z53, ...) belong to the older SPS message versions (pain.001.001.03, camt.05x.001.04); the version is the caller's payload.
- Generic only: bilateral service options (scope BIL, option `CH0nnXXX`, one per bank) and bank-specific services (e-invoicing, institution-specific master data) are deliberately absent. Add them in a user profile from the bank's own list.
- Service options with a leading X (XCOR, XB2B, XDBT, ...) are the SPS-defined variants (sheet "Supporting Information", row 5).
- Not covered: the ISR / QRR / SCOR / DDD / structured-reference camt.054 variants, MT messages, CGI (`XCH`) and legacy TA875 direct debits. Use a user profile or the raw order calls.
- Key management: SIX guidelines v1.3 § 6.1 (page 16): EBICS 3.0 initialisation uses X.509 certificates, self-signed or CA-issued; order type H3K is not supported. This matches `keyManagement.H005`; the other key and letter fields are carried over from the P0 contract and are not claims about the guidelines.
- Camt statements and PDF documents are always delivered as ZIP (guidelines v1.3 § 5.5, page 15).
