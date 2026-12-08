# Profile `de` (Germany, DK Appendix 3)

Generated from `src/profiles/de.ts`; every row is data. **Unverified** rows are those where the primary document contradicts itself.

## Sources

- `dk-anlage3`: DFÜ Agreement, Appendix 3: Specification of Data Formats (English edition; German: Anlage 3 Datenformate), V 26.11 of April 9th, 2026 (Final Version) - <https://www.ebics.de/de/datenformate>

## Roles

| Role | Dir | H005 BTF (service/scope/option/msg/container) | H004 | Status | Source locator |
|---|---|---|---|---|---|
| `statement.camt052` | download | REP/DE//camt.052/ZIP | C52 | unverified | dk-anlage3: printed p. 814 (PDF p. 819), § 9.2.1 table (REP/DE//camt.052/ZIP, C52); contradicted by printed p. 792 (PDF p. 797) and printed p. 703 (PDF p. 708) (STM/DE//camt.052/ZIP) |
| `statement.camt053` | download | EOP/DE//camt.053/ZIP | C53 | spec | dk-anlage3: printed p. 814 (PDF p. 819), § 9.2.1 table (EOP/DE//camt.053/ZIP, C53) |
| `notification.camt054` | download | STM/DE//camt.054/ZIP | C54 | spec | dk-anlage3: printed p. 814 (PDF p. 819), § 9.2.1 table (STM/DE//camt.054/ZIP, C54) |
| `notification.camt054-instant` | download | STM/DE/SCI/camt.054/ZIP | C5N | spec | dk-anlage3: printed p. 814 (PDF p. 819), § 9.2.1 table; printed p. 211 (PDF p. 216), § 2.2.5 (STM/DE/SCI/camt.054/ZIP, C5N) |
| `statement.pdf` | download | EOP/DE//pdf/ZIP | BKA | spec | dk-anlage3: printed p. 816 (PDF p. 821), § 9.2.2.2 item 1 (EOP/DE//pdf/ZIP, BKA) |
| `documents.pdf` | download | DAR/DE//pdf/ZIP | BKI | spec | dk-anlage3: printed p. 816 (PDF p. 821), § 9.2.2.2 item 2 (DAR/DE//pdf/ZIP, BKI) |
| `payment.sepa` | upload | SCT//VOO/pain.001/ | CCT | unverified | dk-anlage3: printed p. 87 (PDF p. 92), § 2.2.1 'BTF-Parameters / Order Type' (SCT//VOO/pain.001/, CCT); table on printed p. 77 (PDF p. 82) (SCT///pain.001/, CCT / CTV) |
| `payment.sepa-vop` | upload | SCT//VOI/pain.001/ | CTV | spec | dk-anlage3: printed p. 87 (PDF p. 92), § 2.2.1 (SCT//VOI/pain.001/, CTV); printed p. 77 (PDF p. 82) table and footnote 7 |
| `payment.sepa-instant` | upload | SCI//VOO/pain.001/ | CIP | unverified | dk-anlage3: printed p. 203 (PDF p. 208), § 2.2.4 'Bulk files in EBICS-processing' (SCI//VOO/pain.001/, CIP); table on printed p. 77 (PDF p. 82) (SCI/DE//pain.001/, CIP / CIV) |
| `payment.sepa-instant-vop` | upload | SCI//VOI/pain.001/ | CIV | spec | dk-anlage3: printed p. 203 (PDF p. 208), § 2.2.4 (SCI//VOI/pain.001/, CIV) |
| `debit.sepa-core` | upload | SDD//COR/pain.008/ | CDD | spec | dk-anlage3: printed p. 122 (PDF p. 127), § 2.2.2 'BTF parameters / order type' (SDD//COR/pain.008/, CDD); printed p. 77 (PDF p. 82) table |
| `debit.sepa-b2b` | upload | SDD//B2B/pain.008/ | CDB | spec | dk-anlage3: printed p. 122 (PDF p. 127), § 2.2.2 (SDD//B2B/pain.008/, CDB); printed p. 77 (PDF p. 82) table |
| `payment.cross-border` | upload | XCT/DE//pain.001/ | AXZ | spec | dk-anlage3: printed p. 254 (PDF p. 259) (XCT/DE//pain.001/, AXZ); printed p. 252 (PDF p. 257) |
| `payment.same-day` | upload | XCT/DE/URG/pain.001/ | CCU | spec | dk-anlage3: printed p. 252 (PDF p. 257) (XCT/DE/URG/pain.001/, CCU) |
| `status.pain002-sct` | download | REP/DE/SCT/pain.002/ZIP | CRZ | spec | dk-anlage3: printed p. 166 (PDF p. 171), § 2.2.3 'BTF-Parameters / Order type' (REP/DE/SCT/pain.002/ZIP, CRZ); printed p. 78 (PDF p. 83) table |
| `status.pain002-sdd` | download | REP/DE/SDD/pain.002/ZIP | CDZ | spec | dk-anlage3: printed p. 166 (PDF p. 171), § 2.2.3 (REP/DE/SDD/pain.002/ZIP, CDZ) |
| `status.pain002-sci` | download | REP/DE/SCI/pain.002/ZIP | CIZ | spec | dk-anlage3: printed p. 208 (PDF p. 213), § 2.2.4.2 (REP/DE/SCI/pain.002/ZIP, CIZ) |
| `status.pain002-vop` | download | REP/DE/VOP/pain.002/ZIP | VPZ | spec | dk-anlage3: printed p. 231 (PDF p. 236), § 2.2.6 (REP/DE/VOP/pain.002/ZIP, VPZ) |
| `status.pain002-xct` | download | REP/DE/XCT/pain.002/ZIP | AXS | spec | dk-anlage3: printed p. 308 (PDF p. 313) (REP/DE/XCT/pain.002/ZIP, AXS) |
| `billing.camt086` | download | REP/DE//camt.086/ZIP | C86 | spec | dk-anlage3: printed p. 901 (PDF p. 906) (REP/DE//camt.086/ZIP, C86) |
| `investigation.camt029` | download | REP/DE//camt.029/ZIP | C29 | spec | dk-anlage3: printed p. 847 (PDF p. 852), § 11.1 overview table (REP/DE//camt.029/ZIP, C29) |
| `recall.camt055-sct` | upload | SCT/DE//camt.055/ | C55 | spec | dk-anlage3: printed p. 847 (PDF p. 852), § 11.1 overview table (SCT/DE//camt.055/, C55) |
| `recall.camt055-sdd` | upload | SDD/DE//camt.055/ | C55 | spec | dk-anlage3: printed p. 847 (PDF p. 852), § 11.1 overview table (SDD/DE//camt.055/, C55) |
| `reversal.pain007` | upload | SDD///pain.007/ | C07 | spec | dk-anlage3: printed p. 847 (PDF p. 852), § 11.1 overview table (SDD///pain.007/, C07) |

## Notes

- Page locators are the printed page of the English edition, with the PDF page index in brackets (printed + 5).
- Message versions (`MsgName@version`) are not set: Appendix 3 lists BTF parameters without a version, and the format version is the caller's payload, not the role's.
- No `signatureFlag` is set; the schema default applies. Which uploads need an electronic signature is the bank's and the user's authorisation, not a profile fact.
- Key management and letter fields are carried over from the P0 contract and are not claims about Appendix 3.
- Not covered: DTAZV / documentary credit order types (Appendix 3 ch. 5), request-to-pay (RTP) and the XML-container variants (CC7 etc.). Use `downloadRaw` / `uploadRaw` or a user profile.
- Chapter 8 (MT940) is deleted from the current Appendix 3; there is no MT940 role.
