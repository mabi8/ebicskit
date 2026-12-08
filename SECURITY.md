# Security policy

ebicskit handles bank keys and signs and verifies financial messages. Please report vulnerabilities
privately and give us time to fix them.

## Reporting

- **Preferred:** a private GitHub security advisory
  ("Security" tab, "Report a vulnerability") on this repository.
- **Email:** `TODO-SECURITY-CONTACT@PLACEHOLDER.invalid` — **PLACEHOLDER, not a real address.**
  A B8N Pty Ltd role mailbox is still to be set up; until it is, use the advisory form only.
  (Maintainers: replace this line and delete this note before the repository goes public.)

Please do not open a public issue, pull request or discussion for a vulnerability, and do not include
real bank keys, certificates, host / partner / user IDs, account numbers or captured bank traffic in
a report. A synthetic reproduction against the mock bank is ideal.

## Coordinated disclosure

- We acknowledge a report within 5 working days.
- We aim to confirm, and to ship or schedule a fix, within 30 days.
- **Default disclosure deadline: 90 days from the report**, earlier once a fixed release is available,
  later only by agreement with the reporter. We credit reporters who want credit.

## Supported versions

| Version | Supported |
|---|---|
| `0.x` (latest minor) | yes — security fixes only for the latest minor before 1.0 |
| older `0.x` minors | no |
| `1.x` and later | the latest minor and the previous minor, once 1.0 is released |

## In scope

- Anything that lets a response be accepted without the bank's signature being verified, or a request
  be sent that was not signed as specified.
- Key handling: sealed keyring weaknesses, key material in logs, error messages or files, wrong
  key activation.
- The sent / not-sent line: an error that claims a request was not sent when it may have been (or the
  reverse).
- Container handling: path traversal, zip bombs and resource exhaustion in downloaded archives.
- Supply chain: the release and CI workflows, dependency confusion, provenance of published artifacts.
- Cryptographic mistakes (padding, salt, comparison, randomness).

## Out of scope

- Weaknesses in a bank's own EBICS server or in the EBICS specification itself (report those to the
  bank or to EBICS SCRL; we will gladly document a mitigation).
- Findings that need an attacker who already holds the unsealed keys or the passphrase.
- Denial of service by a bank that is itself the attacker's counterparty.
- Vulnerabilities only reachable in the test-only mock bank, unless they would mislead users about the
  library's behaviour.
- Reports from automated scanners without a demonstrated impact.

## Not yet audited

The library has not been through an external cryptographic review. That review is a gate for 1.0
(see the README); until then, treat it as unaudited.
