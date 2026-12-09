# Contributing to ebicskit

Thank you. This is a small, security-sensitive library; the rules below keep it reviewable.

## People and agents

Contributions written with coding agents are welcome on the same terms as any other. [AGENTS.md](AGENTS.md)
is the brief to hand your agent. Two things differ: say in the pull request which agent wrote it, and the
`Signed-off-by` line names you, the person who ran the agent and checked its output. The maintainers run
the QA gate (CI and review) on every pull request, whoever wrote it.

Work starts from an issue. Issues labelled `agent-ready` carry acceptance criteria and the paths they may
touch; for anything else, open a **Task** issue first. [ROADMAP.md](ROADMAP.md) has the larger directions.

## The clean-room rule (read this first)

ebicskit is a **clean-room** implementation. Every source its code, tests, fixtures and documentation
may be derived from is listed in [PROVENANCE.md](PROVENANCE.md); nothing else is used.

You may **not** contribute, in code, tests, fixtures, docs, issues, pull requests or commit messages:

- anything read from, copied from or produced by another EBICS implementation that is not listed in
  `PROVENANCE.md` (its code, stubs, docstrings, key-file layouts, request shapes, observed behaviour);
- any real bank's host ID, partner ID, user ID, account number, certificate, key, request or response,
  redacted or not;
- any real IBAN.

By signing off a commit you confirm you followed this rule (see DCO below). If your change needs a
source that is not listed, add a row to `PROVENANCE.md` in the same pull request with URL and version.
Code adapted from a listed MIT project names the file it was adapted from in its header comment.

CI runs `node scripts/provenance-check.mjs --history HEAD` on the working tree and on the content and
message of every commit (a string committed once and removed later is still found); `npm test` runs
it on the tree. It fails on forbidden source names, IBAN-shaped strings, private-key blocks anywhere,
long base64 blobs outside generated files, binary files outside `test/fixtures/`, and any file in
`test/fixtures/` or `test/vectors/` that its generator does not vouch for (`MANIFEST.json` /
`xsd/SOURCES.json` with matching SHA-256, or the oracle's vector envelope). The maintainers' CI also
checks a private deny list of names when that optional repository secret is set (also applied to
pull requests from forks); without it CI passes and its log says the list was not checked.
A synthetic documentation value that happens to look like an IBAN may carry the marker
`provenance-allow` on its line; a reviewer confirms each use. Run it locally with
`node scripts/provenance-check.mjs` before you push.

## Developer Certificate of Origin

Every commit carries a sign-off line:

```
Signed-off-by: Your Name <you@example.org>
```

Use `git commit -s`. It certifies the [DCO 1.1](https://developercertificate.org/) and the clean-room
rule above.

## Setup

Node 22 or newer.

```sh
npm ci
npm run check     # typecheck + lint + tests
```

The PHP oracle (differential tests against `ebics-client-php`) runs separately and is not part of
`npm test`: `npm run test:ebics-oracle` (needs Docker; see `test/oracle/README.md`).

## Tests come first

- Write the failing test, then the code. Crypto and protocol changes need a differential or
  mock-bank test, not only a unit test.
- Tests never contact a bank. They talk to the mock bank in `test/mock-bank/` only.
- Fixtures are **synthetic** and each one has a generator script in the repository. No fixture
  without a generator.

## How to add...

- **A profile (a bank family's variant):** profiles are data (`src/profiles/`). Every role needs a
  `source` with a page-level reference to a primary document and a `status`; what you cannot source
  stays `unverified`, never guessed. Add a docs page under `docs/profiles/`.
- **A quirk** a particular bank needs: express it as a field on the profile schema if it is data; if it
  needs code, open an issue first with a synthetic reproduction on the mock bank.
- **An order type:** add the builder and reader for the protocol version(s), an XSD-validity test and a
  differential test against the oracle, and a mock-bank scenario. Orders that can move money or change
  keys are out of scope for 0.x; the experimental VEU subpath (`ebicskit/veu`, which forwards a signature made
  elsewhere) is the one exception and needs a second reviewer.
- **A compatibility report:** use the "Compatibility report" issue form. Never attach captured traffic.

## Pull requests

- Small and focused; one logical change.
- Add a changeset (`npx changeset`) when behaviour, the public API, a profile entry or a supported-version
  claim changes.
- Conventional commit subjects (`fix:`, `feat:`, `docs:`, `test:`, `chore:`, `ci:`).
- `main` is protected: CI must be green, history linear.
- Dependencies: the runtime dependency list is deliberately tiny (XML parser, zip reader, PDF writer).
  A new runtime dependency needs a justification in the pull request and in the README.

## Security issues

Do not file them publicly. See [SECURITY.md](SECURITY.md).

## Conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
