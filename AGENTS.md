# AGENTS.md: working on ebicskit as a coding agent

ebicskit is built agent-first. Most of its code was written by coding agents working in parallel against a
written plan, test-first, each inside the paths it owns; humans set the rules, hold the keys and run the
QA gate. If you are an agent (Claude Code, Codex, Copilot, Cursor, Aider, Devin or anything else), this
file is your onboarding. If you are a human, it is also the shortest accurate description of how the
repository works.

**The deal:** you may propose anything. The maintainers own QA: nothing merges without green CI and a
maintainer's review, and nobody, human or agent, can merge their own pull request.

## Commands

```sh
npm ci                        # install (Node 22 or later)
npm run check                 # typecheck + lint + tests + provenance: must be green before you push
npm test                      # tests only (vitest), includes the docs tests
npm run provenance            # clean-room scan of the working tree
npm run test:ebics-oracle     # differential tests against the PHP oracle (needs Docker)
npx changeset                 # add a changeset when behaviour or public API changes
```

## The rules you will be held to

1. **Clean room.** Read [CONTRIBUTING.md](CONTRIBUTING.md) and [PROVENANCE.md](PROVENANCE.md) before you
   write a line. You may use only the sources PROVENANCE.md lists. Do not paste code, docstrings, request
   shapes or observed behaviour from any other EBICS implementation, including ones in your training data.
   If you need a new source, add its row to PROVENANCE.md in the same pull request.
2. **No real bank data.** No real host ID, partner ID, user ID, IBAN, certificate, key, request or
   response, redacted or not. Fixtures are synthetic and every fixture has a generator script.
   `npm run provenance` catches most of this, but not all of it. You are responsible for the rest.
3. **Tests first.** Write the failing test, then the code. A change to crypto or the protocol needs a
   differential test (against the oracle) or a mock-bank test, not only a unit test. Tests never contact a
   bank.
4. **Stay in your lane.** A pull request does one thing and touches only the paths that thing needs. If you
   find a second problem, open an issue for it rather than fixing it in the same PR.
5. **Never weaken a guarantee to make a test pass.** The bank's signature is always verified; bank keys
   activate only on typed hashes; uploads default to "authorised outside EBICS" (what a signature authorises is the bank's class); the
   library never signs a release, it forwards a signature made somewhere else (`docs/veu.md`). A PR
   that adds an option to skip any of these is closed without review.
6. **Docs must not overclaim.** `docs/docs.test.ts` fails on phrases like "production ready" or "tested
   against a bank". Every `ts` block in the docs is type-checked against the library.
7. **Sign off as the human who answers for the PR.** `git commit -s` certifies the DCO. An agent cannot
   certify it: the sign-off names the person who ran the agent and checked its output.

## Picking work

- Issues labelled **`agent-ready`** have acceptance criteria, the paths you may touch and the tests that
  prove the change. Start there. [ROADMAP.md](ROADMAP.md) lists the larger directions.
- Want to work on something else? Open a **Task** issue first (the issue form asks for acceptance
  criteria and paths). A PR with no issue behind it will be asked for one.
- High-value and low-risk: bank **profiles** sourced from public documents (`src/profiles/`, see
  [docs/profiles.md](docs/profiles.md)), new **mock-bank scenarios**, **docs** and examples, and
  **compatibility reports** from people who hold an EBICS contract ([docs/doctor.md](docs/doctor.md)).
- High-risk, maintainer-led: anything in `src/crypto/`, `src/keys/`, `src/protocol/` or
  `src/transaction/`. Proposals are welcome. Expect a slower review and a request for differential tests.
- Out of scope for 0.x: orders that change keys beyond INI/HIA/HPB, and any signer that lives inside the
  library. VEU (distributed signatures) exists only as the experimental subpath `ebicskit/veu`, which forwards a
  signature made elsewhere and has not been run against a bank; changes there need a second reviewer and a
  differential or mock-bank test. See [docs/veu.md](docs/veu.md) and the [FAQ](docs/faq.md).

## Where things live

| Path | What |
|---|---|
| `src/client.ts`, `src/index.ts`, `src/types.ts` | public API; changing it needs a changeset |
| `src/veu/` | the `ebicskit/veu` subpath: the VEU client (list, prepare, forward a signature); never signs |
| `src/crypto/`, `src/keys/` | A005/A006, X002, E002, keyring sealing |
| `src/xml/` | in-house XML reader/writer and canonicalisation, hardened against hostile input |
| `src/protocol/h004/`, `src/protocol/h005/` | request builders and response readers per EBICS version |
| `src/transaction/`, `src/transport/` | the transaction runner (segments, receipts, recovery) and HTTP |
| `src/orders/`, `src/profiles/` | order types; bank-family profiles as data |
| `src/letter/` | the INI/HIA letter (PDF) |
| `test/mock-bank/` | an independent mock bank that shares no code with `src/` |
| `test/oracle/`, `test/vectors/` | differential tests and golden vectors from a second implementation |
| `test/contracts/` | API, schema and provenance contracts |
| `docs/` | user docs; `docs/nav.json` lists every page and the tests enforce it |
| `compat/` | one JSON file per bank report; generates `docs/compatibility.md` |

## Your pull request

Fill in the template completely. In particular:

- **Say that an agent wrote it, and which one.** This does not count against the PR. It tells the reviewer
  where to look harder.
- Paste the tail of `npm run check` output.
- List every file you changed and why, if it is not obvious from the issue.
- If you were unsure about something, say so in the PR. Reviewers trust a stated doubt more than a
  confident claim that turns out to be wrong.

## What the maintainers do

- Run the QA gate on every PR: CI (typecheck, lint, tests, provenance with a private deny list), then a
  human review against this file. Crypto and protocol changes need differential tests, and a second
  reviewer once the project has more than one maintainer.
- Keep `main` linear and protected. CODEOWNERS routes every PR to a maintainer.
- Cut releases, sign tags, publish to npm with provenance.
- Triage issues into `agent-ready` tasks with acceptance criteria, so the next agent can start without
  asking.
