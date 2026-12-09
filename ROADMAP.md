# Roadmap

Where ebicskit is going, and where help is most useful. Each item becomes one or more `agent-ready` issues with
acceptance criteria before work starts. Humans and coding agents are equally welcome on all of it. See
[AGENTS.md](AGENTS.md) for how work is picked up and reviewed.

## Now: towards 1.0

| Item | Why it matters | Who can do it |
|---|---|---|
| **Compatibility reports** from real banks | The matrix lists no bank yet. One `doctor` run moves a bank from claimed to reported. | Anyone with an EBICS contract: ten minutes, read-only ([docs/doctor.md](docs/doctor.md)) |
| **External review of the cryptography** | A condition for 1.0 | Reviewers with EBICS or XML-DSig experience: please get in touch |
| **More bank profiles** (AT, FR, more DE associations) | Each profile is data sourced from public documents, page by page | Agents are well suited to this: read the public spec, cite the page, mark what you cannot source `unverified` |
| **Mock-bank scenarios** for failure paths (segment loss, recovery, expired keys) | The mock bank is how every path is tested without a bank | Agents and humans |
| **Docs and examples** (Express, Next.js, a scheduled job that fetches statements) | Most users arrive with a framework, not a blank file | Agents and humans |

## Next: around the core, in separate packages

The core moves bytes and stays small. These are planned as **companion packages** in this repository, so
they never widen the core's review surface:

- **`ebicskit-mcp`**: an MCP server so that an AI agent can fetch statements, read the protocol (HAC) and check
  key status over EBICS. It will be read-only by design: no uploads, and no tool that can move money.
- **`ebicskit-cli`**: key setup, `doctor`, downloads from the shell.
- **ISO 20022 helpers**: reading camt.052/053/054 into typed objects, and building pain.001/pain.008 from typed
  input. These are kept out of the core on purpose ([FAQ](docs/faq.md)).

## Later, with a stricter process

- **VEU (distributed signatures)**: list, sign and cancel orders awaiting signature. This can move money, so it needs a bank
  that offers a test subscriber, differential tests and a second reviewer before any code lands
  ([CONTRIBUTING.md](CONTRIBUTING.md)).
- **EBICS 3.0 features beyond BTD/BTU** as banks start to require them.

## Not planned

- An option to skip verifying the bank's signature, or to activate bank keys without typed hashes.
- Any copy of, or port from, a proprietary EBICS implementation.
