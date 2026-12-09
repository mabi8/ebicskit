# Roadmap

Where ebicskit is going, and where help is most useful. Each item becomes one or more `agent-ready` issues with
acceptance criteria before work starts. Humans and coding agents are equally welcome on all of it. See
[AGENTS.md](AGENTS.md) for how work is picked up and reviewed.

## Now: towards 1.0

| Item | Why it matters | Who can do it |
|---|---|---|
| **Compatibility reports** from real banks | The matrix lists one bank family (Volksbanken Raiffeisenbanken, H005). One `doctor` run moves a bank from claimed to reported. | Anyone with an EBICS contract: ten minutes, read-only ([docs/doctor.md](docs/doctor.md)) |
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

- **VEU (distributed signatures)**: listing orders awaiting signature and forwarding a signature made by an
  external signer exist as the experimental subpath `ebicskit/veu` ([docs](docs/veu.md)). They are tested against
  the mock bank only. **Not run against a bank**, with part of the HVE wire form unverified. This can move money,
  so it stays experimental until a bank's test subscriber has confirmed it, the differential tests that can exist
  are in, and a second reviewer has read it ([CONTRIBUTING.md](CONTRIBUTING.md)). Cancelling an order (HVS) is not
  built: what its signature covers is not sourced.
- **EBICS 3.0 features beyond BTD/BTU** as banks start to require them.

## Not planned

- An option to skip verifying the bank's signature, or to activate bank keys without typed hashes.
- Any copy of, or port from, a proprietary EBICS implementation.
