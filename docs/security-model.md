# Security model

ebicskit is software that holds the keys of a bank subscriber and signs and verifies financial messages. It has
**not been externally reviewed**; this page says what it is built to do so that you can check the claims and the
reviewer can check them too. To report a weakness, see [SECURITY.md](../SECURITY.md): privately, please.

## What it defends

**An authenticated response is never trusted unless the bank signed it.** Every authenticated response has its `AuthSignature`
verified with the bank's activated X002 key, and every signed digest checked against the canonicalised content,
before anything in the response is read. A missing signature, a wrong digest, a signature from a key that is
not activated, a document that is not EBICS at all: each ends in a `VerificationError` and the answer is thrown
away. There is no option to turn this off.

**Four answers are not signed by the bank, by design.** HEV (which versions the host supports), INI and HIA
(the answers to your key submissions) and HPB (the bank's keys) carry no bank signature you could check: before
HPB you hold no bank key, and HPB is what brings one. HEV and the INI / HIA answers give a return code and nothing
the library acts on beyond it. HPB's keys are never used until you confirm them, which is the next point.

**The bank's keys are trusted only by a hash you type.** HPB brings the bank's keys; they stay pending until you
give the hashes the bank itself told you (`activateBankKeys`). The library will not take them from its own
pending state. See [key setup](key-setup.md).

**Keys at rest.** The keyring is sealed with AES-256-GCM under a key from scrypt over your passphrase; the header,
KDF parameters, salt and IV are authenticated too. The library never writes it anywhere: it gives the sealed bytes
to your `onKeyringChange` and waits. Private keys have no getter. The cryptographic operations on them are
`node:crypto` calls; no big-integer arithmetic on a private exponent is written here. A wrong passphrase and a
tampered keyring give one and the same error.

**The library never signs a release. It forwards a signature made somewhere else.** That sentence has limits, and
they are these. Every upload carries the subscriber's A006 user signature, and an A006 signature carries no class:
whether the bank treats it as a transport signature or as one that releases the order is the bank's setting for
that subscriber and order type (EBICS classes E / A / B / T; see `SignatureClass` in `src/types.ts`). The upload
defaults declare the order as authorised outside EBICS (H005 no `SignatureFlag`, H004 `DZHNN`), but `uploadRaw` and
profile roles can set `signatureFlag` `"present"` or `"request-eds"`, and from a subscriber with E, A or B rights
such an upload may release the order. So **with a keyring that holds its own A006 private key, whether an upload
releases a payment is the bank's per-subscriber class, not the library's**: check HTD's `authorisationLevel` for
the order before you upload, and have the bank set the subscriber to class T if you want transport-only. The core
entry has no call for key changes or locking a subscriber.

**A keyring whose A006 key is external cannot sign anything**: it holds no private signature key and cannot
upload (`external_signature_key`), so with such a keyring nothing in the library can release an order.

The one way to add a signature to an order that waits for one is the experimental subpath
[`ebicskit/veu`](veu.md), and it is built around that sentence. A VEU client is made only from a keyring whose A006
key is external (public key and certificate, no private half); a keyring that holds a private A006 key is refused,
and a keyring with an external key cannot upload. The client takes a signature made by your own signer, verifies it
under the public key before any network I/O, and then sends it. So even with that keyring, its passphrase and the
process, nothing in the library can release an order. That is a statement about the library, not about your
system: whoever controls your signer and can call the library can release an order, and the signer decides what
gets signed. `ebicskit/veu` has not been run against a bank, and part of its wire form is unverified
([VEU: what is not verified](veu.md#what-is-not-verified)).

**It tells you whether a request left.** Every error has `sent`. The transport hands the request to the socket
only after the TLS handshake and certificate check have completed, so every failure before that is `sent: false`;
from then on every failure is `sent: true`, even a microsecond later. When in doubt, `true`.

**The network.** TLS certificate verification is always on. An extra CA you supply is added to Node's roots,
never instead of them. TLS 1.2 is the minimum. There is one connection per request, so "connected" is never
ambiguous. Error messages carry the failure class and Node's error code, never the URL path, a header or the body.

**Hostile input.** The XML reader is strict and bounded; canonicalisation is linear in the input; decompression
and ZIP unpacking have limits (sizes, member count, ratio) that you can tighten. A file that breaks them is rejected
whole.

**Secrets in logs.** Errors, events (`onEvent`) and `toJSON` carry no key material, order data or full XML.

## What it does not defend

- **A compromised process or host.** Keys are in memory while the keyring is open. Anyone who can read your
  process memory, or run code in it, has them.
- **A weak passphrase.** scrypt slows guessing; it does not stop it.
- **A malicious bank.** Once activated, the bank's keys are trusted. A bank that signs a lie, signs a lie.
- **What a bank does with the order it holds.** Class, limits and release rules are the bank's.
- **Your payment file.** The bytes go out as given. The library does not check amounts, accounts or who is paid.
- **Denial of service by the bank or the network.** Timeouts exist; availability is not defended.
- **Protocol-level limits of EBICS itself**, such as the use of PKCS#1 v1.5 padding in E002 and X002 where the
  specification prescribes it. Implemented as specified, with strict padding checks.

## The dependencies

One runtime dependency (`pdf-lib`, for the letter). From launch on, releases come from CI on a signed tag with npm provenance,
with no long-lived publishing token. The lockfile is committed.
