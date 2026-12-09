# VEU: signing orders that wait for a signature

**Experimental. Not run against a bank.** `ebicskit/veu` is tested against the repository's own
[mock bank](mock-bank.md) and nothing else. Parts of its wire form are the mock bank's reading of the
specification, not a verified fact (see [What is not verified](#what-is-not-verified)). Read this page, and
[PROVENANCE.md](../PROVENANCE.md), before you point it at a bank.

VEU (verteilte elektronische Unterschrift, distributed signatures) is the bank-side queue of orders that
need more signatures than the person who sent them could give. `ebicskit/veu` lists that queue and
forwards a signature to the bank. It does not make the signature.

## The rule

**The library never signs a release. It forwards a signature made somewhere else.**

- VEU lives in its own subpath, `ebicskit/veu`. The core entry, `ebicskit`, keeps every guarantee it has
  today. Note what those are for uploads: an upload from a keyring with its own A006 private key carries an A006
  signature, and whether that releases the order is the subscriber's class at the bank (E / A / B / T; a
  subscriber with E, A or B rights may release with `signatureFlag` set; see
  [uploads](uploads.md#what-an-upload-can-and-cannot-do)), not something the library controls.
- A VEU client is made only from a keyring whose signature key is **external**: the public key and its
  certificate, no private half. A keyring that holds a private A006 key is refused
  (`veu_needs_external_signer`, `sent: false`).
- A keyring with an external signature key cannot `upload` (`external_signature_key`, `sent: false`).
- Nothing under `src/veu/**` imports the A006 signing function or reads a subscriber's private signature
  key, and the request builders for the signature take it as bytes and have no key parameter. Tests pin
  all three.

A keyring with an external A006 key cannot sign anything. So even with that keyring, its passphrase and the
process, **nothing in the library can release an order**:
the signature has to come from a signer you run. That is the claim, and it is the whole claim. It does not
say that nobody can release an order. Whoever controls your signer, and can call the library, can. The signer
is the part of your system that decides what gets signed. See [what this does not protect](#what-this-does-not-protect).

## The flow

```text
 your signer                    ebicskit/veu                      the bank
 (holds the A006 key)
       |                              |                              |
       |                       list() | ---- HVZ ------------------> |
       |                              | <--- orders, digests -------- |
       |                              |                              |
       |  <-- prepareSignature() -----|   (pure: no network)         |
       |  sign toBeSigned, elsewhere  |                              |
       |  --- signature bytes ------> | submitSignature()            |
       |                              |   verify under the public    |
       |                              |   key first: no I/O if it    |
       |                              |   does not verify            |
       |                              | ---- HVE ------------------> |
       |                              | <--- accepted / refused ----- |
```

### 1. A keyring with an external signature key

The certificate is made in two steps so that the private key never enters the library: the library
makes the to-be-signed part, your signer signs it (RSASSA-PKCS1-v1_5 with SHA-256, as the certificate says),
the library assembles the certificate and checks the signature under the public key before it accepts it.

```ts
import { assembleSignatureCertificate, createKeyring, signatureCertificateTbs } from "ebicskit";

/** What your signer shows the outside: its public key, and one thing it can sign for the certificate. */
declare const signer: {
  readonly spki: Uint8Array;
  signPkcs1(message: Uint8Array): Promise<Uint8Array>;
};

const tbs = signatureCertificateTbs({ publicKey: signer.spki, subject: { commonName: "USER0002" } });
const certificate = assembleSignatureCertificate(tbs, await signer.signPkcs1(tbs));

// X002 and E002 are generated here; the A006 key is only the two public facts.
const keyring = await createKeyring({
  passphrase: "a long passphrase from your secret store",
  externalSignatureKey: { publicKey: signer.spki, certificate },
});
```

The keyring is sealed in content version 2. Keyrings made before this existed open unchanged. Key setup
(INI, HIA, the letter, HPB, activation by typed hash) goes through the core client as in
[key setup](key-setup.md), except that `keys.generate` refuses: the keys exist from the start, and INI is sent
from the public key and certificate you gave.

### 2. List what waits

```ts
import { createVeuClient } from "ebicskit/veu";
import type { Keyring, Profile, Transport } from "ebicskit";

declare const keyring: Keyring;
declare const profile: Profile;
declare const transport: Transport;

const veu = createVeuClient({
  host: { url: "https://bank.invalid/ebics", hostId: "HOSTID01" },
  subscriber: { partnerId: "PARTNER1", userId: "USER0002" },
  protocol: "H005",
  profile,
  keyring,
  transport,
  onKeyringChange: () => undefined,
});

const waiting = await veu.list(); // HVZ: with digests
const mine = waiting.filter((order) => order.signing.ready);
```

`list()` asks with HVZ. `{ detailed: false }` asks with HVU, which carries no `DataDigest` at all
([XSD](../PROVENANCE.md) row 5a): `dataDigest` is then `null`, and you cannot prepare a signature from it. VEU is
EBICS 3.0 (H005) only.

### 3. Prepare, sign elsewhere, submit

```ts
import type { VeuClient, VeuOrder } from "ebicskit/veu";

declare const veu: VeuClient;
declare const order: VeuOrder;
/** Your signer: WebCrypto in a browser, a token, another process. It never gives up the key. */
declare function signElsewhere(toBeSigned: Uint8Array): Promise<Uint8Array>;

if (order.dataDigest === null) throw new Error("list with HVZ to get the digest");

const request = veu.prepareSignature({
  orderId: order.orderId,
  service: order.service,
  partnerId: order.partnerId,
  dataDigest: order.dataDigest,
});

const signature = await signElsewhere(request.toBeSigned);
const result = await veu.submitSignature(request, signature);
console.log(result.sent, result.returnCode); // sent is always true on success
```

`prepareSignature` does no I/O. It returns plain, frozen data: the 32 bytes to sign (`toBeSigned`, the order's
`DataDigest`), the fixed signature parameters (`algorithm`), the order, and the hashes of the key that must
sign, so that the signer can check it holds the right one. You can hand it to another process or to a browser.

**How to sign: RSASSA-PSS, SHA-256, MGF1 with SHA-256, salt length 32, over `toBeSigned` as given.** Those 32
bytes are already the SHA-256 of the order data, and PSS hashes them once more. Do not hash them first. With
WebCrypto, for a key made as `{ name: "RSA-PSS", hash: "SHA-256" }`:

```ts
import type { webcrypto } from "node:crypto";

declare const a006Key: webcrypto.CryptoKey; // the signer's private key; it stays in the signer
declare const toBeSigned: Uint8Array;

const signature = new Uint8Array(await crypto.subtle.sign({ name: "RSA-PSS", saltLength: 32 }, a006Key, toBeSigned));
```

`submitSignature` checks, **before any network I/O** and with `sent: false` on every refusal:

| Check | Refusal |
|---|---|
| this client prepared the request and it is unchanged | `unknown_signature_request` |
| the signature verifies under the keyring's external A006 public key over `toBeSigned` | `invalid_signature` |

Only then does it send. A failure after the first request has left is `sent: true`, and the library never
retries it: look at the order in the bank's own channel (or `veu.status`) before you sign again. The usual
bank answers are in [errors](errors.md); the VEU return codes and where each name comes from are in
`PROVENANCE.md`, row 13, and which of them a bank really sends is not known.

### Read-only extras

`veu.status(order)` (HVD: digest, display file, signers), `veu.details(order, page)` and `veu.originalFile(order)`
(HVT) read one order and change nothing. Use them to show a person what they are about to release. A digest on
its own tells a signer nothing about the payment behind it.

## Against the mock bank

[`examples/veu-external-signer.ts`](../examples/veu-external-signer.ts) runs the whole flow in one process
against the mock bank: a WebCrypto key makes the certificate and the signature, the library never sees the
private key, and the mock bank checks the signature with its own cryptography and counts it. Run it with:

```sh
npx tsx --tsconfig examples/tsconfig.json examples/veu-external-signer.ts
```

The mock bank is the only judge of an HVE offline, and it is written from the schemas, not from the library
(`test/mock-bank/veu.ts`). It shows that the two agree with each other. It does not show that a bank agrees with
either.

## What is not verified

No part of `ebicskit/veu` has been run against a bank, and no copy of the EBICS 3.0 specification was available
when it was written. These are read from the schemas and from a neighbouring implementation, and are
**unverified**:

- **The HVE wire form.** An HVE is an upload that carries only a signature. Whether its `NumSegments` is 0,
  whether a transfer phase follows, and what its initialisation's `DataDigest` holds are not settled by the XSDs.
  The library and the mock bank read them one way: `NumSegments` 0, no transfer phase, the order's digest.
  `PROVENANCE.md` rows 10 and 11.
- **What an HVE signature covers.** The library signs the digest the bank reports in HVZ, like an upload's
  signature. That is consistent with the rest of the protocol and is not a cited rule.
- **That the digest the bank reports equals the SHA-256 of the order file you uploaded**, which is what lets a
  caller check the file behind a digest. Only a bank can show it.
- **HVS (cancelling an order)** is not built: what its signature covers is not sourced.
- **Which return codes a bank sends** for an unknown order, a duplicate signature or a signer without
  rights. The names are sourced; their use at a bank is not.

If you hold an EBICS contract with a test subscriber and try this, a [compatibility report](doctor.md) with no
bank data in it is the most useful thing you can send.

## What this does not protect

- **The signer.** The library forwards what the signer made. A signer that signs whatever it is shown, or that
  an attacker controls, releases orders. Show a person the payment (HVD, HVT) before the signer signs, and keep
  the key where only that person's action can use it.
- **The caller.** Anything that can call `submitSignature` with a valid signature releases the order. The
  signature check is local: it proves the signature is the one the key made, not that a person meant it.
- **What the bank does with a fully signed order.** Limits, dates and execution are the bank's.
- **A keyring is still a secret.** It holds the X002 and E002 private keys and the bank's keys. It no longer
  holds anything that can sign a release, which is the point, but it can still read your account's files.

The [security model](security-model.md) has the rest.
