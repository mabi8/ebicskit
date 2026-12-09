# Uploads and what "sent" means

`client.upload(role, bytes)` sends a file you built. ebicskit does not build or read ISO 20022: the bytes go out
exactly as you give them, and the document inside must be what the role says (a pain.001 for a payment role).

```ts
import { isEbicsError } from "ebicskit";
import type { EbicsClient } from "ebicskit";

export async function pay(client: EbicsClient, painBytes: Uint8Array): Promise<string> {
  try {
    const result = await client.upload("payment.sepa-vop", painBytes, { fileName: "payment.xml" });
    return result.orderId;
  } catch (error) {
    if (isEbicsError(error) && !error.sent) {
      return "not sent: nothing reached the bank, it is safe to try again";
    }
    throw error; // sent, or something else: look before you send again
  }
}
```

## What an upload can and cannot do

The upload carries the subscriber's user signature (A006). An A006 signature carries no class: whether the bank
treats it as a transport signature or as authorising the order is the subscriber's class at the bank (E / A / B /
T), not the library's. For a subscriber of class T, which is what this library is built for, the bank accepts the
file and **holds it**: a person with the right to release it does so in the bank's own channel. The defaults
declare the order as authorised outside EBICS (H005 no `SignatureFlag`, H004 `DZHNN`); with `signatureFlag`
`"present"` or `"request-eds"` (through `uploadRaw` or a profile role), **a subscriber with E, A or B rights may
release the order**. So with a keyring that holds its own A006 private key, whether an upload releases a payment
is decided by the bank, and the library cannot prevent it. The orders that wait for signatures (VEU) are the
experimental subpath [`ebicskit/veu`](veu.md), which **forwards a signature made somewhere else** and never makes
one. A keyring set up for it, with an external signature key, cannot `upload` at all (`external_signature_key`,
`sent: false`) and cannot sign anything, so with it nothing in the library can release an order.

Check what the bank grants with HTD: `offered.authorisationLevel` and `requiredSignatures` per order.

## `sent`

Every error ebicskit throws has `sent: boolean`: **may the request have reached the bank?**

- `sent: false` means no byte of the request left the process: DNS failure, refused connection, a TLS failure
  before the request was written, or a mistake caught locally (bad options, wrong role). Retrying is safe.
- `sent: true` means the bank may have the order, even if you saw an error. Do **not** send again blindly: ask the
  bank what it has (its app, or an HAC download with `client.downloadRaw({ kind: "admin", type: "HAC" })`).

When in doubt the library says `true`. A timeout after the body was written, a connection reset mid-response, an HTML
page where an EBICS answer should be: all `true`.

## The upload itself

`UploadResult` has the bank's `orderId`, the `transactionId`, the number of segments, the business
`returnCode` and `reportText`, and the SHA-256 of what was sent. `UploadResult.sent` is always `true`: if it
resolves, the bank has it.

The bytes are split into segments of the size the protocol allows, compressed, encrypted for the bank and
sent. Segmentation is invisible to you.

## Which role

Roles come from your [profile](profiles.md). In `de`, `payment.sepa-vop` is the SEPA credit transfer with the
Verification of Payee opt-in; `payment.sepa` is the opt-out form (marked `unverified`: the specification is
ambiguous about it). In `ch`, `payment.sepa` and `payment.mixed`. Ask your bank which it wants, and use
`uploadRaw` with the order your bank's own list names if the profile has no match.

Runnable: [`examples/upload-payment.ts`](../examples/upload-payment.ts).
