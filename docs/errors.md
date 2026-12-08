# Errors

Everything the library throws is an `EbicsError`, in one of five kinds. Check with `isEbicsError(value)`, or
`instanceof` one of the exported classes.

| Kind | Class | What happened | Usually |
|---|---|---|---|
| `transport` | `TransportError` | the HTTP exchange failed (DNS, TLS, timeout, status) | retry if `sent` is `false` |
| `technical` | `TechnicalError` | the bank answered with an error in the response header return code | read the code; often a setup problem (`code` is the six-digit return code) |
| `functional` | `FunctionalError` | the bank answered with an error in the response body return code | the bank refused the order |
| `verification` | `VerificationError` | the answer is not trustworthy: bad bank signature, wrong digest, not an EBICS document | **stop; do not act on it** |
| `client` | `ClientError` | you asked for something wrong, locally | fix the call |

Every error has `code` (stable, listed in `src/errors.ts`), `sent` (may the request have reached the bank),
`phase`, and, where known, `order`, `transactionId`, `segment`, `returnCode` and `reportText`. Messages never
contain key material, order data or a full XML document. `error.toJSON()` returns only those fields, so an error can
be written to a log as it is.

```ts
import { describeReturnCode, isEbicsError } from "ebicskit";

export function explain(error: unknown): string {
  if (!isEbicsError(error)) return "not an ebicskit error";
  const json = error.toJSON();
  const rc = json.returnCode ? describeReturnCode(json.returnCode, "header") : null;
  return `${json.kind}/${json.code} sent=${String(json.sent)} phase=${json.phase}${rc?.name ? ` ${rc.name}` : ""}`;
}
```

A `verification` error means the answer is thrown away: nothing in it is used. If you see
`bank_signature_invalid` on a connection that worked yesterday, the bank may have rotated its keys (fetch them
again and compare the hashes with the bank, see [key setup](key-setup.md)), or someone is in the middle. Do not
work around it.
