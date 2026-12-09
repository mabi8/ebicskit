---
"ebicskit": minor
---

VEU contracts (experimental, not run against a bank): the `ebicskit/veu` subpath export and its
types — list orders waiting for signatures (HVZ / HVU), prepare what an external signer must sign,
and forward that signature (HVE) after verifying it locally. The library never signs a release:
a VEU client needs a keyring whose A006 key is external (`createKeyring({ externalSignatureKey })`),
and such a keyring cannot upload. New core exports `signatureCertificateTbs` and
`assembleSignatureCertificate` make the external key's certificate without the private key entering
the library. New `ClientError` codes: `veu_needs_external_signer`, `external_signature_key`,
`invalid_signature`, `unknown_signature_request`. This changeset covers the contracts; the
implementation lands in the same release.
