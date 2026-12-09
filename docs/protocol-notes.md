# Protocol notes

What EBICS signs, encrypts and sends, as ebicskit implements it. Written from the EBICS specification and its
schemas and from this repository's code; see [PROVENANCE.md](../PROVENANCE.md) for the sources.

**Section numbers are not cited here yet.** The names below (elements, key versions, return codes) are exact;
the specification's own section numbers are to be added by a reviewer who has checked each against the text,
rather than guessed.

## Three keys, three jobs

| Key | Version | Algorithm | Does |
|---|---|---|---|
| Signature | A006 | RSASSA-PSS, SHA-256, 32-byte salt | the subscriber's **user signature** of the order data (the transport signature at class T) |
| Authentication | X002 | RSASSA-PKCS1-v1_5, SHA-256 | the `AuthSignature` of every request; the bank signs responses with its own X002 key |
| Encryption | E002 | RSAES-PKCS1-v1_5 for a transaction key, AES-128-CBC for the data | confidentiality of order data |

Key sizes: the library generates 3072 bits by default, 2048 to 4096 allowed; bank keys of 2048 to 16384 bits are
accepted into a keyring.

## A request

1. The header and body elements the bank authenticates carry `authenticate="true"`.
2. Each is canonicalised (inclusive Canonical XML 1.0, in its document context) and hashed with SHA-256; the digests
   go into the `SignedInfo`'s one `Reference` as `DigestValue`.
3. `SignedInfo` is canonicalised and signed with the X002 key: `SignatureValue`.
4. The bank checks the same, in the same way.

Because inclusive canonicalisation carries every namespace declaration in scope into the signed bytes, the
namespace declarations on the root element are part of what is digested. The request builder writes them in the form
the reference implementation does, which is why requests are byte-equal after canonicalisation.

A response is read the other way round: the bank's `AuthSignature` is verified with the **activated** bank X002 key.
A response signed by a key that is only pending is not accepted.

## Order data

For an upload: the file is signed (A006) over its SHA-256, compressed (zlib), encrypted with a fresh AES-128-CBC
key, and that key is encrypted with the bank's E002 key. The `DataDigest` and the encrypted signature data
travel in the initialisation request; the order data follows in segments.

The hash that is signed, and sent as `DataDigest`, leaves out the bytes CR, LF and Ctrl-Z: EBICS 3.0 §14 says
"the characters restricted to the operating system (CR, LF and Ctrl-Z) are not included in the calculation of
hash values of the A005/A006 ES". The file itself is uploaded unchanged, line breaks included, and the
`sha256` an upload returns is the hash of the file as you passed it. For a file without line breaks the two
hashes are the same.

For a download: the transaction key arrives encrypted for **your** E002 key; the data is decrypted, unpadded
strictly (a malformed block is a `decryption_failed`, with one message for every cause), decompressed with a size
limit and, if the order's container is ZIP, unzipped with limits.

## Segments

Order data is base64 text, cut into segments of at most 1 MiB. **A segment is a cut of the text**, not a unit of
bytes: a bank may cut anywhere, so segments are joined as text and decoded once. On upload, the library slices at
multiples of three bytes so every segment is valid base64 on its own. `NumSegments` and the "last segment" flag
are checked against what arrived; a bank that omits `NumSegments` is the named quirk `segment-count-absent`.

## A transaction

Download: initialisation (the order and the bank key digests), transfer phase for each segment, then the
**receipt** (positive or negative). The receipt is the caller's act (see [downloads](downloads.md)).
Upload: initialisation (carries the first segment's metadata, the digest and the signature), transfer phase for
the rest. Each has a transaction ID the bank assigns; a response for another transaction is
`unexpected_transaction`.

## Key management

INI sends the signature key, HIA the authentication and encryption keys, as unsecured requests with the keys
in the order data. HPB fetches the bank's keys, authenticated by you and encrypted for your E002 key; its answer
is not signed by a bank key you hold yet, which is why the hashes you type (see [key setup](key-setup.md)) are the
trust anchor. HEV asks which protocol versions the host supports and needs no keys.

## H005 and H004

| | H005 (EBICS 3.0) | H004 (EBICS 2.5) |
|---|---|---|
| An order is named by | a BTF: service, scope, option, message name (and version, variant, container) | an order type (`C53`, `CTV`, ...) and an attribute |
| Keys | X.509 certificates (self-signed or CA) | RSA key values, or certificates |
| Letter hashes | of the certificate, in the form the profile says | of the public key |
| Orders the library will not send | those that change or lock keys, cancel an order, or release one with a signature the library made itself (H005 VEU forwards one made elsewhere: [VEU](veu.md)) | the same, and no VEU at all |

A [profile](profiles.md) holds both spellings of each role; the client picks the one for its protocol, and refuses
a BTF with H004 or an order type with H005.

## Return codes

`describeReturnCode(code, location)` gives the symbolic name and a severity: codes starting `00` are fine,
`01` and `03` are warnings, others errors. `090005` (no data to download) is not an error to a download loop.
