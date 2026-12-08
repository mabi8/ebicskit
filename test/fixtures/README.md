# Test fixtures

Synthetic only (see `PROVENANCE.md`). Nothing here comes from a bank or from another EBICS
implementation. **No fixture without a generator**: everything except `xsd/` is written by
`scripts/gen-fixtures.mjs`, and `MANIFEST.json` lists each file with its size, SHA-256 and purpose.

```sh
node scripts/gen-fixtures.mjs             # regenerate in place + MANIFEST.json
node scripts/gen-fixtures.mjs --check     # determinism, disk == generator, no orphan files, XSD hashes
node scripts/gen-fixtures.mjs --out DIR   # write the tree elsewhere (to diff by hand)
```

| Path | What |
|---|---|
| `payloads/` | camt.052 / 053 / 054-shaped and pain.001 / 002-shaped XML (accounts are `Othr` ids, never IBAN-shaped), a one-page PDF, empty / random binaries. Shaped, not schema-valid: the library never parses them. |
| `zip/valid-*.zip` | well-formed containers: stored, DEFLATE, directory entries, UTF-8 names, empty, comment. |
| `zip/hostile/` | zip bombs (ratio, member size, lying header, many members), path traversal (parent, absolute, backslash, drive, UNC, NUL, mixed), 1000 / 1001 / 2000 members, duplicate names, bad CRC, truncation, encryption flag, unsupported method, nested ZIP, symlink, trailing garbage, an HTML page named `.zip`. |
| `xsd/` | the EBICS XSDs (H000, H004, H005), vendored unmodified. `xsd/SOURCES.json` records each file's URL and SHA-256. |

**Byte-stability.** DEFLATE streams are encoded by the generator itself (stored blocks, fixed-Huffman
literals, and a hand-built maximum-ratio block for the bombs), not by `zlib`, whose output differs
between Node builds. 

**Bigger bombs.** The committed bombs stay small (largest about 255 KiB). `buildZip`, `deflateZeros`
and `seededBytes` are exported from the generator, so a test can build a bomb of any size or
member count in memory:

```js
const { buildZip, deflateZeros } = await import("../../scripts/gen-fixtures.mjs");
```

**Limits the hostile set is aimed at** (`DEFAULT_UNPACK_LIMITS`, `src/internal/contracts.ts`): 1000
members, 256 MiB per member, 1 GiB total, ratio 200.

**No key files.** The repo's pre-commit hook refuses anything that looks like key material, synthetic
or not, so no PEM is committed. `syntheticKeyPem(seed, bits)` (exported) returns a deterministic
PKCS#8 key at run time for a test that wants one; the mock bank's `{ fixture }` key source therefore
has nothing to point at: use `{ generate }` or `{ vectorKey }`.
