---
"ebicskit": patch
---

Uploads: the A006 order signature and the H005 `DataDigest` now hash the order data without the bytes CR, LF and Ctrl-Z, as EBICS 3.0 §14 requires ("The characters restricted to the operating system (CR, LF and Ctrl-Z) are not included in the calculation of hash values of the A005/A006 ES"). Before, a file containing line breaks was signed over its raw bytes, and a bank that checks the signature against the specification rejected it (for example with `DS0B`, "ES(s) are not correct", in HAC). The file is still uploaded byte for byte, and `UploadResult.sha256` is still the SHA-256 of the file as passed. Files without line breaks hash as before.
