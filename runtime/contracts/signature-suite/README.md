# Signature suite v1 fixtures

Byte-identical vendored copy of `contracts/signature-suite/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18, commit `1c3de50d822a03e1e5256fe7c4a15010713e2ba0`). Replace the
files from the merged upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/registry.json` | `4f60fc5aeeb877bf092baba3cb9bb3b702f93583e9aa6a4c8fd3598354675126` |
| `v1/vectors.json` | `f890dc345f922ca57c34f37fea0bd8559a9e3c3825e6bdd8b751cfbc28767b26` |
| `v1/suites/palladin-ed25519-mldsa65-v1.json` | `71c9cd02420d6d6adbd6d605df500e8e0e9f3b881b9f092d47fe5ac6dbf6aa11` |
| `v1/suites/palladin-ed25519-v1.json` | `ce30fd585d5011b204ffaaa8d175a993988ee1333a16faa918d7f8e47a4f4479` |

All generated keys and identifiers are deterministic synthetic test data. The
known-answer vector is copied from RFC 10073 Appendix E. Do not edit these files;
replace them only from a new upstream commit and update the digests, which
`palladin-crypto/tests/signature_suite_vectors.rs` verifies.
