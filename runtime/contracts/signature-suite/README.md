# Signature suite v1 fixtures

Byte-identical vendored copy of `contracts/signature-suite/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(commit `d8b947a00afc0822c2c9039a0c9ebd2250cad030`, which registers signing key
kinds 8 and 9). Replace the files from the merged upstream commit before this
runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/registry.json` | `8509233f9aa0d445ff78529e1715b99309cd5af97c2b3aceef7d0a02dbf7b83d` |
| `v1/vectors.json` | `082a520bf9b3d1bf3dbba6e8346815844ec0f1435ead38a32e6f90be0ec3ed00` |
| `v1/suites/palladin-ed25519-mldsa65-v1.json` | `71c9cd02420d6d6adbd6d605df500e8e0e9f3b881b9f092d47fe5ac6dbf6aa11` |
| `v1/suites/palladin-ed25519-v1.json` | `ce30fd585d5011b204ffaaa8d175a993988ee1333a16faa918d7f8e47a4f4479` |

All generated keys and identifiers are deterministic synthetic test data. The
known-answer vector is copied from RFC 10073 Appendix E. Do not edit these files;
replace them only from a new upstream commit and update the digests, which
`palladin-crypto/tests/signature_suite_vectors.rs` verifies.
