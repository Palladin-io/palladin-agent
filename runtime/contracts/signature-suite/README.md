# Signature suite v1 fixtures

Byte-identical vendored copy of `contracts/signature-suite/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(commit `5898579f2053d84da759070cb9a39e0fda3736c1`, which registers signing key
kinds 8 and 9). Replace the files from the merged upstream commit before this
runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/registry.json` | `efc2516f7c384d9d0d9810f19f4c75339de3b5796c747206a025cf45a869c980` |
| `v1/vectors.json` | `63c37e20d96b80f7796c433f348bc8b766691594bc6d19e8c3c2ea5388db3465` |
| `v1/suites/palladin-ed25519-mldsa65-v1.json` | `71c9cd02420d6d6adbd6d605df500e8e0e9f3b881b9f092d47fe5ac6dbf6aa11` |
| `v1/suites/palladin-ed25519-v1.json` | `ce30fd585d5011b204ffaaa8d175a993988ee1333a16faa918d7f8e47a4f4479` |

All generated keys and identifiers are deterministic synthetic test data. The
known-answer vector is copied from RFC 10073 Appendix E. Do not edit these files;
replace them only from a new upstream commit and update the digests, which
the shared palladin-crypto core's `rust/crates/palladin-crypto/tests/signature_suite_vectors.rs` verifies.
