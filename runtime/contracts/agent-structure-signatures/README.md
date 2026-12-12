# Agent structure signatures v1 fixtures

Byte-identical vendored copy of `contracts/agent-structure-signatures/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18, commit `5898579f2053d84da759070cb9a39e0fda3736c1`). Replace the files from the merged upstream commit before
this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/contract.json` | `6631edc36cc8bdc482ec1a8a41a7def54e20dcd65c210408a3e6356819387280` |
| `v1/fixture.json` | `a14c4f68f486df06200958f7bb4e5414ec450c2878e0c62b9e0ff48e8525293e` |

All keys and signatures are deterministic synthetic test data. Do not edit these files; replace
them only from a new upstream commit and update the digests, which
the shared palladin-crypto core's `rust/crates/palladin-crypto/tests/agent_structure_signature_vectors.rs` verifies.
