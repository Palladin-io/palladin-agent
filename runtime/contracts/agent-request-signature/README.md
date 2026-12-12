# Agent request signature v2 fixtures

Byte-identical vendored copy of `contracts/agent-request-signature/v2` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18, commit `5898579f2053d84da759070cb9a39e0fda3736c1`). Replace the files from the merged upstream commit before
this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v2/contract.json` | `9c270c7354ad7c41f103b3e6c890f19012c80d513bd70fd9f24f9e9ea2bee885` |
| `v2/fixture.json` | `4863e51cee669c21c4d62d5a9f8d602cc322c2a93a901b79e23f035416a45b4f` |

All keys and signatures are deterministic synthetic test data. Do not edit these files; replace
them only from a new upstream commit and update the digests, which
the shared palladin-crypto core's `rust/crates/palladin-crypto/tests/agent_request_signature_vectors.rs` verifies.
