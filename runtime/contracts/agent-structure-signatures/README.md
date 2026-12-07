# Agent structure signatures v1 fixtures

Byte-identical vendored copy of `contracts/agent-structure-signatures/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18; `v1/fixture.json` from commit `6747528a4125205d1be7c1748a06e98f354b8ec3`, `v1/contract.json` from commit `f4e5727ca8e71d052a01ad16053cd46931ef7b05`). Replace the files from the merged upstream commit before
this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/contract.json` | `ced36b05d073ce1f165ec964238052f7415237e806358a25d7b4b28eacd24388` |
| `v1/fixture.json` | `20fa045ca82b0ecfe0b650adde336c7b137f842922d9c747a7887638dd31de43` |

All keys and signatures are deterministic synthetic test data. Do not edit these files; replace
them only from a new upstream commit and update the digests, which
`palladin-crypto/tests/agent_structure_signature_vectors.rs` verifies.
