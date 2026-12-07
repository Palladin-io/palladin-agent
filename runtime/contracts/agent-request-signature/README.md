# Agent request signature v2 fixtures

Byte-identical vendored copy of `contracts/agent-request-signature/v2` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18; `v2/fixture.json` from commit `d8cf7a32d3eccfbcb28d510813cc19b45b3305b4`, `v2/contract.json` from commit `6747528a4125205d1be7c1748a06e98f354b8ec3`). Replace the files from the merged upstream commit before
this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v2/contract.json` | `9de6229dd945a399127ce8d13f20779c63299c1760900e948c43a2f61b2b6515` |
| `v2/fixture.json` | `a78682cc646cff71c63c043e38c1fb671f9ece65fdeddb82dc860e4c263e3dd4` |

All keys and signatures are deterministic synthetic test data. Do not edit these files; replace
them only from a new upstream commit and update the digests, which
`palladin-crypto/tests/agent_request_signature_vectors.rs` verifies.
