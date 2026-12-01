# Key wrapper v1 fixtures

Byte-identical vendored copy of `contracts/key-wrapper/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18, commit `942f3bb9c416f6df8db94fd1c72c81c3602bd93b`). Replace the
files from the merged upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/registry.json` | `3df2cce4e0bf5f80fee0d648e01a3e846d62f2fd1db7110bed6e64859aa67d65` |
| `v1/vectors.json` | `234ad4d09e4e40bf3fc947fd164d2dccb502633fb22cf271b868af65751e491b` |
| `v1/suites/palladin-x25519-sealed-box-v1.json` | `197ff3929b10e02c1aebc7e147088f187a18101f242546bf6b3b9645ef4bb0c7` |
| `v1/suites/palladin-xwing-v1.json` | `ffcd71cc171c70e9a0a2f3e5f2f85573946b1c300a906c583aeafc4c5d49d604` |

All keys and identifiers are deterministic synthetic test data. Do not edit these
files; replace them only from a new upstream commit and update the digests, which
`palladin-crypto/tests/key_wrapper_vectors.rs` verifies.
