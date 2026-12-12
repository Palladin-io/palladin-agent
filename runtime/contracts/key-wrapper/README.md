# Key wrapper v1 fixtures

Byte-identical vendored copy of `contracts/key-wrapper/v1` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(pull request #18, commit `2f8e62056bd4a1b0c5b755630dcdbb7aff31dcf5`). Replace the
files from the merged upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/registry.json` | `3df2cce4e0bf5f80fee0d648e01a3e846d62f2fd1db7110bed6e64859aa67d65` |
| `v1/vectors.json` | `f244b3497095389b262f479c465758d4e54c2f95131e1fff106d46052a086353` |
| `v1/suites/palladin-x25519-sealed-box-v1.json` | `197ff3929b10e02c1aebc7e147088f187a18101f242546bf6b3b9645ef4bb0c7` |
| `v1/suites/palladin-xwing-v1.json` | `ffcd71cc171c70e9a0a2f3e5f2f85573946b1c300a906c583aeafc4c5d49d604` |

All keys and identifiers are deterministic synthetic test data. Do not edit these
files; replace them only from a new upstream commit and update the digests, which
`palladin-crypto/tests/key_wrapper_vectors.rs` verifies.
