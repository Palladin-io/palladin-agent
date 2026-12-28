# GrantPayload v5 contract fixtures

`vectors.json` is copied byte-for-byte from Palladin-io/palladin-protocol
`contracts/grant-payload/v5/vectors.json` at source commit
`1f9ed0d9eb6b4871cdc57b4a00a835efe8e6b70f`.

SHA-256: `df5ea64044c6ba9b1ca8d1ebe9d1431e9311b0cd5a6ae7d44b72a3a5873da625`.

Do not edit it by hand. Update the upstream generator and recopy. Rust tests
open every vector through each approved Hermes and Playwright channel and check
that every invalid payload fails closed.
