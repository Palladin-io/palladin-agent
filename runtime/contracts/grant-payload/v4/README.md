# GrantPayload v4 contract fixtures

`vectors.json` is copied byte-for-byte from Palladin-io/palladin-protocol
`contracts/grant-payload/v4/vectors.json` at source commit
`f28222a47451d79a15d0d26147594965e91992fb` (protocol PR #27 squash on main).

SHA-256: `bc432539ab0f0b950e54e998446aaf516196d3d5541f64d7b83ef372f788f7a4`.

Do not edit it by hand. Update the upstream generator and recopy. Rust tests
open every vector through each approved Hermes and Playwright channel and check
that every invalid payload fails closed.
