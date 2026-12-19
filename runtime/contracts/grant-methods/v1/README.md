# GrantMethods v1 contract fixtures

`registry.json` and `cases.json` are copied byte-for-byte from
Palladin-io/palladin-protocol `contracts/grant-methods/v1/` at source commit
`f28222a47451d79a15d0d26147594965e91992fb` (protocol PR #27 squash on main).
The registry supersedes `allowedMask: 7` of `vault-v2/v1`.

SHA-256:

- `registry.json`: `0511cca21361bce7d360ec93ae66bfb0c8e1cdcd78fd7c5b11a39658e412a7c5`
- `cases.json`: `98accf9b2e656449db02be5c90e9c1f00f3ca5c2b4fe1cda3fcfb19ee7a59a72`

Do not edit them by hand. Rust tests decode `approvedMethods` of every case
against the registry masks.
