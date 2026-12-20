# GrantMethods v1 contract fixtures

`registry.json` and `cases.json` are copied byte-for-byte from
Palladin-io/palladin-protocol `contracts/grant-methods/v1/` at source commit
`1f9ed0d9eb6b4871cdc57b4a00a835efe8e6b70f`.
The registry supersedes `allowedMask: 7` of `vault-v2/v1`.

SHA-256:

- `registry.json`: `1f5719f522d632f0402c7a8bc51b049480910829cf60071ebc5437e95e00a0c2`
- `cases.json`: `98accf9b2e656449db02be5c90e9c1f00f3ca5c2b4fe1cda3fcfb19ee7a59a72`

Do not edit them by hand. Rust tests decode `approvedMethods` of every case
against the registry masks.
