# MCP access v1 fixtures

Byte-identical vendored copies from `contracts/mcp-access/v1` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `070d30d954373c050bef03a668d21ba09f414720`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `b82489d370d55b72bc2f4124cd4fa82204924300ac467fa8d9190f7e3dde9f06` |
| `v1/http-fixture.json` | `b010c52fea3b81fdbcb0851392353e5f998fb940e29b5eab152d27594ec41a40` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors and seals its test packages with the fixture keys. Every value is
synthetic. Do not edit these files.
