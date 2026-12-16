# MCP access v1 fixtures

Byte-identical vendored copies from `contracts/mcp-access/v1` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `afb19c86e79a48b9e2044c51d52b556a2eace8e2`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `b82489d370d55b72bc2f4124cd4fa82204924300ac467fa8d9190f7e3dde9f06` |
| `v1/http-fixture.json` | `38f91ea502feb6611e47f418d8db96d99a40cfc602ce22fa87e628f421f10a73` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors and seals its test packages with the fixture keys. Every value is
synthetic. Do not edit these files.
