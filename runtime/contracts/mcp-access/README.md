# MCP access v1 fixtures

Byte-identical vendored copies from `contracts/mcp-access/v1` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `f6a9bb21eb739d3af65ecd53b73446a6e59ca1d0`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `85e961cc026287ec2934f96eb02318f0124330567e770d3495ba962148a0d777` |
| `v1/http-fixture.json` | `38f91ea502feb6611e47f418d8db96d99a40cfc602ce22fa87e628f421f10a73` |
| `v1/tools-list.json` | `b82c032a9e3ea0250f9424e29d8da0be615fb9fb7be95c114bd0a3a50016aa7e` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors, reads every tool list and seals its test packages with the fixture
keys. Every value is
synthetic. Do not edit these files.
