# MCP access v1 fixtures

Byte-identical vendored copies from `contracts/mcp-access/v1` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `3b7ee95c53ecfd2aa593f94b10f1706fed8c7283`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `85e961cc026287ec2934f96eb02318f0124330567e770d3495ba962148a0d777` |
| `v1/http-fixture.json` | `38f91ea502feb6611e47f418d8db96d99a40cfc602ce22fa87e628f421f10a73` |
| `v1/tools-list.json` | `651cac0f1604010e57a3ea86973540c626288bba337899d3f4f2d5c082de1e56` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors, reads every tool list and seals its test packages with the fixture
keys. Every value is
synthetic. Do not edit these files.
