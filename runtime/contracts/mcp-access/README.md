# MCP access v1 fixtures

Byte-identical vendored copies from `contracts/mcp-access/v1` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `c65183157b7de532384ad4895fd11f603f8145be`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `85e961cc026287ec2934f96eb02318f0124330567e770d3495ba962148a0d777` |
| `v1/http-fixture.json` | `38f91ea502feb6611e47f418d8db96d99a40cfc602ce22fa87e628f421f10a73` |
| `v1/tools-list.json` | `146c6f79d3f658dea5e7c590bc9de754ee9b4da977a01e76cf348e257a6ec0ce` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors, reads every tool list and seals its test packages with the fixture
keys. Every value is
synthetic. Do not edit these files.
