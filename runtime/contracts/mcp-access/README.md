# MCP access v1 fixtures

Byte-identical vendored copies from `contracts/mcp-access/v1` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `5b99686bb89c3cc90ac7465c211253cca4a68d8e`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `222d8d0d4b8cd2aa19eb35044fba0b1dd35290cdc555af34f0653671afa0203c` |
| `v1/http-fixture.json` | `38f91ea502feb6611e47f418d8db96d99a40cfc602ce22fa87e628f421f10a73` |
| `v1/oauth-cases.json` (from `a822de6`) | `ff896cf93d7894f8966117ae068ba2472b0ff97880e0c6c60fb415f4a8289cd9` |
| `v1/tools-list.json` | `b0f58517e363d32f8bf511aaa932f09cf1f9816b117541390089a286285d42b2` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors, reads every tool list and seals its test packages with the fixture
keys. `palladin-mcp-upstream` follows the sign-in cases, which are not frozen with v1. Every value is
synthetic. Do not edit these files.
