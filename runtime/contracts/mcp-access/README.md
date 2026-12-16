# MCP access fixtures

Byte-identical vendored copies from `contracts/mcp-access` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `5af6eadcdb5de8b2be9f2aaa6c5e0914d1f18e71`. Replace them from the merged
upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` (from `5b99686`) | `222d8d0d4b8cd2aa19eb35044fba0b1dd35290cdc555af34f0653671afa0203c` |
| `v1/tools-list.json` | `b0f58517e363d32f8bf511aaa932f09cf1f9816b117541390089a286285d42b2` |
| `client/http-fixture.json` | `5d4e12f6a87b6d474b0f06f6638d7e6f354b7ce63d39e17579b1179f79a6d322` |
| `client/oauth-cases.json` | `ff896cf93d7894f8966117ae068ba2472b0ff97880e0c6c60fb415f4a8289cd9` |

`v1/fixture.json` moves together with the pinned palladin-crypto: newer vectors have a limit for host
names that the pinned core does not check yet.

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors, reads every tool list and seals its test packages with the fixture
keys. `palladin-mcp-upstream` follows the sign-in cases. The files in `client` have no version and
may change. Every value is synthetic. Do not edit these files.
