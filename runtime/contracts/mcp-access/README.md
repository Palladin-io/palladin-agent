# MCP access fixtures

Byte-identical vendored copies from `contracts/mcp-access` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, branch
`feat/cvt-865-mcp-entry`, commit `7efdacab9b206f97c0d03277416eb1cdae64ec4c`. They match palladin-crypto `97a6a09`. Replace
them from the merged upstream commit before this runtime is released.

| File | SHA-256 |
| --- | --- |
| `v1/fixture.json` | `121bed4f8449b69704f357f55051868b5f5caf68abd7ac7decd83980ffb247ae` |
| `v1/tools-list.json` | `ed6fa0f6910a7edb7799b7c475dd232c213c70ee436a0c325e06e5facaf8aa2d` |
| `client/http-fixture.json` | `fa18731cb64973648de87613c3939d5f44f0638e957f9754aedbd7c2d33410ce` |
| `client/oauth-cases.json` | `ff896cf93d7894f8966117ae068ba2472b0ff97880e0c6c60fb415f4a8289cd9` |

`palladin-api` decodes every Agent response and error of the HTTP fixture. `palladin-runtime`
checks the Discovery vectors, reads every tool list and seals its test packages with the fixture
keys. `palladin-mcp-upstream` follows the sign-in cases. The files in `client` have no version and
may change. Every value is synthetic. Do not edit these files.
