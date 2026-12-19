# MCP access fixtures

Byte-identical vendored copies from `contracts/mcp-access` of the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository, `main` at
commit `8028745d7972833e17384dfc305314bfd3e45440`. They match the vectors of palladin-crypto `c91c212`.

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
