# Inject provider and browser-host IPC v2

Byte-identical vendored copy of `contracts/inject-provider/v2` from the public
[palladin-protocol](https://github.com/Palladin-io/palladin-protocol) repository
(commit `5898579f2053d84da759070cb9a39e0fda3736c1`). That repository is the
normative specification; do not edit these files, replace them only from a new
upstream commit.

| File | Channel |
| --- | --- |
| `contract.json` | `palladin.inject-provider.v2`: native host and browser extension |
| `browser-host-ipc.json` | `palladin.browser-host-ipc.v2`: CLI and native host |
| `vectors.json` | Synthetic positive and negative vectors for both channels |

Both channels use X-Wing (ML-KEM-768 + X25519) for the key exchange and the
hybrid signature suite `palladin-ed25519-mldsa65-v1` (signing key kind 8,
`browser-host-signing`) for the host identity. The host identity is a fresh
installation-scoped hybrid key in the secure-store slot
`browser-host-hybrid-signing-key-v1`; it never reuses the withdrawn Ed25519
host key. There is no negotiation and no classic fallback: a v1 or other
session message fails closed with `unsupported-protocol`, and the CLI reports
it as a request to update Palladin and reload the browser extension.

The application messages inside secure frames (`prepare`, `inject`,
`operation.*`, capture, deferred and live-login messages) keep their schema and
identifier `palladin.inject-provider.v1`.

## Browser/platform authorization

Chrome Native Messaging's exact `allowed_origins` entry identifies which
extension may launch the host. Both debug and release compile the store origin
`chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/` and the development
origin `chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/`, with the shared
host `io.palladin`. The runtime accepts only Chrome's exact browser-authored
origin argument and, on macOS, validates the direct Google-signed Chrome parent
before it opens the host identity or local socket. On Linux Convenience it
performs only a same-user Chrome/Chromium parent-name consistency check, which
is not an attestation. An extension ID inside a message payload has no
authority. The extension stores no host key; it trusts the offer key only for
the current port.

`palladin-browser-bridge` verifies every vector in
`src/contract_vectors.rs`.
