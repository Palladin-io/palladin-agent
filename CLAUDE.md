# Palladin Agent

Public npm launcher and native Rust CLI/MCP runtime for Palladin. The Node entry point only locates and spawns an exact-version platform runtime; secret-bearing behavior belongs to Rust.

## Security

Security violations are blocking findings.

- Never print, log, return, or persist plaintext credentials unnecessarily.
- Never log private keys, API keys, access tokens, passwords, or injected secrets.
- The user-visible API key is a logical organization credential and may be shared by multiple Agents. Browser pairing may provision a distinct, random Agent-bound child credential under that logical API key only when the backend keeps it completely hidden, attributes audit and revoke to the logical key, and gives it no independent permissions, grants, UI, or lifecycle. `agentId`, the Agent encryption key (X-Wing for every new Agent; X25519 only for an Agent enrolled with an API key before CVT-690, until migration), and the Agent signing keys (Ed25519 plus, once registered, the hybrid Ed25519 + ML-DSA-65 request signing key) remain the Agent identity; never introduce a user-visible per-Agent API key or expose the hidden child credential.
- The public Node launcher must never read secure storage, API keys, private keys, decrypted credentials, or public profile state.
- Native secret storage fails closed. There is no file, environment-variable, TypeScript, Login Keychain, or weaker-store fallback from a Hardened build or from a present Hardened installation.
- Linux Convenience (product-owner decisions 2026-11-28 and 2026-12-03): Hardened stays the default. For a UID that is not an authorized, revoked or misconfigured Hardened Agent and not a broker-group member, the npm client (never the system client) stores identity in owner-only files under `~/.palladin-secrets` (no symlinks, `0700`/`0600`, owner checked) when `PALLADIN_KEY_PROTECTION=convenience` is set, or automatically when no Linux Hardened installation artifact exists on the host. Any installed, preserved, unreadable or unusable Hardened artifact fails closed with no automatic Convenience. `PALLADIN_KEY_PROTECTION=hardened` requires Hardened; any other value is rejected. Any process of that user can read Convenience files. The runtime declares `keyProtection` at pairing from the store actually in use so the approving user is informed and consents at approval; it never restricts grants. Never migrate or replace an existing Hardened identity with Convenience.
- macOS Hardened storage uses a signed/provisioned app bundle, one fixed Data Protection Keychain access group, and non-synchronizable `AfterFirstUnlockThisDeviceOnly` items without a per-operation user-presence prompt (product-owner decisions 2026-11-23 and 2026-11-24). The signed-runtime access group is the local boundary: after the first unlock since boot, any process of that macOS user, including while the screen is locked, may launch the intact signed runtime and act as the Agent within its backend grants, so remote Agents run with nobody at the Mac; credential access is approved in the Palladin mobile app. Do not reintroduce operating-system prompts for Agent operations without a new product-owner decision.
- An unsigned, modified, wrongly entitled, or differently signed runtime must never report `Hardened` and must not open identity.
- Commands that use secrets should prefer the existing `exec` and `inject` flows instead of exposing plaintext.
- Do not weaken origin checks, approval checks, masking, or grant-method enforcement.

## Project Conventions

- Rust 1.97 and Node.js 20 or newer; ESM and strict TypeScript for the dispatcher/tests.
- No `any`; use typed interfaces or `unknown` with narrowing.
- Do not use non-null assertions for values that can be absent.
- Node resolves only the exact platform package and fixed executable path, spawns without a shell, and has no PATH/download/legacy fallback.
- Native registry changes go through `ProfileRepository`; profile aliases never own or rename secret slots.
- Platform npm packages have no install lifecycle scripts. Signing and notarization run only in the owner-dispatched protected workflow.
- Preserve actionable CLI errors and consistent non-zero exit codes for failures.
- Keep user-facing CLI output in English.
- Avoid speculative abstractions and reuse existing helpers.
- When variants materially differ in authorization, validation, cryptographic material, lifecycle, or transaction semantics, keep separate commands/API operations and focused handlers instead of branching one generic flow by a type flag.
- When an API provides an authoritative discriminator such as `GrantType`, require and consume that exact field. Never infer it from nullable fields, payload shape, endpoint, aliases, or current runtime behavior.

### Trusted Palladin API Responses

- The backend is authoritative for server-owned domain state and business invariants. Do not duplicate those invariants in the launcher or native runtime as extra response checks whose only effect is to reject a valid, version-matched Palladin API response. In particular, do not independently invent lifecycle/status/epoch relationships to detect contract drift at runtime.
- Keep the transport deserialization and bounds checks required to decode safely, but prove backend/Agent compatibility with shared protocol fixtures, provider/consumer contract tests and CI.
- Backend authorization and mutation validation remain mandatory; a CLI pre-check is never a security boundary.
- This rule does not weaken hostile-input handling, local registry integrity, native/browser messaging checks, signed public configuration, or zero-knowledge verification. The runtime must continue to verify signatures, commitments, envelope structure and organization/Vault/Agent/grant/key-version/epoch bindings against an independent authoritative field before opening or using secrets.
- Any runtime validation of a first-party response beyond safe decoding must identify the independent authority or concrete threat it enforces and include a focused negative test.

## Commands

```bash
npm ci --workspaces=false
npm run lint
npm run build
npm test

cd runtime
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Run lint, build, and relevant tests before finishing code changes.

On macOS, run source CLI commands that can open local Agent state through
`packaging/macos/scripts/development-runtime.sh run -- ...`. Do not execute a
fresh `target/debug/palladin` directly: its linker-generated ad hoc Designated
Requirement changes after rebuilds and causes repeated Login Keychain prompts.
The wrapper installs one owner-only stable Keychain helper; changing CLI builds
must use that helper and must never replace it implicitly, read Login Keychain
directly, allow wildcard ACLs, or permit background Keychain UI. The development
signer and helper remain Convenience-only and must never enter release packaging.

When a source profile points to the local API (`http://127.0.0.1:<port>` or
`http://[::1]:<port>`), every wrapper command that opens or validates Agent state
must include the build-mode flag before `--`, for example
`development-runtime.sh run --local-development -- status`. A wrapper invocation
without `--local-development` intentionally applies release host policy; it
rejects loopback HTTP stored in the shared registry and can surface the generic
`public Agent metadata failed integrity verification` error even when registry
digests and Ed25519 profile signatures are valid. On that error, rerun `doctor`,
`agents list`, and the intended command with `--local-development` before
considering a purge, migration, Keychain reset, or re-signing. `browser status`
does not open a profile and therefore is not proof that the selected build mode
can read local Agent state.

## Pull Requests

- All changes go through pull requests.
- PR titles, descriptions, review comments, and commit messages are written in English.

## Bounded Pull Request Review

Official Codex review is a bounded release gate, not an iterative design loop.

- Request the first official review only after the scoped implementation is complete, local validation passes, and CI is green.
- Batch all accepted findings into one remediation pass; do not run a separate review after each comment or commit.
- Run at most two standard official review rounds. A third round is allowed only to verify a concrete P0/P1 fix involving security, authorization, data integrity, atomicity, or material performance. Any further round requires explicit product-owner approval.
- Treat review comments critically. Before changing code, identify the reproducible production scenario, verify that the current code permits it, and confirm that the fix belongs to the issue's acceptance criteria.
- P0/P1 findings in scope are blocking. Fix a P2 only when it is real, in scope, and small; otherwise document it or create a follow-up. Do not expand the PR for P3/style feedback, speculative edge cases, or unrelated architecture work.
- A review comment does not expand Linear scope by itself. If remediation would introduce a subsystem, broad abstraction, or substantial diff growth, stop and move it to a follow-up unless it closes a confirmed P0/P1.
- Inspect CI status first. Fetch logs only for failed checks, and then only the failing step and necessary surrounding context.
- Stop the review loop when CI is green, no unresolved in-scope P0/P1 remains, and lower-severity findings are either addressed or explicitly dispositioned.

## Maintaining instruction files

`AGENTS.md` and `CLAUDE.md` are intentionally maintained as complete, byte-for-byte identical copies by product-owner decision. Every instruction change must update both files in the same commit and verify them with `cmp`.
