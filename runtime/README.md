# Palladin native runtime

The Rust runtime is the client-side security boundary for Agent identities. It does not change the backend authentication protocol.

## Vault protocol 2 crypto boundary

Vault protocol 2 parsing and cryptographic operations live in the shared
`palladin-crypto` Rust core from the
[palladin-crypto](https://github.com/Palladin-io/palladin-crypto) repository,
the same core the web, extension and mobile clients use. ML-DSA-65 comes from its
vendored mldsa-native build (`palladin-mldsa`). The core also owns Agent request
signing (`agent_request`); the sealed local discovery cache stays in
`palladin-runtime` on top of the core's `seal_to_self`. The core rejects unknown protocol/suite values and
stale revision, key-version, or Member-generation checkpoints before opening a
payload. It constructs the registered binary AAD internally, derives projection
keys with HKDF-SHA-256, opens XChaCha20-Poly1305 and libsodium sealed-box
payloads, and verifies domain-separated Ed25519 signatures.

Secret outputs use redacted, zeroizing buffers. The public Node launcher neither
imports this crate nor receives its keys or plaintext. The core pins the shared
palladin-protocol vectors and its tests exercise every positive and corruption
vector before a release.

### Agent Discovery authorization snapshots

The native runtime accepts Vault manifests only from the strict
`{ agentAccessEpoch, items }` response. The non-zero epoch must match every
integrity-bound local Vault anchor before any item is applied. It validates the
complete canonical-descriptor manifest/envelope batch in memory; only a fully
valid batch can produce one signed atomic profile update. For a previously
unknown Vault, the authenticated backend response is authoritative for its
introduction. The runtime verifies that Vault's first manifest signature,
fingerprint, organization, Agent identity, and envelope bindings, then pins the
signing key. Later manifests must preserve that pinned key and advance
monotonically. Vaults do not sign introductions for other Vaults and there is no
cross-Vault trust chain.

The pins belong to the registered Agent of the signed local profile, and the
backend cannot move them. When `status` or `connect` receives an Agent ID other
than the registered one for a profile that holds a pinned Vault or approver key,
the command fails, the profile is left unchanged, and every pin and the
Discovery checkpoint are kept. To enroll such a profile again after its Agent
was removed, the operator runs `palladin --id <profile> disconnect --purge --confirm`,
a CLI-only command with no MCP path, and connects it again. A profile without
pins follows the reported Agent ID as before.

The Discovery index is serialized without credential plaintext, encrypted to
the Agent's X25519 identity, and written atomically. Its digest and sequence are
bound into the signed profile plus the protected secure-store checkpoint, so a
copied, modified, or rolled-back cache is rejected. `search` loads this cache,
performs the required snapshot or delta synchronization, and publishes a cloned
index only after every Vault and the signed checkpoint commit succeed. `get`,
`inject` and `exec` synchronize Discovery before an access request only when the
call carries a reason and the Entry is missing from the local index, and keep the
result in memory; credential delivery is fetched and validated fresh for every
operation.

Snapshot or delta `409 { "outcome": "sync-state-changed" }` responses discard
the complete working attempt. The runtime repeats the operation from a fresh
manifest authorization read at most three times with bounded linear backoff.
Other conflicts are not retried, retry exhaustion fails closed, and response
bodies, ciphertext, credentials, and private identity material are never added
to errors or diagnostics.

### Entry types added after this release

Search lists such an Entry by name only, with `unsupportedEntryType: true`, whatever
capabilities or fields the new type publishes; these are neither returned nor cached.
`get`, `exec` and `inject` refuse it with an update message before requesting access.
An upgraded runtime that supports the type fetches the Vault again.

### Federated sign-in alternatives

Search exposes member-approved `palladin.signin.v2` projections as
`signInMethods` (`id`, `provider`, optional `providerEntry`). Stable IDs preserve
original UUID hex spelling and sort ordinally; multiple accounts at the same
provider remain separate choices. Account names and raw projection JSON never
appear in search output. Legacy-only `palladin.signin.v1` stays available as
`signInMethod`; a collection suppresses that singleton, including when malformed.
Unknown or malformed collections expose no alternatives.

MCP contract v2.4 and the browser-login skill require the Agent to ask the user
when alternatives are ambiguous. A provider Entry reference always requires its
own normal grant, and injection retains its exact HTTPS origin checks. FULL
grants recognize v2 MemberSecret fields only under Credential `never`/`discovery`
policies; these fields never enter delivered credential projections.

The collection field uses the existing AgentDiscovery encrypted-envelope budget
(16 KiB ciphertext minus the 16-byte authentication tag). The total envelope
crypto gate is unchanged; legacy and other fields retain their 2 KiB cap.
Protocol conformance fixtures are copied from `palladin-protocol` under
`runtime/contracts/federated-signin/v2`; frozen earlier MCP versions are retained.

### Security scope and explicit non-goals

Palladin's hard boundary is credential confidentiality and scoped delivery. The
backend stores ciphertext and structural authorization state; it never receives
Vault, Discovery, Entry, or credential plaintext and cannot turn an unapproved
encrypted credential into Agent-readable material. Private keys remain in the
declared client or native-runtime memory/security boundary.

Manifest signatures and the durable checkpoint protect integrity and rollback
continuity after a Vault key has been pinned. They do not make the backend a
public transparency log and do not cryptographically prove the existence of a
new Vault independently of the authenticated API. A malicious backend can omit
data, deny service, or introduce self-consistent attacker-owned Discovery data;
it still cannot decrypt, rewrite, or substitute an existing pinned Vault's
credential plaintext. Protecting first-seen Vault existence against an actively
malicious backend would require an independently confirmed organization anchor
or transparency mechanism. Palladin deliberately does not add that trust chain
because it does not protect existing credential confidentiality and would make
Vault creation, onboarding, and recovery materially more complex.

## Agent Submissions

`palladin submit new|update` proposes an Entry, or a new secret for a granted Entry,
under the [`palladin-agent-submission` v1](contracts/agent-submission/README.md)
contract. The secret comes only from the native CSPRNG generator (`--generate`,
honoring explicit length, class and symbol constraints; an unsatisfiable policy fails
before anything else) or from a masked, confirmed prompt on an interactive terminal
(`--from-prompt`; piped or redirected stdin is refused because it could carry model
output, an environment variable or a file). It is never accepted in argv or environment variables, printed,
logged, returned to MCP, or persisted.

The Agent may also propose every other field: `--url` in any form an Entry can hold
(any scheme, a host or `host:port`), `--description`, `--notes` and visible custom fields
with `--field 'Name=value'`. `--secret-field <name>` and `--totp-field <name>` add a
concealed or one-time code field whose value is read from its own masked prompt. These
fields and any non-https address use submission payload v4; other submissions stay on v1.

Before any secret is generated or encrypted, the runtime verifies the organization's
approver manifest chain. The first manifest is a trust-on-first-use introduction from
the authenticated backend, with the same boundary as a first Vault manifest; its
organization must match every paired Vault anchor. Afterwards only manifests signed by
the pinned key, or the next key version with a continuity signature by it, are
accepted. A re-bootstrapped key (the next key version without continuity) is never
accepted automatically: submissions fail with `approver-key-untrusted` and print the new
signing key fingerprint, and only the operator can re-pin that exact manifest with
`palladin submit trust-approvers --fingerprint <fingerprint> --confirm`, a CLI-only
command with no MCP path. The pin is bound into the signed profile and its secure-store checkpoint, so
a rolled-back or substituted pin fails integrity verification.

Each submission uses a fresh random DEK and nonce, an identity-bound AAD, and DEK
wraps for this Agent and the pinned approver key, signed with the Agent's hybrid key (schema v3) or, before it is registered, its Ed25519 key.
A POST is sent once; an ambiguous result is reconciled by the Agent-chosen submission
ID, never by resending different bytes. `palladin submit update --type credential|key` reads the
expected revision only from the side-effect-free `submission-target` endpoint, never from
a credential delivery; the reviewer's client rejects an asserted type that differs from
the decrypted Entry, and uploads only the changed fields (a credential
needs only the new password); the reviewer's client merges them into that revision.
`palladin submit status` re-wraps the unchanged
DEK and payload of pending submissions after a continuity-verified approver rotation.
`palladin inject --submission <id>` fetches the Agent's own pending submission fresh,
verifies its signature and bindings, and injects it through the same authenticated
browser route as a granted credential; `get` and `exec` never accept a submission.

## Identity ownership

Browser pairing creates a fresh local profile or resumes its matching signed pending record;
an existing unconfigured profile without that record is a collision, not implicit consent to reuse
its identity. The start request includes the runtime hostname inside the signed body. The backend
captures the connection IP; neither value is supplied by the approval browser.

The identity-only pairing lease lasts 31 minutes for a 30-minute browser approval window. Linux
and Windows one-shot pairing workers have a 32-minute outer bound. Windows MCP keeps its ordinary
30-minute session bound, extended only after a separately authorized pairing call to allow that
call its full 32-minute worker window. This does not extend ordinary operation leases or bypass
consent, lock/logout revocation, cancellation, output limits or disconnection checks.

- The API key belongs to an organization. Multiple Agent profiles may reference the same organization credential.
- Every Agent has a separate stable identity ID and separate encryption and Ed25519 keys. Every new profile creates an X-Wing encryption key and uses its fingerprint as `X-Agent-Key`. API-key enrollment (`connect`) sends the full key in `X-Agent-Encryption-Key` with its suite so the backend registers it directly; browser pairing (`pair-agent`, agent-pairing v2) registers it the same way. Only an Agent enrolled with X25519 before CVT-690 still migrates to X-Wing once active. Vault signing keys are pinned on the first verified manifest and advance only through their continuity chain; there is no separate vault pairing command.
- Profile names are aliases. Renaming an alias never renames or copies a secret slot.
- Public files contain only the host, opaque credential references, Agent ID, public keys, signatures, and integrity commitments.
- A cross-process transaction lock serializes recovery, keychain mutation, and public commits for all profiles.
- The secure store holds a small registry trust root. Registry and config digests plus the Agent's profile binding signature (Ed25519 for profile schema 3, the hybrid signing key for schema 4) are verified before any private identity or organization credential is read.
- Request signing (CVT-690): browser pairing creates a hybrid `palladin-ed25519-mldsa65-v1` signing key (signing key version 2) next to Ed25519, registers it with an Ed25519 continuity signature and signs every request with X-Agent-Signature v2 (domain, version, suite and Agent or pairing id in the signed transcript). An active API-key Agent registers such a key on the next `status` or session (`POST /api/agent/signing-key`); the key is stored before registration so an interrupted rotation retries with it, and the profile moves to schema 4 only after the backend accepted it. The backend then rejects the unversioned format for that Agent. Once the hybrid key is registered it also signs submissions (schema v3), encrypted reasons and the encryption key rotation statement (palladin-protocol `agent-structure-signatures/v1`); the Ed25519 key then signs nothing new and only verifies the Agent's own submissions from before the rotation. An Agent without a hybrid key keeps the frozen Ed25519 formats. `contracts/agent-request-signature/v2/fixture.json` and `contracts/agent-structure-signatures/v1/fixture.json` are the shared interop fixtures.

## Secret input and storage

`palladin connect` reads the organization API key from a masked prompt. Automation must use a protected pipe:

```sh
secret-provider | palladin --id build connect --api-key-stdin
```

API keys are rejected in command-line arguments and environment variables. Convenience builds use the operating-system credential store. Windows Hardened runs only behind the authenticated AppContainer/LocalService broker and stores DPAPI-protected blobs under a restricted service-SID ACL. Linux Hardened runs only for a root-authorized dedicated Agent UID, stores authenticated ciphertext under a separate broker UID, and uses a one-shot systemd `DynamicUser` executor. There is no fallback to a plaintext file or environment variable.

The standalone native build reports this as the Convenience tier. Login Keychain, Windows Credential Manager, and Linux Secret Service protect data at rest but do not provide a universal boundary against every process running as the same OS user or UID.

The `macos-hardened` build is a separate, fail-closed delivery tier. It is compiled with one fixed Keychain access group, placed in a provisioned and signed `PalladinRuntime.app`, and uses only the Data Protection Keychain. All items are non-synchronizable and `AfterFirstUnlockThisDeviceOnly` and carry no user-presence requirement, so Agent operations run without operating-system prompts, including while the screen is locked. Only the intact signed runtime can read them; after the first unlock since boot, any process of that macOS user can launch that runtime within the Agent's backend grants. Missing entitlements or authorization are errors. There is no fallback to Login Keychain, a file, an environment variable, or the Convenience store.

The organization API key remains organization-wide in both tiers; it is not a per-Agent key. X25519 and Ed25519 slots remain distinct for each Agent identity.

On Linux, PolKit is limited to one-shot authorization of changes to the root-owned dedicated-principal record. Interactive npm use remains Convenience. The record binds a locked nologin account and UID to a random non-reusable principal namespace, fixed profile, and root-approved origin; revoke leaves a fail-closed tombstone. A dedicated Agent UID is the complete workload trust domain, and an incomplete Hardened installation returns an error instead of opening Secret Service. The broker and one-shot executor run under distinct UIDs and communicate through a broker-only socket with peer-UID verification, so credential-bearing target processes cannot read broker state or memory through same-UID `/proc`, `ptrace`, or `process_vm_readv` access.

Linux musl x64/arm64 is a separate static Convenience build and is exercised on Alpine 3.22 without glibc compatibility libraries. Alpine/OpenRC Hardened is explicitly unsupported in the MVP and no APK is published. Secret-bearing operations require a compatible Secret Service; absence of D-Bus or that service is an error without a file or environment fallback.

Linux Secret Service access, used by local-development Convenience builds and by deletion of credentials left by the legacy TypeScript client, goes through a small in-tree adapter on `secret-service` 6 (Zbus 6). The published keyring adapters still require Zbus 5, whose split crates are unmaintained (RUSTSEC-2026-0370, -0371 and -0372), so the owner chose removing them over extending the exceptions (CVT-677). The adapter keeps their item schema (`service` and `username` attributes, `keyring:{account}@{service}` label, default collection) so existing items keep their identity. It opens only a DH-encrypted session, bounds each exchange with a timeout, and fails closed on locked or duplicate items without an unlock prompt or a fallback. macOS and Windows use `keyring-core` with the same native stores as before.

`PALLADIN_HOME` is rejected by identity-opening commands. Tests inject an explicit temporary `ProfileRepository` instead of redirecting production state with an environment variable.

## Removal

`palladin purge --confirm` explicitly schedules recoverable removal of native profiles and their known secret slots. A public integrity journal is inert by itself: its exact digest must be pinned in the secure trust state before it can authorize idempotent cleanup. The operation only reports success after the authenticated transition, trust root, journal, and public profile root are gone. It is never invoked by an npm lifecycle hook.

Pre-production schema v2 state is migrated only by `palladin security upgrade`. The migration derives and verifies public keys from legacy private identities, accepts only the origin policy compiled into the binary, writes signed schema v3 configs, rotates every secret into a versioned v3 slot behind an authenticated recovery plan, commits the transition, and then removes legacy slots. Release builds accept only the exact production and staging origins; literal loopback HTTP requires the explicit `local-development` source-build feature. Restoring v2 public files after the upgrade cannot recover the deleted legacy slots.

The older TypeScript client uses a separate destructive workflow and is never handled by `security upgrade`. `palladin security legacy-cutover --confirm-pre-production-reset` is a dev-only command that reads only registry and filesystem metadata, freezes `.palladin` or `.claw-vault` behind a same-filesystem rename, and generates fresh X-Wing/Ed25519 identities with preplanned opaque IDs. It never opens TypeScript `config.json`, old key files, old OS credential values, or legacy environment-variable values. Re-running the command completes any missing native profile without replacing an already committed fresh identity.

After the operator supplies a new organization API key through the existing masked prompt or `--api-key-stdin`, the current backend protocol creates a new pending Agent for each fresh profile. Multiple Agents may intentionally share that one organization key. `palladin security legacy-cleanup <cutoverId> --confirm` remains blocked until every planned profile has a newly returned backend `agentId`. Cleanup uses a delete-only adapter for the exact historical `palladin` and `claw-vault` service/account names, then removes only preflighted legacy files. Missing items are idempotent; unknown files, links, or a deletion error preserve the archive for retry. No npm lifecycle hook runs cutover or cleanup.

The operator must then revoke the old shared organization API key and deactivate the old backend Agents in the existing panel. Local cleanup cannot revoke remote state, erase backups or SSD snapshots, or unset variables in a parent shell. Windows/Linux Hardened workloads refuse this user-root workflow; perform the pre-production cutover before hardened broker enrollment.

Linux package lifecycle tests preserve and reopen the encrypted Agent identity and organization API-key slots across upgrade, rollback, uninstall, and reinstall. Test credentials are synthetic, compiled into a test-only fixture, and are never passed through argv, environment variables, or logs.

## Credential execution

Native `exec` starts programs without an implicit shell, rebuilds the child environment from a positive allowlist, supplies null stdin, contains the process tree, and never passes the organization API key or Agent identity keys to the child. MCP discards command output and returns only the exit status. CLI may stream output directly to the operator's terminal.

Script entries resolve an allowlisted interpreter and all credential references before starting. Temporary script files use a private directory and explicit cleanup on every handled completion, error, and cancellation path.

These controls are defense in depth inside the selected platform tier. The precise residual risks and the separate cross-platform boundary requirements are recorded in [ADR 0002](docs/adr/0002-exec-process-boundary.md).

## MCP server Entries

`palladin mcp call <server> <tool>` calls a tool of a remote MCP server stored in Palladin. The
model sees the tool result, never the token or API key. `<server>` is the Entry ID or its exact
Discovery label; `--vault <vaultId>` with the Entry ID names a server that is not discoverable. The contract is `mcp-access/v1` of palladin-protocol; the vendored vectors are in
[`contracts/mcp-access`](contracts/mcp-access/README.md).

`palladin mcp request <server> --reason <text>` asks the Vault members for access, with
`--read-only` (default), `--read-write`, `--all` or `--tools a,b`. The wanted tools are sealed
inside the encrypted reason, so Palladin does not see them. Names that the catalog of a discoverable
server does not list are mentioned on standard error; the request is sent anyway.

- `palladin-mcp-upstream` is the only code that sends the credential. It accepts named HTTPS
  hosts whose every DNS answer is a public address and connects to exactly the checked address.
  It uses no proxy, cookies or decompression, follows one 307/308 inside the same origin, and
  bounds sizes and times. It speaks MCP 2026-07-28 and falls back to `initialize`. `rmcp` stays
  server-only: its HTTP client re-sends requests by itself and CI bans its features.
- The runtime opens the `McpAccess` package, or for FULL the Vault key, and compares every
  binding with its own identity, the verified Vault manifest and the fields next to the package.
- `list_tools` of palladin-crypto reads the raw `tools/list` responses and decides which tools
  exist. Each call reads the list again, so the scope is checked against the current hints.
- A call is denied before it is sent when the grant scope does not cover the tool, when the
  arguments contain a secret of this server or one that `get_credential` released in the same
  process, or when a member still has to approve the tool.
- Where a member turned automatic approval of tool changes off, only the catalog that the tool
  policy names by reference and digest counts. A changed tool is offered as it was approved, a new
  one or one without a visible schema is hidden, and the difference is proposed to the members. If
  the catalog is not the approved one, the server offers nothing.
- Otherwise the runtime publishes changed tools to the members' catalog. Both happen after the
  call and never delay or stop it.
- A server that shows one of its secrets in any tool definition offers no tools at all. Hiding only
  that tool would let it change the others without the members seeing it.
- `tools/call` is sent once. Only after 401, and only with another credential, is it sent a second
  time.
- An access token with less than five minutes or a fifth of its life left, or one that the server
  rejected, is renewed. The refresh token is sent under a lease of the Palladin server, only to
  the token endpoint in the metadata of the configured issuer, and by a task that a cancelled call
  cannot stop. New tokens are used at once and saved for up to ten minutes; a process that is told to
  stop waits for that, unless it is interrupted once more. A crash in between loses the sign-in.
- When the answer of the provider is lost, the old access token is used for as long as it works.
  Then the same refresh token is sent once more, at the earliest after 30 seconds. Only an answer
  of the provider, or a second loss, reports that a member must reconnect the server.
- A serving process also renews a sign-in that nobody uses, at half the life of its refresh token
  or after seven days.
- A result or error that contains a secret of this server is withheld. The scan compares exact
  values; it does not recognise an encoded secret.

`palladin --id <profile> mcp serve --entry <entryId> --vault <vaultId>` is an MCP server with the
tools of one stored server. Names, descriptions, schemas and results pass unchanged; where a
member classified a tool, its hints follow that classification. `--id` is required, because
foreign tools have no `profile` argument. Without access the process keeps running with an empty
list and sends `tools/list_changed` when that changes. Plain `palladin mcp serve` offers the same
servers through `mcp_servers`, `mcp_tools` and `mcp_call`.

`palladin mcp add <url>` connects a new server and submits it to the members. It finds the sign-in
server from the 401 of the MCP server, waits for a sign-in in the browser, reads the tool list and
sends everything encrypted for the approvers. `--api-key-prompt --header <name> [--prefix <text>]`
uses a key instead, which a person types into a masked prompt; no argument or variable takes one.
Before a sign-in or a key it names the host that will get it, and warns when that is another host than
the one where the user signs in. At a terminal it asks first.

- Nobody can use the server before a member approves it, also not the Agent that submitted it. The
  runtime keeps no token or key, and ends a sign-in that was not handed over.
- The resource metadata must name exactly this server. Only where a server has none at all, every
  well-known address answers 404, its own origin is taken as the sign-in server.
- A provider that neither registers clients nor accepts Palladin's document is not supported; use an
  API key there. A server that needs no sign-in is refused, because there is nothing to protect.

`palladin mcp reconnect <server>` signs in again after the provider ended the sign-in, where the
members allow it, at most once an hour. It prints an address for a browser on the same computer and
waits five minutes for the answer on `127.0.0.1`, or ten when the members chose a Credential for the
sign-in form, which the Agent fills in with `palladin inject`.

- The sign-in server is the configured one. Without an advertised `iss` its sign-in and token
  endpoints must be at the origin of the issuer. PKCE with S256 is required.
- The client is Palladin's public document where the provider supports it and names itself with
  `iss`; otherwise one that is registered for this sign-in only. It never has a secret.
- The earlier session is ended before the code is exchanged, under the lease that keeps every other
  process from using it. A warning says when the provider did not confirm it.
- Tokens for another account, or with scopes the members did not configure, are dropped and ended.
  Where the account is unknown, only a member can reconnect.

`palladin --id <profile> mcp install --client claude|vscode|codex` adds one server to the client for
each server the Agent has access to, and `uninstall` removes them. It asks first, or takes `--yes`.
After that agreement, which counts for one client and one profile, the entries follow the access: at
the start of `mcp serve`, after `mcp request` was granted, and when `mcp call` is refused. Every
change goes through the command of the client: `claude`, `codex`, and for VS Code `copilot`, the
GitHub Copilot command line, whose configuration VS Code reads. Only entries that Palladin added and
that are still exactly as the client wrote them are ever changed or removed, so a limit that the
user set stays. Which servers the Agent can use comes from a list that releases no material; an
incomplete list changes nothing. The note about a new server shows its label and host, because its
short name could imitate another service. The configuration holds the profile name
and the two IDs, no secret. The agreement belongs to the configuration it was given for; with another
`HOME` than that of the account nothing is changed. Cursor is not supported yet.

A serving process keeps the opened access material, also the credential, in memory only. It asks
Palladin again after `recheckAfter` and, while Palladin cannot be reached, works until
`offlineUntil`, at most 60 minutes. A refusal clears the material at once. Grants with a use
limit do not work offline. The process sends audit events every 30 seconds or after 50 calls,
and says once on standard error when that does not work for two minutes.

Palladin's own messages between foreign texts start with `[Palladin]`; the runtime replaces that
mark in everything an MCP server sends. Letters that only look alike are not recognised. A result
or tool list is passed on up to 8 MiB and 100 levels, otherwise that one request fails with
`upstream-response-too-large`; outgoing frames may therefore have 16 MiB. Eight requests run at
once, and the answers that are read and processed at the same time share 10 MiB. An answer that
finds no room within five seconds fails with a message that says so. One server gets at most 8 MiB of
it, so that a slow one cannot stop the others. After a call was sent, every lost answer says that the
call may have run. Eight of the densest results
of 4 MiB then take about 230 MB of live memory, eight of the densest lists of 8 MiB about 390 MB.

Every call, also a failed or denied one, is written to `mcp-audit-queue.jsonl` in the profile
directory before its result is shown. An intent is written and synced before the call is sent; if
that fails, nothing is sent. When a process ends without the final event, the next MCP command
reports the call as `interrupted`, which means that the result is unknown. A running call is
recognised by the system lock on `mcp-call-<instance>.lock`, not by age or process ID. A damaged
line, or a call that Palladin refuses for good, is removed and counted on standard error, so it
cannot hold back the others. No call waits longer than two seconds for another process that uses
the queue. The file holds IDs, the keyed tool reference, the outcome and
the time; never a tool name, argument or result. All processes of the profile share it and send it
to the Palladin audit log after a command. With 10,000 unsent calls new calls are refused. The
owner of the machine can still delete the file.

The scope is a policy of this runtime, not a cryptographic boundary: an Agent with the package
holds the credential. Hardened Linux and Windows brokers refuse `mcp call`, as they refuse every
command they do not know. Reconnecting and `mcp add` are not implemented.

Tests use `palladin-mcp-fake`, a local MCP and authorization server. The `test-support` feature of
`palladin-mcp-upstream` replaces DNS and the dialled address, never the address check.

## Browser injection

The provider-neutral form and origin-validation contract is implemented. The macOS Rust runtime now
has a code-enabled, one-shot Chrome Native Messaging route with automatic official-extension
authorization, an X-Wing extension session signed by a hybrid Ed25519 + ML-DSA-65 host key,
mutually authenticated local CLI-to-host IPC, lifecycle revocation, and directional
XChaCha20-Poly1305 frames. It accepts only the compiled Chromium origin and the exact session
schemas in [`contracts/inject-provider/v2`](contracts/inject-provider/v2/README.md); the
withdrawn X25519/Ed25519 v1 session fails closed without fallback.
The legacy Node extension socket remains unshipped and is never a fallback.

CLI `inject` and MCP `inject_credential` call one shared native Inject service. That service owns
the OS Secret Store access, Agent private keys, grant delivery, credential decryption, authenticated
domain checks and encrypted extension transport. MCP receives only a value-free outcome; no key or
credential field crosses the MCP boundary. The byte-pinned MCP 1.0 contract remains immutable;
MCP 1.1 adds only the `targetTabId` and exact `targetUrl` hints needed to route an
Agent-prepared operation to one browser tab. The extension treats both as untrusted, independently
resolves the tab and pins its top-frame document before any grant or credential delivery.

This code-enabled branch is not by itself a production acceptance claim. Release readiness remains
blocked until the exact signed/notarized packaged binary passes a real Chrome Native Messaging E2E
with the official extension, including wrong-ID, direct-launch, fake-host, multi-profile,
revocation, expiry, and disconnect negatives. Source
and synthetic process tests do not replace that browser gate. Platforms without a completed native
host adapter fail closed before profile, grant, or credential access.
Chrome also does not report whether the invoking ID came from the Web Store or an unpacked build
that reused the public manifest key. Production builds therefore reject browser installation and
native-host entry until independent signed-artifact provenance is implemented.

AgentBrowser Inject remains unavailable in every build because version 0.33.2 cannot atomically bind
secret text insertion to the attested element; its MCP package returns before grant, runtime, or
secret-bearing daemon access. AgentBrowser support requires both an upstream session-owned
authenticated channel and an atomic element-bound fill primitive. These requirements cannot be
bypassed by selecting a provider ID or hidden flag.

Caller-provided CDP endpoints, remote-debugging ports, Playwright WebSocket endpoints, and unmanaged
browser targets are never contacted. They cannot attest the browser or page origin: a fake endpoint
can report an allowed URL and then receive the plaintext fill operation. The hidden historical
`--provider-transport-stdio` flag is rejected before profile, grant, or credential access; the
unshipped Node and Playwright wrappers that still name it are disabled fixtures, not supported
transports or fallbacks. The rejected legacy path is recorded in
[ADR 0003](docs/adr/0003-browser-injection-boundary.md). ADR 0005 records the earlier contract design;
the only code-enabled production direction is the authenticated Chrome extension route above.
