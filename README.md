# Palladin Agent — CLI and MCP server

Connect AI agents to Palladin-managed credentials with explicit access grants and local credential handling. Palladin is a password manager for people and their AI agents.

The `@palladin/cli` package provides the `palladin` command and the local MCP server through `palladin mcp serve`. Both use the same native runtime and npm installation.

[Website and waitlist](https://palladin.io) · [MCP configuration](#mcp-configuration) · [Credential delivery methods](#credential-delivery-methods) · [Security reporting](SECURITY.md)

> [!WARNING]
> Palladin Agent is pre-production software. The first installable release is `@palladin/cli@0.0.9` for macOS Apple Silicon and Linux; first-release adversarial and physical lifecycle QA remains pending. Do not use development builds with production credentials.

The signed and notarized macOS ARM runtime and four Linux runtime packages are
published alongside the CLI. Windows and macOS Intel remain outside this release.

## How agents use credentials

The approving user chooses which delivery methods a grant allows. Each method has a different output boundary:

| Method | What it does | Credential exposure |
| --- | --- | --- |
| `get` | Returns an approved credential value. | The caller receives plaintext; an MCP result may enter the model context or transcript. |
| `exec` | Uses approved fields in a child process. | The child receives the values; MCP withholds child stdout and stderr from the model. |
| `inject` | Sends approved fields to the authenticated browser integration. | The target page receives the values; the tool returns a value-free outcome to the model. |
| `fill --channel hermes` / `fill --channel playwright` | Returns the login fields for one HTTPS origin of the Entry domain to a Hermes or Playwright browser process (CLI only). | The calling browser process receives plaintext; there is no MCP tool, so the values do not enter a model context through Palladin. |

Prefer `exec` or `inject` when an agent needs to use a credential without receiving its value. Browser injection is currently implemented for macOS Google Chrome and, with Linux Convenience key protection, for Google Chrome or Chromium on Linux; installed-browser acceptance remains pending. See [credential delivery methods](#credential-delivery-methods) and [browser providers](#browser-providers) for the complete boundaries and limitations.

## Security boundary

The npm package is a small Node.js dispatcher. It never reads, receives, or stores an API key or an Agent private key. On macOS it directly starts the signed executable from the exact platform npm package. The first complete `0.0.9` release builds and publishes only the Apple Silicon (ARM64) package; Intel support remains deferred. On Windows it verifies the exact Authenticode-signed `palladin-client.exe` against signed release policy, copies only that public executable into a version-and-hash-specific per-user cache, opens and re-verifies the cached file under a non-write/non-delete handle, and keeps that handle until the child exits. The child is started without a shell. This avoids locking `node_modules` while an MCP session remains active. The client activates the fixed `palladin-runtime-companion.exe` AppContainer alias and the companion talks to the packaged LocalService broker. On Linux the dispatcher reads only the `PT_INTERP` header of its own Node executable and selects the exact x64 or arm64 glibc or musl package; unknown libc loaders fail before package resolution. There is no TypeScript credential implementation, `PATH`, runtime download, cross-libc, or plaintext fallback.

The native runtime keeps these concepts separate:

- an API key belongs to the organization and may be shared by multiple Agents;
- every Agent has its own `agentId`, X-Wing encryption private key, and Ed25519 private key;
- public profile files contain only the API host, opaque secret references, Agent ID, public keys, and integrity commitments/signatures.

A small trust state in OS secure storage commits the complete public registry. Each profile config is committed by the registry and signed by that Agent's signing key: Ed25519, or the hybrid Ed25519 + ML-DSA-65 key once the Agent has registered it (profile schema 4). The runtime verifies this chain before reading any Agent private key or organization API key. Public recovery metadata cannot authorize a secret deletion unless its digest is pinned by an in-progress secure-store transition.

The macOS Hardened build uses a provisioned Data Protection Keychain access group. Items are non-synchronizable and `AfterFirstUnlockThisDeviceOnly`. Agent operations do not show an operating-system approval prompt and keep working while the screen is locked, so a remote Agent can run with nobody at the Mac after its first unlock since boot; any process of that user can launch the intact signed runtime and act as the Agent within its backend grants. From 0.0.18, items without a user-presence requirement written by 0.0.14 or earlier, including shared trust state and the browser host identity, and Agent identities, are upgraded in place the first time the runtime reads shared state while the Mac is unlocked; run `palladin agents list` once after upgrading, and `palladin browser status` and `palladin doctor` to check. An interrupted upgrade resumes on the next run. Identity items created by 0.0.9–0.0.13 require user presence, are never changed silently, and must be paired again. Homebrew Node, an unsigned clone, and a differently signed fork do not have the entitlement. An unsigned development binary fails closed and does not fall back to Login Keychain, a file, or an environment variable.

The Windows Hardened tier is under development and is not part of the first public release. It requires a separately signed system bootstrapper; the npm package never performs privileged installation. A source build using Windows Credential Manager outside the broker boundary reports `Convenience`, never `Hardened`.

The [Code signing policy](CODE_SIGNING_POLICY.md) describes the proposed SignPath Foundation route for a later Windows release. No Windows package is currently released or signed by the Foundation.

Linux Secret Service is Convenience because it cannot distinguish two processes under the same UID. Previously published npm-only Linux releases use that boundary. The official Hardened distribution requires an authenticated DEB/RPM, a non-root broker and a dedicated Agent account; npm alone is insufficient. Hardened is the default: when any part of a Hardened installation is present, the client and worker require it and fail closed if it is unusable, never falling back to Convenience. On a host with no Linux Hardened installation at all, for example a hosted AI sandbox without root, the npm client uses Convenience automatically: identity is stored in owner-only files under `~/.palladin-secrets` that any process of the same user can read, `doctor`/`status` report `Convenience - automatic`, and pairing declares `keyProtection: convenience` so the approving user sees it before approving. `PALLADIN_KEY_PROTECTION=convenience` requests Convenience explicitly for a non-Agent account; `PALLADIN_KEY_PROTECTION=hardened` requires Hardened and never uses Convenience. See [Linux installation and release status](packaging/linux/README.md).

For `0.0.9`, the product owner directed publication before the [first-release adversarial matrix](security/adversarial/first-release-manifest.json) and [physical lifecycle workflow](.github/workflows/first-release-lifecycle.yml). These checks are pending and are not claimed as passed. Publication still requires signed and notarized macOS, exact native and npm artifact checks, KMS-signed policy, provenance, CI, and clean registry smoke tests. Physical lifecycle QA after publication covers installation, Agent enrollment, MCP use, concurrent use, repair, reinstall, purge, and uninstall; any fixes require a new version. Upgrade, downgrade, and forward rollback require a prior functional release and remain in the [later-version lifecycle gate](.github/workflows/platform-lifecycle.yml).

| Linux target | Official Hardened path |
|---|---|
| Supported glibc/systemd x64/ARM64 host or VM | Verified system package and dedicated Agent UID; see the exact distro matrix and acceptance/publication status in the Linux runbook |
| musl/Alpine, OpenRC, application containers | No Hardened path; without a Hardened installation the npm client uses Convenience automatically |

## Installation

`@palladin/cli@0.0.9` is the first public, installable CLI release. Its five platform packages and the CLI passed registry and public-install smoke tests. Earlier platform-only candidate versions remain unchanged, but should not be installed as a complete CLI.

On macOS, install the current release:

```bash
npm install --global @palladin/cli
palladin doctor
```

Windows runtime packages are not part of `0.0.9`; the CLI cannot run there yet.

On Linux, follow the [Hardened system installation](packaging/linux/README.md) before using credentials. That runbook distinguishes prepared distribution from published artifacts; older npm-only releases are not Hardened. Administrator installation and dedicated-account authorization are explicit steps. npm never installs a system service or elevates privileges. Existing Convenience profiles remain untouched; the runbook provides an explicit new-enrollment transition.

No package uses `preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, or `postprepare`. npm installs the matching prebuilt platform package; it does not download or compile a binary during installation.

### npm installation policy

- A global install is the recommended stable CLI setup: `npm install --global @palladin/cli@<exact-version>`.
- A project-local exact dependency is supported; invoke it with `npm exec -- palladin doctor` or the project script runner.
- `npx` is supported only with an explicit immutable version, for example `npx --yes @palladin/cli@<exact-version> doctor`. Do not use an unpinned tag for a credential-handling tool.
- `--omit=optional` is unsupported because the native runtime is an optional platform dependency. Offline installs require the launcher and its matching platform tarball to exist in the configured npm cache or proxy.

All three modes run the same script-free launcher and exact platform package. They do not change where native public state or OS-protected secrets live.

### Updating

When a newer version is available, the CLI prints one line on stderr after a command, and the MCP server adds one separate text block to a tool result, but never to the result of another MCP server. Commands with `--json` or `--quiet`, `exec`, `fill` and `inject` print nothing, and exit codes do not change. To install the new version, run this in your own terminal:

```bash
palladin update
```

The command shows both versions and installs only after you type the new version number. There is no option that skips this question. Without a terminal, or when an AI agent or CI runs the command, it changes nothing; an agent can only tell you that an update exists. This guards against an agent that updates on its own initiative. It is not a security boundary against a process of the same user, which can run npm directly.

Before switching, the CLI installs the new version into a temporary directory without install scripts and verifies:

- the Sigstore provenance of the CLI and platform packages: this repository's release workflow at the tag of that exact version, bound to the package digest;
- the signed release manifest, with the public key of the version you already run, and the runtime file hashes;
- that the new version starts and is newer than the installed one.

If any check fails, the installed version stays in use. If the new version fails after the switch, the previous one is restored.

| Installation | `palladin update` |
| --- | --- |
| Global npm installation | Replaces the package directory. |
| Directory named after the version, started through a symbolic link | Adds a directory for the new version and switches the link. The previous version remains. |
| Project dependency, `npx`, other package managers, no write access | Changes nothing and shows the right instruction. |
| Linux DEB or RPM | Changes nothing. An administrator installs the matching signed package. |

Agent profiles are not changed. If the Chrome host was installed for the default Chrome profile, the update installs it again for the new version; for a custom `--chrome-user-data-dir`, run `palladin browser install` again yourself. Restart Chrome, MCP servers and AI agents afterwards, because running processes keep using the previous version.

The update needs npm 10 or newer, whose Sigstore verifier it uses, and direct access to `registry.npmjs.org`. The version check runs at most once a day in a separate process and sends no account, Agent or Vault data. Set `PALLADIN_NO_UPDATE_CHECK=1` to turn off the check and the messages.

### Keep the npm CLI and a macOS development launcher side by side

Install the exact `0.0.10` npm preview in a user-owned prefix and expose the published CLI as `palladin`:

```bash
release_prefix="$HOME/.local/opt/palladin-cli/0.0.10"
mkdir -p "$HOME/.local/bin"
npm install --global --prefix "$release_prefix" --ignore-scripts @palladin/cli@0.0.10
ln -s "$release_prefix/bin/palladin" "$HOME/.local/bin/palladin"
palladin --version
```

`$HOME/.local/bin` must be on `PATH`. Review an existing `palladin` launcher before replacing it. On macOS, install the source development launcher as `palladin_debug` using the command below. The two commands select different executables; they do not isolate Agent profiles, native public state, or OS-protected secrets under the same system user. Run state-changing acceptance tests under a separate OS test account. For a newer npm preview, install its exact version in a new prefix and repoint only `palladin` after verifying it.

An active MCP process keeps the native version it started with. Updating npm changes subsequent launches. Every npm launch verifies the immutable Ed25519-signed release manifest bundled with the CLI, including the exact package, version, source commit, client hash and worker hash. The native process independently verifies the actual worker image before opening identity. Linux measures `/proc/self/exe`; macOS also requires the exact Developer ID, identifier and Data Protection Keychain entitlements. Direct macOS launches rely on that independently enforced Apple signature and provisioning boundary. Windows additionally verifies Authenticode and uses its verified runtime cache.

The manifest has no expiry, remote allowlist, minimum-version floor or renewal requirement. CLI startup never fetches a release policy; the separate [update check](#updating) reads only the latest version number and never blocks a command. A correctly signed installed release continues to work when the release infrastructure is unavailable. We cannot remotely disable an already installed vulnerable release; security advisories and an explicit `palladin update` are the recovery path. Linux Convenience does not protect against a same-user attacker replacing the launcher or removing its own checks. Native Hardened storage boundaries remain independently enforced. Linux Hardened packages include the signed manifest at the root-owned `/usr/lib/palladin/runtime/release-signature.json`; the broker verifies its worker through an open descriptor and forwards the verified envelope to that same worker.

Node.js 20.5 or newer and npm 9.7.1 or newer are required. Older npm versions do not reliably enforce the Linux `libc` package filter and are unsupported because they may install both glibc and musl optional packages. npm 9.7.0 is excluded because that release shipped an invalid executable manifest.

For source development, run the Rust CLI directly:

```bash
cd runtime
cargo run -p palladin-cli --features local-development -- doctor
```

On macOS, use the repository development launcher for commands that open local
Agent state. Its one-time offline bootstrap creates a local-only code-signing
identity; macOS may request approval for that trust setting once. The first build
also installs an owner-only helper with a stable binary hash. Changing debug
runtimes use that unchanged helper for Login Keychain access because current
macOS versions do not track a non-Apple signer by its stable Designated
Requirement. Every later run verifies both signatures before it starts:

```bash
./packaging/macos/scripts/development-runtime.sh run -- doctor
./packaging/macos/scripts/development-runtime.sh install-launcher "$HOME/.local/bin/palladin_debug"
```

An existing source installation needs one explicit authorization migration after
the first helper build. macOS can show one dialog per existing Palladin item;
approve each one-time read. The stable helper copies each value only in memory
to its versioned Keychain service, and a separate noninteractive process verifies
the migrated copy:

```bash
./packaging/macos/scripts/development-runtime.sh migrate-keychain-access
```

Pass `--force` to `install-launcher` only after reviewing an existing launcher.
The identity remains Convenience-tier and is deliberately rejected by the
Developer ID release/notarization path. See [the macOS packaging runbook](packaging/macos/README.md).

The npm dispatcher is not a fallback development runtime. It intentionally fails if its signed platform package is absent.

### macOS Keychain prompt

If macOS says that `node` wants to access confidential information in Keychain, stop the process. A legacy development build is running. A supported package invokes the signed `PalladinRuntime.app`; Node itself must never request Keychain access. Run `palladin doctor` from an exact-version installation and verify the reported runtime before connecting an Agent.

## Connect an Agent

Create a local Agent identity:

```bash
palladin init
```

Release builds are pinned to the exact Palladin production and staging API origins. Connect using the organization API key from a masked prompt:

```bash
palladin connect --host https://api.palladin.io
```

Literal HTTP loopback origins are available only in an explicitly compiled source-development build:

```bash
./packaging/macos/scripts/development-runtime.sh run --local-development -- connect --host http://127.0.0.1:5000
# Or, after install-launcher on macOS:
palladin_debug --local-development connect --host http://127.0.0.1:5000

# On other development platforms:
cd runtime
cargo run -p palladin-cli --features local-development -- connect --host http://127.0.0.1:5000
```

Automation must pass the key through protected standard input:

```bash
secret-provider | palladin --id build connect --api-key-stdin --host https://api.palladin.io
```

API keys in argv or environment variables are rejected. Connecting a second profile with the same organization API key reuses one organization credential while preserving distinct Agent keypairs.

## Commands

| Command | Description |
|---|---|
| `palladin init` | Create the default local Agent identity. |
| `palladin connect` | Connect using a masked organization API-key prompt. |
| `palladin status` | Show the selected Agent registration state. |
| `palladin update` | Show the installed and latest versions and install the latest one after the user confirms it in a terminal. See [Updating](#updating). |
| `palladin doctor` | Report platform, storage boundary, and unsafe environment state without opening identity. |
| `palladin agents list` | List local Agent profile aliases. |
| `palladin agents create <name>` | Create another local Agent identity. |
| `palladin agents rename <old> <new>` | Rename an alias without moving secret slots. |
| `palladin agents delete <name>` | Delete an identity; retain a shared organization credential while another Agent references it. |
| `palladin --id <name> disconnect --purge --confirm` | Explicitly remove one Agent identity and retain its shared organization credential while another Agent references it. |
| `palladin search <query>` | Search metadata visible to the Agent. |
| `palladin get <vaultId> <entryId>` | Intentionally return a granted credential to the operator. |
| `palladin exec <vaultId> <entryId> -- <program>` | Run an allowlisted program with delivered values in a sanitized child environment. |
| `palladin inject <vaultId> <entryId> --provider extension --target-tab-id <id> --page-url <URL> --form-json <JSON>` | Use the code-enabled authenticated Chrome extension route on macOS, or Chrome/Chromium on Linux Convenience, and bind a framework-prepared operation to one exact WebExtensions tab. Other providers and platforms fail closed before profile, grant, or credential access. Release acceptance remains gated on the signed/notarized package and real Chrome E2E. |
| `palladin fill <vaultId> <entryId> --channel hermes\|playwright --origin <https-url>` | Return the login fields of one granted Entry to a Hermes or Playwright browser process for an origin of the Entry domain. |
| `palladin mcp serve` | Serve Palladin tools over MCP stdio. |
| `palladin --id <profile> mcp serve --entry <id> --vault <id>` | Serve the tools of one stored MCP server under their own names. |
| `palladin security upgrade` | Explicitly migrate pre-production schema v2 state and secret slots to integrity-bound schema v3. |
| `palladin security legacy-status` | Inspect legacy TypeScript state without opening config or private-key contents. |
| `palladin security legacy-cutover --confirm-pre-production-reset` | In a dev build, archive legacy TypeScript profiles and generate fresh native X-Wing/Ed25519 identities. |
| `palladin security legacy-cleanup <cutoverId> --confirm` | In a dev build, delete the archived TypeScript files and exact legacy OS credential entries after every fresh Agent is enrolled. |
| `palladin purge --confirm` | Explicitly remove native profiles and their known secret slots in standalone tiers; Linux Hardened requires the root-owned administrative purge. |

## Pre-production TypeScript cutover

Legacy TypeScript builds stored an organization API key in plaintext `config.json` and could store exportable Agent keys in Login Keychain, Credential Manager, Secret Service, environment variables, or `0600` files. Treat every identity and organization key used by those builds as potentially exposed.

The native cutover does not import any old private key, API key, `agentId`, host, grant, or config value. It reads only bounded registry metadata and filesystem metadata, atomically archives `.palladin` or the earlier `.claw-vault` root, and creates a fresh X-Wing/Ed25519 identity for every validated profile alias. Unknown files, links, unsafe permissions, ambiguous roots, malformed registries, and alias collisions fail before cleanup.

This workflow is intentionally available only in pre-production/dev builds:

```bash
palladin doctor
palladin security legacy-status
palladin security legacy-cutover --confirm-pre-production-reset

# Create one new organization API key in the existing Palladin panel, then repeat for every profile.
new-key-provider | palladin --id <profile> connect --api-key-stdin --host https://api.palladin.io

# After every fresh Agent is approved, use the exact ID printed by legacy-cutover.
palladin security legacy-cleanup <cutoverId> --confirm
```

Cleanup uses a deletion-only OS credential adapter for the historical `palladin` and `claw-vault` services. It has no API that can read secret bytes. If deletion is interrupted, the archive remains and the same command resumes idempotently. Cleanup is refused until every planned fresh profile has a new backend `agentId`.

Finally, revoke the old shared organization API key and deactivate the old Agents in the existing panel. Local deletion cannot revoke backend Agents or guarantee erasure from SSD snapshots, backups, or a parent shell. Legacy environment-variable names are reported by `doctor`; their values are never read or printed, and the operator must unset them manually. No migration or cleanup runs from npm installation, update, uninstall, or any lifecycle hook.

## MCP configuration

```json
{
  "mcpServers": {
    "palladin": {
      "command": "palladin",
      "args": ["mcp", "serve"]
    }
  }
}
```

Every tool call requires `profile`, the local Agent alias selected by the user:

```json
{"profile":"example-agent","query":"example.com"}
```

One MCP server supports multiple profiles. The caller remembers its selected alias
and API host in trusted Agent/workspace memory and passes the same `profile` across
discovery, credential use and approval retries. The server never switches a shared
active profile or falls back to the machine default. Existing profiles use their
own saved API host and identity; the Agent must be active before credential use.

MCP contract v2.0 makes `profile` required. Remove `--id` from older server launch
commands and restart the MCP connection to reload its schemas after updating the
runtime/plugin. `--id` remains the CLI selector. New `pair_agent` calls use the
server's `--host` option (production by default); confirm that environment before
pairing and remember the resulting assignment. Never auto-pair to repair a failed
request or store credentials in Agent memory.

On Linux Hardened, the administrator's UID-to-profile mapping additionally limits
which `profile` the caller may request. The authenticated broker passes that
assignment internally; each tool still requires an explicit matching profile.
It is an authorization constraint, never a missing-argument default.
Windows Hardened binds each operation's Windows Hello consent to that call's
validated profile, including separate profiles within an MCP batch.

| Tool | Behavior |
|---|---|
| `pair_agent` | Pair the explicitly selected profile through owner approval in the browser. |
| `search_entries` | Search metadata without returning secret values. |
| `get_credential` | Intentionally return a granted value; TOTP fields return only the current code. |
| `exec_with_credential` | Execute without returning child stdout/stderr to the model. |
| `inject_credential` | Invoke the same native Inject service as the CLI, through the authenticated extension provider, without returning the credential to the model. MCP contract v1.1 adds the paired `targetTabId`/`targetUrl` routing hints. |
| `report_credential_stale` | Report a stale credential without sending its value. |
| `mcp_servers` | List the remote MCP servers that the Agent can discover. |
| `mcp_tools` | List the tools of one server that the grant covers. |
| `mcp_call` | Call one of these tools without returning the credential of the server. |

## Credential delivery methods

`get`, `exec`, `inject` and the browser channels `hermes` and `playwright` are grant-controlled
ways to deliver one approved Entry. The grant method bits follow the protocol GrantMethods
registry: Get = 1, Exec = 2, Inject = 4, Call = 8 (MCP servers only), Hermes = 16 and
Playwright = 32. A granular grant may approve any non-empty set of 1, 2, 4, 16 and 32; a FULL grant
may also approve Call and still delivers its credential methods. Unknown bits fail closed. Each
delivery requests exactly one method. They use
the same request, approval, expiry, usage-limit, and audit lifecycle, but have different output
contracts. The approving user chooses which methods a grant allows; the runtime cannot silently
substitute a method that was not granted.

GRANULAR delivery opens one exact per-Entry grant envelope. FULL delivery instead receives one
`AgentWrappedVaultKey` for the grant together with the requested Entry's current encrypted key and
MemberSecret. The complete 32-byte Vault key is sealed to this Agent's encryption key and bound to
the Organization, Vault, Grant, Agent access epoch, recipient key version/fingerprint and Vault-key
version. It is opened only inside the native Rust crypto boundary, zeroized after deriving the Entry
key, and never crosses into the Node launcher, MCP result, child process or browser extension.
Credential responses carry the authoritative `grantType`; the runtime rejects a missing,
unknown, or material-mismatched discriminator and never reconstructs it from response shape.

### `get`: return an approved value

Use `get` when the caller genuinely needs the selected value rather than only the result of an
operation performed with it:

```bash
palladin get <vaultId> <entryId>
palladin get <vaultId> <entryId> --field password
palladin get <vaultId> <entryId> --field-id <publicFieldId>
```

The CLI writes a secret-bearing JSON result to stdout. Without a selector it returns the granted
credential payload; `--field` selects a field by label and `--field-id` selects a custom field by
its public identifier. A selected TOTP field returns only the current short-lived code and expiry,
never the TOTP seed. The equivalent MCP tool is `get_credential`.

This is an intentional plaintext output boundary. CLI prints a warning to stderr unless `--quiet`
is set; `--quiet` suppresses only the warning and does not change the secret-bearing stdout result.
An MCP result becomes available to the calling Agent and may enter its model context, provider
retention, session transcript, or observability tooling. Do not send `get` output to logs, shell
history, command-line arguments, temporary files, analytics, or an untrusted caller. Prefer `exec`
or `inject` when the workflow needs to use a credential but does not need to receive its value.

`get` still requires an active grant that includes the `Get` method, observes the grant's expiry and
remaining-use limit, and records successful delivery in the audit trail. Script Entries remain
`exec`-only and payment-card Entries remain `inject`-only regardless of the requested grant flags.

### `exec` and `inject`: use without returning the value

- `exec` maps approved fields into a sanitized child process. Over MCP, child stdout and stderr are
  withheld and the tool returns only the exit status.
- `inject` sends approved fields to an authenticated provider and returns a value-free outcome.
  Unsupported providers fail before credential delivery; values are never forwarded to an unauthenticated provider.
- A passkey Entry is Inject-only: `get` and `exec` refuse it with access `inject-only`. Prepare the
  page first (close cookie or consent dialogs, find the site's passkey button). `inject` then arms the
  exact target tab for 2 minutes and the Agent clicks the passkey button. The runtime checks the page
  origin and rpId against the Grant, signs the first matching WebAuthn request in its own process and
  returns only `signed-in`; the private key never leaves palladin-crypto and the assertion goes only to
  the extension. Navigation, a timeout or another requested credential ends the attempt without a
  signature; a Grant use is spent only once the page sent a matching request. The CLI waits for the result;
  MCP returns `armed` at once and the next `inject_credential` call for the same Entry returns it.

### `fill`: Hermes and Playwright browser channels

```bash
palladin fill <vaultId> <entryId> --channel hermes --origin https://login.example.com
palladin fill <vaultId> <entryId> --channel playwright --origin https://example.com/login --no-wait
```

`fill` makes one delivery with the Hermes (16) or Playwright (32) grant method and writes a
secret-bearing JSON object to stdout:

```json
{ "entryId": "…", "origin": "https://login.example.com", "username": "…", "password": "…", "totp": { "code": "123456", "expiresIn": 21 } }
```

The fields are those Inject delivers: username, password and the current TOTP code. Notes and the
TOTP seed are never returned; `username` and `totp` are omitted when the Entry has none. Before it
releases any value, the runtime applies the Inject origin rule to the authenticated Entry domain:
the origin must use HTTPS and its host must equal the domain or be a subdomain of it. A mismatch, an
insecure origin or an Entry without a URL fails without output. The origin never reaches the
server; the audit trail records only the channel. Only `key` and `credential` Entries with a URL
can use the channels, and an older runtime cannot open a GrantPayload v5 grant, so update the Agent
before approving Hermes or Playwright.

`fill` takes the same `--reason`, `--wait`, `--no-wait`, `--poll-interval` and `--progress` options
as `get`; without a grant it requests access for the selected channel. There is deliberately no MCP
tool for `fill`. The Hermes browser-vault backend in `plugins/hermes-vault/palladin/` uses one
`fill --channel hermes` call per login; Hermes restricts the item to the Entry origin. It lists only
Entries whose URL domain is in the profile setting `vault.palladin.domains` (for example
`domains: [github.com]`); `hermes palladin pair` reminds you when the list is empty.

## Security notes

- Release origins are pinned to exactly `https://api.palladin.io` and `https://api.stage.palladin.io`; development HTTP accepts only literal `127.0.0.1` or `[::1]` with an explicit port.
- Pairing approval URLs accept exactly `https://panel.palladin.io` for either API origin during the promotion in which both API names alias the same backend. The production API retains legacy `https://palladin.io`, and the staging alias retains legacy `https://stage.palladin.io`; the legacy origins are not interchangeable. The exact pairing path/ID and query, fragment, userinfo and port restrictions remain enforced. Remove the staging-to-panel transition mapping before provisioning an independent staging backend.
- Hardened builds and present Hardened installations never fall back to file or environment storage. Only the npm Linux client on a host without any Hardened installation, or with an explicit `PALLADIN_KEY_PROTECTION=convenience`, uses owner-only Convenience files that any process of the same user can read; pairing declares it to the approving user.
- The organization API key and private keys are never child-process environment variables.
- `exec` uses no implicit shell, rebuilds the child environment from an allowlist, and supplies null stdin.
- Browser injection never accepts a caller-controlled CDP endpoint, executable script, arbitrary browser command, or secret-bearing argument. The Rust runtime resolves a verified global Form Discovery Map for MCP; only an explicit CLI `--form-json` caller may supply a bounded, value-free fallback definition. A browser framework passes a WebExtensions `targetTabId` together with its exact HTTPS URL snapshot; these are untrusted routing hints, not authorization. The macOS Chrome extension route authenticates both encrypted transport hops, resolves and pins that exact tab/document after granted delivery so approval waits cannot age its handles, then re-checks the same tab/document, HTTPS and the encrypted Entry domain before delivery.
- The npm launcher has no third-party JavaScript runtime dependencies. Its only production dependency is the exact-version platform package.
- Removing the npm package never deletes identity. Purge is always an explicit native command.

## Browser providers

`Inject` has an Open/Closed provider boundary. The native runtime owns grant delivery and
credential decryption; provider adapters own only browser navigation/fill and return a value-free
outcome. Adding another agent browser does not change the grant, crypto, CLI, or MCP core.

| Provider | Receiver | Extension required | Secret transport |
|---|---|---:|---|
| `extension` | The existing Palladin Chrome extension | Yes — the same user-autofill extension | Two authenticated encrypted hops: CLI↔Rust host and Native Messaging host↔extension |
| `playwright` | Disabled historical development wrapper | No | None — its old private-pipe flag is rejected before profile, grant, or credential access |
| `agent-browser` | `@palladin/agent-browser-mcp` public navigation proxy | No | None — `inject_credential` fails closed before grant/runtime/secret-bearing daemon commands |

The extension provider uses the same Palladin extension rather than a provider-specific extension.
On macOS, `palladin browser install` provisions the host identity in OS secure storage and installs
the shared Google Chrome host `io.palladin` for both source-development and release builds.
Both the store and development extensions can intentionally use either runtime. Running
`browser install` selects that executable for subsequent Chrome connections; installing another build replaces this selection.
The host name does not attest the runtime build or upgrade its secure-storage guarantees.
Both build modes compile the same exact extension-origin allowlist;
there is no runtime flag, backend value, or extension payload that can switch the host identity
or add an allowed origin.
Installation and uninstallation also remove the retired `io.palladin.browser_bridge` and
`io.palladin.debug` manifests. Older debug extension artifacts must be rebuilt to use
`io.palladin`; there is no automatic fallback to a second host.
The extension connects automatically and stores no host key, fingerprint, or pairing state.
`palladin browser status` reports the manifest and OS-secured host authorization.
On Linux the host is supported only when the runtime uses Convenience key protection, either
automatically on a host without any Linux Hardened installation (for example a hosted AI sandbox
that runs its own browser) or through an explicit `PALLADIN_KEY_PROTECTION=convenience`. Without `--chrome-user-data-dir`, `browser install` writes the manifest to
`~/.config/google-chrome/NativeMessagingHosts` and `~/.config/chromium/NativeMessagingHosts` for
each of those browser directories that already exists (home is taken from the account database,
not `$HOME`); if neither exists, start the browser once or pass the option below. Chrome starts a
Native Messaging host with its own environment, so the manifest points to an owner-only launcher
`~/.palladin/chrome-native-host` that passes the public signed release policy and then `exec`s the
exact npm worker image. The launcher repeats `PALLADIN_KEY_PROTECTION=convenience` only when
`browser install` itself ran with that explicit request; after an automatic selection it unsets the
variable, so the Chrome-started worker selects the tier again and still fails closed if a Hardened
installation appears later. It never writes `hardened`. Run `browser install` again after upgrading
the CLI or changing the key-protection selection; until then `browser status` reports the host as
not installed. Under Linux Hardened every
`browser` command fails closed because the dedicated Agent account does not run the user's browser.
Windows, Firefox, Safari, and other Chromium browsers remain unsupported.
Chrome started with `--user-data-dir`, such as an OpenClaw-managed browser, reads Native Messaging
manifests only from that directory. Run `palladin browser install --chrome-user-data-dir <absolute path>`
(and pass the same option to `status` or `uninstall`) to install the identical manifest there; the
directory must already exist, be owned by the current user, and contain no symlinks. The origin
allowlist, host identity, exact tab/URL probe and grant approval are unchanged. Restart that browser
after installing so the extension reconnects. This connects the extension only: Inject still needs the
exact WebExtensions tab ID, which OpenClaw's managed `openclaw` profile does not report, so Agent Inject
from that profile remains unsupported. Tab routing is identical on Linux: a browser framework that
knows the WebExtensions tab ID passes `--target-tab-id`/`--page-url` (MCP `targetTabId`/`targetUrl`),
and a Chrome DevTools target ID is not a WebExtensions tab ID. A sandbox Chrome such as
`--user-data-dir=/home/box/chrome-profile/Fork-2` needs `browser install --chrome-user-data-dir`
with that directory. `uninstall` with this option still revokes the shared
host authorization for every Chrome profile.
The authenticated channel is verified when Inject begins; no Palladin account or profile in the
extension participates in that decision.

`palladin browser uninstall --confirm` revokes the OS-secured lifecycle token before deleting the host
key and manifest. Browser forwards hold a shared cross-process lease from the final token check
through the value-free response, while uninstall holds the exclusive lease through cleanup, so no
loaded session can finish after uninstall reports success. The post-prepare wait is derived from the
canonical five-minute grant window plus a 30-second margin; secret-bearing browser round trips stay
bounded to 60 seconds. The local AEAD payload also binds the minimum operation-lease/grant expiry as
a canonical `CLOCK_MONOTONIC` not-after; the host rechecks it under the shared lifecycle lease
immediately before writing to the extension, so queued socket ciphertext cannot outlive its grant.
The host allowlist includes the assigned Chrome Web Store origin
`chrome-extension://ecejlpkceehnckgenjafoppffmbmmagf/` and the development origin
`chrome-extension://hmljnknogdeonphikmeofcbkikmpokba/` in both debug and release builds
(product-owner decision 2026-09-25). These public extension identifiers are compiled platform trust configuration: the host must independently
constrain the caller rather than accept an ID from an extension payload. No beta origin is
allowed until a separate store item exists and its assigned ID is reviewed. Existing host
manifests need `palladin browser install` from the updated CLI again to install the list. The user explicitly trusts both Palladin identities; the development identity does not
attest store review or a signed extension artifact. All other origins remain rejected. This list
does not change extension host-name routing or the selected runtime secure-storage mode.

The host identity is a hybrid Ed25519 + ML-DSA-65 key and both local channels use an X-Wing
(ML-KEM-768 + X25519) key exchange (`palladin.inject-provider.v2`, `palladin.browser-host-ipc.v2`).
The earlier X25519/Ed25519 session was withdrawn without negotiation or fallback: after upgrading,
run `palladin browser install` again, which replaces the old Ed25519 host key with a fresh hybrid
key and revokes existing browser sessions, then reload the Palladin extension. A mismatched host,
CLI or extension fails with a request to update Palladin and reload the extension.

The local socket is only a rendezvous point. The CLI signs a fresh X-Wing handshake with the
OS-secured host identity, the host signs its response, and both derive independent directional
XChaCha20-Poly1305 keys. On macOS the host also dynamically validates that Google-signed Chrome
launched it and that Chrome supplied exactly one allowlisted origin before loading the identity.
On Linux it requires the same single allowlisted origin and checks that its direct parent runs
as the same user (all `/proc` UIDs) from an executable named `chrome`, `chromium`,
`chromium-browser`, `google-chrome`, or `google-chrome-stable`. Linux has no equivalent of the
macOS code-signing attestation, so this is a consistency check, not a security boundary: any
process of the same user can rename a binary and, in the Convenience tier, can read the host
identity files directly. The boundary there remains grant approval in the Palladin app, the
extension's exact tab/URL/origin checks, value-free outcomes, and the encrypted hops; the product
owner accepted this for Linux Convenience on 2026-12-03. The local socket uses the same
owner-only path and same-UID peer check (`SO_PEERCRED`) on Linux. That
specific browser-supplied origin binds the session handshake; another allowed extension's origin
cannot verify the same session. The existing single-host rendezvous remains unchanged. A
strict value-free `session.offer` announces the public host key only for the current port; the
extension keeps it in memory to verify the signed transcript. Windows, Linux Hardened, other Chromium browsers, Firefox, and Safari fail
closed until their platform-specific launch attestation and installation paths are implemented.
The reviewed Chrome/macOS trust boundary, accepted by the product owner on 2026-09-24,
is Google-signed Chrome plus its exact compiled extension origin, in both debug and release.
Chrome does not attest Web Store installation versus an unpacked extension that reuses the public
manifest key. Local installation/replacement of an extension with that same ID is outside this
boundary: such an extension can receive values from an approved Inject grant and can remove its
own page checks. Users must trust their local Chrome profile and installed extensions. Independent
store-artifact attestation remains future hardening, not a guarantee of this release. Runtime grant,
approval, secure-storage, release-signature and encrypted-transport checks remain mandatory. This
decision enables the macOS adapter; it is not evidence that a particular packaged build passed
installed-browser acceptance.

Codex, Claude, and other MCP clients are callers, not browser providers. They never receive a
dedicated extension or the credential value. The unshipped Node/Playwright adapters are disabled
fixtures: their hidden `--provider-transport-stdio` invocation is rejected by the Rust CLI in every
build. Provider identifiers are an open namespace rather than a catalog allowlist; execution fails
closed until the matching separately reviewed authenticated transport is registered. The CLI/MCP input never accepts a CDP URL,
remote-debugging port, Playwright WebSocket endpoint, unmanaged browser target, or plaintext pipe.

### Verified and Agent-defined form execution

The native Rust runtime first looks up a verified Form Discovery Map for the authenticated Entry
domain and selected provider. The catalog is global; candidate and observed maps are never executed.
A returned map is accepted only when its fingerprint, bounded action contract, provider identifier,
domain, and exact HTTPS origin validate locally. Login paths are data and may represent any locale or
site route; the contract contains no list of known URLs. Persisted login URLs omit query and fragment
data so one-time flow state or tokens cannot enter the catalog. When no verified map
applies, a CLI caller may prepare the public login surface with ordinary browser tools, inspect it,
and pass a complete, versioned, value-free form definition to `palladin inject --form-json` as a
fallback. MCP 1.1 `inject_credential` adds only exact-tab routing hints; it has no form argument and never accepts this
fallback.
The definition is an ordered list of one or more steps mapping schema-valid Entry field IDs to public
control locators, with a bounded click or press-Enter action and an optional next-step transition
expectation.

After a fallback form completes every declared Inject step, the native Runtime submits that
value-free definition to the global API as a `candidate`. The request uses the authenticated Agent
identity as provenance, strips query and fragment state from the current HTTPS URL, and never
contains field values. Candidate recording is best-effort after the completed Inject, is idempotent
for the same fingerprint, and cannot make the map executable; only the trusted catalog process may
promote it to `verified`.

The version 1 shape is `{"version":1,"steps":[...]}`. A verified map may use any schema-valid Entry
field identifier needed by the login flow. The runtime resolves only fields from the already
authorized credential and checks their value kind against the declared control before delivery.
Every step declares one `click` or `press-enter` submit action; every intermediate
step also declares `waitFor`. `--form-json` is a value-free CLI fallback; MCP 1.1 preserves the
backend-provided verified form map boundary and adds only the optional paired `targetTabId` and
`targetUrl` routing hints. Credential values are
retrieved, decrypted and forwarded only inside the native runtime.

The native runtime retrieves and decrypts only the approved values after the grant is active. The
selected provider validates each declared control, re-checks HTTPS and the authenticated Entry domain
before every fill/submit and after every transition, injects the values, and performs the declared
actions. It returns only a bounded result and leaves the authenticated browser session available to
the Agent. Missing, stale, ambiguous, hidden, or semantically invalid definitions fail closed; the
provider never guesses another form. A failed declared selector, control attestation, submit selector,
or transition invalidates that cached map and asks the API for a fresh revision for the next request.
If the API still returns the rejected version and fingerprint, a public rejection tombstone keeps
that exact revision unavailable while later requests continue checking for a replacement; a
concurrently stored higher version is neither removed nor overwritten by a delayed
response. Cache invalidation/refresh persistence failures are reported to the operator. A separately
validated CLI fallback form remains
available during transient map lookup transport/5xx failures, while invalid payloads, authentication,
and unsafe local cache/configuration errors still fail closed.
Origin mismatch and provider transport/browser failures keep their specific outcome and do not evict
a valid map. Palladin never retries a partially filled or submitted login automatically.

### Form Discovery Map cache

Verified maps are public and value-free. The native runtime stores them in
`~/.palladin/form-map-cache.json` with owner-only permissions and an LRU key scoped by API origin,
domain, and provider. Global maps are shared by local Agent profiles connected to the same
API origin. The default maximum is 100 entries. Configure it with the
owner-only `~/.palladin/runtime-config.json` file:

```json
{
  "formMapCache": {
    "maxEntries": 100
  }
}
```

`maxEntries` must be an integer from 1 through 500. Unknown properties, unsafe permissions, symbolic
links, malformed maps, or an out-of-range limit fail closed. Every cache read/update/invalidation is
serialized with the cross-process profile transaction lock. Active maps and rejection tombstones
share the same LRU capacity. Neither file contains credential values,
cookies, API keys, private keys, or decrypted vault data. Explicit full-runtime purge recognizes and
removes both files.

See [ADR 0005](runtime/docs/adr/0005-authenticated-inject-form-contract.md) for the contract and test
requirements. Caller-controlled CDP remains disabled under [ADR 0003](runtime/docs/adr/0003-browser-injection-boundary.md).

## Public local state

Convenience public state lives under `~/.palladin`. Linux Hardened public state lives in a broker-owned random principal namespace that is never derived from a reusable numeric UID. Both contain only profile aliases, opaque identity/organization references, host, Agent ID, public keys, signatures, SHA-256 commitments, public runtime configuration, and verified value-free Form Discovery Maps. Secret values and the small registry trust root remain in the selected secure store. `PALLADIN_HOME` is rejected by identity-opening commands.

## Development

```bash
npm ci --ignore-scripts --workspaces=false
npm run lint
npm run build
npm test

cd runtime
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

cd ..
dotnet restore --locked-mode runtime/contracts/dotnet/Palladin.ContractGate/Palladin.ContractGate.csproj
dotnet run --no-restore --project runtime/contracts/dotnet/Palladin.ContractGate/Palladin.ContractGate.csproj -- runtime/contracts/v1
```

Every pull request runs two stable required contexts:

- `CI Gate` aggregates the Node.js matrix, minimum supported npm selection tests, Rust formatting and linting, the full Rust workspace, and the frozen TypeScript/Rust/.NET contract consumers.
- `Native Platform Gate` aggregates native Apple Silicon, Windows x64, Windows ARM64, Linux glibc x64/arm64, and Linux musl x64/arm64 builds and smoke tests. Intel macOS is deferred until a native first-install lifecycle gate and physical acceptance tests pass. A supported target cannot be skipped by a path filter.

The repository is public under [Apache-2.0](LICENSE). See [NOTICE](NOTICE),
[third-party notices](THIRD_PARTY_NOTICES.md), and the
[trademark policy](TRADEMARKS.md). Signed release artifacts are not produced by
public pull requests. `macOS Signed Release Gate` and `Windows Signed Release
Gate` are separate owner-dispatched workflows that sign only an exact commit
already reachable from `main`, then install and execute the resulting artifacts
on native CPU runners. They must be green for a signed release, but are not
pull-request branch-protection contexts.

### Agent-host Node environment

The official npm launcher adapts the environment for its verified native child in both CLI/MCP and private-provider entry points. It does not forward `NODE_OPTIONS` or `NODE_EXTRA_CA_CERTS`, including empty values (case-insensitive names on Windows). OpenClaw, Codex and other hosts can therefore retain valid Node settings without requiring a special Palladin prompt or command prefix. The parent process environment is unchanged.

This adaptation happens after Node starts; it does not prevent Node startup hooks or make an untrusted host trustworthy. Invalid Node startup options can still prevent the launcher from starting. Native signature/image verification, protected storage, grants and approval checks remain authoritative. Other prohibited variables, including `NODE_PATH`, native loader/TLS overrides and key/root overrides, are still forwarded to the native rejection checks. Direct native executable invocation retains the strict environment contract and requires a clean environment.
