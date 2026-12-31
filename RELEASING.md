# Palladin CLI release runbook

Palladin Agent is a public repository and a security-sensitive credential runtime. Releases are built, signed, verified, and published by owner-authorized GitHub Actions workflows. Publishing from a laptop or with a long-lived npm token is forbidden.

The product owner and only release approver is `@patryk-roguszewski`. A release is not complete until every verification below passes and the GitHub release is immutable.

Installed clients verify a new release in `palladin update` against the workflow files `release-meta.yml` and `release-platforms.yml`, the tag `v<version>` and the manifest public key they already carry. Renaming a workflow, changing the tag format or rotating that key makes installed versions refuse the update; users then need a manual npm installation.

## Owner-authorized 0.0.28 official release with deferred manual QA — 2026-12-31

0.0.28 is released from `main` after #269 (CVT-865): every audited MCP tool call carries its tool name and arguments sealed to the Vault members (`mcp-call-details/v1`), `palladin-crypto` is pinned to its release tag `v0.28.0`, and `zbus` is updated to 6.11.1 for RUSTSEC-2026-0740. On 2026-12-31 the product owner explicitly approved, in the coordinating session, publishing 0.0.28 on `latest` with deferred manual adversarial and physical lifecycle QA for this version only, because production has no users yet and the release is tested live after publication; finalization works like 0.0.27. The product owner also decided that GitHub release notes do not mention the deferred QA, for 0.0.28 and, corrected retroactively, for the earlier releases; the finalization workflow therefore no longer writes that sentence. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.29 and later receive no exception.

## Owner-authorized 0.0.27 official release with deferred manual QA — 2026-12-29

0.0.27 is released from `main` after #263 and #258: `palladin fill --channel hermes|playwright` delivers a Credential to the Hermes and Playwright channels, `palladin-crypto` is pinned to its release tag `v0.25.0`, and the CLI updates itself with one confirmed command (CVT-947). On 2026-12-29 the product owner explicitly approved, in the coordinating session, publishing 0.0.27 on `latest` with deferred manual adversarial and physical lifecycle QA for this version only, because production has no users yet and the release is tested live after publication; finalization works like 0.0.26 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.28 and later receive no exception.

## Owner-authorized 0.0.26 official release with deferred manual QA — 2026-12-19

0.0.26 is released from `main` after #260 and #261 (CVT-865): the runtime calls stored MCP servers as Vault Entries without the credential leaving it, and `palladin-crypto` is pinned to its release tag `v0.22.0`. On 2026-12-19 the product owner explicitly approved, in the coordinating session, publishing 0.0.26 on `latest` with deferred manual adversarial and physical lifecycle QA for this version only, because production has no users yet and the release is tested live on staging after publication; finalization works like 0.0.25 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.27 and later receive no exception.

## Owner-authorized 0.0.25 official release with deferred manual QA — 2026-12-16

0.0.25 is released from `main` after #254 (CVT-838): an Entry of a type the runtime does not know, a discoverable Credit Card or a long Script description no longer aborts search for every Vault. On 2026-12-16 the product owner explicitly approved, in the coordinating session, publishing 0.0.25 on `latest` with deferred manual adversarial and physical lifecycle QA for this version only; finalization works like 0.0.24 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.26 and later receive no exception.

## Owner-authorized 0.0.24 official release with deferred manual QA — 2026-12-13

0.0.24 is released from `main` after #217 (CVT-690): the Agent encryption identity, `connect` enrollment and agent pairing move to X-Wing (`palladin-xwing-v1`), `pair` is removed, and the backend now rejects X25519-only enrollment, so users need this version to connect Agents. On 2026-12-13 the product owner explicitly approved, in the coordinating session, publishing 0.0.24 on `latest` with deferred manual adversarial and physical lifecycle QA for this version only; finalization works like 0.0.23 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.25 and later receive no exception.

## Owner-authorized 0.0.23 official release with deferred manual QA — 2026-12-08

0.0.23 is released from `main` after #247, #249 and #250: granular grants that carry `palladin.grant-payload.v3` deliver each granted custom field's Member label, so `exec --env AUTH_TOKEN=auth_token` selects custom fields by name; v3 is also accepted for Script references and Script package validation; Script references resolve custom fields stored by pre-CVT-684 mobile releases; `serde_json` is updated to 1.0.157 (RUSTSEC-2026-0649/0650); and the chrono/zbus maintenance exceptions run through 2026-12-31. On 2026-12-08 the product owner explicitly approved publishing it on `latest` with its signed Linux Hardened DEB/RPM packages and deferring only the manual adversarial and physical lifecycle evidence for this exact version, as for 0.0.22; finalization works like 0.0.22 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.24 and later receive no exception.

## Owner-authorized 0.0.22 official release with deferred manual QA — 2026-12-03

0.0.22 is released from `main` after #245: on a Linux host without any Linux Hardened installation the npm client selects Convenience automatically (an installed, preserved or unusable Hardened installation still fails closed and `PALLADIN_KEY_PROTECTION=hardened` requires Hardened), `pair-agent` prints the public-key hint shown on the approval page, `status` prints the Agent type, the browser host supports Google Chrome and Chromium on Linux under Convenience, and the plugin skill carries the default-authorization rules. As for 0.0.21, the product owner approved publishing it on `latest` with its signed Linux Hardened DEB/RPM packages and deferred only the manual adversarial and physical lifecycle evidence for this exact version; finalization works like 0.0.21 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.23 and later receive no exception.

## Owner-authorized 0.0.21 official release with deferred manual QA — 2026-12-02

0.0.21 is released from `main` after #241: `exec --env` names the selectable fields when a mapping fails and accepts environment-style names (`auth_token` for a field labelled `Auth token`) and top-level entry keys. As for 0.0.20, the product owner approved publishing it on `latest` with its signed Linux Hardened DEB/RPM packages and deferred only the manual adversarial and physical lifecycle evidence for this exact version; finalization works like 0.0.20 and the notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. Versions 0.0.22 and later receive no exception.

## Owner-authorized 0.0.20 official release with deferred manual QA — 2026-11-29

0.0.20 is released from `main` after #236: an explicit, opt-in Linux Convenience runtime for hosted AI sandboxes (`PALLADIN_KEY_PROTECTION=convenience`) and `keyProtection` declared at browser pairing. As for 0.0.19, the product owner approved publishing it on `latest` with its signed Linux Hardened DEB/RPM packages and deferred only the manual adversarial and physical lifecycle evidence for this exact version; `release-finalize.yml` publishes the GitHub release like 0.0.19 and its notes state that this QA remains pending. Keep all other gates mandatory. Do not claim deferred QA passed. This supersedes the 0.0.19 note for 0.0.20 only; versions 0.0.21 and later receive no exception.

## Owner-authorized 0.0.19 official release with deferred manual QA — 2026-11-26

0.0.19 carries the same runtime source as 0.0.18. The product owner approved publishing it on `latest` and making its signed Linux Hardened DEB/RPM packages publicly downloadable through the normal workflows, because the 0.0.18 tag forbids finalization and its packages remain in a draft release. As for 0.0.18, only the manual adversarial and physical lifecycle evidence is deferred for this exact version. Keep all other gates mandatory. Unlike 0.0.18, `release-finalize.yml` publishes the 0.0.19 GitHub release like 0.0.9: it verifies the complete asset set without the deferred reports and states in the release notes that this QA remains pending. Do not claim deferred QA passed. Versions 0.0.20 and later receive no exception.

## Owner-authorized 0.0.18 official release with deferred manual QA — 2026-11-26

The product owner explicitly approved publishing 0.0.18 on the normal `latest` channel, not as a preview, and deferred the manual adversarial and physical lifecycle evidence for this exact version; the owner will test the published package. 0.0.18 contains the macOS Keychain protection upgrade for locked screens (0.0.17), exact Inject routing across browser profiles and the exit of revoked browser hosts so extensions reconnect. Keep all reviewed-source CI, signing/notarization, KMS artifact bindings, attestations, provenance, native artifact tests and clean registry smoke tests mandatory, including verification of `@palladin/cli@latest`. Run `release-finalize.yml` for 0.0.18 only for its public meta-package and `latest` registry smokes; its `finalize` job is skipped, so the GitHub release stays a draft, because finalization requires the deferred reports. Do not claim deferred QA passed. Versions 0.0.19 and later receive no exception.

## Owner-authorized 0.0.16 test preview — 2026-11-24

The product owner explicitly approved publishing 0.0.16 preview, which adds `palladin browser install|status|uninstall --chrome-user-data-dir <path>` so a Chrome instance started with a custom `--user-data-dir` (for example an OpenClaw-managed browser) receives the identical Native Messaging manifest and can serve Agent Inject. The same version-bounded conditions as 0.0.15 apply: defer only manual adversarial and physical lifecycle evidence; keep all reviewed-source CI, signing/notarization, KMS artifact bindings, attestations, provenance, native artifact tests and clean registry smoke tests mandatory; publish with the `preview` dist-tag, preserve `latest=0.0.9`, keep the GitHub release draft and forbid `release-finalize.yml` for 0.0.16. Versions 0.0.17 and later receive no exception. Do not claim deferred QA passed. Correction (2026-11-25): this manual-QA deferral was recorded without the product owner's explicit approval, and the owner did not approve it retroactively; treat 0.0.16 as unverified.

## Owner-authorized 0.0.15 test preview — 2026-11-24

The product owner explicitly approved publishing and installing 0.0.15 preview, which stores macOS Hardened identity items as `AfterFirstUnlockThisDeviceOnly` so remote Agents keep working while the screen is locked; credential access is approved in the Palladin mobile app. For this exact version only, defer manual adversarial and physical lifecycle evidence. Keep all reviewed-source CI, signing/notarization, KMS artifact bindings, attestations, provenance, native artifact tests (including the unattended signed-client probe) and clean registry smoke tests mandatory. Do not claim deferred QA passed.

Publish with the `preview` dist-tag, preserve `latest=0.0.9`, keep the GitHub release draft, and forbid `release-finalize.yml` for 0.0.15. Later versions receive no exception from this 0.0.15 authorization. On 2026-11-24 the product owner separately extended only the Zbus 5 maintenance exceptions (RUSTSEC-2026-0370/0371/0372, CVT-677) through 2026-12-07 UTC; the rmcp and chrono exceptions keep their 2026-11-25 UTC deadline.

## Owner-authorized 0.0.14 test preview — 2026-11-23

The product owner explicitly approved publishing and installing 0.0.14 preview, which removes per-operation operating-system prompts from macOS Hardened so remote Agents such as OpenClaw run unattended. For this exact version only, defer manual adversarial and physical lifecycle evidence. Keep all reviewed-source CI, signing/notarization, KMS artifact bindings, attestations, provenance, native artifact tests (including the unattended signed-client probe) and clean registry smoke tests mandatory. Do not claim deferred QA passed.

Publish with the `preview` dist-tag, preserve `latest=0.0.9`, keep the GitHub release draft, and forbid `release-finalize.yml` for 0.0.14. Later versions receive no exception from this 0.0.14 authorization. The dependency exceptions in `deny.toml` keep their explicit deadlines; this preview does not extend them.

## Owner-authorized 0.0.13 test preview — 2026-11-18

The product owner explicitly approved publishing and installing 0.0.13 preview to fix inherited Node host settings for OpenClaw and other Agent hosts. For this exact version only, defer manual adversarial and physical lifecycle evidence. Keep all reviewed-source CI, signing/notarization, KMS artifact bindings, attestations, provenance, native artifact tests and clean registry smoke tests mandatory. Do not claim deferred QA passed.

Publish with the `preview` dist-tag, preserve `latest=0.0.9`, keep the GitHub release draft, and forbid `release-finalize.yml` for 0.0.13. Later versions receive no exception from this 0.0.13 authorization. The separately approved dependency exceptions retain their explicit deadlines in `deny.toml`; this preview does not extend them. Preserve local profiles when installing and do not enable the source debug runtime on the production macOS account.

## Owner-authorized 0.0.12 test preview — 2026-11-08

The product owner explicitly requested publishing 0.0.12 now so the current CLI can be tested before production rollout. This is a second, version-bounded preview exception alongside the historical 0.0.10 preview. Publish the exact 0.0.12 meta-package through the protected OIDC workflow with the `preview` dist-tag; do not change `latest` from 0.0.9 and do not run `release-finalize.yml` for 0.0.12. Keep its GitHub release as a draft.

Only the manual adversarial and physical lifecycle evidence gates are deferred for this exact version. Keep reviewed source, all required CI, exact platform packages, macOS Developer ID signing and notarization, KMS-signed artifact bindings, provenance, attestations, native artifact tests and clean npm registry smoke tests mandatory. Do not create placeholder QA reports or claim deferred tests passed. This historical authorization did not cover 0.0.11, 0.0.13 or later versions; the separate 0.0.13 authorization is recorded above.

Install the preview explicitly with `npm install -g @palladin/cli@0.0.12`. Source debug and production runtime state are not isolated on one macOS account in this version; test them under separate OS accounts. This preview authorization does not permit weakening runtime security or migrating existing profiles silently.

## Release invariants

- Release only a protected `vX.Y.Z` tag whose commit is reachable from `main` and has all required CI gates green.
- Use GitHub-hosted runners. npm trusted publishing does not support self-hosted runners.
- Pin every third-party GitHub Action to a full 40-character commit SHA and keep the readable version in a comment.
- Give build jobs `contents: read`. Grant `id-token: write`, `attestations: write`, or other write permissions only to the exact job that needs them.
- Publish directly with `npm publish` through the exact npm trusted publisher (OIDC), without an npm token or per-package approval.
- Require both the original workflow actor and the actor triggering a rerun to be `patryk-roguszewski`; retain the protected immutable tag and reviewed-source checks.
- Keep npm account 2FA and token publishing disabled. Only the configured release workflows may publish without an interactive npm approval.
- Never place npm tokens, signing keys, notarization credentials, package contents, or runtime secrets in logs or artifacts.
- Never move or reuse a release tag. Never reuse a version that reached npm staging or the live registry.
- Run only one active Palladin npm release train at a time. All release workflows share a global concurrency group. An abandoned candidate with no pending npm stages may remain as a draft for audit, but it must never be resumed or finalized after the release source changes.
- Treat SHA-256 checksums, a release manifest, an SBOM, npm provenance, and GitHub artifact attestations as release artifacts, not optional metadata.

## One-time npm bootstrap

npm staged publishing and trusted publishing both require the package to exist first. Bootstrap is therefore a one-time exception for each of these packages:

- `@palladin/cli`
- `@palladin/runtime-darwin-arm64`
- `@palladin/runtime-darwin-x64`
- `@palladin/runtime-linux-arm64-gnu`
- `@palladin/runtime-linux-arm64-musl`
- `@palladin/runtime-linux-x64-gnu`
- `@palladin/runtime-linux-x64-musl`
- `@palladin/runtime-win32-arm64`
- `@palladin/runtime-win32-x64`

For each package:

1. Patryk enables npm account 2FA and confirms ownership of the `@palladin` scope.
2. Patryk creates a granular npm access token with the minimum package-creation scope and the shortest available expiry. The token exists only for this bootstrap window.
3. Store it only in the protected `npm-bootstrap` GitHub environment. That environment must require Patryk's approval and must not expose the secret to pull requests.
4. Run the owner-dispatched bootstrap workflow from a reviewed commit on `main`. It publishes a generated, inert `0.0.0-bootstrap` package with the `bootstrap` dist-tag, `--access public`, and provenance. The tarball may contain only `package.json` plus the canonical `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`. It must contain no binary, launcher, lifecycle script, `bin` entry, optional dependency, or production source. npm also assigned `latest` to these first versions, so a default install remains inert until the functional release promotes its version.
5. Verify the package name, scope, bootstrap tag, tarball contents, source repository, and provenance on npm.
6. Configure the exact trusted publisher described below.
7. Set Publishing access to **Require two-factor authentication and disallow tokens**.
8. Revoke the bootstrap token and delete the GitHub environment secret immediately. Verify that token authentication can no longer publish.
9. Delete the temporary bootstrap workflow in a reviewed PR. Keep its GitHub run and npm package history as the audit trail.

Do not bootstrap from a developer machine. Do not keep a fallback token after trusted publishing is configured. If bootstrap is interrupted, revoke the token before investigating and create a new short-lived token only for the next protected attempt.

## Trusted publisher configuration

Configure each npm package separately. Update the existing publisher without broadening its repository, workflow or environment scope.

Use these settings:

- Provider: GitHub Actions
- Organization or user: `Palladin-io`
- Repository: `palladin-agent`
- Workflow: `release-platforms.yml` for the five active platform packages; `release-meta.yml` for `@palladin/cli`
- Environment: `npm-release`
- Allowed action: direct `npm publish`
- Publishing access: **Require two-factor authentication and disallow tokens**

The publishing job must use Node `22.14.0` or newer and npm `11.15.0` or newer, request `id-token: write`, and run on a GitHub-hosted runner. Pin an exact npm 11 version in the workflow so CLI behavior does not change during a release.

Verify direct publication through the protected workflow, public exact-version registry bytes and source provenance. `npm whoami` only checks local interactive authentication, not OIDC. UI configuration alone does not prove release OIDC works end-to-end.

The owner authorized this change on 2026-10-29. In npm package settings, enable direct publishing for the existing scoped publisher on each of the five active platform packages and `@palladin/cli`. Keep account 2FA enabled. Previously tagged workflows retain their original staged-publishing behavior; do not move tags. Already staged packages still require their original 2FA approval. Apply this workflow change only to a new reviewed release tag.

## Protected GitHub configuration

Repository administrators must configure these settings outside the repository:

- Create `release-prepare`, `macos-signing`, `windows-signing`, `version-policy-signing`, `npm-bootstrap`, `npm-release`, and `release-finalize` environments.
- Authorize a release once through an owner-created immutable tag. The release environments do not require repeated manual approvals; workflows independently verify the owner, tag and reviewed source commit.
- Keep bootstrap owner-reviewed and remove its temporary token after bootstrap.
- Restrict `release-prepare`, signing, npm release, and finalization environments to protected release tags. Restrict `npm-bootstrap` to the default branch and remove its secret after bootstrap.
- Create tag rulesets for `v*` and `signing-*`. Only Patryk may create tags; a separate ruleset blocks updates and deletions without a bypass.
- Require pull requests, CODEOWNERS approval, and the stable CI, native platform, and dependency policy gates before changes reach `main`.
- Enable the dependency graph, Dependabot alerts and security updates, secret scanning, push protection, and private vulnerability reporting.
- Allow only selected actions and reusable workflows. Require actions to be pinned to full commit SHAs.
- Enable immutable GitHub Releases.
- Protect workflow files with CODEOWNERS and do not permit workflow changes to bypass the normal pull request path.

Do not enable branch or tag protections until their required check names are present on `main`, otherwise the stacked pre-production pull requests can deadlock. Enable them immediately after the release stack lands.

## Immutable release signatures

Every production native binary and CLI embeds the same public Ed25519 trust anchor and exact source commit. Cloud KMS signs an immutable manifest containing only the artifact bindings and schema version. Its private key never enters GitHub or npm. The CLI bundles this manifest and verifies it locally; native workers independently bind their actual image. There is no release-policy endpoint, expiry, blocked-version list, persistent policy state or maintenance workflow.

Configure the public `PALLADIN_VERSION_POLICY_PUBLIC_KEY` variable and the protected `version-policy-signing` environment with `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_VERSION_POLICY_SERVICE_ACCOUNT`, `GCP_PROJECT_ID`, `GCP_VERSION_POLICY_KEY`, `GCP_VERSION_POLICY_KEYRING`, `GCP_VERSION_POLICY_LOCATION` and `GCP_VERSION_POLICY_KEY_VERSION`. These existing variable and file names are retained for build compatibility; they now describe immutable signatures only. The workload identity is limited to the owner-dispatched release workflows on immutable owner-created release tags. The signer needs public-key retrieval and signing on its exact KMS key, not storage access. No bucket or serving infrastructure is required.

1. `release-platforms.yml` builds the five macOS ARM/Linux candidates, signs and notarizes macOS, and publishes the exact platform packages under `candidate`.
2. After those exact candidates are public, `release-meta.yml` verifies their provenance and exact bytes, hashes each client and worker, and KMS-signs the deterministic manifest.
3. Native artifact smokes verify the signature and exact source/version/worker hash. An installed CLI smoke verifies the bundled signature without contacting release infrastructure.
4. The same signed manifest is embedded in the CLI and attached to the draft release. Retries must reuse its byte-identical artifact bindings. For official releases after `0.0.9`, npm publication and finalization also require the owner-approved adversarial and physical lifecycle evidence. The opt-in `0.0.10`, `0.0.12`, `0.0.13`, `0.0.14`, `0.0.15` and `0.0.16` previews below are not official releases or waivers of those finalization gates. The `0.0.18` deferral above permits npm publication only; it is not a finalization waiver. The `0.0.19`, `0.0.20`, `0.0.21`, `0.0.22`, `0.0.23`, `0.0.24`, `0.0.25`, `0.0.26`, `0.0.27` and `0.0.28` deferrals also permit finalization without the deferred reports, as for `0.0.9`.

An already installed correctly signed version is not remotely revocable. Publish a security advisory, deprecate affected npm versions and instruct users to update explicitly. Do not promise forced upgrades or immediate revocation. Existing package-manager downgrade checks and native identity/schema integrity remain independent safeguards; a signed release is not rejected solely because a newer release exists.

## Release order

npm does not provide a multi-package transaction. Palladin uses the `@palladin/cli` meta package as the atomic consumer boundary: every supported native package becomes a verified candidate first, and the meta package is published last. The first complete CLI release candidate (`0.0.9`) supports five platforms: macOS ARM and Linux x64/ARM64 glibc and musl. The `0.0.1` through `0.0.8` platform packages remain candidate-only; no matching public CLI version exists. The `0.0.3` meta release stopped when its KMS signature file was decoded incorrectly; `0.0.4` stopped when the meta staging allowlist rejected exported contracts; `0.0.5` stopped because the Alpine smoke test mounted its installation directory with `noexec`; `0.0.6` stopped because the bundled-policy smoke tried to open unavailable OS secure storage; `0.0.7` stopped before its Alpine smoke when both runners timed out contacting Docker Hub authentication; and `0.0.8` passed all five registry smokes but stopped before CLI staging because its final job omitted the verifier build. Preserve these tags and public platform artifacts; publish the corrected pipeline under a fresh version.

For the historical `0.0.10` preview, the product owner requested an installable npm preview before the adversarial and physical lifecycle matrix is available. Retain the reviewed source, signed and notarized macOS binary, KMS-signed release policy, exact tarball checks, provenance, attestations, and clean registry smokes. Stage the meta-package with the `preview` dist-tag, then have Patryk approve it with npm 2FA. Users opt in with `npm install -g @palladin/cli@0.0.10`; `latest` remains `0.0.9`. Keep the GitHub release as a draft and do not run `release-finalize.yml` for `0.0.10`. Its preview status and pending QA must be explicit; no physical or adversarial result may be claimed. A later official version must satisfy the full gates. The separately authorized `0.0.12` and `0.0.13` previews follow their version-bounded exceptions above.

### 1. Prepare the release

1. Update all nine package versions to the same exact `X.Y.Z`. The meta package must pin every optional platform dependency to that exact version.
2. Regenerate lockfiles and run the full TypeScript, Rust, contract, packaging, and cross-platform test suite.
3. Review dependency and license changes. Do not add a license to an allowlist without Patryk's security and legal review.
4. Merge through the normal pull request path. Do not invoke a release from an unreviewed branch.
5. Create the protected `vX.Y.Z` tag on the reviewed commit.

### 2. Build and verify platform candidates

The release pipeline builds every supported platform package from the same tagged source commit (five for `0.0.9`). It must not download a runtime executable from a mutable URL or another release.

For every platform tarball:

1. Build with the locked toolchain and dependency lockfiles.
2. Sign macOS binaries in the protected environment. When Windows is supported, sign its binaries in its protected environment too. Linux artifacts remain unsigned binaries but still require provenance and attestations.
3. Run `npm pack --dry-run`, create the final tarball, extract that tarball into a clean directory, and verify the extracted binary. Verification of a pre-packaging build output is insufficient.
4. On macOS, require `codesign --verify --deep --strict`, the expected Team ID, hardened runtime, fixed entitlements, successful notarization, and a stapled ticket validated with `spctl` and `stapler validate`.
5. On Windows, require Authenticode status `Valid`, the expected publisher certificate and thumbprint, a trusted RFC 3161 timestamp, and signature verification on both runtime and broker or executor binaries shipped in the package.
6. Run the package on its target operating system and architecture. Verify the launcher selects only the exact platform package and executable.
7. Generate `SHA256SUMS`, `release-manifest.json`, a CycloneDX or SPDX SBOM, npm provenance, and GitHub build and SBOM attestations tied to the tag commit and tarball digest.
8. Upload artifacts with short retention. Artifacts are inputs to later protected jobs, never a substitute for registry verification.

Any mismatch in signature, entitlement, identity, checksum, manifest, SBOM, provenance, attestation, package contents, version, or source commit stops the release.

### 3. Publish platform candidates

1. The owner-authorized OIDC job publishes each verified platform tarball with `npm publish --tag candidate --provenance --ignore-scripts`. It must not receive an npm token.
2. Record each published package version, expected digest and provenance.
3. Install every published platform package from the public npm registry by exact `X.Y.Z` in clean target runners. Re-run signature, checksum, launcher, startup, and smoke tests against the registry tarball.

The `candidate` dist-tag deliberately keeps platform packages away from their default tag. Exact optional dependency versions still allow the meta package to resolve them after the meta-package gates pass.

### 4. Collect and approve adversarial evidence

For `0.0.9` only, the product owner directed publication before this adversarial matrix and the physical lifecycle workflow. The release must say plainly that these checks are pending. Do not create placeholder reports or approvals, and do not attach them to the immutable release later. Keep source/contract CI, signed and notarized macOS, exact artifact verification, KMS-signed release policy, npm provenance, and clean registry smokes as publication gates. Run the deferred QA against the public version afterward; the physical workflow accepts only the published tag and stores its report as a GitHub Actions artifact for 90 days. Preserve the reviewed results separately before that artifact expires, and ship fixes under a new patch version if needed. The procedure below remains mandatory for later official releases; the exact `0.0.13` preview exception is documented above.

After platform publication and registry smoke tests pass, but before the public meta package is published, collect the adversarial evidence for the exact tagged source and exact platform artifact digests. Automated evidence is not a substitute for a cell marked `manual-required` in `security/adversarial/coverage-manifest.json`.

1. Run every automated and manual target-tier-attack cell required by the manifest against the exact candidate artifact whose SHA-256 is recorded in that cell. Never copy evidence from another source SHA, artifact, target, or tier.
2. Record every outcome explicitly. There is no default `passed` outcome. Convenience same-user observations use the manifest's `expected-residual` result and residual-risk reference; a failed cell requires a structured finding.
3. Manual-required cells use only `manual://operator-attestation/<target>/<attack>/<UTC timestamp>` evidence references. A GitHub Actions artifact reference cannot satisfy a manual boundary.
4. Keep canaries, credentials, API keys, private keys, process memory, environments, protocol payloads, and all other secret values out of evidence and reports.
5. Use `node security/adversarial/report.mjs evidence` once with the complete exact target list, source SHA, per-target artifact hashes, observation time, explicit outcome map, evidence-reference map, and findings JSON. Use that complete bundle to generate both reports with `node security/adversarial/report.mjs generate`.
6. Run `node security/adversarial/report.mjs validate` against both generated files and the exact 40-character source SHA. Missing, stale, incomplete, blocked, mismatched, or overdue evidence must fail.
7. For releases after `0.0.9`, Patryk alone uploads `adversarial-report.json` and `adversarial-report.md` to the existing draft release after reviewing that both files contain no secrets. Do not replace either file after approval. For the deferred `0.0.9` run, retain the reviewed reports outside the immutable release, with their exact source and artifact digests.
8. The protected `version-policy-signing` job derives every manual-required cell from that exact report and KMS-signs `adversarial-approval.json` as Patryk. The signed payload binds the operator, approval time, source SHA, report digest, target, attack, result, observation time, evidence reference, and exact artifact SHA-256. Never create or upload this approval by hand.

An unresolved or accepted Critical/High finding, incomplete target, stale observation, artifact mismatch, overdue residual-risk review, missing manual attestation, forged operator, or invalid KMS signature stops the workflow before `@palladin/cli` is published. Linux Hardened DEB and RPM are separate evidence targets with separate artifact digests. The protected meta workflow validates the report before build, KMS-signs the manual approval after native smoke tests, and verifies both again immediately before `npm publish`.

### 5. Publish the meta package

For `0.0.9`, publish `latest` after all supported platform registry smokes and the retained cryptographic/artifact gates pass. For `0.0.10`, the same retained gates permit only the opt-in `preview` channel described above. The exact `0.0.12`, `0.0.13`, `0.0.14`, `0.0.15` and `0.0.16` previews follow the same retained gates and `preview` channel; `0.0.18`, `0.0.19`, `0.0.20`, `0.0.21`, `0.0.22`, `0.0.23`, `0.0.24`, `0.0.25`, `0.0.26`, `0.0.27` and `0.0.28` follow them on `latest`. For other later versions, also require the adversarial and physical lifecycle gates:

1. Build the meta tarball from the same tag commit.
2. Verify its package allowlist contains only the launcher, runtime metadata, documentation, and license files. It must not contain private source, keys, build caches, test fixtures, or lifecycle scripts.
3. Verify every supported optional dependency uses exact `X.Y.Z` and no unsupported platform fallback exists.
4. Generate and verify its checksum, manifest entry, SBOM, provenance, and attestations.
5. Except for the explicit `0.0.9`, `0.0.10`, `0.0.12`, `0.0.13`, `0.0.14`, `0.0.15`, `0.0.16`, `0.0.18`, `0.0.19`, `0.0.20`, `0.0.21`, `0.0.22`, `0.0.23`, `0.0.24`, `0.0.25`, `0.0.26`, `0.0.27` and `0.0.28` QA deferrals, re-download and revalidate the approved adversarial reports and KMS-signed operator approval against the tagged source and exact platform release manifest.
6. Publish the byte-identical verified meta package through the protected OIDC workflow with `npm publish --tag preview` for `0.0.10`, `0.0.12`, `0.0.13`, `0.0.14`, `0.0.15` or `0.0.16`, otherwise `--tag latest` after its applicable gates pass. No additional npm approval follows the owner-authorized workflow.
7. Install `@palladin/cli@X.Y.Z` from npm in clean runners for every supported platform and repeat the end-to-end smoke checks. For an official release, also verify `@palladin/cli@latest`; the `0.0.10`, `0.0.12`, `0.0.13`, `0.0.14`, `0.0.15` and `0.0.16` previews must leave `latest` on `0.0.9`.

Publishing the meta package is the consumer-visible commit point. Never publish it while a platform package, registry smoke test, attestation, applicable adversarial cell, or Critical/High release blocker is missing.

### 6. Finalize the immutable GitHub release

After the public meta-package smoke tests pass, Patryk approves finalization for an official release. The `0.0.10`, `0.0.12`, `0.0.13`, `0.0.14`, `0.0.15` and `0.0.16` previews remain drafts and must not enter this step; the QA-deferred `0.0.18` release runs only the public smokes and also remains a draft. Create an official GitHub release from the existing protected tag and attach only the already verified artifacts. For `0.0.9`, omit the deferred QA artifacts and state that omission in the release notes:

- all npm tarballs
- `SHA256SUMS`
- `release-manifest.json`
- SBOMs
- signature and notarization verification reports without secrets
- links to npm and GitHub attestations
- `adversarial-report.json`, `adversarial-report.md`, and `adversarial-approval.json` for versions after `0.0.9`

The owner-only finalizer requires the exact version-specific draft asset set. For versions after `0.0.9`, it also revalidates both adversarial reports and the physical lifecycle reports and KMS-signed approvals against the tagged source and exact artifact digests. Any extra asset or missing expected asset fails finalization. Verify every attachment digest once more, publish the release, and confirm GitHub reports it as immutable. Do not replace assets or move the tag after publication.

## Failure and recovery

- **Build, test, signing, notarization, or attestation fails before publication:** publish nothing. Fix through a pull request. If the tag's source changes, create a new version and a new protected tag.
- **A staged package is wrong and no package was approved:** reject every stage for that version with interactive npm 2FA. Fix through a pull request and use a new version. Never overwrite or reuse the staged version.
- **Only some platform packages were published:** do not publish the meta package. Do not unpublish the published packages as routine cleanup. Correct the issue under a new patch version, rebuild every supported platform package and the meta package, and repeat the complete flow.
- **All platform packages are public but a release-workflow defect prevents the meta package from being built:** preserve the published bytes and failed run as audit evidence. Fix the workflow through a reviewed PR, abandon the old draft without finalizing it, and start a new exact patch version with the complete platform and meta gates. Never move the original tag or reuse its npm package versions.
- **All platforms are live but a registry smoke test fails:** keep the meta package unpublished. Preserve evidence, reject its stage if present, and issue a complete new patch release after the cause is fixed.
- **The meta package is live but GitHub finalization fails:** do not republish npm packages and do not move the tag. Resume finalization from the same verified artifacts and digests after Patryk's protected approval.
- **A stage expires or is rejected:** treat that version as consumed and start a new version. Do not silently create a different tarball with the same version.
- **A signing or publishing credential may be compromised:** stop release workflows, reject all pending stages, remove trusted publisher access, revoke tokens, rotate affected signing credentials, preserve audit evidence, and follow the security incident process before releasing again.
- **A published package is malicious or exposes secrets:** follow npm and GitHub security incident procedures immediately. Do not use routine unpublish as a substitute for coordinated revocation, advisory, and recovery.

Every retry must be reproducible and attributable to a reviewed source commit. Never bypass a failed gate, weaken a policy, use a developer-built artifact, or introduce an emergency laptop publish path. The documented one-version `0.0.9`, `0.0.18`, `0.0.19`, `0.0.20`, `0.0.21`, `0.0.22`, `0.0.23`, `0.0.24`, `0.0.25`, `0.0.26`, `0.0.27` and `0.0.28` official-release QA deferrals and opt-in `0.0.10`/`0.0.12`/`0.0.13`/`0.0.14`/`0.0.15`/`0.0.16` npm previews are explicit, version-bounded product-owner decisions, not retry bypasses.

## Post-release audit

Record the following without secrets:

- version, protected tag, and full source commit SHA
- GitHub workflow run IDs and environment approvals
- owner dispatch/rerun identity and OIDC publication timestamps; for historical staged releases, stage IDs and approval timestamps
- for releases after `0.0.9`, the KMS-signed adversarial operator approval and its exact report digest; for `0.0.9`, the explicit deferral and, after QA runs, the retained reports with exact source and artifact digests
- package names, registry URLs, tarball digests, and dist-tags
- signing identities, certificate fingerprints, timestamps, notarization request IDs, and verification results
- release manifest, SBOM, provenance, and attestation URLs and digests
- clean-registry smoke test results for every supported platform
- immutable GitHub release URL

Confirm that no bootstrap token exists, no npm token is available to release workflows, no pending stage remains, no release environment is accessible to unapproved actors, and no release artifact contains a secret.
