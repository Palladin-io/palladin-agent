use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "palladin", version, about = "Palladin native Agent runtime")]
pub struct Cli {
    /// Local Agent profile alias.
    #[arg(long, global = true)]
    pub id: Option<String>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Release-only verification of a signed policy against this native executable.
    #[command(name = "verify-release-policy", hide = true)]
    VerifyReleasePolicy {
        /// Candidate signed policy file supplied by the protected release workflow.
        #[arg(long)]
        policy: PathBuf,
    },
    /// Create the default Agent profile when it does not exist.
    Init {
        /// In-place identity rotation is intentionally unsupported.
        #[arg(long)]
        force: bool,
    },
    /// Check the native runtime boundary without opening Agent Identity.
    Doctor,
    /// Connect an Agent using a masked prompt or protected standard input.
    Connect(ConnectArgs),
    /// Pair an Agent in the system browser without exposing an API key.
    PairAgent(PairAgentArgs),
    /// Show registration status for an Agent profile.
    Status,
    /// Pair active vaults and pin their Member-confirmed signing keys locally.
    Pair,
    /// Disconnect and deliberately remove one local Agent identity.
    Disconnect {
        /// Remove the selected profile's native identity and unreferenced organization key.
        #[arg(long)]
        purge: bool,
        /// Required acknowledgement; disconnect never runs from npm lifecycle hooks.
        #[arg(long, requires = "purge")]
        confirm: bool,
    },
    /// Search metadata visible to the active Agent.
    Search(SearchArgs),
    /// Intentionally retrieve a credential granted to this Agent.
    #[command(visible_alias = "retrieve")]
    Get(GetArgs),
    /// Run a command with a credential in a sanitized child environment.
    Exec(ExecArgs),
    /// Inject a granted credential into an authenticated browser provider session.
    Inject(Box<InjectArgs>),
    /// Install and manage the authenticated Chrome Native Messaging host.
    Browser {
        #[command(subcommand)]
        command: BrowserCommand,
    },
    /// Report that a credential is stale without sending its value.
    ReportStale(ReportStaleArgs),
    /// Propose a new or updated Entry for review without revealing its secret.
    Submit {
        #[command(subcommand)]
        command: SubmitCommand,
    },
    /// Serve Palladin tools over the Model Context Protocol.
    Mcp {
        #[command(subcommand)]
        command: McpCommand,
    },
    /// Manage local Agent profiles.
    Agents {
        #[command(subcommand)]
        command: AgentsCommand,
    },
    /// Verify or upgrade local secure storage.
    Security {
        #[command(subcommand)]
        command: SecurityCommand,
    },
    /// Explicitly remove every native profile and secret.
    Purge {
        /// Required acknowledgement; purge is never run by npm uninstall hooks.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum BrowserCommand {
    /// Install the exact Palladin Chrome host for automatic Agent Inject.
    Install {
        #[command(flatten)]
        profile: ChromeProfileArgs,
    },
    /// Check the exact manifest and OS-secured host authorization.
    Status {
        #[command(flatten)]
        profile: ChromeProfileArgs,
    },
    /// Discover authenticated browser connections without touching a page or credential.
    Sessions {
        #[arg(long)]
        json: bool,
    },
    /// Remove the manifest and revoke active browser-host sessions.
    Uninstall {
        /// Required acknowledgement because active Agent Inject sessions are invalidated.
        #[arg(long)]
        confirm: bool,
        #[command(flatten)]
        profile: ChromeProfileArgs,
    },
}

#[derive(Debug, Args)]
pub struct ChromeProfileArgs {
    /// Absolute --user-data-dir of a Chrome instance started with a custom profile
    /// directory, such as an OpenClaw-managed browser. Defaults to the standard Chrome profile.
    #[arg(long, value_name = "PATH")]
    pub chrome_user_data_dir: Option<std::path::PathBuf>,
}

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// Read the organization API key from one line of standard input.
    #[arg(long)]
    pub api_key_stdin: bool,
    /// Palladin API base URL.
    #[arg(long, default_value = "https://api.palladin.io")]
    pub host: String,
    /// Backend display name; the local profile alias remains unchanged.
    #[arg(long)]
    pub name: Option<String>,
    /// Agent category, for example ci, browser, or backend.
    #[arg(long)]
    pub r#type: Option<String>,
}

#[derive(Debug, Args)]
pub struct PairAgentArgs {
    /// Palladin API base URL.
    #[arg(long, default_value = "https://api.palladin.io")]
    pub host: String,
    /// Canonical value-free setup descriptor generated by Palladin Add Agent.
    #[arg(long)]
    pub setup_descriptor: Option<String>,
    /// Optional display name declaration. When the descriptor carries a name, it must match.
    #[arg(long)]
    pub display_name: Option<String>,
    /// Optional free-form Agent type metadata.
    #[arg(long)]
    pub r#type: Option<String>,
}

#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Search phrase; at least two non-whitespace characters.
    pub query: String,
    /// Emit the exact machine-readable API result.
    #[arg(long)]
    pub json: bool,
    /// Continue from a cursor returned by an earlier search.
    #[arg(long)]
    pub cursor: Option<String>,
    /// Maximum result count requested from the API.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100))]
    pub page_size: Option<u32>,
}

#[derive(Debug, Args)]
pub struct GetArgs {
    pub vault_id: String,
    pub entry_id: String,
    /// Explain why this Agent needs access.
    #[arg(long)]
    pub reason: Option<String>,
    /// Return one field by label.
    #[arg(long)]
    pub field: Option<String>,
    /// Return one custom field by its public identifier.
    #[arg(long)]
    pub field_id: Option<String>,
    /// Do not emit the intentional plaintext warning on stderr.
    #[arg(long)]
    pub quiet: bool,
    /// Maximum approval wait up to five minutes, for example 30s or 2m.
    #[arg(long, overrides_with = "no_wait")]
    pub wait: Option<String>,
    /// Return immediately when approval is pending.
    #[arg(long, overrides_with = "wait")]
    pub no_wait: bool,
    /// Approval polling interval, for example 10s.
    #[arg(long)]
    pub poll_interval: Option<String>,
    /// Approval heartbeat format written to stderr.
    #[arg(long, value_enum)]
    pub progress: Option<ProgressArg>,
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    pub vault_id: String,
    pub entry_id: String,
    /// Explain why this Agent needs access.
    #[arg(long)]
    pub reason: Option<String>,
    /// Map NAME to a credential field selected by label.
    #[arg(long = "env", value_name = "NAME=FIELD")]
    pub env_mappings: Vec<String>,
    /// Read the typed Script parameter object from redirected stdin. Values never enter argv.
    #[arg(long)]
    pub parameters_stdin: bool,
    /// Maximum approval wait up to five minutes, for example 30s or 2m.
    #[arg(long, overrides_with = "no_wait")]
    pub wait: Option<String>,
    /// Return immediately when approval is pending.
    #[arg(long, overrides_with = "wait")]
    pub no_wait: bool,
    /// Approval polling interval, for example 10s.
    #[arg(long)]
    pub poll_interval: Option<String>,
    /// Approval heartbeat format written to stderr.
    #[arg(long, value_enum)]
    pub progress: Option<ProgressArg>,
    /// Executable and arguments after `--`; omit for a Script entry.
    #[arg(last = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InjectArgs {
    #[arg(required_unless_present = "submission")]
    pub vault_id: Option<String>,
    #[arg(required_unless_present = "submission")]
    pub entry_id: Option<String>,
    /// Inject this Agent's own pending submission instead of a granted Entry.
    #[arg(
        long,
        conflicts_with_all = ["vault_id", "entry_id", "reason", "wait", "no_wait", "poll_interval", "progress"]
    )]
    pub submission: Option<String>,
    /// Deprecated and rejected unauthenticated CDP endpoint.
    #[arg(long, hide = true)]
    pub cdp: Option<String>,
    /// Trusted Inject provider. The default uses the existing Palladin extension.
    #[arg(long, default_value = "extension")]
    pub provider: String,
    /// Bounded value-free form plan prepared by the Agent for the current page.
    #[arg(long, value_name = "JSON")]
    pub form_json: Option<String>,
    /// Private provider protocol used by Palladin-owned adapters; never emits to a terminal.
    #[arg(long, hide = true)]
    pub provider_transport_stdio: bool,
    /// Explain why this Agent needs access.
    #[arg(long)]
    pub reason: Option<String>,
    /// Exact WebExtensions tab ID returned by the browser framework.
    #[arg(long, requires = "page_url")]
    pub target_tab_id: Option<u64>,
    /// Exact HTTPS page URL used only to select one live browser tab.
    #[arg(long, requires = "target_tab_id")]
    pub page_url: Option<String>,
    /// Exact browser connection returned by browser status; disambiguates Chrome profiles.
    #[arg(long, requires = "target_tab_id", value_parser = parse_browser_session)]
    pub browser_session: Option<String>,
    /// Deprecated and rejected caller-controlled selector.
    #[arg(long)]
    pub username_selector: Option<String>,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub password_selector: Option<String>,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub submit_selector: Option<String>,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub no_submit: bool,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub fill_only: bool,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub field: Option<String>,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub field_id: Option<String>,
    /// Reserved for value-free diagnostics in a future reviewed implementation.
    #[arg(long)]
    pub verbose: bool,
    /// Reserved approval wait up to the five-minute maximum.
    #[arg(long, overrides_with = "no_wait")]
    pub wait: Option<String>,
    /// Reserved for a future reviewed implementation.
    #[arg(long, overrides_with = "wait")]
    pub no_wait: bool,
    /// Reserved for a future reviewed implementation.
    #[arg(long)]
    pub poll_interval: Option<String>,
    /// Approval heartbeat format written to stderr.
    #[arg(long, value_enum)]
    pub progress: Option<ProgressArg>,
}

#[derive(Debug, Subcommand)]
pub enum SubmitCommand {
    /// Propose a new Entry; a reviewer chooses its Vault and approves it in Palladin Inbox.
    New(SubmitNewArgs),
    /// Propose a new secret for an Entry this Agent holds an active grant for.
    Update(SubmitUpdateArgs),
    /// Re-trust a re-created organization approver key after verifying its fingerprint.
    TrustApprovers {
        /// Signing key fingerprint shown in the approver-key-untrusted hint.
        #[arg(long)]
        fingerprint: String,
        /// Required acknowledgement that the fingerprint was verified with an administrator.
        #[arg(long)]
        confirm: bool,
    },
    /// Show this Agent's submissions and re-wrap pending ones after an approver key rotation.
    Status {
        submission_id: Option<String>,
        /// Emit machine-readable output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct SubmitNewArgs {
    #[arg(long = "type", value_enum)]
    pub entry_type: SubmitEntryTypeArg,
    /// Proposed Entry name; the reviewer may change it.
    #[arg(long)]
    pub label: String,
    /// Absolute https URL of the account.
    #[arg(long)]
    pub url: Option<String>,
    /// Account username; required for a credential.
    #[arg(long)]
    pub username: Option<String>,
    /// Advisory Vault ID; the reviewer decides the target Vault.
    #[arg(long)]
    pub suggested_vault: Option<String>,
    #[command(flatten)]
    pub secret: SubmitSecretArgs,
    /// Emit the machine-readable Agent result.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SubmitUpdateArgs {
    /// Type of the target Entry; the reviewer's client rejects a mismatch.
    #[arg(long = "type", value_enum)]
    pub entry_type: SubmitEntryTypeArg,
    #[arg(long)]
    pub vault: String,
    #[arg(long)]
    pub entry: String,
    /// Proposed new Entry name; omit to keep the current name.
    #[arg(long)]
    pub label: Option<String>,
    /// New absolute https URL; omit to keep the current URL.
    #[arg(long)]
    pub url: Option<String>,
    /// New username for a credential; omit to keep the current username.
    #[arg(long)]
    pub username: Option<String>,
    #[command(flatten)]
    pub secret: SubmitSecretArgs,
    /// Emit the machine-readable Agent result.
    #[arg(long)]
    pub json: bool,
}

/// The secret is never accepted as an argument or environment variable.
#[derive(Debug, Args)]
pub struct SubmitSecretArgs {
    /// Declarative browser capture plan JSON; values are read only inside the extension.
    #[arg(long, conflicts_with_all = ["generate", "from_prompt", "from_command", "username", "url", "length", "classes", "require", "symbols"])]
    pub from_browser: Option<String>,
    /// Proposed Entry description; reviewed with the captured or command-issued changes.
    #[arg(long, conflicts_with_all = ["generate", "from_prompt"])]
    pub description: Option<String>,
    /// Generate the secret with the native CSPRNG; it is never printed.
    #[arg(
        long,
        required_unless_present_any = ["from_prompt", "from_browser", "from_command"],
        conflicts_with_all = ["from_prompt", "from_command"]
    )]
    pub generate: bool,
    /// Read the secret from a masked, confirmed prompt on an interactive terminal; never stdin.
    #[arg(long, conflicts_with = "from_command")]
    pub from_prompt: bool,
    /// Run the provider CLI given after `--` without a shell and save the secret it issues. The
    /// output never reaches the caller. Use {palladin-secret-file} in an argument for a program
    /// that writes the secret to a file path; the runtime substitutes a private temporary path.
    #[arg(long, requires = "command", conflicts_with_all = ["length", "classes", "require", "symbols"])]
    pub from_command: bool,
    /// Map part of the command output: TARGET or TARGET=JSON_POINTER, where TARGET is secret,
    /// username or notes and the pointer follows RFC 6901 ("" is the whole JSON document).
    /// Default: the whole output, without trailing newlines, is the secret.
    #[arg(long = "output-field", conflicts_with_all = ["generate", "from_prompt", "from_browser"], value_parser = parse_output_field)]
    pub output_fields: Vec<palladin_runtime::command_output::OutputField>,
    /// The provider command and its arguments, after `--`.
    // The source flags exclude these instead of `requires = "from_command"`, which clap does not
    // enforce here because `--generate` is implied when no source is given.
    #[arg(last = true, conflicts_with_all = ["generate", "from_prompt", "from_browser"])]
    pub command: Vec<String>,
    /// Generated password length (default 24).
    #[arg(long, conflicts_with = "from_prompt")]
    pub length: Option<usize>,
    /// Allowed character classes (default: all).
    #[arg(
        long,
        conflicts_with = "from_prompt",
        value_enum,
        value_delimiter = ','
    )]
    pub classes: Vec<CharacterClassArg>,
    /// Classes that must each appear at least once (default: every allowed class).
    #[arg(
        long,
        conflicts_with = "from_prompt",
        value_enum,
        value_delimiter = ','
    )]
    pub require: Vec<CharacterClassArg>,
    /// Allowed symbol characters, for example '!@#-_'.
    #[arg(long, conflicts_with = "from_prompt", allow_hyphen_values = true)]
    pub symbols: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum SubmitEntryTypeArg {
    Credential,
    Key,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CharacterClassArg {
    Lower,
    Upper,
    Digit,
    Symbol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum ProgressArg {
    Plain,
    Json,
    None,
}

#[derive(Debug, Args)]
pub struct ReportStaleArgs {
    pub vault_id: String,
    pub entry_id: String,
    /// Machine-readable stale reason.
    #[arg(long, value_enum, default_value_t = StaleCodeArg::Manual)]
    pub code: StaleCodeArg,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum StaleCodeArg {
    #[value(name = "login_rejected", alias = "login-rejected")]
    LoginRejected,
    #[value(name = "auth_failed", alias = "auth-failed")]
    AuthFailed,
    #[default]
    Manual,
}

#[derive(Debug, Subcommand)]
pub enum AgentsCommand {
    /// List Agent profile aliases.
    List,
    /// Create a profile with a fresh native identity.
    Create {
        name: String,
        #[arg(long)]
        r#type: Option<String>,
    },
    /// Delete a non-default Agent profile.
    Delete { name: String },
    /// Change the default profile.
    SetDefault { name: String },
    /// Rename an alias without moving or rewriting secret slots.
    Rename { old_name: String, new_name: String },
}

#[derive(Debug, Subcommand)]
pub enum SecurityCommand {
    /// Verify that this profile already uses the operating-system secure store.
    Upgrade,
    /// Inspect legacy TypeScript state without opening identity or credential bytes.
    LegacyStatus,
    /// Archive legacy TypeScript state and create fresh native identities (dev/test only).
    LegacyCutover {
        /// Acknowledge that old local identities will not be reused.
        #[arg(long)]
        confirm_pre_production_reset: bool,
    },
    /// Delete an archived TypeScript state after all fresh Agents are enrolled (dev/test only).
    LegacyCleanup {
        /// Exact identifier printed by legacy-cutover.
        cutover_id: String,
        /// Acknowledge deletion of the archived legacy files and OS credential entries.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Start the long-lived MCP server over standard input and output.
    Serve {
        /// API host used only when pair_agent creates an unconfigured profile.
        #[arg(long, default_value = "https://api.palladin.io")]
        host: String,
    },
}

fn parse_browser_session(value: &str) -> Result<String, String> {
    if palladin_browser_bridge::routing::valid_browser_session_id(value) {
        Ok(value.to_owned())
    } else {
        Err("browser session must be a 32-character lowercase hexadecimal identifier".into())
    }
}

#[cfg(test)]
mod browser_session_tests {
    use super::*;

    #[test]
    fn browser_sessions_supports_machine_readable_discovery() {
        let parsed = Cli::try_parse_from(["palladin", "browser", "sessions", "--json"]);
        assert!(
            parsed.is_ok(),
            "browser session discovery must be exposed by the CLI"
        );
    }

    #[test]
    fn inject_accepts_browser_session_with_an_exact_tab_target() {
        let session = "a".repeat(32);
        assert!(
            Cli::try_parse_from([
                "palladin",
                "inject",
                "vault",
                "entry",
                "--browser-session",
                &session,
                "--target-tab-id",
                "7",
                "--page-url",
                "https://example.test/login"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "palladin",
                "inject",
                "vault",
                "entry",
                "--browser-session",
                &session
            ])
            .is_err()
        );
    }
}

#[cfg(test)]
mod submit_tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("palladin").chain(arguments.iter().copied()))
    }

    const NEW: [&str; 6] = [
        "submit",
        "new",
        "--type",
        "credential",
        "--label",
        "Example",
    ];

    #[test]
    fn from_command_takes_the_provider_argv_after_double_dash_and_maps_output_fields() {
        use palladin_runtime::command_output::OutputTarget;
        let parsed = parse(
            &[
                &NEW[..],
                &[
                    "--from-command",
                    "--output-field",
                    "secret=/AccessKey/SecretAccessKey",
                    "--output-field",
                    "username=/AccessKey/AccessKeyId",
                    "--",
                    "aws",
                    "iam",
                    "create-access-key",
                    "--output",
                    "json",
                ],
            ]
            .concat(),
        )
        .unwrap();
        let Commands::Submit {
            command: SubmitCommand::New(args),
        } = parsed.command
        else {
            panic!("submit new");
        };
        assert!(args.secret.from_command);
        assert_eq!(
            args.secret.command,
            ["aws", "iam", "create-access-key", "--output", "json"]
        );
        assert_eq!(args.secret.output_fields[0].target, OutputTarget::Secret);
        assert_eq!(
            args.secret.output_fields[1].pointer.as_deref(),
            Some("/AccessKey/AccessKeyId")
        );
    }

    #[test]
    fn from_command_is_exclusive_and_requires_a_command() {
        let command = ["--from-command", "--", "gh", "auth", "token"];
        assert!(parse(&[&NEW[..], &command].concat()).is_ok());
        assert!(parse(&[&NEW[..], &["--from-command"]].concat()).is_err());
        for other in [
            &["--generate"][..],
            &["--from-prompt"],
            &["--from-browser", "{}"],
            &["--length", "30"],
        ] {
            assert!(
                parse(&[&NEW[..], other, &command].concat()).is_err(),
                "{other:?}"
            );
        }
        assert!(parse(&[&NEW[..], &["--generate", "--", "gh"]].concat()).is_err());
        assert!(parse(&[&NEW[..], &["--generate", "--output-field", "secret"]].concat()).is_err());
        for invalid in ["password=/a", "secret=a", "secret=.a"] {
            assert!(
                parse(
                    &[
                        &NEW[..],
                        &["--from-command", "--output-field", invalid, "--", "gh"]
                    ]
                    .concat()
                )
                .is_err(),
                "{invalid}"
            );
        }
        assert!(
            parse(
                &[
                    &NEW[..],
                    &[
                        "--from-command",
                        "--description",
                        "Issued by gh",
                        "--",
                        "gh"
                    ]
                ]
                .concat()
            )
            .is_ok()
        );
        assert!(parse(&[&NEW[..], &["--generate", "--description", "x"]].concat()).is_err());
    }

    #[test]
    fn submit_requires_exactly_one_protected_secret_source() {
        assert!(parse(&[&NEW[..], &["--generate"]].concat()).is_ok());
        assert!(parse(&[&NEW[..], &["--from-prompt"]].concat()).is_ok());
        assert!(parse(&NEW).is_err(), "a secret source is required");
        assert!(parse(&[&NEW[..], &["--generate", "--from-prompt"]].concat()).is_err());
        assert!(
            parse(&[
                "submit",
                "update",
                "--type",
                "credential",
                "--vault",
                "v",
                "--entry",
                "e",
                "--from-prompt"
            ])
            .is_ok()
        );
    }

    #[test]
    fn submit_rejects_every_secret_bearing_argument() {
        for secret_flag in [
            "--password",
            "--secret",
            "--value",
            "--api-key",
            "--password-stdin",
            "--payload",
        ] {
            assert!(
                parse(&[&NEW[..], &["--generate", secret_flag, "hunter2"]].concat()).is_err(),
                "{secret_flag}"
            );
        }
        assert!(
            parse(&[&NEW[..], &["--generate", "hunter2"]].concat()).is_err(),
            "no positional secret"
        );
        let update = [
            "submit",
            "update",
            "--type",
            "credential",
            "--vault",
            "v",
            "--entry",
            "e",
            "--generate",
        ];
        assert!(
            parse(
                &[
                    &update[..],
                    &["--label", "x", "--url", "https://x.test", "--username", "u"]
                ]
                .concat()
            )
            .is_ok(),
            "update may propose changed metadata"
        );
        for secret_flag in ["--password", "--secret", "--value"] {
            assert!(parse(&[&update[..], &[secret_flag, "hunter2"]].concat()).is_err());
        }
        assert!(
            parse(&[
                "submit",
                "update",
                "--vault",
                "v",
                "--entry",
                "e",
                "--generate"
            ])
            .is_err(),
            "the update asserts the target Entry type"
        );
    }

    #[test]
    fn approver_re_trust_requires_an_explicit_fingerprint() {
        let parsed = parse(&[
            "submit",
            "trust-approvers",
            "--fingerprint",
            "CddpQldl…ksknV0",
            "--confirm",
        ])
        .expect("re-trust");
        let Commands::Submit {
            command:
                SubmitCommand::TrustApprovers {
                    fingerprint,
                    confirm,
                },
        } = parsed.command
        else {
            panic!("trust-approvers");
        };
        assert_eq!(fingerprint, "CddpQldl…ksknV0");
        assert!(confirm);
        assert!(parse(&["submit", "trust-approvers", "--confirm"]).is_err());
    }

    #[test]
    fn password_policy_flags_require_generation() {
        let parsed = parse(
            &[
                &NEW[..],
                &[
                    "--generate",
                    "--length",
                    "32",
                    "--classes",
                    "lower,digit,symbol",
                    "--require",
                    "digit",
                    "--symbols",
                    "-_",
                ],
            ]
            .concat(),
        )
        .expect("policy flags");
        let Commands::Submit {
            command: SubmitCommand::New(args),
        } = parsed.command
        else {
            panic!("submit new");
        };
        assert_eq!(args.secret.length, Some(32));
        assert_eq!(
            args.secret.classes,
            [
                CharacterClassArg::Lower,
                CharacterClassArg::Digit,
                CharacterClassArg::Symbol
            ]
        );
        assert_eq!(args.secret.require, [CharacterClassArg::Digit]);
        for flag in [
            ["--length", "32"],
            ["--symbols", "-"],
            ["--require", "digit"],
        ] {
            assert!(
                parse(&[&NEW[..], &["--from-prompt"], &flag[..]].concat()).is_err(),
                "{flag:?}"
            );
        }
    }

    #[test]
    fn submission_inject_is_exclusive_and_get_exec_cannot_use_a_submission() {
        let id = "0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d";
        let parsed = parse(&["inject", "--submission", id]).expect("inject submission");
        let Commands::Inject(args) = parsed.command else {
            panic!("inject");
        };
        assert_eq!(args.submission.as_deref(), Some(id));
        assert!(args.vault_id.is_none() && args.entry_id.is_none());
        assert!(parse(&["inject", "vault", "entry"]).is_ok());
        assert!(parse(&["inject"]).is_err());
        assert!(parse(&["inject", "vault", "entry", "--submission", id]).is_err());
        assert!(parse(&["inject", "--submission", id, "--reason", "x"]).is_err());
        assert!(parse(&["inject", "--submission", id, "--wait", "5s"]).is_err());
        assert!(parse(&["get", "--submission", id]).is_err());
        assert!(parse(&["get", "vault", "entry", "--submission", id]).is_err());
        assert!(parse(&["exec", "vault", "entry", "--submission", id, "--", "true"]).is_err());
    }
    #[test]
    fn browser_capture_rejects_literal_values_and_other_secret_sources() {
        let base = [
            "submit",
            "new",
            "--type",
            "credential",
            "--label",
            "Account",
            "--from-browser",
            "{}",
        ];
        assert!(parse(&base).is_ok());
        assert!(parse(&[&base[..], &["--description", "For deployment"]].concat()).is_ok());
        for flag in [
            &["--username", "literal"][..],
            &["--url", "https://example.test"],
            &["--from-prompt"],
            &["--generate"],
            &["--length", "20"],
        ] {
            assert!(parse(&[&base[..], flag].concat()).is_err());
        }
    }
}

fn parse_output_field(
    value: &str,
) -> Result<palladin_runtime::command_output::OutputField, String> {
    use palladin_runtime::command_output::{OutputField, OutputTarget};
    let (target, pointer) = match value.split_once('=') {
        Some((target, pointer)) => (target, Some(pointer)),
        None => (value, None),
    };
    let target = match target {
        "secret" => OutputTarget::Secret,
        "username" => OutputTarget::Username,
        "notes" => OutputTarget::Notes,
        _ => return Err("TARGET must be secret, username or notes".to_owned()),
    };
    if pointer.is_some_and(|pointer| !pointer.is_empty() && !pointer.starts_with('/')) {
        return Err("JSON_POINTER must be empty or start with /".to_owned());
    }
    Ok(OutputField {
        target,
        pointer: pointer.map(str::to_owned),
    })
}
