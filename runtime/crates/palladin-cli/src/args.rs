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
    /// Install the newest verified npm release after the user confirms it in a terminal.
    Update,
    /// Check the native runtime boundary without opening Agent Identity.
    Doctor,
    /// Connect an Agent using a masked prompt or protected standard input.
    Connect(ConnectArgs),
    /// Pair an Agent in the system browser without exposing an API key.
    PairAgent(PairAgentArgs),
    /// Show registration status for an Agent profile.
    Status,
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
    ///
    /// For a passkey Entry, first prepare the page as for any Inject: close cookie or consent
    /// dialogs and find the site's passkey sign-in button. The command then arms the target tab
    /// and waits up to 2 minutes: click that button in the same tab and Palladin signs the
    /// site's request in its own process. Navigation ends the attempt; a Grant use is spent only
    /// once the page sent a matching request.
    Inject(Box<InjectArgs>),
    /// Deliver one login credential to a Hermes or Playwright browser for an origin.
    Fill(FillArgs),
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
pub struct FillArgs {
    pub vault_id: String,
    pub entry_id: String,
    /// Browser automation channel that receives the credential.
    #[arg(long, value_enum)]
    pub channel: FillChannelArg,
    /// HTTPS page URL; its host must be the Entry domain or a subdomain of it.
    #[arg(long)]
    pub origin: String,
    /// Explain why this Agent needs access.
    #[arg(long)]
    pub reason: Option<String>,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum FillChannelArg {
    Hermes,
    Playwright,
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
    /// Address of the account in any form: a URL with any scheme, a host or host:port.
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
    /// New address in any form; omit to keep the current one.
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
    #[arg(long, conflicts_with_all = ["generate", "from_prompt", "username", "url", "notes", "field", "secret_field", "totp_field", "length", "classes", "require", "symbols"])]
    pub from_browser: Option<String>,
    /// Proposed Entry description.
    #[arg(long)]
    pub description: Option<String>,
    /// Proposed Entry notes.
    #[arg(long)]
    pub notes: Option<String>,
    /// Add a visible custom field as 'Name=value'; repeatable. Never put a secret here.
    #[arg(long, value_name = "NAME=VALUE")]
    pub field: Vec<String>,
    /// Add a concealed custom field; its value is read from a masked prompt. Repeatable.
    #[arg(long, value_name = "NAME")]
    pub secret_field: Vec<String>,
    /// Add a one-time code field; its otpauth URI or base32 key is read from a masked prompt.
    #[arg(long, value_name = "NAME")]
    pub totp_field: Vec<String>,
    /// Generate the secret with the native CSPRNG; it is never printed.
    #[arg(
        long,
        required_unless_present_any = ["from_prompt", "from_browser"],
        conflicts_with = "from_prompt"
    )]
    pub generate: bool,
    /// Read the secret from a masked, confirmed prompt on an interactive terminal; never stdin.
    #[arg(long)]
    pub from_prompt: bool,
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

impl SubmitSecretArgs {
    /// The first option whose value a human types into a masked prompt.
    #[must_use]
    pub fn prompted_option(&self) -> Option<&'static str> {
        if self.from_prompt {
            Some("--from-prompt")
        } else if !self.secret_field.is_empty() {
            Some("--secret-field")
        } else if !self.totp_field.is_empty() {
            Some("--totp-field")
        } else {
            None
        }
    }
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
        /// Serve the tools of this MCP server Entry instead, under their own names.
        #[arg(
            long,
            value_name = "ENTRY_ID",
            requires = "vault",
            conflicts_with = "host"
        )]
        entry: Option<uuid::Uuid>,
        /// The Vault of --entry.
        #[arg(long, value_name = "VAULT_ID", requires = "entry")]
        vault: Option<uuid::Uuid>,
    },
    /// Call one tool of an MCP server stored in Palladin. The server's credential is never shown.
    Call(McpCallArgs),
    /// Ask the Vault members for access to an MCP server.
    Request(McpRequestArgs),
    /// Connect a new MCP server and submit it for review. Members must approve it before anybody
    /// can use it.
    Add(McpAddArgs),
    /// Sign in again to an MCP server whose sign-in is over. Members can switch this off.
    Reconnect {
        /// Entry ID or label of the MCP server, as shown by search.
        server: String,
        /// Vault of a server that search does not show. The server must then be an Entry ID.
        #[arg(long, value_name = "VAULT_ID")]
        vault: Option<String>,
    },
    /// Add the MCP servers this Agent may use to an MCP client and keep them up to date.
    Install {
        #[arg(long)]
        client: crate::mcp_clients::Client,
        /// Do not ask before the configuration of the client is changed.
        #[arg(long)]
        yes: bool,
    },
    /// Remove the servers that install added to an MCP client.
    Uninstall {
        #[arg(long)]
        client: crate::mcp_clients::Client,
    },
}

#[derive(Debug, Args)]
pub struct McpAddArgs {
    /// The https address of the MCP server.
    pub url: String,
    /// The name members see. Without one it is the host.
    #[arg(long)]
    pub name: Option<String>,
    /// Use an API key instead of a sign-in. A person types it into a masked prompt; it is never an
    /// argument.
    #[arg(long, requires = "header")]
    pub api_key_prompt: bool,
    /// The header that carries the API key, for example Authorization or X-Api-Key.
    #[arg(long, value_name = "NAME", requires = "api_key_prompt")]
    pub header: Option<String>,
    /// Text before the API key in the header, for example "Bearer ".
    #[arg(long, value_name = "TEXT", requires = "api_key_prompt")]
    pub prefix: Option<String>,
    /// The Vault you suggest. Members decide.
    #[arg(long, value_name = "VAULT_ID")]
    pub suggested_vault: Option<String>,
    /// Print the result as JSON. Where to sign in goes to standard error.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct McpRequestArgs {
    /// Entry ID or label of the MCP server, as shown by search.
    pub server: String,
    /// Vault of a server that search does not show. The server must then be an Entry ID.
    #[arg(long, value_name = "VAULT_ID")]
    pub vault: Option<String>,
    #[command(flatten)]
    pub scope: McpScopeArgs,
    /// Explain why this Agent needs access.
    #[arg(long)]
    pub reason: String,
    /// Wait for the decision. This is the default.
    #[arg(long, overrides_with = "no_wait")]
    pub wait: bool,
    /// Return immediately when approval is pending.
    #[arg(long, overrides_with = "wait")]
    pub no_wait: bool,
}

/// At most one; without any the request is for read-only tools.
#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct McpScopeArgs {
    /// Tools that only read. This is the default.
    #[arg(long)]
    pub read_only: bool,
    /// Every tool except destructive ones.
    #[arg(long)]
    pub read_write: bool,
    /// Every tool, destructive ones included.
    #[arg(long)]
    pub all: bool,
    /// Exactly these tools.
    #[arg(long, value_name = "NAME,NAME", value_delimiter = ',', num_args = 1)]
    pub tools: Vec<String>,
}

#[derive(Debug, Args)]
pub struct McpCallArgs {
    /// Entry ID or label of the MCP server, as shown by search.
    pub server: String,
    pub tool: String,
    /// Vault of a server that search does not show. The server must then be an Entry ID.
    #[arg(long, value_name = "VAULT_ID")]
    pub vault: Option<String>,
    /// Tool arguments as one JSON object.
    #[arg(long, value_name = "JSON", conflicts_with = "arguments_stdin")]
    pub arguments: Option<String>,
    /// Read the tool arguments from redirected standard input.
    #[arg(long)]
    pub arguments_stdin: bool,
    /// Print the complete tool result as JSON.
    #[arg(long)]
    pub json: bool,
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
            &["--notes", "literal"],
            &["--field", "Port=1"],
            &["--secret-field", "PIN"],
            &["--totp-field", "Code"],
        ] {
            assert!(parse(&[&base[..], flag].concat()).is_err());
        }
    }
}
