#![forbid(unsafe_code)]

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use palladin_api::{CredentialMethod, ReportCredentialStaleInput, StaleReasonCode};
use palladin_browser_bridge::{InjectionFormDefinition, ProviderId};
use palladin_cli::args::{
    AgentsCommand, BrowserCommand, CharacterClassArg, Cli, Commands, ConnectArgs, ExecArgs,
    FillArgs, FillChannelArg, GetArgs, InjectArgs, McpAddArgs, McpCallArgs, McpCommand,
    McpRequestArgs, McpScopeArgs, PairAgentArgs, ProgressArg, ReportStaleArgs, SearchArgs,
    SecurityCommand, StaleCodeArg, SubmitCommand, SubmitEntryTypeArg, SubmitSecretArgs,
};
use palladin_cli::browser::{
    BrowserInstallError, HostKeyProtection, install_manifest, manifest_status, remove_manifest,
};
use palladin_cli::mcp_clients::{self, Client, Machine};
use palladin_cli::output::{
    CredentialOutput, FieldValueOutput, FillOutput, FillTotpOutput, RenderedOutput, TotpOutput,
    render_agent_action, render_agent_list, render_approver_retrust, render_connect,
    render_encryption_key_migration, render_init, render_legacy_cleanup, render_legacy_cutover,
    render_live_flow, render_mcp_add_failure, render_mcp_failure, render_mcp_result,
    render_profile_created, render_report_stale, render_search_human, render_security_upgrade,
    render_status, render_submission_result, render_submission_status, sign_in_lines,
};
use palladin_cli::{
    CredentialDelivery, CredentialDeliveryRequest, CredentialExecOutcome, CredentialExecRequest,
    OperatorOutput, RuntimeError, RuntimeService, safe_terminal_text,
};
use palladin_core::environment::{EnvironmentReport, EnvironmentRequirement, enforce_environment};
use palladin_core::host::ApiHost;
use palladin_core::legacy_typescript::{LegacyTypeScriptRepository, LegacyTypeScriptStatus};
use palladin_core::panic::install_redacted_panic_hook;
use palladin_core::profiles::ProfileRepository;
use palladin_core::secret::OrganizationApiKey;
use palladin_core::terminal::is_safe_terminal_text;
use palladin_credential::access::{EX_NOPERM, EX_TEMPFAIL, access_message, exit_code_for_access};
use palladin_credential::fields::{FieldSelector, redact_totp_secrets, resolve_field};
use palladin_credential::generator::{
    ALL_CLASSES, CharacterClass, DEFAULT_PASSWORD_LENGTH, DEFAULT_SYMBOLS, PasswordPolicy,
};
use palladin_credential::secret::parse_secret;
use palladin_credential::wait::{
    ProgressMode, WaitOptions, heartbeat_line, parse_duration, parse_wait_duration,
    signal_cancellation_token,
};
use palladin_crypto::ScriptExecutionParameters;
use palladin_crypto::{SubmissionEntryType, SubmissionKind};
use palladin_inject::{
    BrowserTarget, FillExecution, FillOperation, InjectExecution, InjectOperation,
};
#[cfg(target_os = "linux")]
use palladin_linux_broker::client::ConvenienceSelection;
#[cfg(target_os = "linux")]
use palladin_linux_broker::store::LinuxBrokerSecretStore;
use palladin_platform::legacy_typescript_store::{
    LegacyCredentialError, OsLegacyCredentialDeleter, delete_legacy_typescript_credentials,
};
use palladin_platform::secure_store::{
    AuthorizationPrompt, NativeSecretStore, OperationAuthorization, OperationScope, SecretSlot,
    SecretStore, StoreError, storage_tier_description,
};
use palladin_runtime::{
    BrowserPairingMetadata, CredentialOutputPolicy, FillChannel, InvocationSurface,
    McpAccessDecision, McpAccessRequest, McpAddOutcome, McpApiKey, McpCallOutcome, McpCallRequest,
    McpFailure, McpReconnectOutcome, McpServerProposal, McpServers, McpSignIn, OperationConnection,
    OperationDescriptor, ServedMcpServer, SubmissionCustomField, SubmissionCustomValue,
    SubmissionDetails, SubmissionHint, SubmissionNotSaved, SubmissionRequest,
    SubmissionRequestTarget, SubmissionResult, SubmissionSecret, mcp_server_host,
    open_system_browser,
};
#[cfg(windows)]
use palladin_windows_broker::BrokerSecretStore;
use secrecy::ExposeSecret;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const EXIT_FAILURE: u8 = 1;
const EXIT_UNSAFE_ENVIRONMENT: u8 = 78;
const UPDATE_UNAVAILABLE: &str = "nothing was changed. For an npm installation, run `palladin update` without other options. A Linux DEB or RPM installation is updated by an administrator with the matching signed package: https://github.com/Palladin-io/palladin-agent/blob/main/packaging/linux/README.md";
#[cfg(windows)]
const WINDOWS_HARDENED_TIER: &str = "Hardened - restricted LocalService service-SID broker with authenticated AppContainer and Windows Hello consent";
#[cfg(target_os = "linux")]
const LINUX_CONVENIENCE_REQUESTED_TIER: &str = "Convenience - explicitly requested; owner-only files in ~/.palladin-secrets that any process running as this user can read. The approving user is informed";
#[cfg(target_os = "linux")]
const LINUX_CONVENIENCE_AUTOMATIC_TIER: &str = "Convenience - automatic: Linux Hardened is not installed on this host; owner-only files in ~/.palladin-secrets that any process running as this user can read. The approving user is informed";
const LINUX_BROWSER_HOST_NOTICE: &str = "Linux launch check: Chrome or Chromium parent process of the same user (consistency check, not code-signing attestation). Grant approval and exact tab, URL and origin checks remain the boundary.";
#[cfg(target_os = "linux")]
const LINUX_HARDENED_TIER: &str = "Hardened - dedicated Agent UID, authenticated Unix broker, encrypted broker-owned store, and separate executor UID";

/// A session that opens blocks its thread while another process holds the profile lock. A second
/// thread keeps the other operations of this process going meanwhile.
const MIN_WORKER_THREADS: usize = 2;

fn main() -> ExitCode {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cores.max(MIN_WORKER_THREADS))
        .enable_all()
        .build();
    match runtime {
        Ok(runtime) => runtime.block_on(run()),
        Err(_) => fail("the runtime could not start its threads"),
    }
}

async fn run() -> ExitCode {
    install_redacted_panic_hook();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(origin) = palladin_cli::browser::ChromeExtensionOrigin::from_native_arguments(
        std::env::args_os().skip(1),
    ) {
        return chrome_native_host_main(origin).await;
    }
    let hardened_worker_root = match hardened_worker_root() {
        Ok(root) => root,
        Err(error) => return fail(&error),
    };
    if argv_contains_api_key() {
        return fail(
            "API keys are forbidden in argv; use a masked prompt or connect --api-key-stdin",
        );
    }
    if deprecated_connect_id_usage() {
        return fail(
            "connect --id no longer sets the backend display name; use connect --name <name>. To select a local profile, place --id <profile> before connect",
        );
    }
    if argv_contains_unsafe_terminal_text() {
        return fail("command-line arguments contain unsupported control characters");
    }
    let environment = EnvironmentReport::inspect_current();
    let cli = Cli::parse();

    // The npm launcher handles `palladin update` itself, so only another installation gets here.
    if matches!(cli.command, Commands::Update) {
        return fail(UPDATE_UNAVAILABLE);
    }

    if let Some(refused) = refuse_non_interactive_prompt(&cli.command) {
        return refused;
    }

    if browser_command_unsupported_on_platform(&cli.command) {
        return fail(&BrowserInstallError::UnsupportedPlatform.to_string());
    }

    if let Commands::Inject(args) = &cli.command
        && inject_uses_deprecated_browser_boundary(args)
    {
        eprintln!(
            "Error: browser injection is disabled because an unauthenticated CDP endpoint can spoof the page origin and receive plaintext; Palladin will enable inject only through a reviewed authenticated browser boundary; no profile was opened and no credential was requested"
        );
        return ExitCode::from(EXIT_UNSAFE_ENVIRONMENT);
    }

    if enforce_environment(environment_requirement(&cli.command), &environment).is_err() {
        print_unsafe_environment(&environment, matches!(cli.command, Commands::Mcp { .. }));
        return ExitCode::from(EXIT_UNSAFE_ENVIRONMENT);
    }

    if let Commands::VerifyReleasePolicy { policy } = &cli.command {
        return match palladin_runtime::version_policy::verify_release_policy_file(
            policy,
            env!("CARGO_PKG_VERSION"),
        ) {
            Ok(()) => {
                println!("Release signature verified.");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error.to_string()),
        };
    }

    let hardened_runtime = hardened_worker_root.is_some();
    if cfg!(target_os = "linux")
        && browser_command_refused_under_hardened(&cli.command, hardened_runtime)
    {
        return fail(&BrowserInstallError::LinuxHardened.to_string());
    }
    let secret_store = match runtime_secret_store(hardened_worker_root.as_deref()) {
        Ok(store) => store,
        Err(error) => return fail(&error.to_string()),
    };
    #[cfg(target_os = "linux")]
    let runtime_storage_tier = match &secret_store {
        RuntimeSecretStore::ConvenienceFile(_, ConvenienceSelection::Requested) => {
            LINUX_CONVENIENCE_REQUESTED_TIER
        }
        RuntimeSecretStore::ConvenienceFile(_, ConvenienceSelection::HardenedNotInstalled) => {
            LINUX_CONVENIENCE_AUTOMATIC_TIER
        }
        _ => hardened_tier_description(hardened_worker_root.is_some()),
    };
    #[cfg(not(target_os = "linux"))]
    let runtime_storage_tier = hardened_tier_description(hardened_worker_root.is_some());
    #[cfg(target_os = "linux")]
    let host_key_protection = if matches!(
        secret_store,
        RuntimeSecretStore::ConvenienceFile(_, ConvenienceSelection::Requested)
    ) {
        HostKeyProtection::ExplicitConvenience
    } else {
        HostKeyProtection::Automatic
    };
    #[cfg(not(target_os = "linux"))]
    let host_key_protection = HostKeyProtection::Automatic;

    let root = match hardened_worker_root {
        Some(root) => root,
        None => match palladin_platform::palladin_root() {
            Ok(root) => root,
            Err(error) => return fail(&error.to_string()),
        },
    };
    let repository = match ProfileRepository::new(root) {
        Ok(repository) => repository,
        Err(error) => return fail(&error.to_string()),
    };
    let service = Arc::new(RuntimeService::new(repository, secret_store));

    if requires_version_policy(&cli.command) {
        if palladin_runtime::version_policy::system_version_policy_configured() {
            if let Err(error) = service.enforce_system_version_policy(env!("CARGO_PKG_VERSION")) {
                return fail(&error.to_string());
            }
        } else if !cfg!(debug_assertions) {
            return fail(&RuntimeError::VersionPolicyNotConfigured.to_string());
        }
    }

    match cli.command {
        Commands::Init { force } => init(&service, cli.id.as_deref(), force, runtime_storage_tier),
        Commands::VerifyReleasePolicy { .. } => unreachable!("release verification exits early"),
        Commands::Update => unreachable!("update exits early"),
        Commands::Doctor => doctor(
            &environment,
            &service,
            runtime_storage_tier,
            hardened_runtime,
        ),
        Commands::Connect(args) => {
            connect(&service, cli.id.as_deref(), args, runtime_storage_tier).await
        }
        Commands::PairAgent(args) => pair_agent(&service, cli.id.as_deref(), args).await,
        Commands::Status => status(&service, cli.id.as_deref(), runtime_storage_tier).await,
        Commands::Disconnect { purge, confirm } => disconnect(
            &service,
            cli.id.as_deref(),
            purge,
            confirm,
            hardened_runtime,
        ),
        Commands::Search(args) => search(&service, cli.id.as_deref(), args).await,
        Commands::Get(args) => get(&service, cli.id.as_deref(), args).await,
        Commands::Exec(args) => exec(&service, cli.id.as_deref(), args).await,
        Commands::Inject(args) => inject(&service, cli.id.as_deref(), *args).await,
        Commands::Fill(args) => fill(&service, cli.id.as_deref(), args).await,
        Commands::Browser { command } => browser(&service, command, host_key_protection).await,
        Commands::ReportStale(args) => report_stale(&service, cli.id.as_deref(), args).await,
        Commands::Submit { command } => submit(&service, cli.id.as_deref(), command).await,
        Commands::Mcp { command } => mcp(Arc::clone(&service), cli.id.clone(), command).await,
        Commands::Agents { command } => agents(&service, command, runtime_storage_tier),
        Commands::Security { command } => security(
            &service,
            cli.id.as_deref(),
            command,
            runtime_storage_tier,
            hardened_runtime,
        ),
        Commands::Purge { confirm } => purge(&service, confirm, hardened_runtime),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn chrome_native_host_main(
    extension_origin: palladin_cli::browser::ChromeExtensionOrigin,
) -> ExitCode {
    if palladin_platform::authenticate_chrome_native_messaging_parent().is_err() {
        return ExitCode::from(EXIT_UNSAFE_ENVIRONMENT);
    }
    let secret_store = match runtime_secret_store(None) {
        Ok(store) => store,
        Err(_) => return ExitCode::from(EXIT_FAILURE),
    };
    let root = match palladin_platform::palladin_root() {
        Ok(root) => root,
        Err(_) => return ExitCode::from(EXIT_FAILURE),
    };
    let repository = match ProfileRepository::new(root.clone()) {
        Ok(repository) => repository,
        Err(_) => return ExitCode::from(EXIT_FAILURE),
    };
    let service = RuntimeService::new(repository, secret_store);
    if palladin_runtime::version_policy::system_version_policy_configured() {
        if service
            .enforce_system_version_policy(env!("CARGO_PKG_VERSION"))
            .is_err()
        {
            return ExitCode::from(EXIT_FAILURE);
        }
    } else if !cfg!(debug_assertions) {
        return ExitCode::from(EXIT_FAILURE);
    }
    let authorization = match service.browser_host_authorization() {
        Ok(authorization) => authorization,
        Err(_) => return ExitCode::from(EXIT_FAILURE),
    };
    let result = palladin_cli::native_browser::serve_native_host(
        &root,
        authorization.identity(),
        extension_origin,
        (tokio::io::stdin(), tokio::io::stdout()),
        |max_wait| {
            service
                .browser_host_lifecycle_guard_within(authorization.lifecycle_token(), max_wait)
                .map_err(|error| lifecycle_failure(&error))
        },
    )
    .await;
    drop(authorization);
    drop(service);
    palladin_cli::native_browser::exit_native_host(result)
}

/// Only a definite revocation may end the host. A busy lock or unavailable secure storage
/// denies the current request but keeps the browser connection.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn lifecycle_failure(error: &RuntimeError) -> palladin_cli::native_browser::NativeBrowserError {
    use palladin_cli::native_browser::NativeBrowserError;
    match error {
        RuntimeError::BrowserHostRevoked => NativeBrowserError::Revoked,
        _ => NativeBrowserError::Unavailable,
    }
}

async fn browser(
    service: &RuntimeService<RuntimeSecretStore>,
    command: BrowserCommand,
    host_key_protection: HostKeyProtection,
) -> ExitCode {
    match command {
        BrowserCommand::Sessions { json } => {
            let report = match palladin_inject::discover_browser_sessions(service).await {
                Ok(report) => report,
                Err(error) => return fail(&error.to_string()),
            };
            if json {
                match serde_json::to_string(&report) {
                    Ok(encoded) => println!("{encoded}"),
                    Err(_) => return fail("Could not encode browser session discovery."),
                }
            } else {
                if report.sessions.is_empty() {
                    println!("No authenticated browser sessions found.");
                }
                for session in &report.sessions {
                    println!(
                        "{} — {} operations",
                        palladin_cli::shorten_identifier(&session.browser_session),
                        if session.concurrent {
                            "parallel"
                        } else {
                            "serial"
                        }
                    );
                }
                if report.unavailable_connections > 0 {
                    println!(
                        "Unavailable connections: {}",
                        report.unavailable_connections
                    );
                }
                if report.legacy_socket_present {
                    println!(
                        "Legacy host socket present; its connection was not probed. Update the native host for authenticated session discovery."
                    );
                }
                println!(
                    "Use --json for complete session identifiers to pass to inject --browser-session."
                );
            }
            ExitCode::SUCCESS
        }
        BrowserCommand::Install { profile } => {
            let provisioning = match service.provision_browser_host_authorization_locked() {
                Ok(authorization) => authorization,
                Err(error) => return fail(&error.to_string()),
            };
            let paths = match install_manifest(
                service.repository().root(),
                profile.chrome_user_data_dir.as_deref(),
                host_key_protection,
            ) {
                Ok(paths) => paths,
                Err(error) => return fail(&error.to_string()),
            };
            for path in &paths {
                println!(
                    "Palladin Chrome host installed at {}.",
                    safe_terminal_text(&path.to_string_lossy())
                );
            }
            println!(
                "A Chrome extension with the compiled Palladin origin allowlist can now receive Agent Inject requests automatically; artifact provenance is not attested.\nRestart the browser so the extension reconnects."
            );
            if cfg!(target_os = "linux") {
                println!("{LINUX_BROWSER_HOST_NOTICE}");
            }
            drop(provisioning);
            ExitCode::SUCCESS
        }
        BrowserCommand::Status { profile } => {
            let installed = match manifest_status(
                service.repository().root(),
                profile.chrome_user_data_dir.as_deref(),
                host_key_protection,
            ) {
                Ok(installed) => installed,
                Err(error) => return fail(&error.to_string()),
            };
            let authorized = match service.browser_host_identity() {
                Ok(_identity) => {
                    println!(
                        "Chrome native host manifest: {}\nHost authorization: provisioned\nExtension access: restricted to the compiled Chrome origin allowlist; artifact provenance is not attested\nAuthenticated channel: verified when Inject begins",
                        if installed {
                            "installed"
                        } else {
                            "not installed"
                        }
                    );
                    if cfg!(target_os = "linux") {
                        println!("{LINUX_BROWSER_HOST_NOTICE}");
                    }
                    true
                }
                Err(RuntimeError::BrowserHostNotProvisioned) => {
                    println!(
                        "Chrome native host manifest: {}\nHost authorization: not provisioned\nExtension access: unavailable\nAuthenticated channel: unavailable",
                        if installed {
                            "installed"
                        } else {
                            "not installed"
                        }
                    );
                    false
                }
                Err(error) => return fail(&error.to_string()),
            };
            if installed && authorized {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(EXIT_FAILURE)
            }
        }
        BrowserCommand::Uninstall { confirm, profile } => {
            if !confirm {
                return fail("browser uninstall requires --confirm");
            }
            let revocation = match service.revoke_browser_host_authorization() {
                Ok(revocation) => revocation,
                Err(error) => return fail(&error.to_string()),
            };
            if let Err(error) = remove_manifest(
                service.repository().root(),
                profile.chrome_user_data_dir.as_deref(),
            ) {
                return fail(&error.to_string());
            }
            drop(revocation);
            println!("Palladin Chrome host uninstalled and active browser sessions revoked.");
            ExitCode::SUCCESS
        }
    }
}

/// The Linux Hardened worker runs under a dedicated Agent account that does not run the user's
/// browser, so it must not install a host or report browser sessions for that account.
const fn browser_command_refused_under_hardened(command: &Commands, hardened: bool) -> bool {
    hardened && matches!(command, Commands::Browser { .. })
}

const fn browser_command_unsupported_on_platform(command: &Commands) -> bool {
    !cfg!(any(target_os = "macos", target_os = "linux"))
        && matches!(
            command,
            Commands::Browser {
                command: BrowserCommand::Install { .. }
                    | BrowserCommand::Status { .. }
                    | BrowserCommand::Sessions { .. },
            }
        )
}

enum RuntimeSecretStore {
    Convenience(NativeSecretStore),
    #[cfg(windows)]
    Hardened(BrokerSecretStore),
    #[cfg(target_os = "linux")]
    LinuxHardened(LinuxBrokerSecretStore),
    #[cfg(target_os = "linux")]
    ConvenienceFile(
        palladin_platform::convenience_file_store::ConvenienceFileSecretStore,
        ConvenienceSelection,
    ),
}

impl SecretStore for RuntimeSecretStore {
    fn key_protection(&self) -> palladin_platform::secure_store::KeyProtection {
        match self {
            Self::Convenience(store) => store.key_protection(),
            #[cfg(windows)]
            Self::Hardened(store) => store.key_protection(),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.key_protection(),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => store.key_protection(),
        }
    }

    fn get(
        &self,
        owner_id: &str,
        slot: SecretSlot,
    ) -> Result<Option<secrecy::SecretSlice<u8>>, StoreError> {
        match self {
            Self::Convenience(store) => store.get(owner_id, slot),
            #[cfg(windows)]
            Self::Hardened(store) => store.get(owner_id, slot),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.get(owner_id, slot),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => store.get(owner_id, slot),
        }
    }

    fn set(&self, owner_id: &str, slot: SecretSlot, secret: &[u8]) -> Result<(), StoreError> {
        match self {
            Self::Convenience(store) => store.set(owner_id, slot, secret),
            #[cfg(windows)]
            Self::Hardened(store) => store.set(owner_id, slot, secret),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.set(owner_id, slot, secret),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => store.set(owner_id, slot, secret),
        }
    }

    fn delete(&self, owner_id: &str, slot: SecretSlot) -> Result<(), StoreError> {
        match self {
            Self::Convenience(store) => store.delete(owner_id, slot),
            #[cfg(windows)]
            Self::Hardened(store) => store.delete(owner_id, slot),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.delete(owner_id, slot),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => store.delete(owner_id, slot),
        }
    }

    fn requires_operation_authorization(&self) -> bool {
        match self {
            Self::Convenience(store) => store.requires_operation_authorization(),
            #[cfg(windows)]
            Self::Hardened(store) => store.requires_operation_authorization(),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.requires_operation_authorization(),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => store.requires_operation_authorization(),
        }
    }

    fn initialize_operation_authorization(&self, identity_id: &str) -> Result<(), StoreError> {
        match self {
            Self::Convenience(store) => store.initialize_operation_authorization(identity_id),
            #[cfg(windows)]
            Self::Hardened(store) => store.initialize_operation_authorization(identity_id),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.initialize_operation_authorization(identity_id),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => {
                store.initialize_operation_authorization(identity_id)
            }
        }
    }

    fn authorize_operation(
        &self,
        scope: &OperationScope,
        prompt: AuthorizationPrompt,
        binding: &[u8],
    ) -> Result<OperationAuthorization, StoreError> {
        match self {
            Self::Convenience(store) => store.authorize_operation(scope, prompt, binding),
            #[cfg(windows)]
            Self::Hardened(store) => store.authorize_operation(scope, prompt, binding),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => store.authorize_operation(scope, prompt, binding),
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => store.authorize_operation(scope, prompt, binding),
        }
    }

    fn get_authorized(
        &self,
        owner_id: &str,
        slot: SecretSlot,
        authorization: &OperationAuthorization,
        binding: &[u8],
    ) -> Result<Option<secrecy::SecretSlice<u8>>, StoreError> {
        match self {
            Self::Convenience(store) => {
                store.get_authorized(owner_id, slot, authorization, binding)
            }
            #[cfg(windows)]
            Self::Hardened(store) => store.get_authorized(owner_id, slot, authorization, binding),
            #[cfg(target_os = "linux")]
            Self::LinuxHardened(store) => {
                store.get_authorized(owner_id, slot, authorization, binding)
            }
            #[cfg(target_os = "linux")]
            Self::ConvenienceFile(store, _) => {
                store.get_authorized(owner_id, slot, authorization, binding)
            }
        }
    }
}

#[cfg(windows)]
fn runtime_secret_store(
    hardened_root: Option<&std::path::Path>,
) -> Result<RuntimeSecretStore, StoreError> {
    hardened_root.map_or_else(
        || Ok(RuntimeSecretStore::Convenience(NativeSecretStore::default())),
        |root| BrokerSecretStore::new(root).map(RuntimeSecretStore::Hardened),
    )
}

#[cfg(target_os = "macos")]
fn runtime_secret_store(
    _hardened_root: Option<&std::path::Path>,
) -> Result<RuntimeSecretStore, StoreError> {
    Ok(RuntimeSecretStore::Convenience(NativeSecretStore::default()))
}

#[cfg(target_os = "linux")]
fn runtime_secret_store(
    hardened_root: Option<&std::path::Path>,
) -> Result<RuntimeSecretStore, StoreError> {
    if hardened_root.is_none() && cfg!(feature = "local-development") {
        return Ok(RuntimeSecretStore::Convenience(NativeSecretStore::default()));
    }
    linux_runtime_secret_store(
        hardened_root,
        palladin_linux_broker::client::convenience_selection,
    )
}

#[cfg(target_os = "linux")]
fn linux_runtime_secret_store(
    hardened_root: Option<&std::path::Path>,
    convenience_selection: impl FnOnce() -> Option<ConvenienceSelection>,
) -> Result<RuntimeSecretStore, StoreError> {
    hardened_root.map_or_else(
        || {
            let selection = convenience_selection().ok_or(StoreError::Unavailable)?;
            let root = palladin_platform::convenience_secrets_root()
                .map_err(|_| StoreError::Unavailable)?;
            palladin_platform::convenience_file_store::ConvenienceFileSecretStore::open(&root)
                .map(|store| RuntimeSecretStore::ConvenienceFile(store, selection))
        },
        |root| {
            LinuxBrokerSecretStore::new(
                root,
                std::path::Path::new("/var/lib/palladin-runtime/v1/master.key"),
            )
            .map(RuntimeSecretStore::LinuxHardened)
        },
    )
}

#[cfg(windows)]
fn hardened_windows_worker_root() -> Result<Option<std::path::PathBuf>, String> {
    use std::path::PathBuf;

    let executable = std::env::current_exe()
        .map_err(|_| "the Windows runtime executable path is unavailable".to_owned())?;
    if executable.file_name().and_then(|name| name.to_str()) != Some("palladin-worker.exe") {
        return Ok(None);
    }
    palladin_windows_broker::attest_service_identity().map_err(|error| error.to_string())?;
    let root = std::env::var_os("PALLADIN_BROKER_ROOT")
        .map(PathBuf::from)
        .ok_or_else(|| "the broker-owned runtime root is unavailable".to_owned())?;
    let program_data =
        palladin_windows_broker::program_data_path().map_err(|error| error.to_string())?;
    let caller_sid = root
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| "the broker-owned runtime root is invalid".to_owned())?;
    let expected = palladin_windows_broker::broker_profile_root(&program_data, caller_sid)
        .map_err(|error| error.to_string())?;
    if root != expected {
        return Err("the broker-owned runtime root is invalid".to_owned());
    }
    Ok(Some(root))
}

fn hardened_worker_root() -> Result<Option<std::path::PathBuf>, String> {
    #[cfg(windows)]
    {
        hardened_windows_worker_root()
    }
    #[cfg(target_os = "linux")]
    {
        hardened_linux_worker_root()
    }
    #[cfg(target_os = "macos")]
    {
        Ok(None)
    }
}

fn hardened_tier_description(hardened: bool) -> &'static str {
    if !hardened {
        return storage_tier_description();
    }
    #[cfg(windows)]
    {
        WINDOWS_HARDENED_TIER
    }
    #[cfg(target_os = "linux")]
    {
        LINUX_HARDENED_TIER
    }
    #[cfg(target_os = "macos")]
    {
        storage_tier_description()
    }
}

#[cfg(target_os = "linux")]
fn hardened_linux_worker_root() -> Result<Option<std::path::PathBuf>, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    if std::env::var_os("PALLADIN_LINUX_HARDENED").is_none() {
        return Ok(None);
    }
    if std::env::var("PALLADIN_LINUX_HARDENED").as_deref() != Ok("1") {
        return Err("the Linux Hardened worker marker is invalid".to_owned());
    }
    let executable = std::fs::canonicalize(
        std::env::current_exe()
            .map_err(|_| "the Linux runtime executable path is unavailable".to_owned())?,
    )
    .map_err(|_| "the Linux runtime executable path is unavailable".to_owned())?;
    if executable != Path::new(palladin_linux_broker::SYSTEM_WORKER) {
        return Err("the Linux Hardened worker executable is invalid".to_owned());
    }
    let executable_metadata = std::fs::symlink_metadata(&executable)
        .map_err(|_| "the Linux Hardened worker executable is unavailable".to_owned())?;
    if executable_metadata.uid() != 0
        || executable_metadata.permissions().mode() & 0o022 != 0
        || executable_metadata.nlink() != 1
    {
        return Err("the Linux Hardened worker executable permissions are invalid".to_owned());
    }
    if nix::unistd::geteuid().is_root() || nix::unistd::geteuid() != nix::unistd::getuid() {
        return Err("the Linux Hardened worker UID is invalid".to_owned());
    }
    // The broker is deliberately non-dumpable, so its child cannot inspect the
    // parent's /proc executable link. The effective UID and broker-owned 0700
    // principal root are the enforceable boundary: a process that already has
    // the broker UID can already read the master key and is in the same trust
    // domain, while every Agent UID fails the ownership check below.
    let root = std::env::var_os("PALLADIN_LINUX_BROKER_ROOT")
        .map(PathBuf::from)
        .ok_or_else(|| "the Linux broker-owned runtime root is unavailable".to_owned())?;
    let principals_root = Path::new(palladin_linux_broker::STATE_ROOT).join("agents");
    let relative = root
        .strip_prefix(&principals_root)
        .map_err(|_| "the Linux broker-owned runtime root is invalid".to_owned())?;
    let valid_principal = relative.to_str().is_some_and(|value| {
        value.len() == 32
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if relative.components().count() != 1 || !valid_principal {
        return Err("the Linux broker-owned runtime root is invalid".to_owned());
    }
    let root_metadata = std::fs::symlink_metadata(&root)
        .map_err(|_| "the Linux broker-owned runtime root is unavailable".to_owned())?;
    if !root_metadata.file_type().is_dir()
        || root_metadata.file_type().is_symlink()
        || root_metadata.uid() != nix::unistd::geteuid().as_raw()
        || root_metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err("the Linux broker-owned runtime root permissions are invalid".to_owned());
    }
    Ok(Some(root))
}

const fn environment_requirement(command: &Commands) -> EnvironmentRequirement {
    match command {
        Commands::Doctor
        | Commands::Update
        | Commands::VerifyReleasePolicy { .. }
        | Commands::Security {
            command: SecurityCommand::LegacyStatus,
        } => EnvironmentRequirement::DiagnosticOnly,
        Commands::Init { .. }
        | Commands::Connect(_)
        | Commands::PairAgent(_)
        | Commands::Status
        | Commands::Disconnect { .. }
        | Commands::Search(_)
        | Commands::Get(_)
        | Commands::Exec(_)
        | Commands::Inject(_)
        | Commands::Fill(_)
        | Commands::Browser { .. }
        | Commands::ReportStale(_)
        | Commands::Submit { .. }
        | Commands::Mcp { .. }
        | Commands::Agents { .. }
        | Commands::Security {
            command:
                SecurityCommand::Upgrade
                | SecurityCommand::LegacyCutover { .. }
                | SecurityCommand::LegacyCleanup { .. },
        }
        | Commands::Purge { .. } => EnvironmentRequirement::Clean,
    }
}

const fn requires_version_policy(command: &Commands) -> bool {
    !matches!(
        command,
        Commands::Doctor
            | Commands::Update
            | Commands::VerifyReleasePolicy { .. }
            | Commands::Security {
                command: SecurityCommand::LegacyStatus,
            }
    )
}

fn mcp_profile_authority(
    profile: Option<&str>,
    authenticated_broker: bool,
) -> Result<Option<palladin_core::profiles::ProfileName>, &'static str> {
    match (profile, authenticated_broker) {
        (Some(profile), true) => palladin_core::profiles::ProfileName::parse(profile)
            .map(Some)
            .map_err(|_| "The authenticated broker profile is invalid"),
        (None, true) => Err("The authenticated broker profile is required"),
        (Some(_), false) => {
            Err("MCP requires profile in each tool call. Remove --id from the server command.")
        }
        (None, false) => Ok(None),
    }
}

async fn mcp(
    service: Arc<RuntimeService<RuntimeSecretStore>>,
    profile: Option<String>,
    command: McpCommand,
) -> ExitCode {
    match command {
        McpCommand::Call(args) => mcp_call(&service, profile.as_deref(), args).await,
        McpCommand::Request(args) => mcp_request(&service, profile.as_deref(), args).await,
        McpCommand::Add(args) => mcp_add(&service, profile.as_deref(), args).await,
        McpCommand::Reconnect { server, vault } => {
            mcp_reconnect(&service, profile.as_deref(), &server, vault.as_deref()).await
        }
        McpCommand::Install { client, yes } => {
            mcp_install(&service, profile.as_deref(), client, yes).await
        }
        McpCommand::Uninstall { client } => mcp_uninstall(&service, profile.as_deref(), client),
        McpCommand::Serve {
            entry: Some(entry),
            vault: Some(vault),
            ..
        } => mcp_serve_entry(service, profile, entry, vault).await,
        McpCommand::Serve { host, .. } => {
            #[cfg(target_os = "linux")]
            let authenticated_broker = match hardened_linux_worker_root() {
                Ok(root) => root.is_some(),
                Err(error) => return fail(&error),
            };
            #[cfg(not(target_os = "linux"))]
            let authenticated_broker = false;
            let authorized_profile =
                match mcp_profile_authority(profile.as_deref(), authenticated_broker) {
                    Ok(profile) => profile,
                    Err(error) => return fail(error),
                };
            let pairing_host = match ApiHost::parse(&host) {
                Ok(host) => host,
                Err(error) => return fail(&error.to_string()),
            };
            let hostname = match operating_system_hostname() {
                Ok(hostname) => hostname,
                Err(error) => return fail(error),
            };
            let connection = match OperationConnection::new() {
                Ok(connection) => connection,
                Err(error) => return fail(&error.to_string()),
            };
            let synchronized = Arc::clone(&service);
            tokio::spawn(async move { synchronize_clients(&synchronized, None).await });
            let server =
                match palladin_mcp::native_server(service, hostname, connection, pairing_host) {
                    Ok(server) => server,
                    Err(error) => return fail(&error.to_string()),
                };
            let server = match authorized_profile {
                Some(profile) => server.with_authorized_profile(profile),
                None => server,
            };
            let server = match std::env::var_os("PALLADIN_UPDATE_STATE_FILE") {
                Some(path) => server.with_update_state(path.into()),
                None => server,
            };
            let stop = signal_cancellation_token();
            match palladin_mcp::serve_stdio(server, stop.clone()).await {
                // Returning would wait for a read of standard input that only the client can end.
                Ok(()) if stop.is_cancelled() => std::process::exit(0),
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => fail(&error.to_string()),
            }
        }
    }
}

/// Foreign tools have no `profile` argument, so the command names the Agent.
async fn mcp_serve_entry(
    service: Arc<RuntimeService<RuntimeSecretStore>>,
    profile: Option<String>,
    entry: uuid::Uuid,
    vault: uuid::Uuid,
) -> ExitCode {
    let Some(profile) = profile else {
        return fail("mcp serve --entry needs the Agent profile: palladin --id <name> mcp serve …");
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let synchronized = Arc::clone(&service);
    let name = profile.clone();
    tokio::spawn(async move { synchronize_clients(&synchronized, Some(&name)).await });
    let server = ServedMcpServer::new(
        service,
        profile,
        hostname,
        connection,
        entry.to_string(),
        vault.to_string(),
    );
    let stop = signal_cancellation_token();
    match palladin_mcp::serve_entry_stdio(server, stop.clone()).await {
        // Returning would wait for a read of standard input that only the client can end.
        Ok(()) if stop.is_cancelled() => std::process::exit(0),
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&error.to_string()),
    }
}

async fn mcp_add(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: McpAddArgs,
) -> ExitCode {
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let receiver = match mcp_server_host(&args.url) {
        Ok(host) => host,
        Err(failure) => return report_mcp_add_failure(&failure, args.json),
    };
    let api_key = match args.header.clone() {
        Some(header) => match read_mcp_api_key(&receiver) {
            Ok(key) => Some(McpApiKey {
                header,
                prefix: args.prefix.clone().unwrap_or_default(),
                key,
            }),
            Err(error) => return fail(&error),
        },
        None => None,
    };
    let descriptor = OperationDescriptor::McpAdd {
        surface: InvocationSurface::Cli,
        url: args.url.clone(),
        label: args.name.clone(),
        key_header: args.header,
        suggested_vault: args.suggested_vault.clone(),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let proposal = McpServerProposal {
        url: &args.url,
        label: args.name.as_deref(),
        suggested_vault: args.suggested_vault.as_deref(),
        api_key,
    };
    let outcome = session
        .propose_mcp_server(
            &McpServers::default(),
            proposal,
            &signal_cancellation_token(),
            |sign_in| show_sign_in(sign_in, args.json),
        )
        .await;
    match outcome {
        Ok(McpAddOutcome::Submitted(result)) => {
            emit_output(render_submission_result(&result, args.json))
        }
        Ok(McpAddOutcome::Failed(failure)) => report_mcp_add_failure(&failure, args.json),
        Err(error) => fail(&error.to_string()),
    }
}

async fn mcp_reconnect(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    server: &str,
    vault: Option<&str>,
) -> ExitCode {
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::McpReconnect {
        surface: InvocationSurface::Cli,
        server: server.to_owned(),
        vault: vault.map(str::to_owned),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let servers = McpServers::default();
    let outcome = session
        .reconnect_mcp_server(
            &servers,
            server,
            vault,
            &signal_cancellation_token(),
            |sign_in| show_sign_in(sign_in, false),
        )
        .await;
    match outcome {
        Ok(McpReconnectOutcome::Connected {
            previous_session_may_be_active,
        }) => {
            if previous_session_may_be_active {
                eprintln!(
                    "Warning: the earlier sign-in may still be active. Ask a member to end it at the provider."
                );
            }
            println!("The MCP server is connected again.");
            ExitCode::SUCCESS
        }
        Ok(McpReconnectOutcome::Failed(failure)) => emit_output(render_mcp_failure(&failure)),
        Err(error) => fail(&error.to_string()),
    }
}

fn report_mcp_add_failure(failure: &McpFailure, json: bool) -> ExitCode {
    emit_output(if json {
        render_mcp_add_failure(failure)
    } else {
        render_mcp_failure(failure)
    })
}

/// Shows where to sign in and who gets the result. A person at a terminal decides; without one the
/// Agent reads the lines.
fn show_sign_in(sign_in: &McpSignIn, on_standard_error: bool) -> bool {
    for line in sign_in_lines(sign_in) {
        let line = safe_terminal_text(&line);
        if on_standard_error {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
    let _ = io::stdout().flush();
    !io::stdin().is_terminal() || confirmed("Continue?")
}

fn confirmed(question: &str) -> bool {
    eprint!("{} [y/N] ", safe_terminal_text(question));
    let mut answer = String::new();
    io::stdin().lock().take(16).read_line(&mut answer).is_ok()
        && matches!(answer.trim(), "y" | "Y" | "yes")
}

/// Names the host before anything is typed: the address may come from a model.
fn read_mcp_api_key(receiver: &str) -> Result<secrecy::SecretString, String> {
    if !io::stdin().is_terminal() {
        return Err("the masked prompt requires an interactive terminal".to_owned());
    }
    let receiver = safe_terminal_text(receiver);
    if !confirmed(&format!(
        "The API key you type will be sent to {receiver}, before any member approves this server. Continue?"
    )) {
        return Err("nothing was sent or submitted".to_owned());
    }
    read_submission_secret("secret")
}

async fn mcp_install(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    client: Client,
    yes: bool,
) -> ExitCode {
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let machine = match client_machine() {
        Ok(machine) => machine,
        Err(error) => return fail(&error),
    };
    if !yes && !io::stdin().is_terminal() {
        return fail("mcp install asks before it changes a file; add --yes without a terminal");
    }
    let mut agree = |question: &str| {
        if yes {
            return true;
        }
        confirmed(question)
    };
    report_client_changes(
        mcp_clients::install(service, profile, &hostname, &machine, client, &mut agree).await,
    )
}

fn mcp_uninstall(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    client: Client,
) -> ExitCode {
    let machine = match client_machine() {
        Ok(machine) => machine,
        Err(error) => return fail(&error),
    };
    report_client_changes(mcp_clients::uninstall(
        service.repository(),
        profile,
        &machine,
        client,
    ))
}

fn report_client_changes(changed: Result<Vec<String>, String>) -> ExitCode {
    match changed {
        Ok(lines) => {
            for line in lines {
                println!("{}", safe_terminal_text(&line));
            }
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error),
    }
}

/// The hardened Linux worker is another system user, who has no MCP clients.
fn client_machine() -> Result<Machine, String> {
    #[cfg(target_os = "linux")]
    if hardened_linux_worker_root()?.is_some() {
        return Err(
            "mcp install is unavailable on Linux Hardened: the protected worker cannot change your files. Add the server to your MCP client yourself: palladin --id <name> mcp serve --entry <id> --vault <id>"
                .to_owned(),
        );
    }
    Machine::current().ok_or_else(|| {
        "MCP clients can only be configured when HOME is the home directory of this account"
            .to_owned()
    })
}

/// Keeps the MCP clients that the user agreed to up to date, for one profile or for all. It never
/// fails the command it belongs to.
async fn synchronize_clients(service: &RuntimeService<RuntimeSecretStore>, profile: Option<&str>) {
    let (Ok(machine), Ok(hostname)) = (client_machine(), operating_system_hostname()) else {
        return;
    };
    for note in mcp_clients::synchronize_all(service, profile, &hostname, &machine).await {
        eprintln!("palladin: {}", safe_terminal_text(&note));
    }
}

async fn mcp_request(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: McpRequestArgs,
) -> ExitCode {
    let scope = requested_mcp_scope(args.scope);
    let wait = WaitOptions {
        wait_ms: args.no_wait.then_some(0),
        poll_ms: None,
        progress: None,
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::McpRequest {
        surface: InvocationSurface::Cli,
        server: args.server.clone(),
        vault: args.vault.clone(),
        scope: scope.to_string(),
        reason: args.reason.clone(),
        wait,
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let request = McpAccessRequest {
        server: &args.server,
        vault: args.vault.as_deref(),
        scope: &scope,
        reason: &args.reason,
        wait,
    };
    if let Some(tools) = scope["tools"].as_array() {
        let tools = tools
            .iter()
            .filter_map(|tool| tool.as_str())
            .collect::<Vec<_>>();
        let unknown = session
            .unknown_mcp_tools(&args.server, args.vault.as_deref(), &tools)
            .await;
        if let Some(note) = unknown_tools_note(unknown.as_deref()) {
            eprintln!("{note}");
        }
    }
    let decision = session
        .request_mcp_access(request, &signal_cancellation_token(), |heartbeat| {
            if let Some(line) = heartbeat_line(ProgressMode::default(), &heartbeat) {
                eprint!("{line}");
            }
        })
        .await;
    let exit_code = match decision {
        Ok(McpAccessDecision::Granted) => {
            println!("Access is active. Call a tool with palladin mcp call.");
            synchronize_clients(service, Some(session.profile_name())).await;
            ExitCode::SUCCESS
        }
        Ok(McpAccessDecision::Covered { current }) => {
            println!(
                "Access is active (current scope: {}). Call a tool with palladin mcp call.",
                safe_terminal_text(&current.scope)
            );
            ExitCode::SUCCESS
        }
        Ok(McpAccessDecision::Widened {
            current,
            includes_request,
        }) => {
            synchronize_clients(service, Some(session.profile_name())).await;
            if includes_request {
                println!(
                    "Access widened to {}. Call a tool with palladin mcp call.",
                    safe_terminal_text(&current.scope)
                );
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "Error: A member decided the request, but the current access ({}) does not include the requested scope.",
                    safe_terminal_text(&current.scope)
                );
                ExitCode::from(EX_NOPERM)
            }
        }
        Ok(McpAccessDecision::UpgradePending {
            request_id,
            current,
        }) => {
            eprintln!(
                "Requested wider access (request {}), awaiting approval. Current access ({}, grant {}) stays active.",
                palladin_cli::shorten_identifier(&request_id),
                safe_terminal_text(&current.scope),
                palladin_cli::shorten_identifier(&current.grant_id)
            );
            ExitCode::from(EX_TEMPFAIL)
        }
        Ok(McpAccessDecision::UpgradeDenied {
            request_id,
            current,
        }) => {
            eprintln!(
                "Error: A member denied wider access (request {}). Current access ({}, grant {}) stays active.",
                palladin_cli::shorten_identifier(&request_id),
                safe_terminal_text(&current.scope),
                palladin_cli::shorten_identifier(&current.grant_id)
            );
            ExitCode::from(EX_NOPERM)
        }
        Ok(McpAccessDecision::NotGranted(access)) => {
            if let Some(message) = access_message(&access, CredentialMethod::Exec) {
                eprintln!("Error: {}", safe_terminal_text(&message));
            }
            ExitCode::from(exit_code_for_access(&access))
        }
        Err(error) => fail(&error.to_string()),
    };
    report_mcp_activity(&session, &McpServers::default()).await;
    exit_code
}

/// A hint only: the server may offer more than its catalog says, and the members decide.
fn unknown_tools_note(unknown: Option<&[String]>) -> Option<String> {
    match unknown {
        None => Some(
            "Note: the tool names could not be checked; the members see which ones the server does not offer."
                .to_owned(),
        ),
        Some([]) => None,
        Some(unknown) => Some(format!(
            "Note: the catalog of this server does not list {}. The request is sent anyway.",
            safe_terminal_text(&unknown.join(", "))
        )),
    }
}

/// The narrowest scope unless the caller names another one. Members see what was asked for.
fn requested_mcp_scope(args: McpScopeArgs) -> serde_json::Value {
    let kind = if args.all {
        "all"
    } else if args.read_write {
        "readWrite"
    } else if !args.tools.is_empty() {
        let tools = args
            .tools
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        return serde_json::json!({ "kind": "selected", "tools": tools });
    } else {
        "readOnly"
    };
    serde_json::json!({ "kind": kind })
}

async fn mcp_call(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: McpCallArgs,
) -> ExitCode {
    let arguments = match read_tool_arguments(args.arguments, args.arguments_stdin) {
        Ok(arguments) => arguments,
        Err(error) => return fail(&error),
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let request = McpCallRequest {
        server: &args.server,
        vault: args.vault.as_deref(),
        tool: &args.tool,
        arguments: &arguments,
    };
    let descriptor = request.descriptor(InvocationSurface::Cli);
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let servers = McpServers::default();
    let exit_code = match session
        .call_mcp_tool(&servers, request, &signal_cancellation_token())
        .await
    {
        Ok(McpCallOutcome::Completed(result)) => emit_output(render_mcp_result(&result, args.json)),
        Ok(McpCallOutcome::Failed(failure)) => {
            let exit_code = emit_output(render_mcp_failure(&failure));
            if failure.means_no_access() {
                synchronize_clients(service, Some(session.profile_name())).await;
            }
            exit_code
        }
        Err(error) => fail(&error.to_string()),
    };
    report_mcp_activity(&session, &servers).await;
    palladin_mcp::finish_renewals(&servers).await;
    exit_code
}

/// Runs after the result was printed and never changes the exit code: whatever is not sent now
/// goes with the next command.
async fn report_mcp_activity(session: &palladin_cli::RuntimeSession<'_>, servers: &McpServers) {
    let Ok(report) = session.report_mcp_activity(servers).await else {
        eprintln!("Note: the MCP audit queue could not be sent; the next command tries again.");
        return;
    };
    for note in report.notes() {
        eprintln!("{note}");
    }
}

fn init(
    service: &RuntimeService<RuntimeSecretStore>,
    profile_name: Option<&str>,
    force: bool,
    runtime_storage_tier: &str,
) -> ExitCode {
    if force {
        return fail(
            "in-place identity rotation is disabled; create a new profile with palladin agents create <name>",
        );
    }
    let registry = match service.registry() {
        Ok(registry) => registry,
        Err(error) => return fail(&error.to_string()),
    };
    let profile_name = profile_name.unwrap_or("default");
    if registry
        .agents
        .iter()
        .any(|profile| profile.name == profile_name)
    {
        let hostname = match operating_system_hostname() {
            Ok(hostname) => hostname,
            Err(error) => return fail(error),
        };
        let connection = match OperationConnection::new() {
            Ok(connection) => connection,
            Err(error) => return fail(&error.to_string()),
        };
        let profile = match service.verify_identity(Some(profile_name), &hostname, &connection) {
            Ok(profile) => profile,
            Err(error) => return fail(&error.to_string()),
        };
        return emit_output(render_init(
            &profile.name,
            runtime_storage_tier,
            true,
            profile.name == registry.default,
        ));
    }
    match service.create_profile(profile_name, None) {
        Ok(profile) => {
            let is_default = profile.name == registry.default || registry.agents.is_empty();
            emit_output(render_init(
                &profile.name,
                runtime_storage_tier,
                false,
                is_default,
            ))
        }
        Err(error) => fail(&error.to_string()),
    }
}

fn doctor(
    environment: &EnvironmentReport,
    service: &RuntimeService<RuntimeSecretStore>,
    runtime_storage_tier: &str,
    hardened_runtime: bool,
) -> ExitCode {
    let platform = palladin_platform::current();
    println!("Palladin Runtime Doctor");
    println!("version: {}", env!("CARGO_PKG_VERSION"));
    println!(
        "platform: {}/{}",
        platform.operating_system, platform.architecture
    );
    println!(
        "standalone-security-tier: {}",
        if runtime_storage_tier.starts_with("Hardened -") {
            "Hardened"
        } else {
            platform.standalone_tier
        }
    );
    println!("storage-boundary: {runtime_storage_tier}");
    println!("hardened-candidate: {}", platform.hardened_candidate);
    println!("identity-opened: no");
    match service.verify_public_metadata() {
        Ok(()) => println!("public-metadata-chain: valid"),
        Err(_) => println!("public-metadata-chain: invalid"),
    }
    // Reads only the shared trust state, which also performs any pending protection upgrade.
    if service.shared_state_available() {
        println!("shared-keychain-state: readable");
    } else {
        println!("shared-keychain-state: unavailable");
    }
    if let Some((upgraded, failed)) = palladin_platform::keychain_protection_upgrade() {
        println!("keychain-protection-upgrade: upgraded={upgraded}, failed={failed}");
    }
    println!("project-runtime-dependencies: disabled");
    println!("palladin-home-override: rejected");
    let legacy_status = if hardened_runtime {
        None
    } else {
        Some(
            LegacyTypeScriptRepository::new(service.repository().root())
                .and_then(|repository| repository.status()),
        )
    };
    match legacy_status {
        None => println!(
            "legacy-typescript: unavailable in hardened worker - inspect the OS-account convenience runtime"
        ),
        Some(Ok(LegacyTypeScriptStatus::Clear)) => println!("legacy-typescript: not-detected"),
        Some(Ok(LegacyTypeScriptStatus::Detected {
            source_directory,
            profiles,
            file_fallback,
        })) => {
            println!(
                "legacy-typescript: detected - root={source_directory}, profiles={profiles}, file-fallback={file_fallback}"
            );
            println!(
                "legacy-keychain: candidate records detected from exact profile metadata - secret bytes were not opened"
            );
            println!(
                "legacy-next: palladin security legacy-cutover --confirm-pre-production-reset"
            );
        }
        Some(Ok(LegacyTypeScriptStatus::CutoverPending(manifest))) => {
            println!(
                "legacy-typescript: cutover-pending - profiles={}, cutover-id={}",
                manifest.profiles.len(),
                manifest.cutover_id
            );
            println!("legacy-next: connect and approve every fresh Agent, then run cleanup");
        }
        Some(Err(error)) => {
            println!("legacy-typescript: indeterminate - {error}");
        }
    }
    let legacy_environment_names = environment
        .dangerous_names()
        .iter()
        .filter(|name| {
            name.starts_with("PALLADIN_PRIVATE_KEY")
                || name.starts_with("PALLADIN_SIGNING_KEY")
                || name.starts_with("CLAW_VAULT_PRIVATE_KEY")
                || name.starts_with("CLAW_VAULT_SIGNING_KEY")
                || matches!(name.as_str(), "PALLADIN_HOME" | "CLAW_VAULT_HOME")
        })
        .cloned()
        .collect::<Vec<_>>();
    if legacy_environment_names.is_empty() {
        println!("legacy-environment: not-detected");
    } else {
        println!(
            "legacy-environment: detected - unset names: {}",
            legacy_environment_names.join(", ")
        );
    }
    println!(
        "cleanup-recovery: {}",
        if service.repository().cleanup_pending() {
            "pending - run any identity command or palladin purge --confirm to retry"
        } else {
            "clear"
        }
    );

    if environment.is_safe() {
        println!("environment: safe");
        ExitCode::SUCCESS
    } else {
        println!("environment: unsafe");
        print_unsafe_environment(environment, false);
        ExitCode::from(EXIT_UNSAFE_ENVIRONMENT)
    }
}

async fn connect(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: ConnectArgs,
    runtime_storage_tier: &str,
) -> ExitCode {
    let api_key = match read_api_key(args.api_key_stdin) {
        Ok(api_key) => api_key,
        Err(error) => return fail(&error),
    };
    let host = match ApiHost::parse(&args.host) {
        Ok(host) => host,
        Err(error) => return fail(&error.to_string()),
    };
    let hostname = match hostname::get() {
        Ok(hostname) => hostname.to_string_lossy().into_owned(),
        Err(_) => return fail("the operating-system hostname is unavailable"),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let outcome = match service
        .connect(
            profile,
            api_key,
            host,
            args.name.as_deref(),
            args.r#type.as_deref(),
            &hostname,
            &connection,
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => return fail(&error.to_string()),
    };

    emit_output(render_connect(
        &outcome.registration,
        outcome.config_saved,
        runtime_storage_tier,
    ))
}

async fn pair_agent(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: PairAgentArgs,
) -> ExitCode {
    let host = match ApiHost::parse(&args.host) {
        Ok(host) => host,
        Err(error) => return fail(&error.to_string()),
    };
    let metadata = match BrowserPairingMetadata::resolve(
        args.setup_descriptor.as_deref(),
        args.display_name.as_deref(),
        args.r#type.as_deref(),
    ) {
        Ok(metadata) => metadata,
        Err(error) => return fail(&error.to_string()),
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let outcome = match service
        .browser_pair(
            profile,
            host,
            metadata,
            &hostname,
            InvocationSurface::Cli,
            &connection,
            &tokio_util::sync::CancellationToken::new(),
            open_system_browser,
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => return fail(&error.to_string()),
    };
    println!(
        "Agent paired: {}",
        safe_terminal_text(&outcome.profile_name)
    );
    println!(
        "Agent ID: {}",
        palladin_cli::shorten_identifier(&outcome.agent_id)
    );
    if let Some(display_name) = outcome.display_name {
        println!("Display name: {}", safe_terminal_text(&display_name));
    }
    if let Some(agent_type) = outcome.agent_type {
        println!("Type: {}", safe_terminal_text(&agent_type));
    }
    ExitCode::SUCCESS
}

async fn status(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    runtime_storage_tier: &str,
) -> ExitCode {
    let hostname = match hostname::get() {
        Ok(hostname) => hostname.to_string_lossy().into_owned(),
        Err(_) => return fail("the operating-system hostname is unavailable"),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let outcome = match service.status(profile, &hostname, &connection).await {
        Ok(outcome) => outcome,
        Err(error) => return fail(&error.to_string()),
    };
    let exit_code = emit_output(render_status(
        &outcome.profile.name,
        outcome.profile.agent_type.as_deref(),
        &outcome.config.host,
        &outcome.registration,
        runtime_storage_tier,
    ));
    emit_output(render_encryption_key_migration(outcome.encryption_key));
    exit_code
}

async fn search(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: SearchArgs,
) -> ExitCode {
    let query = args.query.trim();
    if query.chars().count() < 2 {
        return fail("search query must contain at least two characters");
    }
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::SearchEntries {
        surface: InvocationSurface::Cli,
        query: query.to_owned(),
        cursor: args.cursor.clone(),
        page_size: args.page_size,
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let result = match session
        .search_entries(query, args.cursor.as_deref(), args.page_size)
        .await
    {
        Ok(result) => result,
        Err(error) => return fail(&error.to_string()),
    };
    if args.json {
        let stdout = io::stdout();
        let mut output = stdout.lock();
        if serde_json::to_writer_pretty(&mut output, &result).is_err()
            || output.write_all(b"\n").is_err()
        {
            return fail("could not write search results to standard output");
        }
        return ExitCode::SUCCESS;
    }
    emit_output(render_search_human(&result))
}

async fn get(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: GetArgs,
) -> ExitCode {
    let wait_ms = if args.no_wait {
        Some(0)
    } else {
        match args.wait.as_deref().map(parse_wait_duration).transpose() {
            Ok(value) => value,
            Err(error) => return fail(&error.to_string()),
        }
    };
    let poll_ms = match args
        .poll_interval
        .as_deref()
        .map(parse_duration)
        .transpose()
    {
        Ok(value) => value,
        Err(error) => return fail(&error.to_string()),
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let progress = args.progress.map(|value| match value {
        ProgressArg::Plain => ProgressMode::Plain,
        ProgressArg::Json => ProgressMode::Json,
        ProgressArg::None => ProgressMode::None,
    });
    let wait = WaitOptions {
        wait_ms,
        poll_ms,
        progress,
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::GetCredential {
        surface: InvocationSurface::Cli,
        vault_id: args.vault_id.clone(),
        entry_id: args.entry_id.clone(),
        reason: args.reason.clone(),
        wait,
        field: args.field.clone(),
        field_id: args.field_id.clone(),
        output: CredentialOutputPolicy::CliSecretStdout,
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let cancellation = signal_cancellation_token();
    let delivery = match session
        .deliver_for_get(
            CredentialDeliveryRequest {
                vault_id: &args.vault_id,
                entry_id: &args.entry_id,
                reason: args.reason.as_deref(),
                wait,
            },
            &cancellation,
            |heartbeat| {
                if let Some(line) = heartbeat_line(progress.unwrap_or_default(), &heartbeat) {
                    eprint!("{line}");
                }
            },
        )
        .await
    {
        Ok(delivery) => delivery,
        Err(error) => return fail(&error.to_string()),
    };
    let credential = match delivery {
        CredentialDelivery::Granted(credential) => credential,
        CredentialDelivery::NotGranted(access) => {
            if let Some(message) = access_message(&access, CredentialMethod::Get) {
                eprintln!("Error: {}", safe_terminal_text(&message));
            }
            return ExitCode::from(exit_code_for_access(&access));
        }
    };
    let selector = FieldSelector {
        field: args.field,
        field_id: args.field_id,
    };
    if selector.field.is_some() || selector.field_id.is_some() {
        let parsed = match parse_secret(credential.expose_for_authorized_operation()) {
            Ok(parsed) => parsed,
            Err(error) => return fail(&error.to_string()),
        };
        let selected = match resolve_field(&parsed, &selector) {
            Ok(selected) => selected,
            Err(error) => return fail(&error.to_string()),
        };
        let result = match &selected {
            palladin_credential::fields::ResolvedField::Value {
                label: field,
                value,
                ..
            } => write_secret_json(&FieldValueOutput {
                entry_id: &credential.entry_id,
                label: &credential.label,
                field,
                value: value.expose_secret(),
            }),
            palladin_credential::fields::ResolvedField::Totp {
                label: field,
                code,
                expires_in,
            } => write_secret_json(&TotpOutput {
                entry_id: &credential.entry_id,
                label: &credential.label,
                field,
                code: code.expose_secret(),
                expires_in: *expires_in,
            }),
        };
        return emit_get_warning(args.quiet, result);
    }
    let unix_seconds = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);
    let output =
        match redact_totp_secrets(credential.expose_for_authorized_operation(), unix_seconds) {
            Ok(output) => output,
            Err(error) => return fail(&error.to_string()),
        };
    let result = write_secret_json(&CredentialOutput {
        entry_id: &credential.entry_id,
        label: &credential.label,
        secret: output.expose_secret(),
    });
    emit_get_warning(args.quiet, result)
}

async fn fill(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: FillArgs,
) -> ExitCode {
    let wait_ms = if args.no_wait {
        Some(0)
    } else {
        match args.wait.as_deref().map(parse_wait_duration).transpose() {
            Ok(value) => value,
            Err(error) => return fail(&error.to_string()),
        }
    };
    let poll_ms = match args
        .poll_interval
        .as_deref()
        .map(parse_duration)
        .transpose()
    {
        Ok(value) => value,
        Err(error) => return fail(&error.to_string()),
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let progress = args.progress.map(|value| match value {
        ProgressArg::Plain => ProgressMode::Plain,
        ProgressArg::Json => ProgressMode::Json,
        ProgressArg::None => ProgressMode::None,
    });
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let channel = match args.channel {
        FillChannelArg::Hermes => FillChannel::Hermes,
        FillChannelArg::Playwright => FillChannel::Playwright,
    };
    let cancellation = signal_cancellation_token();
    let execution = match palladin_inject::fill(
        service,
        FillOperation {
            profile,
            hostname: &hostname,
            connection: &connection,
            vault_id: &args.vault_id,
            entry_id: &args.entry_id,
            reason: args.reason.as_deref(),
            wait: WaitOptions {
                wait_ms,
                poll_ms,
                progress,
            },
            channel,
            origin: &args.origin,
        },
        &cancellation,
        |heartbeat| {
            if let Some(line) = heartbeat_line(progress.unwrap_or_default(), &heartbeat) {
                eprint!("{line}");
            }
        },
    )
    .await
    {
        Ok(execution) => execution,
        Err(error) => return fail(&error.to_string()),
    };
    let filled = match execution {
        FillExecution::Filled(filled) => filled,
        FillExecution::NotGranted(access) => {
            if let Some(message) = access_message(&access, channel.method()) {
                eprintln!("Error: {}", safe_terminal_text(&message));
            }
            return ExitCode::from(exit_code_for_access(&access));
        }
    };
    write_secret_json(&FillOutput {
        entry_id: &filled.entry_id,
        origin: &filled.origin,
        username: filled.username.as_deref().map(String::as_str),
        password: &filled.password,
        totp: filled.totp.as_ref().map(|totp| FillTotpOutput {
            code: totp.code.expose_secret(),
            expires_in: totp.expires_in,
        }),
    })
}

async fn exec(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: ExecArgs,
) -> ExitCode {
    let parameters = match read_script_parameters(args.parameters_stdin) {
        Ok(parameters) => parameters,
        Err(error) => return fail(&error),
    };
    let parameter_bytes = match parameters.canonical_bytes() {
        Ok(bytes) => bytes,
        Err(_) => return fail("Script parameters are invalid"),
    };
    let parameters_digest: [u8; 32] =
        Sha256::digest(parameter_bytes.expose_for_crypto_operation()).into();
    let wait_ms = if args.no_wait {
        Some(0)
    } else {
        match args.wait.as_deref().map(parse_wait_duration).transpose() {
            Ok(value) => value,
            Err(error) => return fail(&error.to_string()),
        }
    };
    let poll_ms = match args
        .poll_interval
        .as_deref()
        .map(parse_duration)
        .transpose()
    {
        Ok(value) => value,
        Err(error) => return fail(&error.to_string()),
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let progress = args.progress.map(|value| match value {
        ProgressArg::Plain => ProgressMode::Plain,
        ProgressArg::Json => ProgressMode::Json,
        ProgressArg::None => ProgressMode::None,
    });
    let wait = WaitOptions {
        wait_ms,
        poll_ms,
        progress,
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::ExecWithCredential {
        surface: InvocationSurface::Cli,
        vault_id: args.vault_id.clone(),
        entry_id: args.entry_id.clone(),
        reason: args.reason.clone(),
        wait,
        command: args.command.clone(),
        env_mappings: args.env_mappings.clone(),
        parameters_digest,
        output: CredentialOutputPolicy::CliChildProcess,
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let cancellation = signal_cancellation_token();
    let outcome = session
        .execute_with_credential(
            CredentialExecRequest {
                delivery: CredentialDeliveryRequest {
                    vault_id: &args.vault_id,
                    entry_id: &args.entry_id,
                    reason: args.reason.as_deref(),
                    wait,
                },
                command: Some(&args.command),
                env_mappings: &args.env_mappings,
                parameters: parameters.as_value(),
                output: OperatorOutput::Terminal,
            },
            &cancellation,
            |heartbeat| {
                if let Some(line) = heartbeat_line(progress.unwrap_or_default(), &heartbeat) {
                    eprint!("{line}");
                }
            },
        )
        .await;
    match outcome {
        Ok(CredentialExecOutcome::Completed(result)) => {
            if result.cancelled {
                ExitCode::from(130)
            } else {
                ExitCode::from(u8::try_from(result.exit_code).unwrap_or(EXIT_FAILURE))
            }
        }
        Ok(CredentialExecOutcome::ScriptCompleted(result)) => {
            if let Some(output) = result.result {
                print!("{}", output.as_str());
            } else if let Some(withheld) = result.withheld {
                eprintln!("Script result withheld: {}", withheld.code());
            }
            if result.cancelled {
                ExitCode::from(130)
            } else {
                ExitCode::from(u8::try_from(result.exit_code).unwrap_or(EXIT_FAILURE))
            }
        }
        Ok(CredentialExecOutcome::NotGranted(access)) => {
            if let Some(message) = access_message(&access, CredentialMethod::Exec) {
                eprintln!("Error: {}", safe_terminal_text(&message));
            }
            ExitCode::from(exit_code_for_access(&access))
        }
        Err(error) => fail(&error.to_string()),
    }
}

async fn inject(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: InjectArgs,
) -> ExitCode {
    debug_assert!(!inject_uses_deprecated_browser_boundary(&args));
    let provider = match ProviderId::parse(args.provider.clone()) {
        Ok(provider) => provider,
        Err(error) => return fail(&error.to_string()),
    };
    if provider.as_str() != "extension" || args.provider_transport_stdio {
        return fail("only the authenticated Palladin extension provider is supported");
    }
    let fallback_form = match args.form_json.as_deref() {
        None => None,
        Some(value) if !value.is_empty() && value.len() <= 256 * 1024 => {
            let form: InjectionFormDefinition = match serde_json::from_str(value) {
                Ok(form) => form,
                Err(_) => return fail("the Inject form definition is invalid"),
            };
            if form.validate().is_err() {
                return fail("the Inject form definition is invalid");
            }
            Some(form)
        }
        Some(_) => return fail("the Inject form definition is invalid"),
    };
    let wait_ms = if args.no_wait {
        Some(0)
    } else {
        match args.wait.as_deref().map(parse_wait_duration).transpose() {
            Ok(value) => value,
            Err(error) => return fail(&error.to_string()),
        }
    };
    let poll_ms = match args
        .poll_interval
        .as_deref()
        .map(parse_duration)
        .transpose()
    {
        Ok(value) => value,
        Err(error) => return fail(&error.to_string()),
    };
    let progress = args.progress.map(|value| match value {
        ProgressArg::Plain => ProgressMode::Plain,
        ProgressArg::Json => ProgressMode::Json,
        ProgressArg::None => ProgressMode::None,
    });
    let wait = WaitOptions {
        wait_ms,
        poll_ms,
        progress,
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let cancellation = signal_cancellation_token();
    let outcome = palladin_inject::inject_with_passkey_notice(
        service,
        InjectOperation {
            surface: InvocationSurface::Cli,
            profile,
            hostname: &hostname,
            connection: &connection,
            vault_id: args.vault_id.as_deref().unwrap_or_default(),
            entry_id: args.entry_id.as_deref().unwrap_or_default(),
            submission_id: args.submission.as_deref(),
            reason: args.reason.as_deref(),
            wait,
            provider: &provider,
            target: args
                .target_tab_id
                .zip(args.page_url.as_deref())
                .map(|(tab_id, page_url)| BrowserTarget {
                    tab_id,
                    page_url,
                    browser_session: args.browser_session.as_deref(),
                }),
            fallback_form: fallback_form.as_ref(),
        },
        &cancellation,
        |heartbeat| {
            if let Some(line) = heartbeat_line(progress.unwrap_or_default(), &heartbeat) {
                eprint!("{line}");
            }
        },
        || {
            eprintln!(
                "Passkey sign-in armed: click the site's passkey sign-in button in the target tab within 2 minutes."
            );
        },
    )
    .await;
    match outcome {
        Ok(InjectExecution::Passkey(palladin_inject::PasskeyExecution::Signed)) => {
            eprintln!("Signed in with the passkey; no key or signature was printed.");
            ExitCode::SUCCESS
        }
        Ok(InjectExecution::Passkey(palladin_inject::PasskeyExecution::NotGranted(access))) => {
            if let Some(message) = access_message(&access, CredentialMethod::Inject) {
                eprintln!("Error: {}", safe_terminal_text(&message));
            }
            ExitCode::from(exit_code_for_access(&access))
        }
        Ok(InjectExecution::Passkey(execution)) => fail(&format!(
            "the passkey sign-in ended without a signature (outcome={})",
            execution.outcome()
        )),
        Ok(InjectExecution::Injected {
            provider,
            candidate_recording_failed,
        }) => {
            if candidate_recording_failed {
                eprintln!(
                    "Warning: the value-free login form candidate could not be recorded; the completed Inject result is unchanged."
                );
            }
            eprintln!("Credential injected through provider {provider}.");
            ExitCode::SUCCESS
        }
        Ok(InjectExecution::LiveFlow {
            provider,
            steps,
            outcome,
        }) => emit_output(render_live_flow(&provider, steps, outcome)),
        Ok(InjectExecution::NotGranted(access)) => {
            if let Some(message) = access_message(&access, CredentialMethod::Inject) {
                eprintln!("Error: {}", safe_terminal_text(&message));
            }
            ExitCode::from(exit_code_for_access(&access))
        }
        Err(error) => fail(&error.to_string()),
    }
}

fn inject_uses_deprecated_browser_boundary(args: &InjectArgs) -> bool {
    args.cdp.is_some()
        || args.username_selector.is_some()
        || args.password_selector.is_some()
        || args.submit_selector.is_some()
        || args.no_submit
        || args.fill_only
        || args.field.is_some()
        || args.field_id.is_some()
        || args.verbose
}

async fn report_stale(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    args: ReportStaleArgs,
) -> ExitCode {
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let code = match args.code {
        StaleCodeArg::LoginRejected => StaleReasonCode::LoginRejected,
        StaleCodeArg::AuthFailed => StaleReasonCode::AuthFailed,
        StaleCodeArg::Manual => StaleReasonCode::Manual,
    };
    let input = ReportCredentialStaleInput {
        vault_id: args.vault_id.trim().to_owned(),
        entry_id: args.entry_id.trim().to_owned(),
        code,
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::ReportCredentialStale {
        surface: InvocationSurface::Cli,
        vault_id: input.vault_id.clone(),
        entry_id: input.entry_id.clone(),
        code: stale_reason_code_name(input.code).to_owned(),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    match session.report_credential_stale(&input).await {
        Ok(()) => emit_output(render_report_stale()),
        Err(error) => fail(&error.to_string()),
    }
}

async fn submit(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    command: SubmitCommand,
) -> ExitCode {
    match command {
        SubmitCommand::New(args) => {
            let request = SubmissionRequest {
                target: SubmissionRequestTarget::New {
                    suggested_vault_id: args.suggested_vault.as_deref(),
                },
                entry_type: Some(entry_type(args.entry_type)),
                label: Some(&args.label),
                url: args.url.as_deref(),
                username: args.username.as_deref(),
            };
            submit_entry(service, profile, request, &args.secret, args.json).await
        }
        SubmitCommand::Update(args) => {
            let request = SubmissionRequest {
                target: SubmissionRequestTarget::Update {
                    vault_id: &args.vault,
                    entry_id: &args.entry,
                },
                entry_type: Some(entry_type(args.entry_type)),
                label: args.label.as_deref(),
                url: args.url.as_deref(),
                username: args.username.as_deref(),
            };
            submit_entry(service, profile, request, &args.secret, args.json).await
        }
        SubmitCommand::Status {
            submission_id,
            json,
        } => submission_status(service, profile, submission_id, json).await,
        SubmitCommand::TrustApprovers {
            fingerprint,
            confirm,
        } => trust_approvers(service, profile, &fingerprint, confirm).await,
    }
}

const fn entry_type(value: SubmitEntryTypeArg) -> SubmissionEntryType {
    match value {
        SubmitEntryTypeArg::Credential => SubmissionEntryType::Credential,
        SubmitEntryTypeArg::Key => SubmissionEntryType::Key,
    }
}

async fn submit_entry(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    request: SubmissionRequest<'_>,
    secret_args: &SubmitSecretArgs,
    json: bool,
) -> ExitCode {
    if let Some(plan) = secret_args.from_browser.as_deref() {
        return submit_browser_capture(
            service,
            profile,
            request,
            plan,
            secret_args.description.as_deref(),
            json,
        )
        .await;
    }
    let kind = match request.target {
        SubmissionRequestTarget::New { .. } => SubmissionKind::New,
        SubmissionRequestTarget::Update { .. } => SubmissionKind::Update,
    };
    let not_saved = |code| {
        emit_output(render_submission_result(
            &SubmissionResult {
                kind,
                outcome: Err(code),
                submission_id: None,
                hints: Vec::new(),
            },
            json,
        ))
    };
    let literal_fields = match literal_custom_fields(secret_args) {
        Ok(fields) => fields,
        Err(hint) => {
            return emit_output(render_submission_result(
                &SubmissionResult {
                    kind,
                    outcome: Err(SubmissionNotSaved::InvalidInput),
                    submission_id: None,
                    hints: vec![hint],
                },
                json,
            ));
        }
    };
    let secret = if secret_args.generate {
        let policy = password_policy(secret_args);
        if policy.validate().is_err() {
            return not_saved(SubmissionNotSaved::PasswordPolicyUnsatisfiable);
        }
        SubmissionSecret::Generate(policy)
    } else {
        match read_submission_secret("secret") {
            Ok(secret) => SubmissionSecret::Provided(secret),
            Err(error) => return fail(&error),
        }
    };
    let details = match submission_details(secret_args, literal_fields) {
        Ok(details) => details,
        Err(error) => return fail(&error),
    };
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::SubmitEntry {
        surface: InvocationSurface::Cli,
        request_digest: submission_digest(&request, secret_args),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    match session
        .submit_detailed_entry(request, secret, details)
        .await
    {
        Ok(result) => emit_output(render_submission_result(&result, json)),
        Err(RuntimeError::UntrustedApproverManifest) => {
            not_saved(SubmissionNotSaved::ApproverKeyUntrusted)
        }
        Err(RuntimeError::Submission(palladin_crypto::SubmissionError::InvalidInput)) => {
            not_saved(SubmissionNotSaved::InvalidInput)
        }
        Err(error) => fail(&format!("{error}; the submission was not saved")),
    }
}

#[cfg(unix)]
async fn submit_browser_capture(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    request: SubmissionRequest<'_>,
    plan_json: &str,
    description: Option<&str>,
    json: bool,
) -> ExitCode {
    use palladin_browser_bridge::capture::{CapturePlan, CaptureRequest};
    use palladin_cli::native_browser::{
        ExtensionClient, OPERATION_TIMEOUT, monotonic_not_after_ns, monotonic_now_ns,
    };
    let plan = match CapturePlan::parse(plan_json) {
        Ok(plan) => plan,
        Err(_) => return fail("invalid browser capture plan"),
    };
    let Some(entry_type) = request.entry_type else {
        return fail("entry type required");
    };
    if let Err(error) = palladin_cli::captured_submission::validate_plan(&plan, entry_type) {
        return fail(error);
    }
    if request.username.is_some() || request.url.is_some() {
        return fail("browser submissions accept literal label and description only");
    }
    let hostname = match operating_system_hostname() {
        Ok(value) => value,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(value) => value,
        Err(error) => return fail(&error.to_string()),
    };
    let mut digest = Sha256::new();
    digest.update(b"palladin.browser-submission.v2\0");
    digest.update(request.digest(false));
    for value in [plan_json, description.unwrap_or("")] {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value.as_bytes());
    }
    let descriptor = OperationDescriptor::SubmitEntry {
        surface: InvocationSurface::Cli,
        request_digest: digest.finalize().into(),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    let identity = match service.browser_host_identity() {
        Ok(identity) => identity,
        Err(error) => return fail(&error.to_string()),
    };
    let mut client = match ExtensionClient::connect(service.repository().root(), &identity).await {
        Ok(client) => client,
        Err(_) => return fail("authenticated browser extension unavailable"),
    };
    let mut nonce_bytes = [0u8; 32];
    if getrandom::fill(&mut nonce_bytes).is_err() {
        return fail("browser capture nonce unavailable");
    }
    let nonce = hex::encode(nonce_bytes);
    match client.prepare_capture(&nonce, &plan).await {
        Ok(result) if result.outcome == "ready" => {}
        _ => return fail("exact browser target could not be prepared"),
    };
    let deadline =
        match monotonic_now_ns().and_then(|now| monotonic_not_after_ns(now, OPERATION_TIMEOUT)) {
            Ok(value) => value,
            Err(_) => return fail("browser capture authorization unavailable"),
        };
    let request_capture = CaptureRequest::new(&nonce, plan);
    let captured = match client.capture(request_capture, deadline).await {
        Ok(result) => result,
        Err(_) => return fail("browser capture failed; no submission saved"),
    };
    let content = match palladin_cli::captured_submission::into_content(captured, entry_type) {
        Ok(content) => content,
        Err(error) => return fail(error),
    };
    match session
        .submit_captured_entry(request, description, content)
        .await
    {
        Ok(result) => emit_output(render_submission_result(&result, json)),
        Err(_) => fail("captured submission could not be saved; no field values were returned"),
    }
}
#[cfg(not(unix))]
async fn submit_browser_capture(
    _service: &RuntimeService<RuntimeSecretStore>,
    _profile: Option<&str>,
    _request: SubmissionRequest<'_>,
    _plan_json: &str,
    _description: Option<&str>,
    _json: bool,
) -> ExitCode {
    fail("browser capture is unsupported on this platform")
}

async fn submission_status(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    submission_id: Option<String>,
    json: bool,
) -> ExitCode {
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::SubmissionStatus {
        surface: InvocationSurface::Cli,
        submission_id: submission_id.clone(),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    match session.submission_status(submission_id.as_deref()).await {
        Ok(items) => emit_output(render_submission_status(&items, json)),
        Err(error) => fail(&error.to_string()),
    }
}

async fn trust_approvers(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    fingerprint: &str,
    confirm: bool,
) -> ExitCode {
    if !confirm {
        return fail(
            "re-trusting an organization approver key requires --confirm after verifying its fingerprint with a Palladin administrator; nothing was changed",
        );
    }
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    let descriptor = OperationDescriptor::TrustApprovers {
        signing_key_fingerprint: fingerprint.to_owned(),
    };
    let session = match service
        .open_session(profile, &hostname, &connection, descriptor)
        .await
    {
        Ok(session) => session,
        Err(error) => return fail(&error.to_string()),
    };
    match session.trust_approvers(fingerprint).await {
        Ok(key) => emit_output(render_approver_retrust(&key)),
        Err(error) => fail(&error.to_string()),
    }
}

fn password_policy(args: &SubmitSecretArgs) -> PasswordPolicy {
    let class = |value: &CharacterClassArg| match value {
        CharacterClassArg::Lower => CharacterClass::Lowercase,
        CharacterClassArg::Upper => CharacterClass::Uppercase,
        CharacterClassArg::Digit => CharacterClass::Digit,
        CharacterClassArg::Symbol => CharacterClass::Symbol,
    };
    let allowed = if args.classes.is_empty() {
        ALL_CLASSES.to_vec()
    } else {
        args.classes.iter().map(class).collect()
    };
    let required = if args.require.is_empty() {
        allowed.clone()
    } else {
        args.require.iter().map(class).collect()
    };
    PasswordPolicy {
        length: args.length.unwrap_or(DEFAULT_PASSWORD_LENGTH),
        allowed,
        required,
        symbols: args
            .symbols
            .clone()
            .unwrap_or_else(|| DEFAULT_SYMBOLS.to_owned()),
    }
}

/// Splits `--field` options and checks every field name before it can appear in a prompt.
fn literal_custom_fields(
    args: &SubmitSecretArgs,
) -> Result<Vec<SubmissionCustomField>, SubmissionHint> {
    let invalid = |field, rule| SubmissionHint::InvalidInput { field, rule };
    let valid_name = |name: &str| !name.trim().is_empty() && is_safe_terminal_text(name);
    if !args
        .secret_field
        .iter()
        .chain(&args.totp_field)
        .all(|name| valid_name(name))
    {
        return Err(invalid(
            "--secret-field/--totp-field",
            "must name the field",
        ));
    }
    args.field
        .iter()
        .map(|field| match field.split_once('=') {
            Some((name, value)) if valid_name(name) && !value.is_empty() => {
                Ok(SubmissionCustomField {
                    label: name.to_owned(),
                    value: SubmissionCustomValue::Text(value.to_owned()),
                })
            }
            _ => Err(invalid("--field", "must be 'Name=value'")),
        })
        .collect()
}

fn submission_details(
    args: &SubmitSecretArgs,
    mut custom_fields: Vec<SubmissionCustomField>,
) -> Result<SubmissionDetails<'_>, String> {
    for name in &args.secret_field {
        custom_fields.push(SubmissionCustomField {
            label: name.clone(),
            value: SubmissionCustomValue::Concealed(read_submission_secret(name.trim())?),
        });
    }
    for name in &args.totp_field {
        let source = read_submission_secret(name.trim())?;
        custom_fields.push(SubmissionCustomField {
            label: name.clone(),
            value: SubmissionCustomValue::Totp(totp_parameters(source.expose_secret())?),
        });
    }
    Ok(SubmissionDetails {
        description: args.description.as_deref(),
        notes: args.notes.as_deref(),
        custom_fields,
    })
}

/// The structured TOTP object of the submission payload from an otpauth URI or a base32 key.
fn totp_parameters(source: &str) -> Result<secrecy::SecretString, String> {
    let invalid = || {
        "the one-time code key must be an otpauth://totp URI or a base32 key; nothing was submitted"
            .to_owned()
    };
    let mut parameters = if source.trim_start().starts_with("otpauth:") {
        palladin_crypto::totp_uri::parse_otpauth_uri(source).map_err(|_| invalid())?
    } else {
        palladin_crypto::totp_uri::params_from_secret(source, &serde_json::Value::Null)
    }
    .ok_or_else(invalid)?;
    let encoded = serde_json::to_string(&parameters);
    if let Some(serde_json::Value::String(secret)) = parameters.get_mut("secret") {
        zeroize::Zeroize::zeroize(secret);
    }
    let encoded = secrecy::SecretString::from(encoded.map_err(|_| invalid())?);
    let supported = matches!(parameters["digits"].as_u64(), Some(6 | 8))
        && parameters["period"]
            .as_u64()
            .is_some_and(|period| (15..=120).contains(&period));
    if !supported {
        return Err(
            "one-time codes need 6 or 8 digits and a period of 15 to 120 seconds; nothing was submitted"
                .to_owned(),
        );
    }
    Ok(encoded)
}

/// Binds every literal option and prompted field name, never a prompted value.
fn submission_digest(request: &SubmissionRequest<'_>, args: &SubmitSecretArgs) -> [u8; 32] {
    let base = request.digest(args.generate);
    let groups: [(&str, Vec<&str>); 5] = [
        (
            "description",
            args.description.as_deref().into_iter().collect(),
        ),
        ("notes", args.notes.as_deref().into_iter().collect()),
        ("field", args.field.iter().map(String::as_str).collect()),
        (
            "secret-field",
            args.secret_field.iter().map(String::as_str).collect(),
        ),
        (
            "totp-field",
            args.totp_field.iter().map(String::as_str).collect(),
        ),
    ];
    if groups.iter().all(|(_, values)| values.is_empty()) {
        return base;
    }
    let mut digest = Sha256::new();
    digest.update(b"palladin.detailed-submission.v2\0");
    digest.update(base);
    for (name, values) in groups {
        for value in values {
            for part in [name, value] {
                digest.update((part.len() as u64).to_be_bytes());
                digest.update(part.as_bytes());
            }
        }
    }
    digest.finalize().into()
}

/// A prompted option accepts only a human at an interactive terminal. A pipe or file on stdin could
/// carry model output, an environment variable or a file, which the submission contract forbids
/// as secret sources; it is refused before any profile access or read.
fn refuse_non_interactive_prompt(command: &Commands) -> Option<ExitCode> {
    let (kind, secret, json) = match command {
        Commands::Submit {
            command: SubmitCommand::New(args),
        } => (SubmissionKind::New, &args.secret, args.json),
        Commands::Submit {
            command: SubmitCommand::Update(args),
        } => (SubmissionKind::Update, &args.secret, args.json),
        _ => return None,
    };
    let option = secret.prompted_option()?;
    if io::stdin().is_terminal() {
        return None;
    }
    Some(emit_output(render_submission_result(
        &SubmissionResult {
            kind,
            outcome: Err(SubmissionNotSaved::InvalidInput),
            submission_id: None,
            hints: vec![SubmissionHint::InvalidInput {
                field: option,
                rule: if option == "--from-prompt" {
                    "requires an interactive terminal; use --generate or run it in a terminal"
                } else {
                    "requires an interactive terminal"
                },
            }],
        },
        json,
    )))
}

/// Reads the secret twice from the masked controlling terminal (`/dev/tty`, `CONIN$`), never
/// from stdin.
fn read_submission_secret(name: &str) -> Result<secrecy::SecretString, String> {
    const MAX_SECRET_BYTES: usize = 16_384;
    if !io::stdin().is_terminal() {
        return Err("the masked prompt requires an interactive terminal".to_owned());
    }
    let first = Zeroizing::new(
        rpassword::prompt_password(format!("New {name}: "))
            .map_err(|_| "could not read the secret from the masked prompt".to_owned())?,
    );
    let confirmation = Zeroizing::new(
        rpassword::prompt_password(format!("Confirm {name}: "))
            .map_err(|_| "could not read the secret from the masked prompt".to_owned())?,
    );
    if *first != *confirmation {
        return Err("the secrets do not match; nothing was submitted".to_owned());
    }
    let mut value = first;
    while value.ends_with(['\r', '\n']) {
        value.pop();
    }
    if value.is_empty() || value.len() > MAX_SECRET_BYTES {
        return Err("the secret must be one non-empty line of at most 16 KiB".to_owned());
    }
    Ok(secrecy::SecretString::from(std::mem::take(&mut *value)))
}

const fn stale_reason_code_name(code: StaleReasonCode) -> &'static str {
    match code {
        StaleReasonCode::LoginRejected => "login_rejected",
        StaleReasonCode::AuthFailed => "auth_failed",
        StaleReasonCode::Manual => "manual",
    }
}

fn agents(
    service: &RuntimeService<RuntimeSecretStore>,
    command: AgentsCommand,
    runtime_storage_tier: &str,
) -> ExitCode {
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    match agents_result(
        service,
        command,
        runtime_storage_tier,
        &hostname,
        &connection,
    ) {
        Ok(output) => emit_output(output),
        Err(error) => fail(&error.to_string()),
    }
}

fn security(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    command: SecurityCommand,
    runtime_storage_tier: &str,
    hardened_runtime: bool,
) -> ExitCode {
    match command {
        SecurityCommand::Upgrade => {
            let hostname = match operating_system_hostname() {
                Ok(hostname) => hostname,
                Err(error) => return fail(error),
            };
            let connection = match OperationConnection::new() {
                Ok(connection) => connection,
                Err(error) => return fail(&error.to_string()),
            };
            match service.upgrade_security(profile, &hostname, &connection) {
                Ok(outcome) => emit_output(render_security_upgrade(
                    &outcome.profile.name,
                    runtime_storage_tier,
                    outcome.migrated,
                )),
                Err(error) => fail(&error.to_string()),
            }
        }
        SecurityCommand::LegacyStatus => legacy_status(service, hardened_runtime),
        SecurityCommand::LegacyCutover {
            confirm_pre_production_reset,
        } => {
            if hardened_runtime {
                return fail(
                    "legacy cutover must run in the OS-account convenience runtime before hardened broker enrollment",
                );
            }
            if !cfg!(debug_assertions) {
                return fail("legacy cutover is available only in pre-production/dev builds");
            }
            match service.cutover_legacy_typescript(confirm_pre_production_reset) {
                Ok(outcome) => emit_output(render_legacy_cutover(&outcome)),
                Err(error) => fail(&error.to_string()),
            }
        }
        SecurityCommand::LegacyCleanup {
            cutover_id,
            confirm,
        } => {
            if hardened_runtime {
                return fail(
                    "legacy cleanup must run in the OS-account convenience runtime before hardened broker enrollment",
                );
            }
            if !cfg!(debug_assertions) {
                return fail("legacy cleanup is available only in pre-production/dev builds");
            }
            let deleter = OsLegacyCredentialDeleter;
            match service.cleanup_legacy_typescript(confirm, &cutover_id, |profile| {
                delete_legacy_typescript_credentials(&deleter, profile).map_err(|error| match error
                {
                    LegacyCredentialError::InvalidProfile => StoreError::InvalidOwner,
                    LegacyCredentialError::Unavailable => StoreError::Unavailable,
                })
            }) {
                Ok(outcome) => emit_output(render_legacy_cleanup(&outcome)),
                Err(error) => fail(&error.to_string()),
            }
        }
    }
}

fn legacy_status(service: &RuntimeService<RuntimeSecretStore>, hardened_runtime: bool) -> ExitCode {
    if hardened_runtime {
        return fail(
            "inspect legacy TypeScript state in the OS-account convenience runtime before hardened broker enrollment",
        );
    }
    let repository = match LegacyTypeScriptRepository::new(service.repository().root()) {
        Ok(repository) => repository,
        Err(error) => return fail(&error.to_string()),
    };
    match repository.status() {
        Ok(LegacyTypeScriptStatus::Clear) => {
            println!("Legacy TypeScript state: not detected");
            ExitCode::SUCCESS
        }
        Ok(LegacyTypeScriptStatus::Detected {
            source_directory,
            profiles,
            file_fallback,
        }) => {
            println!("Legacy TypeScript state: detected");
            println!("Root: {source_directory}");
            println!("Profiles: {profiles}");
            println!("Plaintext key fallback: {file_fallback}");
            println!("Next: palladin security legacy-cutover --confirm-pre-production-reset");
            ExitCode::SUCCESS
        }
        Ok(LegacyTypeScriptStatus::CutoverPending(manifest)) => {
            println!("Legacy TypeScript state: cutover pending");
            println!("Profiles: {}", manifest.profiles.len());
            println!("Cutover ID: {}", manifest.cutover_id);
            println!("Next: connect and approve every fresh Agent, then run cleanup.");
            ExitCode::SUCCESS
        }
        Err(error) => fail(&format!(
            "legacy TypeScript state is indeterminate: {error}"
        )),
    }
}

fn agents_result(
    service: &RuntimeService<RuntimeSecretStore>,
    command: AgentsCommand,
    runtime_storage_tier: &str,
    hostname: &str,
    connection: &OperationConnection,
) -> Result<RenderedOutput, RuntimeError> {
    match command {
        AgentsCommand::List => {
            let registry = service.registry()?;
            Ok(render_agent_list(&registry))
        }
        AgentsCommand::Create { name, r#type } => {
            let created = service.create_profile(&name, r#type)?;
            Ok(render_profile_created(&created, runtime_storage_tier))
        }
        AgentsCommand::Delete { name } => {
            service.delete_profile(&name, hostname, connection)?;
            Ok(render_agent_action("Agent profile deleted", &name))
        }
        AgentsCommand::SetDefault { name } => {
            service.set_default_profile(&name)?;
            Ok(render_agent_action("Default Agent profile", &name))
        }
        AgentsCommand::Rename { old_name, new_name } => {
            service.rename_profile(&old_name, &new_name)?;
            Ok(render_agent_action(
                "Agent profile renamed",
                &format!("{old_name} -> {new_name}"),
            ))
        }
    }
}

fn disconnect(
    service: &RuntimeService<RuntimeSecretStore>,
    profile: Option<&str>,
    purge: bool,
    confirm: bool,
    hardened_runtime: bool,
) -> ExitCode {
    if !purge || !confirm {
        return fail("disconnect requires --purge --confirm and is never run automatically");
    }
    if let Err(error) = ensure_workload_purge_allowed(hardened_runtime) {
        return fail(error);
    }
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    match service.purge_profile(profile, &hostname, &connection) {
        Ok(removed) => {
            println!("Local Palladin Agent identity '{}' purged.", removed.name);
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error.to_string()),
    }
}

fn purge(
    service: &RuntimeService<RuntimeSecretStore>,
    confirm: bool,
    hardened_runtime: bool,
) -> ExitCode {
    if !confirm {
        return fail("purge requires --confirm and is never run automatically");
    }
    if let Err(error) = ensure_workload_purge_allowed(hardened_runtime) {
        return fail(error);
    }
    if !hardened_runtime {
        let legacy_status = LegacyTypeScriptRepository::new(service.repository().root())
            .and_then(|repository| repository.status());
        match legacy_status {
            Ok(LegacyTypeScriptStatus::Clear) => {}
            Ok(_) => {
                return fail(
                    "complete or clean up the legacy TypeScript cutover before purging native profiles",
                );
            }
            Err(error) => return fail(&error.to_string()),
        }
    }
    let hostname = match operating_system_hostname() {
        Ok(hostname) => hostname,
        Err(error) => return fail(error),
    };
    let connection = match OperationConnection::new() {
        Ok(connection) => connection,
        Err(error) => return fail(&error.to_string()),
    };
    match service.purge(&hostname, &connection) {
        Ok(()) => {
            println!("Native Palladin profiles and secret slots purged.");
            ExitCode::SUCCESS
        }
        Err(error) => fail(&error.to_string()),
    }
}

fn ensure_workload_purge_allowed(hardened_runtime: bool) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    if hardened_runtime {
        return Err(
            "purge is unavailable from a Linux Hardened workload; revoke the dedicated Agent UID through the root-owned administrative helper",
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = hardened_runtime;
    Ok(())
}

fn read_api_key(from_stdin: bool) -> Result<OrganizationApiKey, String> {
    let mut value = Zeroizing::new(if from_stdin {
        if io::stdin().is_terminal() {
            return Err(
                "--api-key-stdin requires redirected standard input; use the masked prompt on a terminal"
                    .to_owned(),
            );
        }
        let mut input = Zeroizing::new(String::new());
        io::stdin()
            .lock()
            .take(4097)
            .read_line(&mut input)
            .map_err(|_| "could not read API key from standard input".to_owned())?;
        if input.len() > 4096 {
            return Err("API key input is too long".to_owned());
        }
        std::mem::take(&mut *input)
    } else {
        rpassword::prompt_password("Organization API key: ")
            .map_err(|_| "could not read API key from the masked prompt".to_owned())?
    });
    while value.ends_with(['\r', '\n']) {
        value.pop();
    }
    if !value.starts_with("pl_") {
        return Err("invalid API key - it must start with pl_".to_owned());
    }
    Ok(OrganizationApiKey::new(std::mem::take(&mut *value)))
}

fn read_script_parameters(from_stdin: bool) -> Result<ScriptExecutionParameters, String> {
    if !from_stdin {
        return Ok(ScriptExecutionParameters::default());
    }
    if io::stdin().is_terminal() {
        return Err("--parameters-stdin requires redirected standard input".to_owned());
    }
    let mut input = Zeroizing::new(Vec::new());
    io::stdin()
        .lock()
        .take(32_769)
        .read_to_end(&mut input)
        .map_err(|_| "could not read Script parameters from standard input".to_owned())?;
    if input.len() > 32_768 {
        return Err("Script parameters exceed the 32 KiB local limit".to_owned());
    }
    ScriptExecutionParameters::from_json_slice(&input)
        .map_err(|_| "Script parameters must be one JSON object".to_owned())
}

fn read_tool_arguments(
    argument: Option<String>,
    from_stdin: bool,
) -> Result<serde_json::Value, String> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let text = if from_stdin {
        if io::stdin().is_terminal() {
            return Err("--arguments-stdin requires redirected standard input".to_owned());
        }
        let mut input = String::new();
        io::stdin()
            .lock()
            .take(MAX_BYTES + 1)
            .read_to_string(&mut input)
            .map_err(|_| "could not read tool arguments from standard input".to_owned())?;
        if input.len() as u64 > MAX_BYTES {
            return Err("tool arguments exceed the 1 MiB limit".to_owned());
        }
        input
    } else {
        argument.unwrap_or_else(|| "{}".to_owned())
    };
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text)
        .map(serde_json::Value::Object)
        .map_err(|_| "tool arguments must be one JSON object".to_owned())
}

fn argv_contains_api_key() -> bool {
    arguments_contain_api_key(std::env::args_os().skip(1))
}

fn arguments_contain_api_key(arguments: impl IntoIterator<Item = std::ffi::OsString>) -> bool {
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    let mut index = 0;
    while index < arguments.len() {
        let argument = &arguments[index];
        if argument == "--setup-descriptor" {
            if let Some(value) = arguments.get(index + 1) {
                match setup_descriptor_api_key_status(value) {
                    Some(contains_api_key) => {
                        if contains_api_key {
                            return true;
                        }
                        index += 2;
                        continue;
                    }
                    None if os_argument_contains_api_key(value) => return true,
                    None => {}
                }
            }
        } else if let Some(argument) = argument.to_str()
            && let Some(value) = argument.strip_prefix("--setup-descriptor=")
        {
            match setup_descriptor_api_key_status(std::ffi::OsStr::new(value)) {
                Some(contains_api_key) => {
                    if contains_api_key {
                        return true;
                    }
                    index += 1;
                    continue;
                }
                None if argument.as_bytes().windows(3).any(|bytes| bytes == b"pl_") => {
                    return true;
                }
                None => {}
            }
        }

        if os_argument_contains_api_key(argument) {
            return true;
        }
        index += 1;
    }
    false
}

fn setup_descriptor_api_key_status(value: &std::ffi::OsStr) -> Option<bool> {
    let descriptor = value.to_str()?;
    let metadata = BrowserPairingMetadata::resolve(Some(descriptor), None, None).ok()?;
    Some(
        metadata
            .display_name
            .as_deref()
            .is_some_and(|name| name.contains("pl_")),
    )
}

fn deprecated_connect_id_usage() -> bool {
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        let Some(argument) = argument.to_str() else {
            return false;
        };
        if argument == "--id" {
            let _profile_name = arguments.next();
            continue;
        }
        if argument.starts_with("--id=") {
            continue;
        }
        if argument != "connect" {
            return false;
        }
        return arguments.any(|argument| {
            argument
                .to_str()
                .is_some_and(|argument| argument == "--id" || argument.starts_with("--id="))
        });
    }
    false
}

fn argv_contains_unsafe_terminal_text() -> bool {
    std::env::args_os().skip(1).any(|argument| {
        argument
            .to_str()
            .is_none_or(|value| !is_safe_terminal_text(value))
    })
}

#[cfg(unix)]
fn os_argument_contains_api_key(argument: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;

    argument.as_bytes().windows(3).any(|value| value == b"pl_")
}

#[cfg(windows)]
fn os_argument_contains_api_key(argument: &std::ffi::OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;

    let value = argument.encode_wide().collect::<Vec<_>>();
    value
        .windows(3)
        .any(|value| value == ['p' as u16, 'l' as u16, '_' as u16])
}

#[cfg(test)]
mod argv_secret_scan_tests {
    use std::ffi::OsString;

    use palladin_runtime::encode_setup_descriptor;

    use super::arguments_contain_api_key;

    fn arguments(values: impl IntoIterator<Item = impl Into<OsString>>) -> Vec<OsString> {
        values.into_iter().map(Into::into).collect()
    }

    #[test]
    fn canonical_descriptor_is_not_rejected_when_its_encoding_contains_marker_bytes() {
        let descriptor = encode_setup_descriptor(Some("𫺉𓩗𨢧")).expect("descriptor");
        assert!(
            descriptor.contains("pl_"),
            "fixture must exercise the raw marker collision"
        );
        assert!(!arguments_contain_api_key(arguments([
            "pair-agent".to_owned(),
            "--setup-descriptor".to_owned(),
            descriptor.clone(),
        ])));
        assert!(!arguments_contain_api_key(arguments([
            "pair-agent".to_owned(),
            format!("--setup-descriptor={descriptor}"),
        ])));
    }

    #[test]
    fn scanner_still_rejects_api_keys_and_descriptors_that_carry_one_as_metadata() {
        assert!(arguments_contain_api_key(arguments([
            "connect".to_owned(),
            "pl_secret".to_owned(),
        ])));
        let descriptor = encode_setup_descriptor(Some("pl_secret")).expect("descriptor");
        assert!(arguments_contain_api_key(arguments([
            "pair-agent".to_owned(),
            "--setup-descriptor".to_owned(),
            descriptor,
        ])));
        assert!(arguments_contain_api_key(arguments([
            "pair-agent".to_owned(),
            "--setup-descriptor=pl_secret".to_owned(),
        ])));
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("Error: {}", safe_terminal_text(message));
    ExitCode::from(EXIT_FAILURE)
}

fn emit_output(output: RenderedOutput) -> ExitCode {
    if !output.stdout.is_empty() {
        print!("{}", output.stdout);
    }
    if !output.stderr.is_empty() {
        eprint!("{}", output.stderr);
    }
    ExitCode::from(output.exit_code)
}

fn operating_system_hostname() -> Result<String, &'static str> {
    hostname::get()
        .map(|hostname| hostname.to_string_lossy().into_owned())
        .map_err(|_| "the operating-system hostname is unavailable")
}

fn write_secret_json(value: &impl Serialize) -> ExitCode {
    let mut buffer = Zeroizing::new(Vec::new());
    if serde_json::to_writer_pretty(&mut *buffer, value).is_err() {
        return fail("could not serialize the requested credential");
    }
    buffer.push(b'\n');
    let stdout = io::stdout();
    let mut output = stdout.lock();
    if output.write_all(&buffer).is_err() {
        return fail("could not write the requested credential to standard output");
    }
    ExitCode::SUCCESS
}

fn emit_get_warning(quiet: bool, result: ExitCode) -> ExitCode {
    if result == ExitCode::SUCCESS && !quiet {
        eprintln!(
            "Note: this secret is now in the agent's context. On a hosted LLM it may leave your machine. Prefer `palladin exec` when the credential only needs to authenticate a child process. Browser injection is disabled until an authenticated browser boundary is installed."
        );
    }
    result
}

fn print_unsafe_environment(environment: &EnvironmentReport, protocol_stdout: bool) {
    let message = format!(
        "dangerous-variable-names: {}",
        environment.dangerous_names().join(",")
    );
    if protocol_stdout {
        eprintln!("{message}");
    } else {
        println!("{message}");
    }
}

#[cfg(test)]
mod version_policy_gate_tests {
    use clap::Parser;

    use super::{
        Cli, browser_command_refused_under_hardened, browser_command_unsupported_on_platform,
        requires_version_policy,
    };

    fn command(arguments: &[&str]) -> Cli {
        Cli::try_parse_from(arguments).expect("valid command")
    }

    #[test]
    fn secret_mutations_and_purge_require_the_anti_rollback_gate() {
        for arguments in [
            &[
                "palladin",
                "--id",
                "agent",
                "disconnect",
                "--purge",
                "--confirm",
            ][..],
            &["palladin", "purge", "--confirm"][..],
            &[
                "palladin",
                "security",
                "legacy-cutover",
                "--confirm-pre-production-reset",
            ][..],
            &[
                "palladin",
                "security",
                "legacy-cleanup",
                "cutover-id",
                "--confirm",
            ][..],
            &["palladin", "browser", "install"][..],
            &["palladin", "browser", "uninstall", "--confirm"][..],
        ] {
            assert!(requires_version_policy(&command(arguments).command));
        }
    }

    #[test]
    fn only_identity_free_diagnostics_bypass_the_stateful_gate() {
        assert!(!requires_version_policy(
            &command(&["palladin", "doctor"]).command
        ));
        assert!(!requires_version_policy(
            &command(&["palladin", "security", "legacy-status"]).command
        ));
    }

    #[test]
    fn unsupported_platform_blocks_browser_install_and_status_before_runtime_setup() {
        for arguments in [
            &["palladin", "browser", "install"][..],
            &["palladin", "browser", "status"][..],
        ] {
            assert_eq!(
                browser_command_unsupported_on_platform(&command(arguments).command),
                !cfg!(any(target_os = "macos", target_os = "linux")),
            );
        }
        assert!(!browser_command_unsupported_on_platform(
            &command(&["palladin", "browser", "uninstall", "--confirm"]).command
        ));
    }

    #[test]
    fn hardened_runtime_refuses_every_browser_host_command() {
        for arguments in [
            &["palladin", "browser", "install"][..],
            &["palladin", "browser", "status"][..],
            &["palladin", "browser", "sessions"][..],
            &["palladin", "browser", "uninstall", "--confirm"][..],
            &[
                "palladin",
                "browser",
                "install",
                "--chrome-user-data-dir",
                "/home/box/chrome-profile/Fork-2",
            ][..],
        ] {
            let parsed = command(arguments).command;
            assert!(browser_command_refused_under_hardened(&parsed, true));
            assert!(!browser_command_refused_under_hardened(&parsed, false));
        }
        assert!(!browser_command_refused_under_hardened(
            &command(&["palladin", "status"]).command,
            true
        ));
    }
}

#[cfg(test)]
mod operation_descriptor_tests {
    use palladin_api::StaleReasonCode;

    use super::stale_reason_code_name;

    #[test]
    fn stale_reason_codes_use_the_api_binding_values() {
        assert_eq!(
            stale_reason_code_name(StaleReasonCode::LoginRejected),
            "login_rejected"
        );
        assert_eq!(
            stale_reason_code_name(StaleReasonCode::AuthFailed),
            "auth_failed"
        );
        assert_eq!(stale_reason_code_name(StaleReasonCode::Manual), "manual");
    }
}

#[cfg(test)]
mod mcp_scope_tests {
    use clap::Parser;
    use serde_json::json;

    use super::{Cli, Commands, McpCommand, requested_mcp_scope};

    fn scope(flags: &[&str]) -> Option<serde_json::Value> {
        let argv = ["palladin", "mcp", "request", "analytics", "--reason", "why"];
        let cli = Cli::try_parse_from(argv.iter().chain(flags)).ok()?;
        let Commands::Mcp {
            command: McpCommand::Request(args),
        } = cli.command
        else {
            return None;
        };
        Some(requested_mcp_scope(args.scope))
    }

    #[test]
    fn unknown_names_are_a_note_and_never_an_error() {
        let note = |names: &[&str]| {
            let names = names
                .iter()
                .map(|&name| name.to_owned())
                .collect::<Vec<_>>();
            super::unknown_tools_note(Some(&names))
        };
        assert_eq!(note(&[]), None);
        let shown = note(&["drop\u{1b}[2J", "other"]).expect("note");
        assert!(shown.contains("other") && !shown.contains('\u{1b}'));
        let unread = super::unknown_tools_note(None).expect("note");
        assert!(unread.contains("could not be checked"));
    }

    #[test]
    fn one_flag_names_the_scope_and_read_only_is_the_default() {
        for (flags, expected) in [
            (&[][..], json!({ "kind": "readOnly" })),
            (&["--read-only"], json!({ "kind": "readOnly" })),
            (&["--read-write"], json!({ "kind": "readWrite" })),
            (&["--all"], json!({ "kind": "all" })),
            (
                &["--tools", "b,a,b"],
                json!({ "kind": "selected", "tools": ["a", "b"] }),
            ),
        ] {
            assert_eq!(scope(flags), Some(expected), "{flags:?}");
        }
        assert_eq!(scope(&["--all", "--read-only"]), None);
        assert_eq!(scope(&["--all", "--tools", "a"]), None);
    }
}

#[cfg(test)]
mod submission_detail_tests {
    use super::{literal_custom_fields, submission_digest, totp_parameters};
    use palladin_cli::args::{Cli, Commands, SubmitCommand, SubmitSecretArgs};
    use palladin_runtime::{SubmissionRequest, SubmissionRequestTarget};

    fn secret_args(extra: &[&str]) -> SubmitSecretArgs {
        let base = [
            "palladin",
            "submit",
            "new",
            "--type",
            "key",
            "--label",
            "x",
            "--generate",
        ];
        let cli = <Cli as clap::Parser>::try_parse_from(base.iter().chain(extra)).expect("submit");
        match cli.command {
            Commands::Submit {
                command: SubmitCommand::New(args),
            } => args.secret,
            _ => panic!("submit new"),
        }
    }

    #[test]
    fn literal_fields_need_a_name_and_a_value() {
        assert!(matches!(
            literal_custom_fields(&secret_args(&["--field", "Query=a=b"])).as_deref(),
            Ok([field]) if field.label == "Query"
        ));
        for field in ["Port", "=8291", "Port=", "\u{1b}[2J=1"] {
            assert!(literal_custom_fields(&secret_args(&["--field", field])).is_err());
        }
        assert!(literal_custom_fields(&secret_args(&["--secret-field", " "])).is_err());
    }

    #[test]
    fn totp_accepts_a_uri_or_a_key_within_the_contract() {
        assert!(totp_parameters("mzxw 6ytb").is_ok());
        assert!(totp_parameters("otpauth://totp/A:b?secret=MZXW6YTB&digits=8").is_ok());
        for source in [
            "not a key!",
            "otpauth://hotp/A?secret=MZXW6YTB",
            "otpauth://totp/A?secret=MZXW6YTB&digits=7",
            "otpauth://totp/A?secret=MZXW6YTB&period=5",
        ] {
            assert!(totp_parameters(source).is_err(), "{source}");
        }
    }

    #[test]
    fn authorization_digest_covers_every_detail() {
        let request = SubmissionRequest {
            target: SubmissionRequestTarget::New {
                suggested_vault_id: None,
            },
            entry_type: None,
            label: Some("x"),
            url: None,
            username: None,
        };
        let digests: std::collections::HashSet<_> = [
            &[][..],
            &["--description", "a"],
            &["--notes", "a"],
            &["--field", "a=b"],
            &["--secret-field", "a"],
            &["--totp-field", "a"],
        ]
        .iter()
        .map(|extra| submission_digest(&request, &secret_args(extra)))
        .collect();
        assert_eq!(digests.len(), 6);
    }
}

#[cfg(test)]
mod mcp_profile_tests {
    use super::mcp_profile_authority;

    #[test]
    fn only_authenticated_broker_may_supply_a_profile_constraint() {
        assert!(mcp_profile_authority(Some("first"), false).is_err());
        assert!(mcp_profile_authority(None, false).unwrap().is_none());
        assert!(mcp_profile_authority(None, true).is_err());
        assert!(mcp_profile_authority(Some("../first"), true).is_err());
        assert_eq!(
            mcp_profile_authority(Some("first"), true)
                .unwrap()
                .unwrap()
                .as_str(),
            "first"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_distribution_tests {
    #[test]
    fn standalone_worker_cannot_open_convenience_storage_the_client_refuses() {
        assert!(matches!(
            super::linux_runtime_secret_store(None, || None),
            Err(super::StoreError::Unavailable)
        ));
    }
}
