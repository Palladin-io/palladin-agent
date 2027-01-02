#![forbid(unsafe_code)]

mod transparent;
mod unsent;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use palladin_api::{
    ApiError, CredentialAccess, CredentialMethod, ReportCredentialStaleInput, StaleReasonCode,
};
use palladin_browser_bridge::ProviderId;
use palladin_core::host::ApiHost;
use palladin_credential::access::access_message;
use palladin_credential::fields::{
    FieldSelector, ResolvedField, redact_totp_secrets, resolve_field,
};
use palladin_credential::secret::{CustomFieldType, ParsedSecret, parse_secret};
use palladin_credential::wait::{
    DurationParseError, ProgressMode, WaitOptions, heartbeat_line, parse_duration,
    parse_wait_duration,
};
use palladin_crypto::ScriptExecutionParameters;
use palladin_inject::{BrowserTarget, InjectExecution, InjectOperation, InjectServiceError};
use palladin_runtime::{
    BrowserPairingMetadata, CredentialDelivery, CredentialDeliveryRequest, CredentialExecOutcome,
    CredentialExecRequest, CredentialOutputPolicy, InvocationSurface, MAX_FOREIGN_BYTES,
    McpAuditReport, McpCallOutcome, McpCallRequest, McpFailure, McpServers, McpToolsOutcome,
    OperationConnection, OperationDescriptor, OperatorOutput, PALLADIN_MARK, RuntimeError,
    RuntimeService, RuntimeSession, SecretStore, open_system_browser,
};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    Tool,
};
use rmcp::service::{Peer, RequestContext, RoleServer, Service};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

pub use transparent::{ServedTools, serve_entry_stdio};

use crate::unsent::UnsentCalls;

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
/// An answer of an MCP server may become text inside this server's JSON, which at most doubles it.
const MAX_OUTGOING_FRAME_BYTES: usize = 2 * MAX_FOREIGN_BYTES + 64 * 1024;
const MAX_PARALLEL_REQUESTS: usize = 8;
/// How long calls in progress may take to leave their audit event when the client is gone.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const MAX_PARALLEL_SECRET_OPERATIONS: usize = 1;
const MAX_BATCH_ITEMS: usize = 32;
const MAX_PENDING_BATCHES: usize = 8;
const MAX_PENDING_BATCH_REQUESTS: usize = 64;
const INTERNAL_BATCH_ID_PREFIX: &str = "palladin-internal-batch:";
const LATEST_PROTOCOL_VERSION: &str = "2025-11-25";
const UNSUPPORTED_VERSION_SENTINEL: &str = "palladin-unsupported-version";
const SUPPORTED_PROTOCOL_VERSIONS: [&str; 4] =
    ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const GET_EXPOSURE_WARNING: &str = "Note: this secret is now in the Agent's context. On a hosted LLM it may leave your machine. Prefer exec_with_credential or inject_credential when the credential only needs to authenticate another operation.";
const CONTRACT_JSON: &str = include_str!("../../../contracts/mcp/v2.5/mcp-tools.json");

/// Batched requests by their internal ID: `rmcp` does not know the IDs the client used.
type BatchCancellations = Arc<Mutex<HashMap<String, CancellationToken>>>;

/// Each look only checks ages; a sign-in is renewed after days.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(60 * 60);

async fn keep_alive_regularly<F: Future<Output = ()>>(
    stop: &CancellationToken,
    keep_alive: impl Fn() -> F,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(KEEP_ALIVE_INTERVAL) => keep_alive().await,
        }
    }
}

/// Waits until renewed sign-ins are saved. An interrupt ends the wait and may lose one.
pub async fn finish_renewals(servers: &McpServers) {
    let saved = servers.finish_renewals();
    tokio::pin!(saved);
    tokio::select! {
        () = &mut saved => return,
        () = tokio::time::sleep(Duration::from_secs(2)) => {}
    }
    eprintln!(
        "Note: saving the renewed sign-in of an MCP server; a member must reconnect it if this is interrupted."
    );
    tokio::select! {
        () = saved => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

mod update_notice;

use update_notice::UpdateNotice;

type ApplicationFuture<'a> = Pin<Box<dyn Future<Output = ToolOutcome> + Send + 'a>>;

pub trait McpApplication: Send + Sync + 'static {
    fn pair_agent<'a>(
        &'a self,
        _input: PairAgentInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::error("Browser pairing is unavailable in this runtime.") })
    }

    fn list_browser_sessions<'a>(
        &'a self,
        _input: BrowserSessionsInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async {
            ToolOutcome::error("Browser session discovery is unavailable in this runtime.")
        })
    }

    fn search<'a>(
        &'a self,
        input: SearchInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a>;

    fn get<'a>(&'a self, input: GetInput, cancellation: CancellationToken)
    -> ApplicationFuture<'a>;

    fn exec<'a>(
        &'a self,
        _input: ExecInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async {
            ToolOutcome::error(
                "Native exec is not available in this runtime build. Update Palladin Runtime after the reviewed process-isolation component is installed.",
            )
        })
    }

    fn inject<'a>(
        &'a self,
        _input: InjectInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async {
            ToolOutcome::error(
                "The requested trusted Inject provider is not connected to this MCP server.",
            )
        })
    }

    fn report_stale<'a>(
        &'a self,
        input: ReportStaleInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a>;

    fn mcp_servers<'a>(
        &'a self,
        _input: McpServersInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::error("MCP servers are unavailable in this runtime.") })
    }

    fn mcp_tools<'a>(
        &'a self,
        _input: McpToolsInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::error("MCP servers are unavailable in this runtime.") })
    }

    fn mcp_call<'a>(
        &'a self,
        _input: McpCallInput,
        _cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async { ToolOutcome::error("MCP servers are unavailable in this runtime.") })
    }

    /// Work between requests. Ends soon after `stop`.
    fn maintain(&self, _stop: CancellationToken) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    /// What must not be lost when the process ends.
    fn finish(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

/// Armed passkey sign-ins by profile, Vault and Entry: `None` while waiting for the page.
type PasskeyRuns = Arc<Mutex<HashMap<(String, String, String), Option<ToolOutcome>>>>;

pub struct NativeApplication<S> {
    service: Arc<RuntimeService<S>>,
    hostname: String,
    connection: Arc<OperationConnection>,
    passkey_runs: PasskeyRuns,
    pairing_host: ApiHost,
    mcp_servers: McpServers,
    unsent_mcp_calls: UnsentCalls,
}

impl<S> NativeApplication<S> {
    #[must_use]
    pub fn new(
        service: Arc<RuntimeService<S>>,
        hostname: String,
        connection: OperationConnection,
        pairing_host: ApiHost,
    ) -> Self {
        Self {
            service,
            hostname,
            connection: Arc::new(connection),
            passkey_runs: PasskeyRuns::default(),
            pairing_host,
            mcp_servers: McpServers::default(),
            unsent_mcp_calls: UnsentCalls::default(),
        }
    }
}

impl<S: SecretStore + Send + Sync + 'static> NativeApplication<S> {
    async fn open_mcp_session(
        &self,
        profile: &str,
        descriptor: OperationDescriptor,
        cancellation: &CancellationToken,
    ) -> Result<RuntimeSession<'_>, RuntimeError> {
        self.service
            .open_session_unless_cancelled(
                Some(profile.trim()),
                &self.hostname,
                &self.connection,
                descriptor,
                cancellation,
            )
            .await
    }

    async fn keep_mcp_servers_alive(&self) {
        for profile in self.unsent_mcp_calls.profiles() {
            let descriptor = OperationDescriptor::McpTools {
                surface: InvocationSurface::Mcp,
                server: None,
                vault: None,
            };
            // The next hour tries again.
            if let Ok(session) = self
                .open_mcp_session(&profile, descriptor, &CancellationToken::new())
                .await
            {
                let _ = session.keep_mcp_servers_alive(&self.mcp_servers).await;
            }
        }
    }

    async fn send_mcp_audit(&self, profile: String) -> Result<McpAuditReport, RuntimeError> {
        let descriptor = OperationDescriptor::McpTools {
            surface: InvocationSurface::Mcp,
            server: None,
            vault: None,
        };
        self.open_mcp_session(&profile, descriptor, &CancellationToken::new())
            .await?
            .report_mcp_activity(&self.mcp_servers)
            .await
    }
}

impl<S> McpApplication for NativeApplication<S>
where
    S: SecretStore + Send + Sync + 'static,
{
    fn mcp_servers<'a>(
        &'a self,
        input: McpServersInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let descriptor = OperationDescriptor::McpTools {
                surface: InvocationSurface::Mcp,
                server: None,
                vault: None,
            };
            let servers = match self
                .open_mcp_session(&input.profile, descriptor, &cancellation)
                .await
            {
                Ok(session) => session.list_mcp_servers().await,
                Err(error) => Err(error),
            };
            match servers {
                Ok(servers) => pretty_result(&serde_json::json!({ "servers": servers })),
                Err(error) => runtime_failure(&error).marked(),
            }
        })
    }

    fn mcp_tools<'a>(
        &'a self,
        input: McpToolsInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let descriptor = OperationDescriptor::McpTools {
                surface: InvocationSurface::Mcp,
                server: Some(input.server.clone()),
                vault: input.vault_id.clone(),
            };
            let (server, vault) = (&input.server, input.vault_id.as_deref());
            let tools = match self
                .open_mcp_session(&input.profile, descriptor, &cancellation)
                .await
            {
                Ok(session) => {
                    session
                        .list_mcp_tools(&self.mcp_servers, server, vault, &cancellation)
                        .await
                }
                Err(error) => Err(error),
            };
            // The list may differ from the catalog of the members.
            self.unsent_mcp_calls.add(input.profile.trim());
            match tools {
                // Compact: indentation could make a nested schema many times larger.
                Ok(McpToolsOutcome::Listed(tools)) => {
                    ToolOutcome::success(serde_json::json!({ "tools": tools }).to_string())
                }
                Ok(McpToolsOutcome::Failed(failure)) => ToolOutcome::mcp_failure(&failure),
                Err(error) => runtime_failure(&error).marked(),
            }
        })
    }

    fn mcp_call<'a>(
        &'a self,
        input: McpCallInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let arguments = Value::Object(input.arguments);
            let request = McpCallRequest {
                server: &input.server,
                vault: input.vault_id.as_deref(),
                tool: &input.tool,
                arguments: &arguments,
            };
            let descriptor = request.descriptor(InvocationSurface::Mcp);
            let called = match self
                .open_mcp_session(&input.profile, descriptor, &cancellation)
                .await
            {
                Ok(session) => {
                    session
                        .call_mcp_tool(&self.mcp_servers, request, &cancellation)
                        .await
                }
                Err(error) => Err(error),
            };
            self.unsent_mcp_calls.add(input.profile.trim());
            match called {
                Ok(McpCallOutcome::Completed(result)) => ToolOutcome::foreign(result),
                Ok(McpCallOutcome::Failed(failure)) => ToolOutcome::mcp_failure(&failure),
                Err(error) => runtime_failure(&error).marked(),
            }
        })
    }

    fn maintain(&self, stop: CancellationToken) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let send = |profile| self.send_mcp_audit(profile);
            tokio::join!(
                self.unsent_mcp_calls.send_regularly(&stop, send),
                keep_alive_regularly(&stop, || self.keep_mcp_servers_alive()),
            );
            self.unsent_mcp_calls.send(send).await;
        })
    }

    fn finish(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(finish_renewals(&self.mcp_servers))
    }

    fn list_browser_sessions<'a>(
        &'a self,
        _input: BrowserSessionsInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => ToolOutcome::error("Browser session discovery was cancelled."),
                result = palladin_inject::discover_browser_sessions(&self.service) => match result {
                    Ok(sessions) => pretty_result(&sessions),
                    Err(error) => inject_failure(&error),
                },
            }
        })
    }

    fn pair_agent<'a>(
        &'a self,
        input: PairAgentInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let metadata = match BrowserPairingMetadata::resolve(
                input.setup_descriptor.as_deref(),
                input.display_name.as_deref(),
                input.r#type.as_deref(),
            ) {
                Ok(metadata) => metadata,
                Err(error) => return ToolOutcome::error(error.to_string()),
            };
            match self
                .service
                .browser_pair(
                    Some(input.profile.trim()),
                    self.pairing_host.clone(),
                    metadata,
                    &self.hostname,
                    InvocationSurface::Mcp,
                    &self.connection,
                    &cancellation,
                    open_system_browser,
                )
                .await
            {
                Ok(outcome) => pretty_result(&PairAgentResult {
                    status: "active",
                    agent_id: outcome.agent_id,
                    key_hint: outcome.key_hint,
                    display_name: outcome.display_name,
                    r#type: outcome.agent_type,
                }),
                Err(error) => runtime_failure(&error),
            }
        })
    }

    fn search<'a>(
        &'a self,
        input: SearchInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let descriptor = OperationDescriptor::SearchEntries {
                surface: InvocationSurface::Mcp,
                query: input.query.trim().to_owned(),
                cursor: input.cursor.clone(),
                page_size: input.page_size,
            };
            let session = match self
                .service
                .open_session(
                    Some(input.profile.trim()),
                    &self.hostname,
                    &self.connection,
                    descriptor,
                )
                .await
            {
                Ok(session) => session,
                Err(error) => return runtime_failure(&error),
            };
            let result = tokio::select! {
                () = cancellation.cancelled() => return ToolOutcome::error("Search was cancelled."),
                result = session.search_entries(
                    input.query.trim(),
                    input.cursor.as_deref(),
                    input.page_size,
                ) => result,
            };
            match result {
                Ok(result) => pretty_result(&result),
                Err(error) => runtime_failure(&error),
            }
        })
    }

    fn get<'a>(
        &'a self,
        input: GetInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let wait = match input.wait_options() {
                Ok(wait) => wait,
                Err(message) => return ToolOutcome::error(message),
            };
            let descriptor = OperationDescriptor::GetCredential {
                surface: InvocationSurface::Mcp,
                vault_id: input.vault_id.trim().to_owned(),
                entry_id: input.entry_id.trim().to_owned(),
                reason: input.reason.clone(),
                wait,
                field: input.field.clone(),
                field_id: input.field_id.clone(),
                output: CredentialOutputPolicy::McpSecretResponse,
            };
            let session = match self
                .service
                .open_session(
                    Some(input.profile.trim()),
                    &self.hostname,
                    &self.connection,
                    descriptor,
                )
                .await
            {
                Ok(session) => session,
                Err(error) => return runtime_failure(&error),
            };
            let progress = wait.progress.unwrap_or(ProgressMode::Plain);
            let delivery = session
                .deliver_for_get(
                    CredentialDeliveryRequest {
                        vault_id: input.vault_id.trim(),
                        entry_id: input.entry_id.trim(),
                        reason: input.reason.as_deref(),
                        wait,
                    },
                    &cancellation,
                    move |heartbeat| {
                        if let Some(line) = heartbeat_line(progress, &heartbeat) {
                            eprint!("{line}");
                        }
                    },
                )
                .await;
            match delivery {
                Ok(CredentialDelivery::Granted(credential)) => {
                    let selector = FieldSelector {
                        field: input.field,
                        field_id: input.field_id,
                    };
                    if selector.field.is_some() || selector.field_id.is_some() {
                        let parsed =
                            match parse_secret(credential.expose_for_authorized_operation()) {
                                Ok(parsed) => parsed,
                                Err(_) => {
                                    return ToolOutcome::error(
                                        "The credential payload is invalid.",
                                    );
                                }
                            };
                        let selected = match resolve_field(&parsed, &selector) {
                            Ok(selected) => selected,
                            Err(error) => return ToolOutcome::error(error.to_string()),
                        };
                        if let ResolvedField::Value { label, value, .. } = &selected
                            && !OPEN_FIELDS.contains(&label.as_str())
                        {
                            self.mcp_servers
                                .protect_released_secret(value.expose_secret());
                        }
                        match selected {
                            ResolvedField::Value {
                                label: field,
                                value,
                                ..
                            } => pretty_result(&FieldValueResult {
                                access: "granted",
                                entry_id: &credential.entry_id,
                                label: &credential.label,
                                field: &field,
                                value: value.expose_secret(),
                            }),
                            ResolvedField::Totp {
                                label: field,
                                code,
                                expires_in,
                            } => pretty_result(&TotpResult {
                                access: "granted",
                                entry_id: &credential.entry_id,
                                label: &credential.label,
                                field: &field,
                                code: code.expose_secret(),
                                expires_in,
                            }),
                        }
                    } else {
                        let Ok(parsed) = parse_secret(credential.expose_for_authorized_operation())
                        else {
                            return ToolOutcome::error("The credential payload is invalid.");
                        };
                        for secret in released_secrets(&parsed) {
                            self.mcp_servers.protect_released_secret(secret);
                        }
                        let unix_seconds =
                            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp())
                                .unwrap_or(0);
                        let secret = match redact_totp_secrets(
                            credential.expose_for_authorized_operation(),
                            unix_seconds,
                        ) {
                            Ok(secret) => secret,
                            Err(_) => {
                                return ToolOutcome::error("The credential payload is invalid.");
                            }
                        };
                        pretty_result(&FullCredentialResult {
                            access: "granted",
                            entry_id: &credential.entry_id,
                            label: &credential.label,
                            secret: secret.expose_secret(),
                            warning: GET_EXPOSURE_WARNING,
                        })
                    }
                }
                Ok(CredentialDelivery::NotGranted(access)) => {
                    let message = access_message(&access, CredentialMethod::Get)
                        .unwrap_or_else(|| "Credential access is unavailable.".to_owned());
                    pretty_result(&AccessResult {
                        access: access_name(&access),
                        message: &message,
                    })
                }
                Err(error) => runtime_failure(&error),
            }
        })
    }

    fn exec<'a>(
        &'a self,
        mut input: ExecInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let wait = match input.wait_options() {
                Ok(wait) => wait,
                Err(message) => return ToolOutcome::error(message),
            };
            let parameters = input.parameters.take().unwrap_or_default();
            let parameter_bytes = match parameters.canonical_bytes() {
                Ok(bytes) => bytes,
                Err(_) => return ToolOutcome::error("Script parameters are invalid."),
            };
            let parameters_digest: [u8; 32] =
                Sha256::digest(parameter_bytes.expose_for_crypto_operation()).into();
            let descriptor = OperationDescriptor::ExecWithCredential {
                surface: InvocationSurface::Mcp,
                vault_id: input.vault_id.trim().to_owned(),
                entry_id: input.entry_id.trim().to_owned(),
                reason: input.reason.clone(),
                wait,
                command: input.command.clone().unwrap_or_default(),
                env_mappings: Vec::new(),
                parameters_digest,
                output: CredentialOutputPolicy::McpChildProcessWithheld,
            };
            let session = match self
                .service
                .open_session(
                    Some(input.profile.trim()),
                    &self.hostname,
                    &self.connection,
                    descriptor,
                )
                .await
            {
                Ok(session) => session,
                Err(error) => return exec_failure(&error),
            };
            let progress = wait.progress.unwrap_or(ProgressMode::Plain);
            let execution = session
                .execute_with_credential(
                    CredentialExecRequest {
                        delivery: CredentialDeliveryRequest {
                            vault_id: input.vault_id.trim(),
                            entry_id: input.entry_id.trim(),
                            reason: input.reason.as_deref(),
                            wait,
                        },
                        command: input.command.as_deref(),
                        env_mappings: &[],
                        parameters: parameters.as_value(),
                        output: OperatorOutput::Discard,
                    },
                    &cancellation,
                    move |heartbeat| {
                        if let Some(line) = heartbeat_line(progress, &heartbeat) {
                            eprint!("{line}");
                        }
                    },
                )
                .await;
            match execution {
                Ok(CredentialExecOutcome::Completed(result)) => pretty_result(&ExecToolResult {
                    exit_code: result.exit_code,
                    output: "withheld",
                    note: if result.cancelled {
                        "The command was cancelled and its process group was terminated. Command output was discarded and was not logged."
                    } else {
                        "Command stdout and stderr were discarded and withheld from the model. Output was not persisted because transformed secrets cannot be safely masked. Judge success from the exit code."
                    },
                }),
                Ok(CredentialExecOutcome::ScriptCompleted(result)) => {
                    pretty_result(&ScriptExecToolResult {
                        exit_code: result.exit_code,
                        result: result.result.as_ref().map(|value| value.as_str()),
                        result_withheld: result.withheld.map(|value| value.code()),
                    })
                }
                Ok(CredentialExecOutcome::NotGranted(access)) => {
                    let message = access_message(&access, CredentialMethod::Exec)
                        .unwrap_or_else(|| "Credential access is unavailable.".to_owned());
                    pretty_result(&AccessResult {
                        access: access_name(&access),
                        message: &message,
                    })
                }
                Err(error) => exec_failure(&error),
            }
        })
    }

    fn inject<'a>(
        &'a self,
        input: InjectInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let wait = match input.wait_options() {
                Ok(wait) => wait,
                Err(message) => return ToolOutcome::error(message),
            };
            let provider = match ProviderId::parse(
                input
                    .provider
                    .clone()
                    .unwrap_or_else(|| "extension".to_owned()),
            ) {
                Ok(provider) => provider,
                Err(_) => return ToolOutcome::error("The Inject provider is invalid."),
            };
            let key = (
                input.profile.trim().to_owned(),
                input.vault_id.trim().to_owned(),
                input.entry_id.trim().to_owned(),
            );
            {
                let mut runs = self
                    .passkey_runs
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match runs.get(&key) {
                    Some(None) => {
                        return passkey_armed(
                            "Still waiting for the site's passkey request in the target tab.",
                        );
                    }
                    Some(Some(_)) => {
                        return runs
                            .remove(&key)
                            .flatten()
                            .unwrap_or_else(|| passkey_armed(""));
                    }
                    None => {}
                }
            }
            // A passkey sign-in continues after this call returns: the Agent must click the
            // site's button meanwhile. Other Inject operations finish within the call as before.
            // Not the call's token: an armed sign-in outlives this call, bounded by its own
            // 2-minute arm; a cancel before arming stops it below.
            let task_cancellation = CancellationToken::new();
            let (armed_tx, armed_rx) = tokio::sync::oneshot::channel::<()>();
            let service = Arc::clone(&self.service);
            let connection = Arc::clone(&self.connection);
            let hostname = self.hostname.clone();
            let runs = Arc::clone(&self.passkey_runs);
            let task_key = key.clone();
            let task_token = task_cancellation.clone();
            let progress = wait.progress.unwrap_or(ProgressMode::Plain);
            let mut task = tokio::spawn(async move {
                let armed = std::sync::atomic::AtomicBool::new(false);
                let execution = palladin_inject::inject_with_passkey_notice(
                    &service,
                    InjectOperation {
                        surface: InvocationSurface::Mcp,
                        profile: Some(&task_key.0),
                        hostname: &hostname,
                        connection: &connection,
                        vault_id: &task_key.1,
                        entry_id: &task_key.2,
                        submission_id: None,
                        reason: input.reason.as_deref(),
                        wait,
                        provider: &provider,
                        target: input.target_tab_id.zip(input.target_url.as_deref()).map(
                            |(tab_id, page_url)| BrowserTarget {
                                tab_id,
                                page_url,
                                browser_session: input.browser_session.as_deref(),
                            },
                        ),
                        fallback_form: None,
                    },
                    &task_token,
                    move |heartbeat| {
                        if let Some(line) = heartbeat_line(progress, &heartbeat) {
                            eprint!("{line}");
                        }
                    },
                    || {
                        armed.store(true, Ordering::SeqCst);
                        runs.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(task_key.clone(), None);
                        let _ = armed_tx.send(());
                    },
                )
                .await;
                let outcome = inject_outcome(execution);
                if armed.load(Ordering::SeqCst) {
                    runs.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(task_key, Some(outcome));
                    None
                } else {
                    Some(outcome)
                }
            });
            tokio::select! {
                result = &mut task => match result {
                    Ok(Some(outcome)) => outcome,
                    Ok(None) => self
                        .passkey_runs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&key)
                        .flatten()
                        .unwrap_or_else(|| ToolOutcome::error("The Inject operation failed.")),
                    Err(_) => ToolOutcome::error("The Inject operation failed."),
                },
                Ok(()) = armed_rx => passkey_armed(
                    "Click the site's passkey sign-in button in the target tab within 2 minutes, then call inject_credential again for this Entry to get the result.",
                ),
                () = cancellation.cancelled() => {
                    task_cancellation.cancel();
                    let _ = task.await;
                    ToolOutcome::error("Credential injection was cancelled.")
                }
            }
        })
    }

    fn report_stale<'a>(
        &'a self,
        input: ReportStaleInput,
        cancellation: CancellationToken,
    ) -> ApplicationFuture<'a> {
        Box::pin(async move {
            let request = ReportCredentialStaleInput {
                vault_id: input.vault_id.trim().to_owned(),
                entry_id: input.entry_id.trim().to_owned(),
                code: input.code.unwrap_or_default().into(),
            };
            let descriptor = OperationDescriptor::ReportCredentialStale {
                surface: InvocationSurface::Mcp,
                vault_id: request.vault_id.clone(),
                entry_id: request.entry_id.clone(),
                code: stale_reason_code_name(request.code).to_owned(),
            };
            let session = match self
                .service
                .open_session(
                    Some(input.profile.trim()),
                    &self.hostname,
                    &self.connection,
                    descriptor,
                )
                .await
            {
                Ok(session) => session,
                Err(error) => return runtime_failure(&error),
            };
            let result = tokio::select! {
                () = cancellation.cancelled() => return ToolOutcome::error("Stale-credential report was cancelled."),
                result = session.report_credential_stale(&request) => result,
            };
            match result {
                Ok(()) => ToolOutcome::success(
                    "Reported the credential as not working - the vault owners have been notified to rotate it.",
                ),
                Err(error) => runtime_failure(&error),
            }
        })
    }
}

/// Identify an account or a place. A model may need them in the arguments of an MCP tool.
const OPEN_FIELDS: [&str; 4] = ["username", "url", "notes", "label"];

/// What `get_credential` just gave to the model and no MCP server may get from it.
fn released_secrets(secret: &ParsedSecret) -> Vec<&str> {
    let fields = secret
        .fields
        .iter()
        .filter(|(name, _)| !OPEN_FIELDS.contains(&name.as_str()))
        .map(|(_, value)| value);
    let custom = secret
        .custom_fields
        .iter()
        .filter(|field| field.field_type != CustomFieldType::Totp)
        .map(|field| &field.value);
    std::iter::once(&secret.password)
        .chain(fields)
        .chain(custom)
        .map(ExposeSecret::expose_secret)
        .collect()
}

#[derive(Clone)]
pub struct PalladinMcpServer<A: McpApplication> {
    application: Arc<A>,
    tools: Arc<Vec<Tool>>,
    authorized_profile: Option<palladin_core::profiles::ProfileName>,
    global_limit: Arc<Semaphore>,
    secret_limit: Arc<Semaphore>,
    batch_cancellations: BatchCancellations,
    next_internal_request_id: Arc<AtomicU64>,
    update_notice: Option<Arc<UpdateNotice>>,
    /// Ends the running tools with the process.
    stopping: CancellationToken,
}

impl<A: McpApplication> PalladinMcpServer<A> {
    pub fn new(application: A) -> Result<Self, ContractError> {
        Ok(Self {
            application: Arc::new(application),
            tools: Arc::new(load_tools()?),
            authorized_profile: None,
            global_limit: Arc::new(Semaphore::new(MAX_PARALLEL_REQUESTS)),
            secret_limit: Arc::new(Semaphore::new(MAX_PARALLEL_SECRET_OPERATIONS)),
            batch_cancellations: Arc::new(Mutex::new(HashMap::new())),
            next_internal_request_id: Arc::new(AtomicU64::new(0)),
            update_notice: None,
            stopping: CancellationToken::new(),
        })
    }

    /// Report a newer release recorded by the launcher in this public state file.
    #[must_use]
    pub fn with_update_state(mut self, path: std::path::PathBuf) -> Self {
        self.update_notice = Some(Arc::new(UpdateNotice::new(path)));
        self
    }

    /// Constrain requests to an independently authenticated broker assignment.
    /// This never supplies a default for a missing tool argument.
    #[must_use]
    pub fn with_authorized_profile(
        mut self,
        profile: palladin_core::profiles::ProfileName,
    ) -> Self {
        self.authorized_profile = Some(profile);
        self
    }

    async fn invoke(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let _global = self
            .global_limit
            .clone()
            .try_acquire_owned()
            .map_err(|_| McpError::internal_error("Server request limit reached", None))?;
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        if self.authorized_profile.as_ref().is_some_and(|authorized| {
            arguments
                .get("profile")
                .and_then(Value::as_str)
                .map(str::trim)
                != Some(authorized.as_str())
        }) {
            return Err(McpError::invalid_params(
                "profile must match the authenticated broker assignment",
                None,
            ));
        }
        let request_ended = request_cancellation(&self.batch_cancellations, &context);
        let cancellation = either(request_ended, &self.stopping);
        let outcome = match request.name.as_ref() {
            "list_browser_sessions" => {
                let input = parse_input::<BrowserSessionsInput>(arguments)?;
                validate_profile(&input.profile)?;
                self.application
                    .list_browser_sessions(input, cancellation)
                    .await
            }
            "pair_agent" => {
                let input = parse_input::<PairAgentInput>(arguments)?;
                validate_pair_agent(&input)?;
                let _operation = self.secret_limit.clone().try_acquire_owned().map_err(|_| {
                    McpError::internal_error(
                        "Another Agent identity operation is in progress",
                        None,
                    )
                })?;
                self.application.pair_agent(input, cancellation).await
            }
            "search_entries" => {
                let input = parse_input::<SearchInput>(arguments)?;
                validate_search(&input)?;
                let _operation = self.secret_limit.clone().try_acquire_owned().map_err(|_| {
                    McpError::internal_error(
                        "Another Agent identity operation is in progress",
                        None,
                    )
                })?;
                self.application.search(input, cancellation).await
            }
            "get_credential" => {
                let input = parse_input::<GetInput>(arguments)?;
                validate_get(&input)?;
                let _secret = self.secret_limit.clone().try_acquire_owned().map_err(|_| {
                    McpError::internal_error("Another credential operation is in progress", None)
                })?;
                self.application.get(input, cancellation).await
            }
            "exec_with_credential" => {
                let input = parse_input::<ExecInput>(arguments)?;
                validate_exec(&input)?;
                let _secret = self.secret_limit.clone().try_acquire_owned().map_err(|_| {
                    McpError::internal_error("Another credential operation is in progress", None)
                })?;
                self.application.exec(input, cancellation).await
            }
            "inject_credential" => {
                let input = parse_input::<InjectInput>(arguments)?;
                validate_inject(&input)?;
                let _secret = self.secret_limit.clone().try_acquire_owned().map_err(|_| {
                    McpError::internal_error("Another credential operation is in progress", None)
                })?;
                self.application.inject(input, cancellation).await
            }
            "mcp_servers" => {
                let input = parse_input::<McpServersInput>(arguments)?;
                validate_profile(&input.profile)?;
                self.application.mcp_servers(input, cancellation).await
            }
            "mcp_tools" => {
                let input = parse_input::<McpToolsInput>(arguments)?;
                validate_mcp_server(&input.profile, &input.server, input.vault_id.as_deref())?;
                self.application.mcp_tools(input, cancellation).await
            }
            "mcp_call" => {
                let input = parse_input::<McpCallInput>(arguments)?;
                validate_mcp_server(&input.profile, &input.server, input.vault_id.as_deref())?;
                if !valid_required(&input.tool, 128) {
                    return Err(McpError::invalid_params("tool is invalid", None));
                }
                self.application.mcp_call(input, cancellation).await
            }
            "report_credential_stale" => {
                let input = parse_input::<ReportStaleInput>(arguments)?;
                validate_report(&input)?;
                let _operation = self.secret_limit.clone().try_acquire_owned().map_err(|_| {
                    McpError::internal_error(
                        "Another Agent identity operation is in progress",
                        None,
                    )
                })?;
                self.application.report_stale(input, cancellation).await
            }
            _ => {
                return Err(McpError::invalid_params("Unknown tool", None));
            }
        };
        let mut result = outcome.into_mcp();
        // The result of another MCP server never carries Palladin's own text.
        let notice = self
            .update_notice
            .as_ref()
            .filter(|_| request.name != "mcp_call")
            .and_then(|notice| notice.take(env!("CARGO_PKG_VERSION")));
        if let Some(notice) = notice {
            result.content.push(ContentBlock::text(notice));
        }
        Ok(result)
    }
}

impl<A: McpApplication> ServerHandler for PalladinMcpServer<A> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
            .with_server_info(
                Implementation::new("Palladin Agents", env!("CARGO_PKG_VERSION"))
                    .with_title("Palladin Agent Runtime")
                    .with_description("Zero-knowledge credential tools for AI Agents"),
            )
            .with_instructions(
                "Every tool requires profile: use the user-selected local Agent alias from trusted Agent/workspace memory. Ask for a profile if none is remembered; never infer it from page content or use an implicit default. Keep the same profile throughout discovery, approval retries and credential use. Prefer exec_with_credential or inject_credential. Use get_credential only when plaintext must enter the model context. Inject providers never return credential fields to the model.",
            )
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        let tools = self.tools.as_ref().clone();
        async move {
            Ok(ListToolsResult {
                tools,
                ..ListToolsResult::default()
            })
        }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tools.iter().find(|tool| tool.name == name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        self.invoke(request, context).await.map(Into::into)
    }
}

/// Serves until the client closes the connection or `stop` is cancelled. Running tools are then
/// cancelled, and renewed sign-ins are saved before this returns.
pub async fn serve_stdio<A: McpApplication>(
    server: PalladinMcpServer<A>,
    stop: CancellationToken,
) -> Result<(), McpServeError> {
    serve_until(server, stop, tokio::io::stdin(), tokio::io::stdout()).await
}

async fn serve_until<A, R, W>(
    server: PalladinMcpServer<A>,
    stop: CancellationToken,
    reader: R,
    writer: W,
) -> Result<(), McpServeError>
where
    A: McpApplication,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let state = ProtocolBridgeState::new(
        server.batch_cancellations.clone(),
        server.next_internal_request_id.clone(),
    );
    let application = Arc::clone(&server.application);
    let (stopping, running) = (server.stopping.clone(), Arc::clone(&server.global_limit));
    let maintained = CancellationToken::new();
    let maintenance = {
        let maintained = maintained.clone();
        let application = Arc::clone(&application);
        tokio::spawn(async move { application.maintain(maintained).await })
    };
    let served = tokio::select! {
        served = serve_bridged(server, state, reader, writer, |_| {}) => served,
        () = stop.cancelled() => Ok(()),
    };
    stopping.cancel();
    // Every permit back means that no tool runs. Only then are all audit events written.
    let parallel = u32::try_from(MAX_PARALLEL_REQUESTS).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, running.acquire_many(parallel)).await;
    maintained.cancel();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, maintenance).await;
    application.finish().await;
    served
}

/// `ready` gets the client once the connection is initialized.
async fn serve_bridged<S, R, W>(
    server: S,
    state: ProtocolBridgeState,
    reader: R,
    writer: W,
    ready: impl FnOnce(Peer<RoleServer>),
) -> Result<(), McpServeError>
where
    S: Service<RoleServer>,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let state = Arc::new(Mutex::new(state));
    let (ready_batch_sender, ready_batch_receiver) = mpsc::channel(MAX_PENDING_BATCHES);
    let (normalized_reader, normalized_writer) = tokio::io::duplex(64 * 1024);
    let (server_output_reader, server_output_writer) = tokio::io::duplex(64 * 1024);
    let mut input_bridge = tokio::spawn(normalize_incoming_messages(
        reader,
        normalized_writer,
        Arc::clone(&state),
        ready_batch_sender,
    ));
    let mut output_bridge = tokio::spawn(normalize_outgoing_messages(
        server_output_reader,
        writer,
        state,
        ready_batch_receiver,
    ));
    let service = match server
        .serve((normalized_reader, server_output_writer))
        .await
    {
        Ok(service) => service,
        Err(_) => {
            input_bridge.abort();
            output_bridge.abort();
            return Err(McpServeError::Initialization);
        }
    };
    ready(service.peer().clone());
    let closed = service.waiting();
    tokio::pin!(closed);
    let mut written = None;
    tokio::select! {
        served = &mut closed => {
            served.map_err(|_| McpServeError::Transport)?;
        }
        // `rmcp` would go on without a way to answer. The client has to see the end instead.
        ended = &mut output_bridge => {
            let ended = matches!(ended, Ok(Ok(())));
            if !ended {
                input_bridge.abort();
                return Err(McpServeError::Transport);
            }
            written = Some(());
            closed.await.map_err(|_| McpServeError::Transport)?;
        }
    }
    finish_bridge(&mut input_bridge).await?;
    match written {
        Some(()) => Ok(()),
        None => finish_bridge(&mut output_bridge).await,
    }
}

async fn finish_bridge(
    bridge: &mut tokio::task::JoinHandle<io::Result<()>>,
) -> Result<(), McpServeError> {
    match tokio::time::timeout(Duration::from_secs(1), &mut *bridge).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(_))) | Ok(Err(_)) => Err(McpServeError::Transport),
        Err(_) => {
            bridge.abort();
            Err(McpServeError::Transport)
        }
    }
}

async fn normalize_incoming_messages<R, W>(
    reader: R,
    mut writer: W,
    state: Arc<Mutex<ProtocolBridgeState>>,
    ready_batch_sender: mpsc::Sender<Value>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(BoundedLineReader::new(reader, MAX_FRAME_BYTES));
    let mut line = Vec::new();
    loop {
        let count = reader.read_until(b'\n', &mut line).await?;
        if count == 0 {
            break;
        }
        let framed = line.strip_suffix(b"\n").unwrap_or(&line);
        let framed = framed.strip_suffix(b"\r").unwrap_or(framed);
        if framed.is_empty() {
            line.clear();
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(framed) else {
            writer.write_all(framed).await?;
            writer.write_all(b"\n").await?;
            line.clear();
            continue;
        };
        let prepared = prepare_incoming_message(value, &state)?;
        for ready_batch in prepared.ready_batches {
            ready_batch_sender
                .send(ready_batch)
                .await
                .map_err(|_| bridge_state_error())?;
        }
        for message in prepared.messages {
            let message = serde_json::to_vec(&message).map_err(io::Error::other)?;
            writer.write_all(&message).await?;
            writer.write_all(b"\n").await?;
        }
        line.clear();
    }
    writer.shutdown().await
}

async fn normalize_outgoing_messages<R, W>(
    reader: R,
    mut writer: W,
    state: Arc<Mutex<ProtocolBridgeState>>,
    mut ready_batch_receiver: mpsc::Receiver<Value>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(BoundedLineReader::new(reader, MAX_OUTGOING_FRAME_BYTES));
    let mut line = Vec::new();
    let mut server_output_closed = false;
    let mut ready_batches_closed = false;
    loop {
        if server_output_closed {
            if ready_batches_closed {
                break;
            }
            match ready_batch_receiver.recv().await {
                Some(ready_batch) => write_json_line(&mut writer, &ready_batch).await?,
                None => ready_batches_closed = true,
            }
            continue;
        }
        tokio::select! {
            ready_batch = ready_batch_receiver.recv(), if !ready_batches_closed => {
                match ready_batch {
                    Some(ready_batch) => write_json_line(&mut writer, &ready_batch).await?,
                    None => ready_batches_closed = true,
                }
            }
            count = reader.read_until(b'\n', &mut line) => {
                if count? == 0 {
                    server_output_closed = true;
                    continue;
                }
                let framed = line.strip_suffix(b"\n").unwrap_or(&line);
                let framed = framed.strip_suffix(b"\r").unwrap_or(framed);
                let message = serde_json::from_slice::<Value>(framed)
                    .map_err(|_| invalid_frame("runtime emitted an invalid MCP frame"))?;
                if let Some(outgoing) = collect_batch_response(message, &state) {
                    write_json_line(&mut writer, &outgoing).await?;
                }
                line.clear();
            }
        }
    }
    writer.shutdown().await
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> io::Result<()> {
    let value = serde_json::to_vec(value).map_err(io::Error::other)?;
    writer.write_all(&value).await?;
    writer.write_all(b"\n").await
}

struct ProtocolBridgeState {
    negotiated_version: Option<String>,
    next_batch_id: u64,
    next_internal_request_id: Arc<AtomicU64>,
    request_batches: HashMap<String, TrackedBatchRequest>,
    external_batch_requests: HashMap<String, String>,
    pending_batches: HashMap<u64, PendingBatch>,
    batch_cancellations: BatchCancellations,
}

impl Default for ProtocolBridgeState {
    fn default() -> Self {
        Self::new(
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(AtomicU64::new(0)),
        )
    }
}

impl ProtocolBridgeState {
    fn new(
        batch_cancellations: BatchCancellations,
        next_internal_request_id: Arc<AtomicU64>,
    ) -> Self {
        Self {
            negotiated_version: None,
            next_batch_id: 0,
            next_internal_request_id,
            request_batches: HashMap::new(),
            external_batch_requests: HashMap::new(),
            pending_batches: HashMap::new(),
            batch_cancellations,
        }
    }
}

struct TrackedBatchRequest {
    batch_id: u64,
    external_id: Value,
    external_key: String,
    cancellation: CancellationToken,
}

struct PendingBatch {
    remaining: usize,
    responses: Vec<Value>,
}

struct PreparedIncoming {
    messages: Vec<Value>,
    ready_batches: Vec<Value>,
}

fn prepare_incoming_message(
    mut message: Value,
    state: &Arc<Mutex<ProtocolBridgeState>>,
) -> io::Result<PreparedIncoming> {
    if let Value::Array(mut items) = message {
        let mut state = state.lock().map_err(|_| bridge_state_error())?;
        if state.negotiated_version.as_deref() != Some("2025-03-26") {
            return Err(invalid_frame(
                "JSON-RPC batches are not enabled for this session",
            ));
        }
        if items.is_empty() || items.len() > MAX_BATCH_ITEMS {
            return Err(invalid_frame("JSON-RPC batch size is invalid"));
        }
        for item in &items {
            validate_batch_item(item)?;
        }
        if items.iter().any(|item| {
            item.get("method").and_then(Value::as_str).is_some()
                && item.get("id").is_some_and(has_reserved_request_id)
        }) {
            return Err(invalid_frame("JSON-RPC request ID uses a reserved prefix"));
        }
        let request_ids = items
            .iter()
            .filter(|item| item.get("method").and_then(Value::as_str).is_some())
            .filter_map(|item| item.get("id"))
            .map(request_id_key)
            .collect::<io::Result<Vec<_>>>()?;
        let unique_count = request_ids.iter().collect::<HashSet<_>>().len();
        if unique_count != request_ids.len()
            || request_ids
                .iter()
                .any(|id| state.external_batch_requests.contains_key(id))
            || state.pending_batches.len() >= MAX_PENDING_BATCHES
            || state
                .request_batches
                .len()
                .saturating_add(request_ids.len())
                > MAX_PENDING_BATCH_REQUESTS
        {
            return Err(invalid_frame("JSON-RPC batch request IDs are invalid"));
        }
        if !request_ids.is_empty() {
            let batch_id = state.next_batch_id;
            state.next_batch_id = state.next_batch_id.wrapping_add(1);
            let cancellation_registry = state.batch_cancellations.clone();
            let mut cancellations = cancellation_registry
                .lock()
                .map_err(|_| bridge_state_error())?;
            for item in &mut items {
                if item.get("method").and_then(Value::as_str).is_none() {
                    continue;
                }
                let Some(external_id) = item.get("id").cloned() else {
                    continue;
                };
                let external_key = request_id_key(&external_id)?;
                let internal_sequence = state
                    .next_internal_request_id
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                        current.checked_add(1)
                    })
                    .map_err(|_| invalid_frame("internal request ID space is exhausted"))?;
                let internal_id = format!("{INTERNAL_BATCH_ID_PREFIX}{internal_sequence}");
                let internal_value = Value::String(internal_id.clone());
                let internal_key = request_id_key(&internal_value)?;
                *item
                    .get_mut("id")
                    .ok_or_else(|| invalid_frame("JSON-RPC batch request ID is missing"))? =
                    internal_value;
                let cancellation = CancellationToken::new();
                cancellations.insert(internal_key.clone(), cancellation.clone());
                state
                    .external_batch_requests
                    .insert(external_key.clone(), internal_key.clone());
                state.request_batches.insert(
                    internal_key,
                    TrackedBatchRequest {
                        batch_id,
                        external_id,
                        external_key,
                        cancellation,
                    },
                );
            }
            drop(cancellations);
            state.pending_batches.insert(
                batch_id,
                PendingBatch {
                    remaining: unique_count,
                    responses: Vec::with_capacity(unique_count),
                },
            );
        }
        let mut messages = Vec::with_capacity(items.len());
        for item in items {
            if !consume_batch_cancellation(&item, &mut state) {
                messages.push(item);
            }
        }
        return Ok(PreparedIncoming {
            messages,
            ready_batches: Vec::new(),
        });
    }

    if message.get("method").and_then(Value::as_str) == Some("initialize") {
        let requested = message
            .pointer("/params/protocolVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_frame("initialize protocolVersion is missing"))?;
        let supported = SUPPORTED_PROTOCOL_VERSIONS.contains(&requested);
        let negotiated = if supported {
            requested
        } else {
            LATEST_PROTOCOL_VERSION
        };
        let mut state = state.lock().map_err(|_| bridge_state_error())?;
        if state.negotiated_version.is_some() {
            return Err(invalid_frame("initialize may only be sent once"));
        }
        state.negotiated_version = Some(negotiated.to_owned());
        drop(state);
        if !supported {
            *message
                .pointer_mut("/params/protocolVersion")
                .ok_or_else(|| invalid_frame("initialize protocolVersion is missing"))? =
                Value::String(UNSUPPORTED_VERSION_SENTINEL.to_owned());
        }
    }
    if message.get("method").and_then(Value::as_str).is_some()
        && message.get("id").is_some_and(has_reserved_request_id)
    {
        return Err(invalid_frame("JSON-RPC request ID uses a reserved prefix"));
    }
    let consumed = {
        let mut state = state.lock().map_err(|_| bridge_state_error())?;
        consume_batch_cancellation(&message, &mut state)
    };
    Ok(PreparedIncoming {
        messages: (!consumed).then_some(message).into_iter().collect(),
        ready_batches: Vec::new(),
    })
}

fn validate_batch_item(item: &Value) -> io::Result<()> {
    let object = item
        .as_object()
        .ok_or_else(|| invalid_frame("JSON-RPC batch item is invalid"))?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid_frame("JSON-RPC batch item is invalid"));
    }
    match object.get("method") {
        Some(Value::String(method)) => {
            if method == "initialize" {
                return Err(invalid_frame("initialize cannot be batched"));
            }
            if let Some(id) = object.get("id") {
                request_id_key(id)?;
            }
            if object
                .get("params")
                .is_some_and(|params| !params.is_object() && !params.is_array())
            {
                return Err(invalid_frame("JSON-RPC batch params are invalid"));
            }
        }
        Some(_) => return Err(invalid_frame("JSON-RPC batch method is invalid")),
        None => {
            request_id_key(
                object
                    .get("id")
                    .ok_or_else(|| invalid_frame("JSON-RPC batch response ID is missing"))?,
            )?;
            if object.contains_key("result") == object.contains_key("error") {
                return Err(invalid_frame("JSON-RPC batch response is invalid"));
            }
        }
    }
    Ok(())
}

fn consume_batch_cancellation(message: &Value, state: &mut ProtocolBridgeState) -> bool {
    if message.get("method").and_then(Value::as_str) != Some("notifications/cancelled") {
        return false;
    }
    let Some(id) = message.pointer("/params/requestId") else {
        return false;
    };
    if has_reserved_request_id(id) {
        return true;
    }
    let Ok(id) = request_id_key(id) else {
        return false;
    };
    let Some(internal_id) = state.external_batch_requests.get(&id) else {
        return false;
    };
    if let Some(request) = state.request_batches.get(internal_id) {
        request.cancellation.cancel();
    }
    true
}

fn has_reserved_request_id(id: &Value) -> bool {
    id.as_str()
        .is_some_and(|id| id.starts_with(INTERNAL_BATCH_ID_PREFIX))
}

fn collect_batch_response(
    message: Value,
    state: &Arc<Mutex<ProtocolBridgeState>>,
) -> Option<Value> {
    let id = message.get("id").and_then(|id| request_id_key(id).ok());
    let Some(id) = id else {
        return Some(message);
    };
    let mut state = state.lock().ok()?;
    let Some(request) = state.request_batches.remove(&id) else {
        return Some(message);
    };
    state.external_batch_requests.remove(&request.external_key);
    if let Ok(mut cancellations) = state.batch_cancellations.lock() {
        cancellations.remove(&id);
    }
    let response = if request.cancellation.is_cancelled() {
        None
    } else {
        let mut message = message;
        if let Some(id) = message.get_mut("id") {
            *id = request.external_id;
        }
        Some(message)
    };
    complete_batch_item(&mut state, request.batch_id, response)
}

fn complete_batch_item(
    state: &mut ProtocolBridgeState,
    batch_id: u64,
    response: Option<Value>,
) -> Option<Value> {
    let batch = state.pending_batches.get_mut(&batch_id)?;
    if let Some(response) = response {
        batch.responses.push(response);
    }
    batch.remaining = batch.remaining.saturating_sub(1);
    if batch.remaining != 0 {
        return None;
    }
    let batch = state.pending_batches.remove(&batch_id)?;
    (!batch.responses.is_empty()).then_some(Value::Array(batch.responses))
}

/// Ends with the client's request or with this process.
fn either(request: CancellationToken, stopping: &CancellationToken) -> CancellationToken {
    let both = stopping.child_token();
    let cancelled = both.clone();
    let finished = both.clone().drop_guard();
    tokio::spawn(async move {
        let _finished = finished;
        tokio::select! {
            () = request.cancelled() => {}
            () = cancelled.cancelled() => {}
        }
    });
    both
}

fn request_cancellation(
    batches: &BatchCancellations,
    context: &RequestContext<RoleServer>,
) -> CancellationToken {
    serde_json::to_value(&context.id)
        .ok()
        .and_then(|id| request_id_key(&id).ok())
        .and_then(|id| batches.lock().ok()?.get(&id).cloned())
        .unwrap_or_else(|| context.ct.clone())
}

fn request_id_key(id: &Value) -> io::Result<String> {
    if !id.is_string() && id.as_i64().is_none() {
        return Err(invalid_frame("JSON-RPC request ID is invalid"));
    }
    serde_json::to_string(id).map_err(io::Error::other)
}

fn invalid_frame(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn bridge_state_error() -> io::Error {
    io::Error::other("MCP protocol bridge state is unavailable")
}

pub fn native_server<S>(
    service: Arc<RuntimeService<S>>,
    hostname: String,
    connection: OperationConnection,
    pairing_host: ApiHost,
) -> Result<PalladinMcpServer<NativeApplication<S>>, ContractError>
where
    S: SecretStore + Send + Sync + 'static,
{
    PalladinMcpServer::new(NativeApplication::new(
        service,
        hostname,
        connection,
        pairing_host,
    ))
}

pub struct BoundedLineReader<R> {
    inner: R,
    current_line_bytes: usize,
    max_line_bytes: usize,
    pending: [u8; 8192],
    pending_start: usize,
    pending_end: usize,
}

impl<R> BoundedLineReader<R> {
    #[must_use]
    pub fn new(inner: R, max_line_bytes: usize) -> Self {
        Self {
            inner,
            current_line_bytes: 0,
            max_line_bytes,
            pending: [0; 8192],
            pending_start: 0,
            pending_end: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for BoundedLineReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pending_start < this.pending_end {
            copy_pending(this, buffer);
            return Poll::Ready(Ok(()));
        }

        let mut scratch = ReadBuf::new(&mut this.pending);
        match Pin::new(&mut this.inner).poll_read(context, &mut scratch) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let count = scratch.filled().len();
                let mut current_line_bytes = this.current_line_bytes;
                for byte in &this.pending[..count] {
                    if *byte == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "MCP frame contains a NUL byte",
                        )));
                    }
                    if *byte == b'\n' {
                        current_line_bytes = 0;
                    } else {
                        current_line_bytes = current_line_bytes.saturating_add(1);
                        if current_line_bytes > this.max_line_bytes {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "MCP frame exceeds the configured limit",
                            )));
                        }
                    }
                }
                this.current_line_bytes = current_line_bytes;
                this.pending_start = 0;
                this.pending_end = count;
                copy_pending(this, buffer);
                Poll::Ready(Ok(()))
            }
        }
    }
}

fn copy_pending<R>(reader: &mut BoundedLineReader<R>, output: &mut ReadBuf<'_>) {
    let count = output
        .remaining()
        .min(reader.pending_end.saturating_sub(reader.pending_start));
    if count > 0 {
        output.put_slice(&reader.pending[reader.pending_start..reader.pending_start + count]);
        reader.pending_start += count;
        if reader.pending_start == reader.pending_end {
            reader.pending_start = 0;
            reader.pending_end = 0;
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContractFile {
    contract: String,
    version: String,
    status: String,
    supported_protocol_versions: Vec<String>,
    compatibility: ContractCompatibility,
    server: ContractServer,
    tools: Vec<ContractTool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContractCompatibility {
    content_type: String,
    tool_result_json: String,
    mcp_wait_default: String,
    field_selector_precedence: String,
    stdout: String,
    operator_output: String,
}

#[derive(Debug, Deserialize)]
struct ContractServer {
    name: String,
    title: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContractTool {
    name: String,
    description: String,
    required_method: Option<String>,
    input_schema: Map<String, Value>,
}

fn load_tools() -> Result<Vec<Tool>, ContractError> {
    let contract: ContractFile =
        serde_json::from_str(CONTRACT_JSON).map_err(|_| ContractError::Invalid)?;
    if contract.contract != "palladin-agent-mcp-tools"
        || contract.version != "2.5.0"
        || contract.status != "draft"
        || contract.server.name != "Palladin Agents"
        || contract.server.title != "Palladin Agent Runtime"
        || contract
            .supported_protocol_versions
            .iter()
            .map(String::as_str)
            .ne(SUPPORTED_PROTOCOL_VERSIONS)
        || contract.compatibility.content_type != "text"
        || contract.compatibility.tool_result_json != "pretty"
        || contract.compatibility.mcp_wait_default != "one-shot"
        || contract.compatibility.field_selector_precedence != "fieldId"
        || contract.compatibility.stdout != "json-rpc-only"
        || contract.compatibility.operator_output != "stderr"
    {
        return Err(ContractError::Invalid);
    }
    let expected = [
        ("pair_agent", None),
        ("search_entries", None),
        ("get_credential", Some("Get")),
        ("exec_with_credential", Some("Exec")),
        ("inject_credential", Some("Inject")),
        ("report_credential_stale", None),
        ("list_browser_sessions", None),
        ("mcp_servers", None),
        ("mcp_tools", None),
        ("mcp_call", None),
    ];
    if contract.tools.len() != expected.len()
        || !contract.tools.iter().zip(expected).all(|(tool, expected)| {
            tool.name == expected.0 && tool.required_method.as_deref() == expected.1
        })
    {
        return Err(ContractError::Invalid);
    }
    Ok(contract
        .tools
        .into_iter()
        .map(|tool| Tool::new(tool.name, tool.description, tool.input_schema))
        .collect())
}

fn parse_input<T: for<'de> Deserialize<'de>>(value: Value) -> Result<T, McpError> {
    serde_json::from_value(value)
        .map_err(|_| McpError::invalid_params("Tool arguments are invalid", None))
}

fn valid_required(value: &str, max: usize) -> bool {
    let value = value.trim();
    !value.is_empty() && value.chars().count() <= max
}

fn exceeds_chars(value: &str, max: usize) -> bool {
    value.chars().count() > max
}

fn validate_profile(profile: &str) -> Result<(), McpError> {
    palladin_core::profiles::ProfileName::parse(profile.trim())
        .map(|_| ())
        .map_err(|_| McpError::invalid_params("profile must be a valid local Agent alias", None))
}

fn validate_mcp_server(
    profile: &str,
    server: &str,
    vault_id: Option<&str>,
) -> Result<(), McpError> {
    validate_profile(profile)?;
    if valid_required(server, 256) && vault_id.is_none_or(|vault| valid_required(vault, 64)) {
        Ok(())
    } else {
        Err(McpError::invalid_params(
            "server or vaultId is invalid",
            None,
        ))
    }
}

fn validate_pair_agent(input: &PairAgentInput) -> Result<(), McpError> {
    validate_profile(&input.profile)?;
    if input
        .setup_descriptor
        .as_ref()
        .is_some_and(|value| exceeds_chars(value, 1024))
        || input
            .display_name
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 64))
        || input
            .r#type
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 100))
    {
        return Err(McpError::invalid_params(
            "Agent pairing metadata is too large",
            None,
        ));
    }
    Ok(())
}

fn validate_search(input: &SearchInput) -> Result<(), McpError> {
    validate_profile(&input.profile)?;
    let query = input.query.trim();
    let query_chars = query.chars().count();
    if !(2..=512).contains(&query_chars) {
        return Err(McpError::invalid_params(
            "Search query must contain between 2 and 512 bytes",
            None,
        ));
    }
    if input
        .cursor
        .as_ref()
        .is_some_and(|value| exceeds_chars(value, 4096))
        || input
            .page_size
            .is_some_and(|value| !(1..=100).contains(&value))
    {
        return Err(McpError::invalid_params(
            "Search arguments are invalid",
            None,
        ));
    }
    Ok(())
}

fn validate_get(input: &GetInput) -> Result<(), McpError> {
    validate_profile(&input.profile)?;
    if !valid_required(&input.vault_id, 256)
        || !valid_required(&input.entry_id, 256)
        || input
            .reason
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 4096))
        || input
            .field
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 2048))
        || input
            .field_id
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 256))
    {
        return Err(McpError::invalid_params(
            "Credential arguments are invalid",
            None,
        ));
    }
    input
        .wait_options()
        .map(|_| ())
        .map_err(|message| McpError::invalid_params(message, None))
}

fn validate_exec(input: &ExecInput) -> Result<(), McpError> {
    validate_profile(&input.profile)?;
    if !valid_required(&input.vault_id, 256)
        || !valid_required(&input.entry_id, 256)
        || input
            .reason
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 4096))
    {
        return Err(McpError::invalid_params("Exec arguments are invalid", None));
    }
    if let Some(command) = &input.command {
        let total = command.iter().map(String::len).sum::<usize>();
        if command.len() > 128
            || total > 65_536
            || command.iter().any(|arg| exceeds_chars(arg, 8192))
        {
            return Err(McpError::invalid_params("Command is too large", None));
        }
    }
    input
        .wait_options()
        .map(|_| ())
        .map_err(|message| McpError::invalid_params(message, None))
}

fn validate_inject(input: &InjectInput) -> Result<(), McpError> {
    validate_profile(&input.profile)?;
    if !valid_required(&input.vault_id, 256)
        || !valid_required(&input.entry_id, 256)
        || input.provider.as_ref().is_some_and(|value| {
            !valid_required(value, 64)
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
        || input
            .reason
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 4096))
        || input
            .target_url
            .as_ref()
            .is_some_and(|value| exceeds_chars(value, 4096))
        || input.target_tab_id.is_some() != input.target_url.is_some()
        || input.browser_session.as_deref().is_some_and(|session| {
            input.target_tab_id.is_none()
                || !palladin_browser_bridge::routing::valid_browser_session_id(session)
        })
        || input
            .target_tab_id
            .is_some_and(|value| value == 0 || value > 9_007_199_254_740_991)
    {
        return Err(McpError::invalid_params(
            "Inject arguments are invalid",
            None,
        ));
    }
    input
        .wait_options()
        .map(|_| ())
        .map_err(|message| McpError::invalid_params(message, None))
}

fn validate_report(input: &ReportStaleInput) -> Result<(), McpError> {
    validate_profile(&input.profile)?;
    if !valid_required(&input.vault_id, 256) || !valid_required(&input.entry_id, 256) {
        return Err(McpError::invalid_params(
            "Report arguments are invalid",
            None,
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserSessionsInput {
    pub profile: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PairAgentInput {
    pub profile: String,
    pub setup_descriptor: Option<String>,
    pub display_name: Option<String>,
    pub r#type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SearchInput {
    pub profile: String,
    pub query: String,
    pub cursor: Option<String>,
    pub page_size: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GetInput {
    pub profile: String,
    pub vault_id: String,
    pub entry_id: String,
    pub reason: Option<String>,
    pub field: Option<String>,
    pub field_id: Option<String>,
    pub wait: Option<String>,
    pub no_wait: Option<bool>,
    pub poll_interval: Option<String>,
    pub progress: Option<ProgressInput>,
}

impl GetInput {
    fn wait_options(&self) -> Result<WaitOptions, &'static str> {
        wait_options(
            self.wait.as_deref(),
            self.no_wait,
            self.poll_interval.as_deref(),
            self.progress,
        )
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExecInput {
    pub profile: String,
    pub vault_id: String,
    pub entry_id: String,
    pub command: Option<Vec<String>>,
    pub parameters: Option<ScriptExecutionParameters>,
    pub reason: Option<String>,
    pub wait: Option<String>,
    pub no_wait: Option<bool>,
    pub poll_interval: Option<String>,
    pub progress: Option<ProgressInput>,
}

impl ExecInput {
    fn wait_options(&self) -> Result<WaitOptions, &'static str> {
        wait_options(
            self.wait.as_deref(),
            self.no_wait,
            self.poll_interval.as_deref(),
            self.progress,
        )
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InjectInput {
    pub profile: String,
    pub vault_id: String,
    pub entry_id: String,
    pub provider: Option<String>,
    pub reason: Option<String>,
    pub target_tab_id: Option<u64>,
    pub target_url: Option<String>,
    pub browser_session: Option<String>,
    pub wait: Option<String>,
    pub no_wait: Option<bool>,
    pub poll_interval: Option<String>,
    pub progress: Option<ProgressInput>,
}

impl InjectInput {
    fn wait_options(&self) -> Result<WaitOptions, &'static str> {
        wait_options(
            self.wait.as_deref(),
            self.no_wait,
            self.poll_interval.as_deref(),
            self.progress,
        )
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleCodeInput {
    LoginRejected,
    AuthFailed,
    #[default]
    Manual,
}

impl From<StaleCodeInput> for StaleReasonCode {
    fn from(value: StaleCodeInput) -> Self {
        match value {
            StaleCodeInput::LoginRejected => Self::LoginRejected,
            StaleCodeInput::AuthFailed => Self::AuthFailed,
            StaleCodeInput::Manual => Self::Manual,
        }
    }
}

const fn stale_reason_code_name(code: StaleReasonCode) -> &'static str {
    match code {
        StaleReasonCode::LoginRejected => "login_rejected",
        StaleReasonCode::AuthFailed => "auth_failed",
        StaleReasonCode::Manual => "manual",
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpServersInput {
    pub profile: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpToolsInput {
    pub profile: String,
    pub server: String,
    pub vault_id: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpCallInput {
    pub profile: String,
    pub server: String,
    pub vault_id: Option<String>,
    pub tool: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReportStaleInput {
    pub profile: String,
    pub vault_id: String,
    pub entry_id: String,
    pub code: Option<StaleCodeInput>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProgressInput {
    Plain,
    Json,
    None,
}

impl From<ProgressInput> for ProgressMode {
    fn from(value: ProgressInput) -> Self {
        match value {
            ProgressInput::Plain => Self::Plain,
            ProgressInput::Json => Self::Json,
            ProgressInput::None => Self::None,
        }
    }
}

fn wait_options(
    wait: Option<&str>,
    no_wait: Option<bool>,
    poll_interval: Option<&str>,
    progress: Option<ProgressInput>,
) -> Result<WaitOptions, &'static str> {
    if (!no_wait.unwrap_or(false) && wait.is_some_and(|value| value.chars().count() > 32))
        || poll_interval.is_some_and(|value| value.chars().count() > 32)
    {
        return Err("wait duration is too long");
    }
    let wait_ms = if no_wait.unwrap_or(false) {
        Some(0)
    } else if let Some(wait) = wait {
        let wait_ms = parse_wait_duration(wait).map_err(|error| match error {
            DurationParseError::Invalid => "wait duration is invalid",
            DurationParseError::WaitTooLong => "wait duration exceeds the five-minute limit",
        })?;
        Some(wait_ms)
    } else {
        Some(0)
    };
    let poll_ms = poll_interval
        .map(parse_duration)
        .transpose()
        .map_err(|_| "pollInterval duration is invalid")?;
    Ok(WaitOptions {
        wait_ms,
        poll_ms,
        progress: progress.map(Into::into),
    })
}

pub struct ToolOutcome {
    text: String,
    is_error: bool,
    /// The result of another MCP server instead of `text`.
    foreign: Option<CallToolResult>,
}

impl ToolOutcome {
    #[must_use]
    pub fn success(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: false,
            foreign: None,
        }
    }

    #[must_use]
    pub fn error(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            is_error: true,
            foreign: None,
        }
    }

    /// Passes the result on, as text when it holds content that this server cannot represent.
    fn foreign(result: Value) -> Self {
        let is_error = result["isError"] == true;
        let text = result.to_string();
        let foreign = serde_json::from_value::<CallToolResult>(result).ok();
        Self {
            text,
            is_error,
            foreign,
        }
    }

    /// Shows that Palladin wrote this. The runtime removes the mark from foreign text.
    fn marked(mut self) -> Self {
        self.text = format!("{PALLADIN_MARK} {}", self.text);
        self
    }

    fn mcp_failure(failure: &McpFailure) -> Self {
        Self::error(format!("{} ({})", failure.message, failure.code)).marked()
    }

    fn into_mcp(self) -> CallToolResult {
        if let Some(foreign) = self.foreign {
            return foreign;
        }
        let mut result = CallToolResult::default();
        result.content = vec![ContentBlock::text(self.text)];
        result.is_error = self.is_error.then_some(true);
        result
    }
}

fn pretty_result(value: &impl Serialize) -> ToolOutcome {
    match serde_json::to_string_pretty(value) {
        Ok(value) => ToolOutcome::success(value),
        Err(_) => ToolOutcome::error("Palladin could not serialize the tool result."),
    }
}

const UNSUPPORTED_ENTRY_TYPE: &str = "This Palladin version does not support this entry type. Ask the user to run `palladin update` in a terminal and to restart this MCP server.";

fn runtime_failure(error: &RuntimeError) -> ToolOutcome {
    let message = match error {
        RuntimeError::ProfileNotFound => {
            "The selected profile does not exist. Check the remembered Agent assignment; do not switch profiles or pair again without the user's choice."
        }
        RuntimeError::InvalidPublicConfig => {
            "The selected profile configuration is invalid or incomplete. Verify its status before using it; do not fall back to another profile."
        }
        RuntimeError::WaitCancelled => "Credential request was cancelled.",
        RuntimeError::UnsupportedEntryType => UNSUPPORTED_ENTRY_TYPE,
        RuntimeError::McpServerNotFound
        | RuntimeError::AmbiguousMcpServer(_)
        | RuntimeError::McpVaultNeedsEntryId => return ToolOutcome::error(error.to_string()),
        RuntimeError::Api(ApiError::ReasonRequired) => {
            "A reason is required to request this credential."
        }
        RuntimeError::Api(ApiError::Transport) => "Palladin API is unreachable.",
        RuntimeError::Api(ApiError::Http(429)) => "Palladin API rate limit was reached.",
        RuntimeError::Api(ApiError::McpCallOnly) => {
            "mcp-call-only: this Entry is an MCP server. Its credential is never released; call its tools with palladin mcp call."
        }
        _ => "Palladin could not complete the request.",
    };
    ToolOutcome::error(message)
}

fn exec_failure(error: &RuntimeError) -> ToolOutcome {
    if let RuntimeError::EnvironmentFieldUnavailable { .. } = error {
        return ToolOutcome::error(palladin_core::terminal::safe_terminal_text(
            &error.to_string(),
        ));
    }
    let message = match error {
        RuntimeError::WaitCancelled => "Credential execution was cancelled.",
        RuntimeError::UnsupportedEntryType => UNSUPPORTED_ENTRY_TYPE,
        RuntimeError::MissingExecCommand => "No command was provided for this non-Script entry.",
        RuntimeError::CommandProvidedForScript => {
            "This is a Script entry - omit command to run its stored script."
        }
        RuntimeError::EnvironmentMappingForScript => {
            "Script entries define their own credential references."
        }
        RuntimeError::InvalidCredentialPayload => "The credential payload is invalid.",
        RuntimeError::InvalidEnvironmentMapping
        | RuntimeError::InvalidEnvironmentField
        | RuntimeError::Environment(_) => "The credential execution environment is invalid.",
        RuntimeError::InvalidScriptParameters => {
            "Script parameters do not match the current Discovery schema. Nothing was executed."
        }
        RuntimeError::ScriptExecutionMetadataUnavailable => {
            "Script execution metadata is unavailable. Refresh Discovery after updating the Script."
        }
        RuntimeError::StaleScriptDiscovery => {
            "Script Discovery is stale. Refresh Discovery before retrying. Nothing was executed."
        }
        RuntimeError::InvalidScriptExecutionPackage => {
            "The atomic Script package is stale or invalid. Nothing was executed."
        }
        RuntimeError::Exec(palladin_runtime::ExecError::UnsupportedInterpreter) => {
            "The Script entry uses an unsupported interpreter."
        }
        RuntimeError::Exec(palladin_runtime::ExecError::InterpreterUnavailable) => {
            "The Script entry interpreter is not installed as an executable in PATH. Nothing was executed."
        }
        RuntimeError::Exec(palladin_runtime::ExecError::ImplicitShellForbidden) => {
            "Windows command scripts require an explicit shell executable."
        }
        RuntimeError::Exec(palladin_runtime::ExecError::MissingCommand)
        | RuntimeError::Exec(palladin_runtime::ExecError::InvalidArgument) => {
            "The command is invalid."
        }
        RuntimeError::Exec(_) => "The command could not be executed safely.",
        _ => return runtime_failure(error),
    };
    ToolOutcome::error(message)
}

fn inject_outcome(execution: Result<InjectExecution, InjectServiceError>) -> ToolOutcome {
    match execution {
        Ok(InjectExecution::Injected {
            provider,
            candidate_recording_failed,
        }) => pretty_result(&InjectToolResult {
            outcome: "injected",
            provider: &provider,
            credential: "withheld",
            note: if candidate_recording_failed {
                "Credential injection completed. The value-free form candidate could not be recorded. No credential value was returned or persisted."
            } else {
                "Credential injection completed. No credential value was returned to the MCP client."
            },
        }),
        Ok(InjectExecution::LiveFlow {
            provider,
            steps,
            outcome,
        }) => pretty_result(&serde_json::json!({
            "outcome": outcome,
            "provider": provider,
            "submittedSteps": steps,
            "credential": "withheld",
            "note": "One bounded login flow ended. This is not proof of authentication. Inspect the page before any further action; never retry an ambiguous submitted step."
        })),
        Ok(InjectExecution::NotGranted(access)) => {
            let message = access_message(&access, CredentialMethod::Inject)
                .unwrap_or_else(|| "Credential access is unavailable.".to_owned());
            pretty_result(&AccessResult {
                access: access_name(&access),
                message: &message,
            })
        }
        Ok(InjectExecution::Passkey(execution)) => passkey_outcome(execution),
        Err(error) => inject_failure(&error),
    }
}

fn passkey_armed(note: &str) -> ToolOutcome {
    pretty_result(&serde_json::json!({
        "outcome": "armed",
        "credential": "withheld",
        "note": note,
    }))
}

fn passkey_outcome(execution: palladin_inject::PasskeyExecution) -> ToolOutcome {
    use palladin_inject::PasskeyExecution;
    match execution {
        PasskeyExecution::Signed => pretty_result(&serde_json::json!({
            "outcome": "signed-in",
            "credential": "withheld",
            "note": "Palladin signed the site's passkey request in its own process. No key or signature was returned to the MCP client. Inspect the page to confirm the sign-in.",
        })),
        PasskeyExecution::NotGranted(access) => {
            let message = access_message(&access, CredentialMethod::Inject)
                .unwrap_or_else(|| "Credential access is unavailable.".to_owned());
            pretty_result(&AccessResult {
                access: access_name(&access),
                message: &message,
            })
        }
        other => pretty_result(&serde_json::json!({
            "outcome": other.outcome(),
            "credential": "withheld",
            "note": "No signature was made. Prepare the page and call inject_credential again.",
        })),
    }
}

fn inject_failure(error: &InjectServiceError) -> ToolOutcome {
    if error.is_authorization_expired() {
        return ToolOutcome::error("The authenticated browser authorization expired.");
    }
    let message = match error {
        InjectServiceError::InvalidLiveFlag => "PALLADIN_EXPERIMENTAL_LIVE_FORMS must be 0 or 1.",
        InjectServiceError::LiveTargetRequired => {
            "Live discovery requires an exact target tab and URL, without a fallback form. Pass targetTabId and targetUrl from the browser framework."
        }
        InjectServiceError::LiveDiscoveryUnsupported => {
            "The running browser extension rejected live form discovery. Use matching updated runtime and extension versions."
        }
        InjectServiceError::InvalidLiveForm => {
            "No unambiguous live login/TOTP step is available. Inspect the page before another operation."
        }
        InjectServiceError::LiveFormChanged => {
            "The live form changed or could not be safely completed. No stored form map was used and Inject was not retried."
        }
        InjectServiceError::UnsupportedProvider => {
            "Only the authenticated Palladin extension provider is supported."
        }
        InjectServiceError::UnsupportedPlatform => {
            "The authenticated Palladin extension provider is unavailable on this platform."
        }
        InjectServiceError::Cancelled => "Credential injection was cancelled.",
        InjectServiceError::ProviderNotReady => {
            "The authenticated Palladin extension is not ready for Inject."
        }
        InjectServiceError::LiveTargetNotPrepared => {
            "The connected Palladin extension could not prepare a supported login step on the exact target. Inspect the page and refresh its exact tab and URL; no credential was sent to the page."
        }
        InjectServiceError::TargetTabUnavailable => {
            "The browser framework target tab is unavailable to the Palladin extension."
        }
        InjectServiceError::TargetTabBusy => {
            "The target tab is busy with another Palladin operation. Retry after it finishes; no credential was sent."
        }
        InjectServiceError::TargetUrlMismatch => {
            "The browser framework target URL no longer matches the live tab."
        }
        InjectServiceError::PasskeySiteMismatch(_) => {
            "The target page is not on the passkey's site, or the site's request did not match it. Open the site's sign-in page in the target tab; no signature was made."
        }
        InjectServiceError::NoForm => {
            "No verified Form Discovery Map or bounded fallback form is available."
        }
        InjectServiceError::InvalidCredentialPayload => "The credential payload is invalid.",
        InjectServiceError::TotpNotDelivered => {
            "The approved Inject delivery does not contain TOTP. Check TOTP field access and grant material for the selected Entry."
        }
        InjectServiceError::AmbiguousTotp => {
            "The approved Inject delivery contains multiple TOTP sources. Select a primary login TOTP field."
        }
        InjectServiceError::TotpRefreshRequired => {
            "The approved TOTP grant contains a saved code without verifiable freshness. Refresh its encrypted grant material with a current Palladin client."
        }
        InjectServiceError::DomainMismatch
        | InjectServiceError::MissingDomain
        | InjectServiceError::InvalidPage
        | InjectServiceError::Injection(_) => {
            "The browser page does not satisfy the authenticated Inject boundary."
        }
        InjectServiceError::AuthorizationExpired => {
            unreachable!("authorization expiry is handled before the exhaustive error mapping")
        }
        InjectServiceError::ProviderRejected(_) => {
            "The trusted browser provider did not complete Inject."
        }
        InjectServiceError::Runtime(runtime) | InjectServiceError::StaleMapRefresh(runtime) => {
            return runtime_failure(runtime);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        InjectServiceError::Transport(error) => return ToolOutcome::error(error.to_string()),
        InjectServiceError::Randomness | InjectServiceError::InvalidProviderOutcome => {
            "Palladin could not complete Inject safely."
        }
    };
    ToolOutcome::error(message)
}

fn access_name(access: &CredentialAccess) -> &'static str {
    match access {
        CredentialAccess::Granted { .. } => "granted",
        CredentialAccess::Pending {
            upgrades_grant_id: None,
            ..
        } => "pending",
        CredentialAccess::Pending {
            upgrades_grant_id: Some(_),
            ..
        } => "upgrade-pending",
        CredentialAccess::Denied => "denied",
        CredentialAccess::UpgradeDenied { .. } => "upgrade-denied",
        CredentialAccess::Revoked => "revoked",
        CredentialAccess::Expired => "expired",
        CredentialAccess::Consumed => "consumed",
        CredentialAccess::MethodNotAllowed { .. } => "method-not-allowed",
        CredentialAccess::FullGrantMethodNotAllowed { .. } => "full-grant-method-not-allowed",
        CredentialAccess::ScriptExecOnly => "script-exec-only",
        CredentialAccess::InjectOnly => "inject-only",
        CredentialAccess::Unavailable => "unavailable",
        CredentialAccess::Blocked => "blocked",
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PairAgentResult {
    status: &'static str,
    agent_id: String,
    key_hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    r#type: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessResult<'a> {
    access: &'static str,
    message: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FullCredentialResult<'a> {
    access: &'static str,
    entry_id: &'a str,
    label: &'a str,
    secret: &'a str,
    warning: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldValueResult<'a> {
    access: &'static str,
    entry_id: &'a str,
    label: &'a str,
    field: &'a str,
    value: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpResult<'a> {
    access: &'static str,
    entry_id: &'a str,
    label: &'a str,
    field: &'a str,
    code: &'a str,
    expires_in: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExecToolResult<'a> {
    exit_code: i32,
    output: &'static str,
    note: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScriptExecToolResult<'a> {
    exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_withheld: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InjectToolResult<'a> {
    outcome: &'static str,
    provider: &'a str,
    credential: &'static str,
    note: &'static str,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ContractError {
    #[error("frozen MCP tool contract is invalid")]
    Invalid,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum McpServeError {
    #[error("MCP initialization failed")]
    Initialization,
    #[error("MCP stdio transport failed")]
    Transport,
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
mod tests;
