//! `palladin mcp request` asks for access to one MCP server. `palladin mcp call` applies the
//! grant scope and the secret scan and sends one tool call through the safe upstream client.

mod access;
mod add;
mod catalog;
mod foreign;
mod publish;
mod reconnect;
mod renewal;
mod serve;
mod servers;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use palladin_api::{ApiError, CredentialAccess, McpRejection, McpToolCallOutcome};
use palladin_credential::wait::{
    HeartbeatInfo, WaitError, WaitHints, WaitOptions, await_grant_exponential, resolve_wait_policy,
};
use palladin_crypto::mcp_call_details::{McpCallDetailsEnvelope, seal_mcp_call_details};
use palladin_crypto::{CryptoError, seal_mcp_access_reason};
use palladin_mcp_upstream::{UpstreamClient, UpstreamError};
use serde_json::Value;
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use self::access::{McpTarget, release};
pub use self::add::{McpAddOutcome, McpApiKey, McpServerProposal, mcp_server_host};
use self::catalog::OfferedTool;
pub use self::foreign::{MAX_FOREIGN_BYTES, PALLADIN_MARK};
pub use self::reconnect::{McpReconnectOutcome, McpSignIn};
use self::renewal::Why;
pub use self::serve::{McpServer, McpServerAccess, McpToolsOutcome, ServedMcpServer};
pub use self::servers::McpServers;
use self::servers::{Connection, Opened, ServerName};
use crate::mcp_audit::{INTERRUPTED, McpAuditQueue, McpCallRecord};
use crate::{RuntimeError, RuntimeOperation, RuntimeSession, script_grant_status_as_access};

/// `GrantMethods.Call`.
const CALL_METHOD: u16 = 8;

pub struct McpAccessRequest<'a> {
    /// As in [`McpCallRequest`].
    pub server: &'a str,
    pub vault: Option<&'a str>,
    /// `{ kind, tools? }` of `palladin.mcp-grant-scope.v1`. Members may grant another scope.
    pub scope: &'a Value,
    pub reason: &'a str,
    pub wait: WaitOptions,
}

#[derive(Debug, Eq, PartialEq)]
pub enum McpAccessDecision {
    Granted,
    /// The current access already includes the requested scope; nothing was sent.
    Covered {
        current: McpCurrentAccess,
    },
    /// A member decided the request to widen `current.grant_id`. `current` is the access after
    /// the decision, which may still not include everything requested.
    Widened {
        current: McpCurrentAccess,
        includes_request: bool,
    },
    /// Awaiting a member's decision. The current access stays active meanwhile.
    UpgradePending {
        request_id: String,
        current: McpCurrentAccess,
    },
    /// A member refused to widen the current access, which stays active.
    UpgradeDenied {
        request_id: String,
        current: McpCurrentAccess,
    },
    NotGranted(CredentialAccess),
}

/// The active grant of this Agent for one MCP server and its opened scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpCurrentAccess {
    pub grant_id: String,
    /// `Read only`, `Read & write`, `All tools` or the selected tool names.
    pub scope: String,
}

impl McpCurrentAccess {
    fn of(access: &access::McpAccess) -> Self {
        Self {
            grant_id: access.grant_id.clone(),
            scope: access.scope_label(),
        }
    }
}

pub struct McpCallRequest<'a> {
    /// Entry ID or exact Discovery label.
    pub server: &'a str,
    /// Names the Vault of a server that Discovery does not show. `server` is then its Entry ID.
    pub vault: Option<&'a str>,
    pub tool: &'a str,
    /// A JSON object.
    pub arguments: &'a Value,
}

/// What the caller may show to the model. Both variants passed the secret scan.
#[derive(Debug)]
pub enum McpCallOutcome {
    /// The `tools/call` result as the server sent it; `isError` marks a failed tool.
    Completed(Value),
    Failed(McpFailure),
}

/// A call without a usable result. `code` is from the closed list of contract section 5.6.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct McpFailure {
    pub code: &'static str,
    pub message: String,
}

impl McpFailure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid_package() -> Self {
        Self::new(
            "invalid-package",
            "the access material of this MCP server is invalid or out of date; nothing was sent",
        )
    }

    fn approval_pending() -> Self {
        Self::new(
            "catalog-approval-pending",
            "a member must approve the tool changes of this MCP server in Palladin first; nothing was sent",
        )
    }

    fn mismatched_connection() -> Self {
        Self::new(
            "invalid-package",
            "the configuration of this MCP server and its sign-in do not match; nothing was sent. A member must check the server in Palladin",
        )
    }

    /// The server answered 401 to a call that it had, and `stop` is why it was not repeated with
    /// success.
    fn rejected_call(stop: &Stop) -> Self {
        let advice = match stop {
            Stop::Failed(failure) if failure.code != "mcp-reconnect-required" => "",
            _ => " A member may have to reconnect it in Palladin.",
        };
        Self::new(
            UpstreamError::Unauthorized.code(),
            format!(
                "the MCP server rejected the credential of this call; the call may have run.{advice}"
            ),
        )
    }

    fn reconnect_required() -> Self {
        Self::new(
            "mcp-reconnect-required",
            "this MCP server is not connected; a member must reconnect it in Palladin. Where the members allow it, an Agent can do it with palladin mcp reconnect",
        )
    }
}

/// What the attempts of one call share.
struct AuditedCall<'a> {
    servers: &'a McpServers,
    connection: &'a Arc<Connection>,
    /// The token was renewed for this call, so another renewal would not help.
    just_renewed: bool,
    audit: &'a McpAuditQueue,
    record: &'a McpCallRecord,
    /// Set while the server has the call and has not answered it.
    in_flight: &'a AtomicBool,
    /// Set from the first 401 to `tools/call` until the call is sent again.
    rejected_unrepeated: &'a AtomicBool,
}

/// The tools a call may use, and the connection that listed them.
struct UpstreamTools {
    upstream: UpstreamClient,
    tools: Vec<OfferedTool>,
    /// The names of tools that a member has to approve first.
    waiting: BTreeSet<String>,
}

/// Stops a call: a failure for the model, or an error of this runtime.
enum Stop {
    Failed(McpFailure),
    /// The server answered 401 to the newest credential.
    Unauthorized,
    Runtime(RuntimeError),
}

impl From<McpFailure> for Stop {
    fn from(failure: McpFailure) -> Self {
        Self::Failed(failure)
    }
}

impl Stop {
    /// Says nothing about the grant, unlike every other answer.
    fn palladin_is_unavailable(&self) -> bool {
        matches!(self, Self::Failed(failure)
            if matches!(failure.code, "palladin-unreachable" | "palladin-rate-limited"))
    }
}

impl From<RuntimeError> for Stop {
    fn from(error: RuntimeError) -> Self {
        match error {
            RuntimeError::Api(error) => error.into(),
            RuntimeError::McpAuditQueueFull | RuntimeError::McpAuditQueueUnusable => {
                McpFailure::new("audit-queue-unavailable", error.to_string()).into()
            }
            error => Self::Runtime(error),
        }
    }
}

/// Every error while opening material means the same to the caller and says nothing about it.
impl From<CryptoError> for Stop {
    fn from(_: CryptoError) -> Self {
        Self::Failed(McpFailure::invalid_package())
    }
}

impl From<ApiError> for Stop {
    fn from(error: ApiError) -> Self {
        let code = match &error {
            ApiError::McpRejected(McpRejection::NotFound | McpRejection::NotGranted)
            | ApiError::McpRejected(McpRejection::MethodNotAllowed | McpRejection::Expired) => {
                "not-granted"
            }
            ApiError::McpRejected(McpRejection::GrantExhausted) => "grant-exhausted",
            ApiError::McpRejected(
                McpRejection::OverlappingGrants | McpRejection::InvalidPackage,
            ) => "invalid-package",
            ApiError::McpRejected(McpRejection::RateLimited { .. }) => "palladin-rate-limited",
            ApiError::McpRejected(
                McpRejection::AgentReconnectDisabled
                | McpRejection::ReconnectLimit { .. }
                | McpRejection::ReconnectAttemptRequired,
            ) => "sign-in-failed",
            ApiError::Transport | ApiError::Http(500..=599) => "palladin-unreachable",
            _ => return Self::Runtime(RuntimeError::Api(error)),
        };
        Self::Failed(McpFailure::new(code, error.to_string()))
    }
}

impl RuntimeSession<'_> {
    /// Asks the members for access and waits for their decision. Palladin sees that this Agent
    /// asks for this Entry, not which tools it wants. With an active grant that does not include
    /// the requested scope, the request asks to widen that grant, which keeps working meanwhile.
    pub async fn request_mcp_access<H>(
        &self,
        request: McpAccessRequest<'_>,
        cancellation: &CancellationToken,
        heartbeat: H,
    ) -> Result<McpAccessDecision, RuntimeError>
    where
        H: FnMut(HeartbeatInfo),
    {
        self.begin_operation(RuntimeOperation::McpRequest)?;
        let operation = self.operation_cancellation(cancellation)?;
        let cancellation = operation.token();
        let sent = tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                self.ensure_authorized()?;
                return Err(RuntimeError::WaitCancelled);
            }
            sent = async {
                let target = self
                    .resolve_mcp_target(request.server, request.vault)
                    .await?;
                // Sealing validates the request before anything is decided.
                let reason = self.seal_mcp_access_request(&request, &target)?;
                let current = self.current_mcp_grant(&target).await?;
                if let Some(access) = &current
                    && access.includes_scope(request.scope)
                {
                    return Ok(Err(McpCurrentAccess::of(access)));
                }
                let current = current.as_ref().map(McpCurrentAccess::of);
                let vault_id = target.manifest.vault_id.clone();
                let requested = self
                    .api
                    .request_mcp_access(
                        &vault_id,
                        &target.scope.entry_id.to_string(),
                        &reason,
                        current.as_ref().map(|current| current.grant_id.as_str()),
                    )
                    .await?;
                Ok::<_, RuntimeError>(Ok((target, current, vault_id, requested)))
            } => sent?,
        };
        let (target, current, vault_id, requested) = match sent {
            Ok(sent) => sent,
            Err(current) => {
                self.ensure_authorized()?;
                return Ok(McpAccessDecision::Covered { current });
            }
        };
        let grant_id = requested.grant_id.clone();
        let hints = WaitHints {
            poll_interval_ms: requested.poll_interval_ms,
            max_wait_ms: requested.max_wait_ms,
        };
        let access = await_grant_exponential(
            script_grant_status_as_access(requested),
            resolve_wait_policy(request.wait, hints)?,
            cancellation,
            || async {
                let status = self.api.get_grant_status(&vault_id, &grant_id).await?;
                Ok(script_grant_status_as_access(status))
            },
            tokio::time::sleep,
            heartbeat,
        )
        .await
        .map_err(|error| match error {
            WaitError::Cancelled => RuntimeError::WaitCancelled,
            WaitError::Poll(error) => RuntimeError::Api(error),
        })?;
        let decision = match (access, current) {
            // How the shared wait reports an active grant.
            (CredentialAccess::Unavailable, None) => McpAccessDecision::Granted,
            (CredentialAccess::Unavailable, Some(_)) => {
                match self.current_mcp_grant(&target).await? {
                    Some(access) => McpAccessDecision::Widened {
                        includes_request: access.includes_scope(request.scope),
                        current: McpCurrentAccess::of(&access),
                    },
                    None => McpAccessDecision::Granted,
                }
            }
            (CredentialAccess::Pending { grant_id, .. }, Some(current)) => {
                McpAccessDecision::UpgradePending {
                    request_id: grant_id,
                    current,
                }
            }
            (CredentialAccess::Denied, Some(current)) => McpAccessDecision::UpgradeDenied {
                request_id: grant_id,
                current,
            },
            (access, _) => McpAccessDecision::NotGranted(access),
        };
        self.ensure_authorized()?;
        Ok(decision)
    }

    /// The active grant for the server with its opened scope, or `None` when this Agent has none
    /// or its material cannot be opened; Palladin then answers the request as before.
    async fn current_mcp_grant(
        &self,
        target: &McpTarget,
    ) -> Result<Option<access::McpAccess>, RuntimeError> {
        let opened = match self.fetch_mcp_access(target, true).await {
            Ok(response) => self.open_mcp_material(target, response).await,
            Err(stop) => Err(stop),
        };
        match opened {
            Ok(opened) => Ok(opened.map(|(access, _)| access)),
            Err(Stop::Runtime(error)) => Err(error),
            Err(Stop::Failed(_) | Stop::Unauthorized) => Ok(None),
        }
    }

    fn seal_mcp_access_request(
        &self,
        request: &McpAccessRequest<'_>,
        target: &McpTarget,
    ) -> Result<palladin_crypto::EncryptedReasonEnvelope, RuntimeError> {
        let signing = self
            .profile_signing
            .as_ref()
            .filter(|signing| signing.hybrid().is_some())
            .ok_or(RuntimeError::SigningKeyUpgradeRequired)?;
        let entry_id = target.scope.entry_id.to_string();
        let context = self.access_reason_context(&target.manifest, &entry_id, CALL_METHOD)?;
        seal_mcp_access_reason(request.reason, request.scope, context, signing).map_err(|error| {
            match error {
                CryptoError::InvalidLength => RuntimeError::McpScopeTooLarge,
                CryptoError::InvalidProfile => RuntimeError::InvalidMcpAccessRequest,
                error => RuntimeError::Crypto(error),
            }
        })
    }

    /// Calls one tool. The credential goes only to the server's configured origin; a call that
    /// the grant does not cover, or that carries a protected value, is never sent.
    pub async fn call_mcp_tool(
        &self,
        servers: &McpServers,
        request: McpCallRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<McpCallOutcome, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpCall)?;
        let operation = self.operation_cancellation(cancellation)?;
        let result = self
            .audited_mcp_call(servers, &request, operation.token())
            .await;
        self.ensure_authorized()?;
        match result {
            Ok(result) => Ok(McpCallOutcome::Completed(result)),
            Err(Stop::Failed(failure)) => Ok(McpCallOutcome::Failed(failure)),
            Err(Stop::Unauthorized) => {
                Ok(McpCallOutcome::Failed(McpFailure::credential_rejected()))
            }
            Err(Stop::Runtime(error)) => Err(error),
        }
    }

    /// Writes the audit event before the result leaves this function.
    async fn audited_mcp_call(
        &self,
        servers: &McpServers,
        request: &McpCallRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<Value, Stop> {
        let audit = self.mcp_audit_queue()?;
        audit.ensure_capacity().await?;
        self.share_clock(servers);
        let name = ServerName::new(request.server, request.vault);
        let (connection, opened, just_renewed) = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(RuntimeError::WaitCancelled.into()),
            opened = async {
                let (connection, read) = self.current_mcp_access(servers, &name).await?;
                self.share_clock(servers);
                let opened = self
                    .with_fresh_tokens(servers, &connection, read.clone(), Why::EndsSoon)
                    .await?;
                let just_renewed = !opened.same_credential(&read);
                Ok::<_, Stop>((connection, opened, just_renewed))
            } => opened?,
        };
        let access = &opened.access;
        let event_id = time_ordered_uuid()?;
        let tool_ref = access.references.tool_ref(request.tool)?;
        let details = self.seal_mcp_call_details(&opened, request, event_id, &tool_ref);
        let record = McpCallRecord::new(
            &opened.target.scope,
            event_id,
            access.grant_id.clone(),
            tool_ref,
            details,
            self.palladin_time(),
            opened.offline,
        )?;
        let in_flight = AtomicBool::new(false);
        let rejected_unrepeated = AtomicBool::new(false);
        let call = AuditedCall {
            servers,
            connection: &connection,
            just_renewed,
            audit: &audit,
            record: &record,
            in_flight: &in_flight,
            rejected_unrepeated: &rejected_unrepeated,
        };
        let started = Instant::now();
        let result = tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(RuntimeError::WaitCancelled.into()),
            result = self.perform_mcp_call(&opened, request, &call) => result,
        };
        let rejected_unrepeated = rejected_unrepeated.into_inner();
        let result = match result {
            // Whatever stopped the repetition, the server had the first attempt.
            Err(stop @ (Stop::Failed(_) | Stop::Unauthorized)) if rejected_unrepeated => {
                Err(McpFailure::rejected_call(&stop).into())
            }
            Err(stop @ Stop::Unauthorized) if record.has_intent() => {
                Err(McpFailure::rejected_call(&stop).into())
            }
            result => result,
        };
        let unanswered = in_flight.into_inner();
        if let Some((outcome, code)) = audited_outcome(&result, record.has_intent(), unanswered) {
            let duration = u32::try_from(started.elapsed().as_millis().min(i32::MAX as u128))
                .unwrap_or_default();
            let known = outcome != McpToolCallOutcome::Denied && code != Some(INTERRUPTED);
            audit
                .finish(&record, outcome, code, known.then_some(duration))
                .await
                .map_err(|error| match record.has_intent() {
                    // The intent stays and is reported as interrupted.
                    true => McpFailure::new(
                        "audit-queue-unavailable",
                        "the result is withheld because the audit queue could not be written; the call may have run",
                    )
                    .into(),
                    false => Stop::from(error),
                })?;
        }
        match result {
            Err(Stop::Unauthorized) if access.reconnect_required => {
                Err(McpFailure::reconnect_required().into())
            }
            result => result,
        }
    }

    /// Sealed once, so the intent and the final event carry the same details. A call that cannot
    /// have them, such as one to a Vault whose message key awaits migration, is reported without.
    fn seal_mcp_call_details(
        &self,
        opened: &Opened,
        request: &McpCallRequest<'_>,
        event_id: Uuid,
        tool_ref: &str,
    ) -> Option<McpCallDetailsEnvelope> {
        let signing = self.profile_signing.as_ref()?;
        let context = self
            .mcp_call_details_context(
                &opened.target.manifest,
                opened.target.scope.entry_id,
                &opened.access.grant_id,
                event_id,
                tool_ref,
            )
            .ok()?;
        seal_mcp_call_details(request.tool, request.arguments, context, signing).ok()
    }

    async fn perform_mcp_call(
        &self,
        opened: &Opened,
        request: &McpCallRequest<'_>,
        call: &AuditedCall<'_>,
    ) -> Result<Value, Stop> {
        let first = self.call_upstream(opened, request, call).await;
        if !matches!(first, Err(CallError::Unauthorized)) {
            return Ok(first?);
        }
        // The 401 can also be the answer to the list, before anything was called.
        let called = call.record.has_intent();
        call.rejected_unrepeated.store(called, Ordering::Relaxed);
        let Some(tokens) = &opened.tokens else {
            let renewed = self.renewed_mcp_access(call.connection, opened).await?;
            if renewed.same_credential(opened) {
                self.report_rejected_key(opened).await;
            }
            return self.repeat(opened, &renewed, request, call).await;
        };
        if call.just_renewed {
            return Ok(first?);
        }
        let why = Why::Rejected(tokens.access_token());
        let renewed = self
            .with_fresh_tokens(call.servers, call.connection, opened.clone(), why)
            .await?;
        self.repeat(opened, &renewed, request, call).await
    }

    /// Only a different credential of the same grant is worth the single repetition that the
    /// contract allows. Another grant would need its own use and audit event.
    async fn repeat(
        &self,
        rejected: &Opened,
        renewed: &Opened,
        request: &McpCallRequest<'_>,
        call: &AuditedCall<'_>,
    ) -> Result<Value, Stop> {
        if renewed.access.grant_id != rejected.access.grant_id || renewed.same_credential(rejected)
        {
            return Err(Stop::Unauthorized);
        }
        Ok(self.call_upstream(renewed, request, call).await?)
    }

    async fn call_upstream(
        &self,
        opened: &Opened,
        request: &McpCallRequest<'_>,
        call: &AuditedCall<'_>,
    ) -> Result<Value, CallError> {
        let access = &opened.access;
        let mut protected = call.connection.protected(opened);
        let secret_in =
            |text: &Value| protected.occur_in(text) || call.servers.released().occur_in(text);
        if secret_in(request.arguments) || secret_in(&Value::from(request.tool)) {
            return Err(McpFailure::new(
                "secret-in-arguments",
                "the call contains a secret of this MCP server or one that Palladin released before; nothing was sent",
            )
            .into());
        }
        let UpstreamTools {
            mut upstream,
            tools,
            waiting,
        } = self
            .upstream_tools(call.servers, call.connection, opened, Some(request.tool))
            .await?;
        let tool = tools
            .iter()
            .find(|tool| tool.definition["name"] == request.tool)
            .ok_or_else(|| {
                if waiting.contains(request.tool) {
                    return McpFailure::approval_pending();
                }
                McpFailure::new(
                    "outside-scope",
                    "the server does not offer this tool or your access does not cover it; nothing was sent. Ask for it with palladin mcp request",
                )
            })?;
        if access.counts_uses {
            let scope = &opened.target.scope;
            let counted = self
                .api
                .count_mcp_use(
                    &scope.vault_id.to_string(),
                    &scope.entry_id.to_string(),
                    &access.grant_id,
                    call.record.event_id(),
                )
                .await
                .map_err(Stop::from);
            if let Err(stop) = counted {
                call.connection.forget();
                return Err(stop.into());
            }
        }
        // The repetition after a 401 belongs to the same intent.
        if !call.record.has_intent() {
            call.audit
                .write_intent(call.record)
                .await
                .map_err(Stop::from)?;
        }
        call.rejected_unrepeated.store(false, Ordering::Relaxed);
        call.in_flight.store(true, Ordering::Relaxed);
        let result = upstream
            .call_tool(request.tool, tool.input_schema(), request.arguments)
            .await;
        call.in_flight.store(false, Ordering::Relaxed);
        protected = call.connection.protected(opened);
        let released = call.servers.released().clone();
        let is_lost = matches!(
            result,
            Err(UpstreamError::Overloaded
                | UpstreamError::Timeout
                | UpstreamError::ResponseTooLarge
                | UpstreamError::InvalidResponse
                | UpstreamError::RedirectRejected)
        );
        // The client holds the share of the budget until the result is ready.
        let released = off_thread(upstream.answer_bytes(), move || {
            release(result, &[&protected, &released])
        });
        released.await.map_err(|error| match error {
            // The tool may have done its work, so the caller must not simply call it again.
            CallError::Stopped(Stop::Failed(mut failure))
                if is_lost || failure.code == UpstreamError::ResponseTooLarge.code() =>
            {
                failure
                    .message
                    .push_str("; the call was sent and may have run");
                failure.into()
            }
            error => error,
        })
    }
}

/// Parsing and scanning a large answer takes long enough to delay the other tasks of a thread,
/// such as the extension of a lease.
async fn off_thread<T: Send + 'static>(
    bytes: usize,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    const LARGE: usize = 256 * 1024;
    if bytes < LARGE {
        return work();
    }
    match tokio::task::spawn_blocking(work).await {
        Ok(done) => done,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// What the audit log says about a call, or `None` for one that stopped inside Palladin. A call
/// with an intent always has an event, also when a later step of this runtime failed.
fn audited_outcome(
    result: &Result<Value, Stop>,
    has_intent: bool,
    unanswered: bool,
) -> Option<(McpToolCallOutcome, Option<&'static str>)> {
    let rejected = UpstreamError::Unauthorized.code();
    let (outcome, code) = match result {
        Ok(result) if result["isError"] == true => (McpToolCallOutcome::Failed, Some("tool-error")),
        Ok(_) => (McpToolCallOutcome::Called, None),
        Err(Stop::Unauthorized) => (McpToolCallOutcome::Failed, Some(rejected)),
        Err(Stop::Failed(McpFailure {
            code: code @ ("outside-scope" | "catalog-approval-pending" | "secret-in-arguments"),
            ..
        })) if !has_intent => (McpToolCallOutcome::Denied, Some(*code)),
        Err(Stop::Failed(McpFailure { code, .. }))
            if code.starts_with("upstream-") || *code == "protected-literal-detected" =>
        {
            (McpToolCallOutcome::Failed, Some(*code))
        }
        _ if unanswered => (McpToolCallOutcome::Failed, Some(INTERRUPTED)),
        // Only a 401 lets the runtime go on after an answer.
        _ if has_intent => (McpToolCallOutcome::Failed, Some(rejected)),
        _ => return None,
    };
    Some((outcome, code))
}

/// Keeps "the credential was rejected" apart, because only that may lead to a second attempt.
enum CallError {
    Unauthorized,
    Stopped(Stop),
}

impl From<McpFailure> for CallError {
    fn from(failure: McpFailure) -> Self {
        Self::Stopped(failure.into())
    }
}

impl From<Stop> for CallError {
    fn from(stop: Stop) -> Self {
        Self::Stopped(stop)
    }
}

impl From<UpstreamError> for CallError {
    fn from(error: UpstreamError) -> Self {
        match error {
            UpstreamError::Unauthorized => Self::Unauthorized,
            error => McpFailure::new(error.code(), error.to_string()).into(),
        }
    }
}

impl From<CallError> for Stop {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Stopped(stop) => stop,
            CallError::Unauthorized => Self::Unauthorized,
        }
    }
}

/// UUIDv7.
pub(crate) fn time_ordered_uuid() -> Result<Uuid, RuntimeError> {
    let milliseconds = OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let mut random = [0_u8; 10];
    getrandom::fill(&mut random).map_err(|_| RuntimeError::RandomGenerationFailed)?;
    let milliseconds = u64::try_from(milliseconds).map_err(|_| RuntimeError::Clock)?;
    Ok(uuid::Builder::from_unix_timestamp_millis(milliseconds, &random).into_uuid())
}

#[cfg(test)]
mod tests;
