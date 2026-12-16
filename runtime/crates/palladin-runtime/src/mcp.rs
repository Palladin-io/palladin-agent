//! `palladin mcp request` asks for access to one MCP server. `palladin mcp call` opens the access material of one MCP server, applies the grant scope and
//! the secret scan, and sends one tool call through the safe upstream client.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use palladin_api::{
    ApiError, CredentialAccess, McpAccessResponse, McpAuthorizationSource, McpConnectionState,
    McpEntryDeliveryPolicy, McpRejection, McpToolCallOutcome,
};
use palladin_core::public_store::PublicVaultTrustAnchor;
use palladin_credential::wait::{
    HeartbeatInfo, WaitError, WaitHints, WaitOptions, await_grant_exponential, resolve_wait_policy,
};
use palladin_crypto::mcp_access::{self, ExpectedMcpAccessContext};
use palladin_crypto::mcp_objects::{
    self, McpDocument, McpEntryScope, McpObjectContext, McpReferences, McpToolAccess,
};
use palladin_crypto::vault_plaintext::parse_member_secret;
use palladin_crypto::{
    CryptoError, FullScriptMemberSecretContext, RecipientKeyKind, VaultManifestV2,
    decrypt_full_script_member_secret, seal_mcp_access_reason,
    verify_agent_wrapped_vault_key_producer,
};
use palladin_mcp_upstream::{ListedTool, UpstreamClient, UpstreamError};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::mcp_audit::McpCallRecord;
use crate::{
    RuntimeError, RuntimeOperation, RuntimeSession, script_grant_status_as_access,
    vault_signing_key,
};

/// Shorter values would match ordinary text.
const MIN_PROTECTED_LITERAL_BYTES: usize = 8;
const MAX_RATE_LIMIT_WAIT_SECONDS: u64 = 5;
/// `GrantMethods.Call`.
const CALL_METHOD: u16 = 8;

pub struct McpAccessRequest<'a> {
    /// Entry ID or exact Discovery label.
    pub server: &'a str,
    /// `{ kind, tools? }` of `palladin.mcp-grant-scope.v1`. Members may grant another scope.
    pub scope: &'a Value,
    pub reason: &'a str,
    pub wait: WaitOptions,
}

#[derive(Debug, Eq, PartialEq)]
pub enum McpAccessDecision {
    Granted,
    NotGranted(CredentialAccess),
}

pub struct McpCallRequest<'a> {
    /// Entry ID or exact Discovery label.
    pub server: &'a str,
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

    fn reconnect_required() -> Self {
        Self::new(
            "mcp-reconnect-required",
            "this MCP server is not connected; a member must reconnect it in Palladin",
        )
    }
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

impl From<RuntimeError> for Stop {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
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
            ApiError::Transport | ApiError::Http(500..=599) => "palladin-unreachable",
            _ => return Self::Runtime(RuntimeError::Api(error)),
        };
        Self::Failed(McpFailure::new(code, error.to_string()))
    }
}

/// The Vault and Entry from Discovery, with the trust this Agent has in that Vault.
struct McpTarget {
    scope: McpEntryScope,
    anchor: PublicVaultTrustAnchor,
    manifest: VaultManifestV2,
}

/// Revisions only grow. A lower one in the same process is a rollback by the server.
#[derive(Clone, Copy)]
struct Revisions {
    package: u64,
    state: u64,
    policy: u64,
}

impl Revisions {
    const fn went_back_from(self, earlier: Self) -> bool {
        self.package < earlier.package || self.state < earlier.state || self.policy < earlier.policy
    }
}

/// Opened material of one grant. Nothing here is ever printed; `Debug` is not implemented.
struct McpAccess {
    grant_id: String,
    counts_uses: bool,
    revisions: Revisions,
    /// `{ kind, tools? }`.
    grant_scope: Value,
    policy: McpDocument,
    requires_approval: bool,
    url: SecretString,
    reconnect_required: bool,
    /// The header that authenticates, or `None` without a token that is still valid.
    credential: Option<(String, SecretString)>,
    extra_headers: Vec<(String, SecretString)>,
    protected: ProtectedLiterals,
    references: McpReferences,
}

/// The common shape of a package payload and a MemberSecret.
struct Connection<'a> {
    content: &'a Value,
    grant_scope: Value,
    api_key: Option<&'a str>,
    state_key: &'a [u8],
    state_key_version: u32,
    policy_key: &'a [u8],
}

struct ProtectedLiterals(Vec<SecretString>);

impl ProtectedLiterals {
    fn new<'a>(literals: impl IntoIterator<Item = &'a str>) -> Self {
        Self(
            literals
                .into_iter()
                .filter(|literal| literal.len() >= MIN_PROTECTED_LITERAL_BYTES)
                .map(|literal| SecretString::from(literal.to_owned()))
                .collect(),
        )
    }

    /// Looks at decoded strings, which JSON escapes cannot hide, and at the serialized form,
    /// where a value can also be spelled as a number.
    fn occur_in(&self, value: &Value) -> bool {
        self.occur_in_strings(value) || self.occur_in_text(&value.to_string())
    }

    fn occur_in_strings(&self, value: &Value) -> bool {
        match value {
            Value::String(text) => self.occur_in_text(text),
            Value::Array(items) => items.iter().any(|item| self.occur_in_strings(item)),
            Value::Object(members) => members
                .iter()
                .any(|(name, value)| self.occur_in_text(name) || self.occur_in_strings(value)),
            _ => false,
        }
    }

    fn occur_in_text(&self, text: &str) -> bool {
        self.0
            .iter()
            .any(|literal| text.contains(literal.expose_secret()))
    }
}

impl RuntimeSession<'_> {
    /// Asks the members for access and waits for their decision. Palladin sees that this Agent
    /// asks for this Entry, not which tools it wants.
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
        let (vault_id, requested) = tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                self.ensure_authorized()?;
                return Err(RuntimeError::WaitCancelled);
            }
            requested = self.send_mcp_access_request(&request) => requested?,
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
        self.ensure_authorized()?;
        Ok(match access {
            // How the shared wait reports an active grant.
            CredentialAccess::Unavailable => McpAccessDecision::Granted,
            access => McpAccessDecision::NotGranted(access),
        })
    }

    async fn send_mcp_access_request(
        &self,
        request: &McpAccessRequest<'_>,
    ) -> Result<(String, palladin_api::GrantStatusResponse), RuntimeError> {
        let signing = self
            .profile_signing
            .as_ref()
            .filter(|signing| signing.hybrid().is_some())
            .ok_or(RuntimeError::SigningKeyUpgradeRequired)?;
        let target = self.resolve_mcp_target(request.server).await?;
        let entry_id = target.scope.entry_id.to_string();
        let context = self.access_reason_context(&target.manifest, &entry_id, CALL_METHOD)?;
        let reason = seal_mcp_access_reason(request.reason, request.scope, context, signing)
            .map_err(|error| match error {
                CryptoError::InvalidLength => RuntimeError::McpScopeTooLarge,
                CryptoError::InvalidProfile => RuntimeError::InvalidMcpAccessRequest,
                error => RuntimeError::Crypto(error),
            })?;
        let vault_id = target.manifest.vault_id;
        let requested = self
            .api
            .request_mcp_access(&vault_id, &entry_id, &reason)
            .await?;
        Ok((vault_id, requested))
    }

    /// Calls one tool. The credential goes only to the server's configured origin; a call that
    /// the grant does not cover, or that carries a protected value, is never sent.
    pub async fn call_mcp_tool(
        &self,
        request: McpCallRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<McpCallOutcome, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpCall)?;
        let operation = self.operation_cancellation(cancellation)?;
        let result = self.audited_mcp_call(&request, operation.token()).await;
        self.ensure_authorized()?;
        match result {
            Ok(result) => Ok(McpCallOutcome::Completed(result)),
            Err(Stop::Failed(failure)) => Ok(McpCallOutcome::Failed(failure)),
            Err(Stop::Unauthorized) => Ok(McpCallOutcome::Failed(McpFailure::new(
                UpstreamError::Unauthorized.code(),
                "the MCP server rejected the stored credential; a member must reconnect it in Palladin",
            ))),
            Err(Stop::Runtime(error)) => Err(error),
        }
    }

    /// Writes the audit event before the result leaves this function.
    async fn audited_mcp_call(
        &self,
        request: &McpCallRequest<'_>,
        cancellation: &CancellationToken,
    ) -> Result<Value, Stop> {
        let audit = self.mcp_audit_queue()?;
        audit.ensure_capacity()?;
        let (target, access) = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(RuntimeError::WaitCancelled.into()),
            opened = async {
                let target = self.resolve_mcp_target(request.server).await?;
                let access = self.open_mcp_access(&target, None).await?;
                Ok::<_, Stop>((target, access))
            } => opened?,
        };
        let sent = AtomicBool::new(false);
        let started = Instant::now();
        let result = tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(RuntimeError::WaitCancelled.into()),
            result = self.perform_mcp_call(&target, &access, request, &sent) => result,
        };
        if let Some((outcome, code)) = audited_outcome(&result, sent.into_inner()) {
            let duration = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
            audit.append(
                &target.scope,
                self.api.now(),
                McpCallRecord {
                    grant_id: access.grant_id,
                    tool_ref: access.references.tool_ref(request.tool)?,
                    outcome,
                    code,
                    duration_ms: (outcome != McpToolCallOutcome::Denied).then_some(duration),
                },
            )?;
        }
        match result {
            Err(Stop::Unauthorized) if access.reconnect_required => {
                Err(McpFailure::reconnect_required().into())
            }
            result => result,
        }
    }

    /// `sent` is set just before the tool call leaves, because from then on it may have run.
    async fn perform_mcp_call(
        &self,
        target: &McpTarget,
        access: &McpAccess,
        request: &McpCallRequest<'_>,
        sent: &AtomicBool,
    ) -> Result<Value, Stop> {
        let call_id = time_ordered_uuid()?.to_string();
        let first = self
            .call_upstream(target, access, request, &call_id, sent)
            .await;
        if !matches!(first, Err(CallError::Unauthorized)) {
            return Ok(first?);
        }
        // Another runtime may have refreshed the token since this one was read. Only a different
        // credential is worth the single repetition the contract allows.
        let renewed = self.open_mcp_access(target, Some(access.revisions)).await?;
        // Another grant would need its own use and audit event.
        if renewed.grant_id != access.grant_id || renewed.same_credential(access) {
            return Ok(first?);
        }
        Ok(self
            .call_upstream(target, &renewed, request, &call_id, sent)
            .await?)
    }

    async fn resolve_mcp_target(&self, server: &str) -> Result<McpTarget, RuntimeError> {
        let batch = self.sync_local_discovery().await?;
        let (vault_id, entry_id) = self.discovery.lock().await.mcp_server(server)?;
        let anchor = batch
            .next_anchors
            .into_iter()
            .find(|anchor| anchor.vault_id == vault_id)
            .ok_or(RuntimeError::UntrustedVaultManifest)?;
        let manifest = batch
            .items
            .into_iter()
            .map(|item| item.manifest)
            .find(|manifest| manifest.vault_id == vault_id)
            .ok_or(RuntimeError::UntrustedVaultManifest)?;
        let uuid =
            |text: &str| Uuid::parse_str(text).map_err(|_| RuntimeError::InvalidPublicConfig);
        Ok(McpTarget {
            scope: McpEntryScope {
                organization_id: uuid(&anchor.organization_id)?,
                vault_id: uuid(&vault_id)?,
                entry_id: uuid(&entry_id)?,
            },
            anchor,
            manifest,
        })
    }

    /// Fetches and opens the current material. A state key rotated between two reads of the
    /// server shows as another key version; that is worth exactly one more read.
    async fn open_mcp_access(
        &self,
        target: &McpTarget,
        earlier: Option<Revisions>,
    ) -> Result<McpAccess, Stop> {
        let response = self.fetch_mcp_access(target).await?;
        let access = match self.open_mcp_material(target, response).await? {
            Some(access) => access,
            None => {
                let response = self.fetch_mcp_access(target).await?;
                self.open_mcp_material(target, response)
                    .await?
                    .ok_or_else(McpFailure::invalid_package)?
            }
        };
        if earlier.is_some_and(|earlier| access.revisions.went_back_from(earlier)) {
            return Err(McpFailure::invalid_package().into());
        }
        Ok(access)
    }

    async fn fetch_mcp_access(&self, target: &McpTarget) -> Result<McpAccessResponse, Stop> {
        let vault_id = target.scope.vault_id.to_string();
        let entry_id = target.scope.entry_id.to_string();
        match self.api.get_mcp_access(&vault_id, &entry_id).await {
            Err(ApiError::McpRejected(McpRejection::RateLimited {
                retry_after_seconds,
            })) if retry_after_seconds <= MAX_RATE_LIMIT_WAIT_SECONDS => {
                tokio::time::sleep(std::time::Duration::from_secs(retry_after_seconds)).await;
                Ok(self.api.get_mcp_access(&vault_id, &entry_id).await?)
            }
            response => Ok(response?),
        }
    }

    async fn open_mcp_material(
        &self,
        target: &McpTarget,
        response: McpAccessResponse,
    ) -> Result<Option<McpAccess>, Stop> {
        match response.authorization_source {
            McpAuthorizationSource::McpAccess => self.open_mcp_package(target, response).await,
            McpAuthorizationSource::Full => self.open_full_mcp_material(target, response),
        }
    }

    async fn open_mcp_package(
        &self,
        target: &McpTarget,
        response: McpAccessResponse,
    ) -> Result<Option<McpAccess>, Stop> {
        let package = response
            .package
            .as_ref()
            .ok_or_else(McpFailure::invalid_package)?;
        let grant_id =
            Uuid::parse_str(&response.grant_id).map_err(|_| McpFailure::invalid_package())?;
        let package_revision = revision(response.package_revision.as_deref())?;
        let opened = mcp_access::open(
            package,
            &self.encryption,
            &ExpectedMcpAccessContext {
                organization_id: target.scope.organization_id,
                vault_id: target.scope.vault_id,
                mcp_entry_id: target.scope.entry_id,
                grant_id,
                agent_id: self.mcp_agent_id()?,
                agent_access_epoch: target.agent_access_epoch()?,
                mcp_revision: revision(Some(&response.mcp_revision))?,
                package_revision,
                recipient_agent_key_version: self.own_encryption_key_version().await?,
                vault_signing_key: vault_signing_key(&target.anchor),
            },
        )?;
        let payload = opened.payload();
        McpAccess::open(
            target,
            &response,
            package_revision,
            self.api.now(),
            &Connection {
                content: payload,
                grant_scope: payload["scope"].clone(),
                api_key: payload["auth"]["secret"].as_str(),
                state_key: opened
                    .state_key
                    .require(&[palladin_crypto::key_handle::KeyKind::McpStateKey])
                    .map_err(|_| McpFailure::invalid_package())?,
                state_key_version: opened.state_key_version,
                policy_key: opened
                    .policy_key
                    .require(&[palladin_crypto::key_handle::KeyKind::McpPolicyKey])
                    .map_err(|_| McpFailure::invalid_package())?,
            },
        )
    }

    /// The version under which Palladin registered this Agent's own key. The package names a
    /// version too, but the expected value must not come from the package.
    async fn own_encryption_key_version(&self) -> Result<u32, Stop> {
        let status = self.api.get_encryption_key_status().await?;
        let own = palladin_crypto::encoding::to_base64_url(
            &self
                .encryption
                .current()
                .fingerprint(RecipientKeyKind::AgentEncryption),
        );
        if status.key_fingerprint == own {
            Ok(status.key_version)
        } else {
            Err(RuntimeError::EncryptionKeyMismatch.into())
        }
    }

    /// FULL has no package: the Vault key opens the MCP Entry and the Key Entry it names.
    fn open_full_mcp_material(
        &self,
        target: &McpTarget,
        response: McpAccessResponse,
    ) -> Result<Option<McpAccess>, Stop> {
        let invalid = McpFailure::invalid_package;
        let vault_key = response
            .agent_wrapped_vault_key
            .as_ref()
            .ok_or_else(invalid)?;
        let entries = response.vault_entries.as_deref().ok_or_else(invalid)?;
        verify_agent_wrapped_vault_key_producer(vault_key, &vault_signing_key(&target.anchor))?;
        let agent_id = self.mcp_agent_id()?.to_string();
        let vault_id = target.scope.vault_id.to_string();
        let open = |entry_id: &str, policy, expected_revision: Option<&str>| {
            let entry = entries
                .iter()
                .find(|entry| entry.entry_id == entry_id && entry.delivery_policy == policy)
                .filter(|entry| {
                    expected_revision.is_none_or(|expected| entry.entry_revision == expected)
                })
                .ok_or_else(invalid)?;
            let plaintext = decrypt_full_script_member_secret(
                vault_key,
                &entry.entry_key,
                &entry.member_secret,
                &self.encryption,
                &FullScriptMemberSecretContext {
                    organization_id: &target.anchor.organization_id,
                    vault_id: &vault_id,
                    grant_id: &response.grant_id,
                    agent_id: &agent_id,
                    agent_access_epoch: target.agent_access_epoch()?,
                    entry_id,
                    entry_revision: &entry.entry_revision,
                    expires_at: response.expires_at.as_deref(),
                },
            )?;
            parse_member_secret(plaintext.expose_for_crypto_operation())
                .map_err(|_| Stop::from(invalid()))
        };
        let server = open(
            &target.scope.entry_id.to_string(),
            McpEntryDeliveryPolicy::CallOnly,
            Some(&response.mcp_revision),
        )?;
        let content = &server.as_value()["content"];
        if server.as_value()["entryType"] != "mcp" {
            return Err(invalid().into());
        }
        let key = content["auth"]["keyEntryId"]
            .as_str()
            .map(|entry_id| open(entry_id, McpEntryDeliveryPolicy::Standard, None))
            .transpose()?;
        if key
            .as_ref()
            .is_some_and(|key| key.as_value()["entryType"] != "key")
            || entries.len() != 1 + usize::from(key.is_some())
        {
            return Err(invalid().into());
        }
        let state_key = mcp_key(&content["stateKey"])?;
        let policy_key = mcp_key(&content["policyKey"])?;
        McpAccess::open(
            target,
            &response,
            0,
            self.api.now(),
            &Connection {
                content,
                grant_scope: serde_json::json!({ "kind": "all" }),
                api_key: key
                    .as_ref()
                    .and_then(|key| key.as_value()["content"]["value"].as_str()),
                state_key: &state_key,
                state_key_version: content["stateKey"]["version"]
                    .as_u64()
                    .and_then(|version| u32::try_from(version).ok())
                    .ok_or_else(invalid)?,
                policy_key: &policy_key,
            },
        )
    }

    fn mcp_agent_id(&self) -> Result<Uuid, RuntimeError> {
        self.config
            .agent_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(RuntimeError::MissingAgentId)
    }

    async fn call_upstream(
        &self,
        target: &McpTarget,
        access: &McpAccess,
        request: &McpCallRequest<'_>,
        call_id: &str,
        sent: &AtomicBool,
    ) -> Result<Value, CallError> {
        if access.requires_approval {
            return Err(McpFailure::new(
                "catalog-approval-pending",
                "tool changes of this MCP server need a member's approval, which this version of palladin cannot check yet; nothing was sent",
            )
            .into());
        }
        if access.protected.occur_in(request.arguments)
            || access.protected.occur_in_text(request.tool)
        {
            return Err(McpFailure::new(
                "secret-in-arguments",
                "the call contains a secret of this MCP server; nothing was sent",
            )
            .into());
        }
        let mut upstream = access.connect(&self.mcp_network)?;
        let tools = upstream.list_tools().await?;
        let tool = tools
            .iter()
            .find(|tool| tool.name() == request.tool && access.covers(tool))
            .ok_or_else(|| {
                McpFailure::new(
                    "outside-scope",
                    "the server does not offer this tool or your access does not cover it; nothing was sent. Ask for it with palladin mcp request",
                )
            })?;
        if access.counts_uses {
            self.api
                .count_mcp_use(
                    &target.scope.vault_id.to_string(),
                    &target.scope.entry_id.to_string(),
                    &access.grant_id,
                    call_id,
                )
                .await
                .map_err(Stop::from)?;
        }
        sent.store(true, Ordering::Relaxed);
        let result = upstream.call_tool(tool, request.arguments).await;
        access.release(result)
    }
}

/// What the audit log says about a call, or `None` for one that stopped inside Palladin. A call
/// that was sent always has an event: after a cancellation or a later error of this runtime the
/// server may still have run the tool.
fn audited_outcome(
    result: &Result<Value, Stop>,
    sent: bool,
) -> Option<(McpToolCallOutcome, Option<&'static str>)> {
    let possibly_run = sent.then_some((McpToolCallOutcome::Failed, Some("upstream-error")));
    match result {
        Ok(result) if result["isError"] == true => {
            Some((McpToolCallOutcome::Failed, Some("tool-error")))
        }
        Ok(_) => Some((McpToolCallOutcome::Called, None)),
        Err(Stop::Failed(failure)) => match failure.code {
            "outside-scope" | "catalog-approval-pending" | "secret-in-arguments" => {
                Some((McpToolCallOutcome::Denied, Some(failure.code)))
            }
            code if code.starts_with("upstream-") || code == "protected-literal-detected" => {
                Some((McpToolCallOutcome::Failed, Some(code)))
            }
            _ => possibly_run,
        },
        Err(Stop::Unauthorized) => Some((
            McpToolCallOutcome::Failed,
            Some(UpstreamError::Unauthorized.code()),
        )),
        Err(Stop::Runtime(_)) => possibly_run,
    }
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

impl McpTarget {
    fn agent_access_epoch(&self) -> Result<u32, RuntimeError> {
        u32::try_from(self.anchor.agent_access_epoch).map_err(|_| RuntimeError::InvalidPublicConfig)
    }
}

impl McpAccess {
    /// `None` when the state or the policy is sealed under another state key version than the
    /// material: the server rotated it between reads.
    fn open(
        target: &McpTarget,
        response: &McpAccessResponse,
        package_revision: u64,
        now: OffsetDateTime,
        connection: &Connection<'_>,
    ) -> Result<Option<Self>, Stop> {
        let key_version = connection.state_key_version;
        let sealed_versions = [Some(&response.policy), response.token_state.as_ref()];
        if sealed_versions
            .into_iter()
            .flatten()
            .any(|envelope| envelope.descriptor.key_version != key_version)
        {
            return Ok(None);
        }
        let policy_revision = revision(Some(&response.policy_revision))?;
        let policy = mcp_objects::open_object(
            connection.policy_key,
            &McpObjectContext::tool_policy(target.scope, policy_revision, key_version),
            &response.policy,
        )?;
        let auth = &connection.content["auth"];
        let state_revision = response
            .state_revision
            .as_deref()
            .map_or(Ok(0), |text| revision(Some(text)))?;
        let token_state = match (&response.token_state, auth["issuer"].as_str()) {
            (Some(envelope), Some(issuer)) => Some(mcp_objects::open_token_state(
                connection.state_key,
                &McpObjectContext::token_state(target.scope, state_revision, key_version),
                envelope,
                issuer,
            )?),
            (None, _) => None,
            (Some(_), None) => return Err(McpFailure::invalid_package().into()),
        };
        let token = |field: &str| token_state.as_ref()?.as_value()[field].as_str();
        let secret = |text: &str| SecretString::from(text.to_owned());
        let expired = token("accessTokenExpiresAt").is_some_and(|expires_at| {
            OffsetDateTime::parse(expires_at, &Rfc3339).is_ok_and(|expires_at| expires_at <= now)
        });
        let credential = match auth["kind"].as_str() {
            Some("oauth") => token("accessToken")
                .filter(|_| !expired)
                .map(|token| ("Authorization".to_owned(), format!("Bearer {token}").into())),
            Some("header") => {
                let name = auth["headerName"].as_str().unwrap_or_default().to_owned();
                let prefix = auth["prefix"].as_str().unwrap_or_default();
                let key = connection.api_key.ok_or_else(McpFailure::invalid_package)?;
                Some((name, format!("{prefix}{key}").into()))
            }
            _ => return Err(McpFailure::invalid_package().into()),
        };
        let extra_headers = connection.content["extraHeaders"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|header| {
                Some((
                    header["name"].as_str()?.to_owned(),
                    secret(header["value"].as_str()?),
                ))
            })
            .collect::<Vec<_>>();
        let keys = ["stateKey", "catalogKey", "policyKey"]
            .map(|key| connection.content[key]["value"].as_str());
        let protected = ProtectedLiterals::new(
            [
                token("accessToken"),
                token("refreshToken"),
                token("clientSecret"),
                auth["preRegisteredClient"]["clientSecret"].as_str(),
                connection.api_key,
            ]
            .into_iter()
            .chain(keys)
            .flatten()
            .chain(extra_headers.iter().map(|(_, value)| value.expose_secret())),
        );
        Ok(Some(Self {
            grant_id: response.grant_id.clone(),
            counts_uses: response.query_limit.is_some(),
            revisions: Revisions {
                package: package_revision,
                state: state_revision,
                policy: policy_revision,
            },
            grant_scope: connection.grant_scope.clone(),
            // The column and the encrypted policy must agree that changes need no approval.
            requires_approval: !response.auto_approve_tool_changes
                || policy.as_value()["autoApproveToolChanges"] != true,
            policy,
            reconnect_required: response.connection_state == McpConnectionState::ReconnectRequired,
            url: secret(
                connection.content["server"]["url"]
                    .as_str()
                    .unwrap_or_default(),
            ),
            credential,
            extra_headers,
            protected,
            references: McpReferences::new(
                &mcp_key(&connection.content["catalogKey"])?,
                &target.scope,
            )?,
        }))
    }

    fn same_credential(&self, other: &Self) -> bool {
        let value = |access: &Self| {
            access
                .credential
                .as_ref()
                .map(|(name, value)| (name.clone(), value.expose_secret().to_owned()))
        };
        value(self) == value(other)
    }

    fn connect(
        &self,
        network: &palladin_mcp_upstream::Network,
    ) -> Result<UpstreamClient, CallError> {
        let credential = self
            .credential
            .as_ref()
            .ok_or_else(McpFailure::reconnect_required)?;
        let headers = std::iter::once(credential)
            .chain(&self.extra_headers)
            .map(|(name, value)| (name.as_str(), value.expose_secret()))
            .collect::<Vec<_>>();
        Ok(UpstreamClient::new(
            network,
            self.url.expose_secret(),
            &headers,
        )?)
    }

    /// The grant scope decides with the member's classification first, then the hints of the
    /// list that was fetched with the same credential.
    fn covers(&self, tool: &ListedTool) -> bool {
        let classification = self.policy.as_value()["classifications"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|classification| classification["tool"] == tool.name())
            .and_then(|classification| classification["access"].as_str())
            .and_then(McpToolAccess::from_name);
        mcp_objects::tool_access(tool.annotations(), classification)
            .is_ok_and(|access| mcp_objects::scope_includes(&self.grant_scope, tool.name(), access))
    }

    /// Server text leaves this process only after the scan.
    fn release(&self, result: Result<Value, UpstreamError>) -> Result<Value, CallError> {
        let withheld = || {
            McpFailure::new(
                "protected-literal-detected",
                "the result contains a secret of this MCP server and was withheld",
            )
        };
        match result {
            Ok(result) if self.protected.occur_in(&result) => Err(withheld().into()),
            Ok(result) => Ok(result),
            Err(UpstreamError::Rpc { message, .. }) if self.protected.occur_in_text(&message) => {
                Err(withheld().into())
            }
            Err(UpstreamError::Rpc { code, message }) => Err(McpFailure::new(
                "upstream-error",
                format!("the MCP server returned error {code}: {message}"),
            )
            .into()),
            Err(error) => Err(error.into()),
        }
    }
}

fn revision(text: Option<&str>) -> Result<u64, Stop> {
    text.and_then(|text| text.parse().ok())
        .filter(|revision| *revision > 0)
        .ok_or_else(|| McpFailure::invalid_package().into())
}

/// UUIDv7.
pub(crate) fn time_ordered_uuid() -> Result<Uuid, RuntimeError> {
    let milliseconds = OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let mut random = [0_u8; 10];
    getrandom::fill(&mut random).map_err(|_| RuntimeError::RandomGenerationFailed)?;
    let milliseconds = u64::try_from(milliseconds).map_err(|_| RuntimeError::Clock)?;
    Ok(uuid::Builder::from_unix_timestamp_millis(milliseconds, &random).into_uuid())
}

fn mcp_key(key: &Value) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    mcp_objects::decode_key(key["value"].as_str().unwrap_or_default())
}

#[cfg(test)]
mod tests;
