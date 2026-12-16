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
use zeroize::Zeroizing;

use crate::mcp_audit::{INTERRUPTED, McpAuditQueue, McpCallRecord};
use crate::{
    RuntimeError, RuntimeOperation, RuntimeSession, script_grant_status_as_access,
    vault_signing_key,
};

/// Shorter values would match ordinary text.
const MIN_PROTECTED_LITERAL_BYTES: usize = 8;
/// Higher for the server URL, whose ordinary parameters also appear in good results.
const MIN_PROTECTED_QUERY_BYTES: usize = 16;
const MAX_RATE_LIMIT_WAIT_SECONDS: u64 = 5;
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
    NotGranted(CredentialAccess),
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

    fn reconnect_required() -> Self {
        Self::new(
            "mcp-reconnect-required",
            "this MCP server is not connected; a member must reconnect it in Palladin",
        )
    }
}

/// What one attempt needs to leave a trace before it sends anything.
struct AuditedCall<'a> {
    audit: &'a McpAuditQueue,
    record: &'a McpCallRecord,
    /// Set while the server has the call and has not answered it.
    in_flight: &'a AtomicBool,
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
        match error {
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
    mcp: u64,
    package: u64,
    state: u64,
    policy: u64,
}

impl Revisions {
    const fn went_back_from(self, earlier: Self) -> bool {
        self.mcp < earlier.mcp
            || self.package < earlier.package
            || self.state < earlier.state
            || self.policy < earlier.policy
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

    fn add(&mut self, others: &Self) {
        self.0.extend(others.0.iter().cloned());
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
        let target = self
            .resolve_mcp_target(request.server, request.vault)
            .await?;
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
        audit.ensure_capacity().await?;
        let (target, access) = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(RuntimeError::WaitCancelled.into()),
            opened = async {
                let target = self.resolve_mcp_target(request.server, request.vault).await?;
                let access = self.open_mcp_access(&target, None).await?;
                Ok::<_, Stop>((target, access))
            } => opened?,
        };
        let record = McpCallRecord::new(
            &target.scope,
            access.grant_id.clone(),
            access.references.tool_ref(request.tool)?,
            self.palladin_time(),
        )?;
        let in_flight = AtomicBool::new(false);
        let call = AuditedCall {
            audit: &audit,
            record: &record,
            in_flight: &in_flight,
        };
        let started = Instant::now();
        let result = tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(RuntimeError::WaitCancelled.into()),
            result = self.perform_mcp_call(&target, &access, request, &call) => result,
        };
        let unanswered = in_flight.into_inner();
        if let Some((outcome, code)) = audited_outcome(&result, record.has_intent(), unanswered) {
            let duration = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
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
            // The repetition after a 401 stopped early. Its reason says that nothing was sent,
            // which is not true for the first attempt.
            Err(Stop::Failed(failure))
                if record.has_intent()
                    && !failure.code.starts_with("upstream-")
                    && failure.code != "protected-literal-detected" =>
            {
                Err(McpFailure::new(
                    UpstreamError::Unauthorized.code(),
                    "the MCP server rejected the credential and the call was not repeated; it may have run",
                )
                .into())
            }
            result => result,
        }
    }

    async fn perform_mcp_call(
        &self,
        target: &McpTarget,
        access: &McpAccess,
        request: &McpCallRequest<'_>,
        call: &AuditedCall<'_>,
    ) -> Result<Value, Stop> {
        let first = self.call_upstream(target, access, request, call).await;
        if !matches!(first, Err(CallError::Unauthorized)) {
            return Ok(first?);
        }
        // Another runtime may have refreshed the token since this one was read. Only a different
        // credential is worth the single repetition the contract allows.
        let mut renewed = self.open_mcp_access(target, Some(access.revisions)).await?;
        // Another grant would need its own use and audit event.
        if renewed.grant_id != access.grant_id || renewed.same_credential(access) {
            return Ok(first?);
        }
        // The server knows the previous credential too and could return it now.
        renewed.protected.add(&access.protected);
        Ok(self.call_upstream(target, &renewed, request, call).await?)
    }

    async fn resolve_mcp_target(
        &self,
        server: &str,
        vault: Option<&str>,
    ) -> Result<McpTarget, RuntimeError> {
        let (batch, vault_id, entry_id) = match vault {
            None => {
                let batch = self.sync_local_discovery().await?;
                let (vault_id, entry_id) = self.discovery.lock().await.mcp_server(server)?;
                (batch, vault_id, entry_id)
            }
            Some(vault) => {
                let id = |text: &str| {
                    Uuid::try_parse(text)
                        .map(|id| id.to_string())
                        .map_err(|_| RuntimeError::McpVaultNeedsEntryId)
                };
                let (vault_id, entry_id) = (id(vault)?, id(server)?);
                let batch = self.prepare_manifest_batch(self.api.list_vault_manifests().await?)?;
                self.persist_prepared_manifest_batch(&batch)?;
                (batch, vault_id, entry_id)
            }
        };
        let anchor = batch
            .next_anchors
            .into_iter()
            .find(|anchor| anchor.vault_id == vault_id)
            .ok_or(RuntimeError::McpServerNotFound)?;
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
            self.palladin_time(),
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
            self.palladin_time(),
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

    /// Palladin's clock, or the local one before the first response.
    fn palladin_time(&self) -> OffsetDateTime {
        self.api
            .palladin_time()
            .unwrap_or_else(OffsetDateTime::now_utc)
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
        call: &AuditedCall<'_>,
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
        let tools = upstream
            .list_tools()
            .await
            .map_err(|error| access.upstream_failure(error))?;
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
                    call.record.event_id(),
                )
                .await
                .map_err(Stop::from)?;
        }
        // The repetition after a 401 belongs to the same intent.
        if !call.record.has_intent() {
            call.audit
                .write_intent(call.record)
                .await
                .map_err(Stop::from)?;
        }
        call.in_flight.store(true, Ordering::Relaxed);
        let result = upstream.call_tool(tool, request.arguments).await;
        call.in_flight.store(false, Ordering::Relaxed);
        access.release(result)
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
        let url = connection.content["server"]["url"]
            .as_str()
            .unwrap_or_default();
        let query_values = protected_query_values(url);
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
            .chain(extra_headers.iter().map(|(_, value)| value.expose_secret()))
            .chain(query_values.iter().map(|value| value.as_str())),
        );
        Ok(Some(Self {
            grant_id: response.grant_id.clone(),
            counts_uses: response.query_limit.is_some(),
            revisions: Revisions {
                mcp: revision(Some(&response.mcp_revision))?,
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
            url: secret(url),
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
        match result {
            Ok(result) if self.protected.occur_in(&result) => Err(Self::withheld().into()),
            Ok(result) => Ok(result),
            Err(error) => Err(self.upstream_failure(error)),
        }
    }

    /// Scans the text exactly as it will be shown, with the error code the server chose.
    fn upstream_failure(&self, error: UpstreamError) -> CallError {
        let UpstreamError::Rpc { code, message } = error else {
            return error.into();
        };
        let shown = format!("the MCP server returned error {code}: {message}");
        if self.protected.occur_in_text(&shown) {
            Self::withheld().into()
        } else {
            McpFailure::new("upstream-error", shown).into()
        }
    }

    fn withheld() -> McpFailure {
        McpFailure::new(
            "protected-literal-detected",
            "the answer contains a secret of this MCP server and was withheld",
        )
    }
}

/// Long query values of the server URL, as written and decoded: some servers take their key there.
fn protected_query_values(url: &str) -> Vec<Zeroizing<String>> {
    let url = url.split('#').next().unwrap_or_default();
    let query = url.split_once('?').map_or("", |(_, query)| query);
    query
        .split('&')
        .map(|pair| pair.split_once('=').map_or(pair, |(_, value)| value))
        .flat_map(|value| {
            let decoded = percent_encoding::percent_decode_str(value).decode_utf8_lossy();
            [value.to_owned(), decoded.into_owned()]
        })
        .filter(|value| value.len() >= MIN_PROTECTED_QUERY_BYTES)
        .map(Zeroizing::new)
        .collect()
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

fn mcp_key(key: &Value) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    mcp_objects::decode_key(key["value"].as_str().unwrap_or_default())
}

#[cfg(test)]
mod tests;
