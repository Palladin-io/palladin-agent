//! Opens the access material of one MCP server: whose it is, what the grant covers, the
//! credential, and the values that must never leave this process.

use std::sync::Arc;

use palladin_api::{
    ApiError, McpAccessResponse, McpAuthorizationSource, McpConnectionState,
    McpEntryDeliveryPolicy, McpRejection,
};
use palladin_core::public_store::PublicVaultTrustAnchor;
use palladin_crypto::mcp_access::{self, ExpectedMcpAccessContext};
use palladin_crypto::mcp_objects::{
    self, ApprovedCatalog, McpDocument, McpEntryScope, McpObjectContext, McpReferences,
    McpToolAccess,
};
use palladin_crypto::vault_plaintext::parse_member_secret;
use palladin_crypto::{
    CryptoError, FullScriptMemberSecretContext, RecipientKeyKind, VaultManifestV2,
    decrypt_full_script_member_secret, verify_agent_wrapped_vault_key_producer,
};
use palladin_mcp_upstream::{Network, UpstreamClient, UpstreamError};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::foreign::{passed_on, text_without_mark};
use super::renewal::{StateKeys, Tokens};
use super::servers::Opened;
use super::{CallError, McpFailure, Stop};
use crate::{RuntimeError, RuntimeSession, vault_signing_key};

/// Shorter values would match ordinary text.
const MIN_PROTECTED_LITERAL_BYTES: usize = 8;
/// Higher for the server URL, whose ordinary parameters also appear in good results.
const MIN_PROTECTED_QUERY_BYTES: usize = 16;
/// Two tokens an hour for more than ten days.
const MAX_PROTECTED_LITERALS: usize = 512;
const MAX_RATE_LIMIT_WAIT_SECONDS: u64 = 5;

/// The Vault and Entry from Discovery, with the trust this Agent has in that Vault.
pub(super) struct McpTarget {
    pub(super) scope: McpEntryScope,
    anchor: PublicVaultTrustAnchor,
    pub(super) manifest: VaultManifestV2,
}

/// Revisions only grow. A lower one in the same process is a rollback by the server.
#[derive(Clone, Copy)]
pub(super) struct Revisions {
    mcp: u64,
    package: u64,
    pub(super) state: u64,
    policy: u64,
}

impl Revisions {
    /// Every grant counts its packages from one.
    pub(super) const fn went_back_from(self, earlier: &Self, same_grant: bool) -> bool {
        self.mcp < earlier.mcp
            || (same_grant && self.package < earlier.package)
            || self.state < earlier.state
            || self.policy < earlier.policy
    }
}

/// Opened material of one grant. Nothing here is ever printed; `Debug` is not implemented.
pub(super) struct McpAccess {
    pub(super) grant_id: String,
    pub(super) counts_uses: bool,
    pub(super) revisions: Revisions,
    /// `{ kind, tools? }`.
    grant_scope: Value,
    policy: McpDocument,
    pub(super) requires_approval: bool,
    pub(super) catalog_revision: u64,
    pub(super) catalog_key: Zeroizing<Vec<u8>>,
    url: SecretString,
    pub(super) reconnect_required: bool,
    /// The header with the API key, for a server without OAuth.
    api_key: Option<(String, SecretString)>,
    /// The revision of the Key Entry the API key is from.
    pub(super) key_revision: Option<String>,
    /// For a server with OAuth.
    pub(super) state_keys: Option<Arc<StateKeys>>,
    pub(super) account: ConfiguredAccount,
    extra_headers: Vec<(String, SecretString)>,
    pub(super) protected: ProtectedLiterals,
    pub(super) references: McpReferences,
}

/// What the members configured for the sign-in. A new one must stay within it.
pub(super) struct ConfiguredAccount {
    pub(super) scopes: Vec<String>,
    pub(super) subject: Option<String>,
    pub(super) sign_in_entry_id: Option<String>,
}

impl ConfiguredAccount {
    fn of(content: &Value) -> Self {
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let auth = &content["auth"];
        let scopes = auth["scopes"].as_array().into_iter().flatten();
        Self {
            scopes: scopes.filter_map(text).collect(),
            subject: text(&auth["subject"]),
            sign_in_entry_id: text(&content["signInEntryId"]),
        }
    }
}

/// The common shape of a package payload and a MemberSecret.
struct Connection<'a> {
    content: &'a Value,
    grant_scope: Value,
    api_key: Option<&'a str>,
    key_revision: Option<&'a str>,
    state_key: &'a [u8],
    state_key_version: u32,
    policy_key: &'a [u8],
}

#[derive(Clone, Default)]
pub(super) struct ProtectedLiterals(Vec<SecretString>);

impl ProtectedLiterals {
    pub(super) fn new<'a>(literals: impl IntoIterator<Item = &'a str>) -> Self {
        Self(
            literals
                .into_iter()
                .filter(|literal| literal.len() >= MIN_PROTECTED_LITERAL_BYTES)
                .map(|literal| SecretString::from(literal.to_owned()))
                .collect(),
        )
    }

    /// Keeps the newest values when there are too many.
    pub(super) fn add(&mut self, others: &Self) {
        for literal in &others.0 {
            let known = |own: &SecretString| own.expose_secret() == literal.expose_secret();
            if !self.0.iter().any(known) {
                self.0.push(literal.clone());
            }
        }
        let excess = self.0.len().saturating_sub(MAX_PROTECTED_LITERALS);
        self.0.drain(..excess);
    }

    /// Looks at decoded strings, which JSON escapes cannot hide, and at the serialized form,
    /// where a value can also be spelled as a number.
    pub(super) fn occur_in(&self, value: &Value) -> bool {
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

    pub(super) fn occur_in_text(&self, text: &str) -> bool {
        self.0
            .iter()
            .any(|literal| text.contains(literal.expose_secret()))
    }
}

impl RuntimeSession<'_> {
    pub(super) async fn resolve_mcp_target(
        &self,
        server: &str,
        vault: Option<&str>,
    ) -> Result<McpTarget, RuntimeError> {
        let (batch, vault_id, entry_id) = match vault {
            None => {
                let (batch, found) = self
                    .read_synced_discovery(|index| index.mcp_server(server))
                    .await?;
                let (vault_id, entry_id) = found?;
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

    /// `may_wait`: without material a short limiter wait is better than a failed call.
    pub(super) async fn fetch_mcp_access(
        &self,
        target: &McpTarget,
        may_wait: bool,
    ) -> Result<McpAccessResponse, Stop> {
        let vault_id = target.scope.vault_id.to_string();
        let entry_id = target.scope.entry_id.to_string();
        match self.api.get_mcp_access(&vault_id, &entry_id).await {
            Err(ApiError::McpRejected(McpRejection::RateLimited {
                retry_after_seconds,
            })) if may_wait && retry_after_seconds <= MAX_RATE_LIMIT_WAIT_SECONDS => {
                tokio::time::sleep(std::time::Duration::from_secs(retry_after_seconds)).await;
                Ok(self.api.get_mcp_access(&vault_id, &entry_id).await?)
            }
            response => Ok(response?),
        }
    }

    pub(super) async fn open_mcp_material(
        &self,
        target: &McpTarget,
        response: McpAccessResponse,
    ) -> Result<Option<(McpAccess, Option<Tokens>)>, Stop> {
        match response.authorization_source {
            McpAuthorizationSource::McpAccess => self.open_mcp_package(target, response).await,
            McpAuthorizationSource::Full => self.open_full_mcp_material(target, response),
        }
    }

    async fn open_mcp_package(
        &self,
        target: &McpTarget,
        response: McpAccessResponse,
    ) -> Result<Option<(McpAccess, Option<Tokens>)>, Stop> {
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
            &Connection {
                content: payload,
                grant_scope: payload["scope"].clone(),
                api_key: payload["auth"]["secret"].as_str(),
                key_revision: payload["binding"]["scopes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|scope| scope["isMcp"] == false)
                    .and_then(|scope| scope["entryRevision"].as_str()),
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
    ) -> Result<Option<(McpAccess, Option<Tokens>)>, Stop> {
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
            &Connection {
                content,
                grant_scope: json!({ "kind": "all" }),
                api_key: key
                    .as_ref()
                    .and_then(|key| key.as_value()["content"]["value"].as_str()),
                key_revision: content["auth"]["keyEntryId"].as_str().and_then(|id| {
                    let key = entries.iter().find(|entry| entry.entry_id == id)?;
                    Some(key.entry_revision.as_str())
                }),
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
    pub(super) fn palladin_time(&self) -> OffsetDateTime {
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
}

impl McpTarget {
    /// Vault ID and Entry ID as Palladin's routes take them.
    pub(super) fn ids(&self) -> (String, String) {
        (
            self.scope.vault_id.to_string(),
            self.scope.entry_id.to_string(),
        )
    }

    fn agent_access_epoch(&self) -> Result<u32, RuntimeError> {
        u32::try_from(self.anchor.agent_access_epoch).map_err(|_| RuntimeError::InvalidPublicConfig)
    }
}

impl McpAccess {
    /// Whether Palladin still has the configuration this was opened from.
    pub(super) fn is_configured_as(&self, response: &McpAccessResponse) -> bool {
        response.mcp_revision == self.revisions.mcp.to_string()
    }

    /// `None` when the token state or the policy does not belong to the configured connection: it
    /// is sealed under another state key version, or the tokens are for another server.
    fn open(
        target: &McpTarget,
        response: &McpAccessResponse,
        package_revision: u64,
        connection: &Connection<'_>,
    ) -> Result<Option<(Self, Option<Tokens>)>, Stop> {
        let key_version = connection.state_key_version;
        if response.policy.descriptor.key_version != key_version {
            return Ok(None);
        }
        let policy_revision = revision(Some(&response.policy_revision))?;
        let policy = mcp_objects::open_object(
            connection.policy_key,
            &McpObjectContext::tool_policy(target.scope, policy_revision, key_version),
            &response.policy,
        )?;
        let auth = &connection.content["auth"];
        let url = connection.content["server"]["url"]
            .as_str()
            .unwrap_or_default();
        let state_revision = response
            .state_revision
            .as_deref()
            .map_or(Ok(0), |text| revision(Some(text)))?;
        let state_keys = match (auth["issuer"].as_str(), auth["resource"].as_str()) {
            (Some(issuer), Some(resource)) => Some(Arc::new(StateKeys {
                scope: target.scope,
                key: Zeroizing::new(connection.state_key.to_vec()),
                version: key_version,
                issuer: issuer.to_owned(),
                server_origin: mcp_objects::server_origin(url)?,
                resource: resource.to_owned(),
                registered: {
                    let client = &auth["preRegisteredClient"];
                    let text = |field: &str| client[field].as_str().map(str::to_owned);
                    text("clientId").zip(text("tokenEndpointAuthMethod"))
                },
            })),
            _ => None,
        };
        let tokens = match (&response.token_state, &state_keys) {
            (Some(envelope), Some(keys)) => match keys.open(envelope, state_revision)? {
                Some(tokens) => Some(tokens),
                None => return Ok(None),
            },
            (None, _) => None,
            (Some(_), None) => return Err(McpFailure::invalid_package().into()),
        };
        let secret = |text: &str| SecretString::from(text.to_owned());
        let api_key = match auth["kind"].as_str() {
            Some("oauth") if state_keys.is_some() => None,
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
        let query_values = protected_query_values(url);
        let protected = ProtectedLiterals::new(
            [
                auth["preRegisteredClient"]["clientSecret"].as_str(),
                connection.api_key,
            ]
            .into_iter()
            .chain(keys)
            .flatten()
            .chain(extra_headers.iter().map(|(_, value)| value.expose_secret()))
            .chain(query_values.iter().map(|value| value.as_str())),
        );
        let access = Self {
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
            catalog_revision: revision(Some(&response.catalog_revision))?,
            catalog_key: mcp_key(&connection.content["catalogKey"])?,
            reconnect_required: response.connection_state == McpConnectionState::ReconnectRequired,
            url: secret(url),
            api_key,
            key_revision: connection.key_revision.map(str::to_owned),
            state_keys,
            account: ConfiguredAccount::of(connection.content),
            extra_headers,
            protected,
            references: McpReferences::new(
                &mcp_key(&connection.content["catalogKey"])?,
                &target.scope,
            )?,
        };
        Ok(Some((access, tokens)))
    }

    /// What the members approved, or `None` while the policy names nothing.
    pub(super) fn approved_catalog(&self) -> Option<ApprovedCatalog<'_>> {
        let policy = self.policy.as_value();
        Some(ApprovedCatalog {
            catalog_ref: policy["approvedCatalogRef"].as_str()?,
            tools_digest: policy["approvedToolsDigest"].as_str()?,
        })
    }

    /// The grant scope decides with the member's classification first, then the hints of the
    /// list that was fetched with the same credential.
    pub(super) fn covers(&self, tool: &Value) -> bool {
        let name = tool["name"].as_str().unwrap_or_default();
        mcp_objects::tool_access(&tool["annotations"], self.classification(name))
            .is_ok_and(|access| mcp_objects::scope_includes(&self.grant_scope, name, access))
    }

    /// Whether the grant already allows everything a request for `requested` asks for. A tool
    /// without a member's classification counts as unknown, so a read-only grant never includes
    /// it and the request goes to the members.
    pub(super) fn includes_scope(&self, requested: &Value) -> bool {
        let current = self.grant_scope["kind"].as_str();
        match requested["kind"].as_str() {
            Some("selected") => requested["tools"].as_array().is_some_and(|tools| {
                !tools.is_empty()
                    && tools.iter().all(|tool| {
                        tool.as_str().is_some_and(|name| {
                            let access =
                                self.classification(name).unwrap_or(McpToolAccess::Unknown);
                            mcp_objects::scope_includes(&self.grant_scope, name, access)
                        })
                    })
            }),
            Some("readOnly") => matches!(current, Some("readOnly" | "readWrite" | "all")),
            Some("readWrite") => matches!(current, Some("readWrite" | "all")),
            Some("all") => current == Some("all"),
            _ => false,
        }
    }

    pub(super) fn scope_label(&self) -> String {
        let scope = &self.grant_scope;
        match scope["kind"].as_str() {
            Some("readOnly") => "Read only".to_owned(),
            Some("readWrite") => "Read & write".to_owned(),
            Some("all") => "All tools".to_owned(),
            Some("selected") => {
                let tools = scope["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>();
                let shown = tools.iter().take(3).copied().collect::<Vec<_>>().join(", ");
                match tools.len().saturating_sub(3) {
                    0 => format!("Selected tools: {shown}"),
                    more => format!("Selected tools: {shown} +{more}"),
                }
            }
            _ => "Unknown scope".to_owned(),
        }
    }

    fn classification(&self, tool: &str) -> Option<McpToolAccess> {
        self.policy.as_value()["classifications"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|classification| classification["tool"] == tool)
            .and_then(|classification| classification["access"].as_str())
            .and_then(McpToolAccess::from_name)
    }

    /// The definition for an MCP client. Clients decide by the hints whether to ask their user,
    /// so a member's classification replaces the server's hints.
    pub(super) fn presented(&self, mut tool: Value) -> Value {
        let name = tool["name"].as_str().unwrap_or_default();
        let hints = match self.classification(name) {
            Some(McpToolAccess::Read) => Some((true, false)),
            Some(McpToolAccess::Write) => Some((false, false)),
            Some(McpToolAccess::Destructive) => Some((false, true)),
            _ => None,
        };
        if let Some((read_only, destructive)) = hints {
            if tool["annotations"].is_null() {
                tool["annotations"] = json!({});
            }
            tool["annotations"]["readOnlyHint"] = json!(read_only);
            tool["annotations"]["destructiveHint"] = json!(destructive);
        }
        // MCP demands an input schema and knows no `null` members.
        if tool["inputSchema"].is_null() {
            tool["inputSchema"] = json!({ "type": "object" });
        }
        if let Some(members) = tool.as_object_mut() {
            members.retain(|_, value| !value.is_null());
        }
        tool
    }
}

impl Opened {
    /// The header that authenticates, with the newest access token or the API key.
    fn credential(&self) -> Option<(&str, Zeroizing<String>)> {
        match (&self.access.api_key, &self.tokens) {
            (Some((name, value)), _) => {
                Some((name, Zeroizing::new(value.expose_secret().to_owned())))
            }
            (None, Some(tokens)) => {
                let bearer = Zeroizing::new(format!("Bearer {}", tokens.access_token()));
                Some(("Authorization", bearer))
            }
            (None, None) => None,
        }
    }

    pub(super) fn has_credential(&self, now: OffsetDateTime) -> bool {
        self.access.api_key.is_some()
            || self
                .tokens
                .as_ref()
                .is_some_and(|tokens| tokens.valid_at(now))
    }

    pub(super) fn same_credential(&self, other: &Self) -> bool {
        self.credential() == other.credential()
    }

    pub(super) fn holds_other_than(&self, tokens: &Tokens) -> bool {
        self.tokens
            .as_ref()
            .is_some_and(|own| own.access_token() != tokens.access_token())
    }

    /// Every value of the current material that must not leave the process.
    pub(super) fn protected(&self) -> Vec<&ProtectedLiterals> {
        let tokens = self.tokens.as_ref().map(|tokens| &tokens.protected);
        std::iter::once(&self.access.protected)
            .chain(tokens)
            .collect()
    }

    pub(super) fn connect(
        &self,
        network: &Network,
        now: OffsetDateTime,
    ) -> Result<UpstreamClient, CallError> {
        let (name, value) = self
            .credential()
            .filter(|_| self.has_credential(now))
            .ok_or_else(McpFailure::reconnect_required)?;
        let extra_headers = self
            .access
            .extra_headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.expose_secret()));
        let headers = std::iter::once((name, value.as_str()))
            .chain(extra_headers)
            .collect::<Vec<_>>();
        Ok(UpstreamClient::new(
            network,
            self.access.url.expose_secret(),
            &headers,
        )?)
    }
}

/// Server text leaves this process only after the scan.
pub(super) fn release(
    result: Result<Value, UpstreamError>,
    protected: &[&ProtectedLiterals],
) -> Result<Value, CallError> {
    match result {
        Ok(result) if protected.iter().any(|literals| literals.occur_in(&result)) => {
            Err(withheld().into())
        }
        Ok(result) => Ok(passed_on(result)?),
        Err(error) => Err(upstream_failure(error, protected)),
    }
}

fn withheld() -> McpFailure {
    McpFailure::new(
        "protected-literal-detected",
        "the answer contains a secret of this MCP server and was withheld",
    )
}

/// Scans the text exactly as it will be shown, with the error code the server chose.
pub(super) fn upstream_failure(
    error: UpstreamError,
    protected: &[&ProtectedLiterals],
) -> CallError {
    let UpstreamError::Rpc { code, message } = error else {
        return error.into();
    };
    let shown = format!("the MCP server returned error {code}: {message}");
    if protected
        .iter()
        .any(|literals| literals.occur_in_text(&shown))
    {
        withheld().into()
    } else {
        McpFailure::new("upstream-error", text_without_mark(&shown)).into()
    }
}

/// Long query values of the server URL, as written and decoded: some servers take their key there.
pub(super) fn protected_query_values(url: &str) -> Vec<Zeroizing<String>> {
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

pub(super) fn revision(text: Option<&str>) -> Result<u64, Stop> {
    text.and_then(|text| text.parse().ok())
        .filter(|revision| *revision > 0)
        .ok_or_else(|| McpFailure::invalid_package().into())
}

fn mcp_key(key: &Value) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    mcp_objects::decode_key(key["value"].as_str().unwrap_or_default())
}
