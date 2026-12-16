//! Opens the access material of one MCP server: whose it is, what the grant covers, the
//! credential, and the values that must never leave this process.

use palladin_api::{
    ApiError, McpAccessResponse, McpAuthorizationSource, McpConnectionState,
    McpEntryDeliveryPolicy, McpRejection,
};
use palladin_core::public_store::PublicVaultTrustAnchor;
use palladin_crypto::mcp_access::{self, ExpectedMcpAccessContext};
use palladin_crypto::mcp_objects::{
    self, ExpectedTokenState, McpDocument, McpEntryScope, McpObjectContext, McpReferences,
    McpToolAccess,
};
use palladin_crypto::vault_plaintext::parse_member_secret;
use palladin_crypto::{
    CryptoError, FullScriptMemberSecretContext, RecipientKeyKind, VaultManifestV2,
    decrypt_full_script_member_secret, verify_agent_wrapped_vault_key_producer,
};
use palladin_mcp_upstream::{Network, UpstreamClient, UpstreamError};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::catalog::ToolList;
use super::{CallError, McpFailure, Stop};
use crate::{RuntimeError, RuntimeSession, vault_signing_key};

/// Shorter values would match ordinary text.
const MIN_PROTECTED_LITERAL_BYTES: usize = 8;
/// Higher for the server URL, whose ordinary parameters also appear in good results.
const MIN_PROTECTED_QUERY_BYTES: usize = 16;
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
pub(super) struct McpAccess {
    pub(super) grant_id: String,
    pub(super) counts_uses: bool,
    pub(super) revisions: Revisions,
    /// `{ kind, tools? }`.
    grant_scope: Value,
    policy: McpDocument,
    pub(super) requires_approval: bool,
    url: SecretString,
    pub(super) reconnect_required: bool,
    /// The header that authenticates, or `None` without a token that is still valid.
    credential: Option<(String, SecretString)>,
    extra_headers: Vec<(String, SecretString)>,
    pub(super) protected: ProtectedLiterals,
    pub(super) references: McpReferences,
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

pub(super) struct ProtectedLiterals(Vec<SecretString>);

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

    pub(super) fn add(&mut self, others: &Self) {
        self.0.extend(others.0.iter().cloned());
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

    /// Fetches and opens the current material. Palladin may be between two changes, so material
    /// whose parts belong to different connections is worth exactly one more read.
    pub(super) async fn open_mcp_access(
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
                    .ok_or_else(McpFailure::mismatched_connection)?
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
    fn agent_access_epoch(&self) -> Result<u32, RuntimeError> {
        u32::try_from(self.anchor.agent_access_epoch).map_err(|_| RuntimeError::InvalidPublicConfig)
    }
}

impl McpAccess {
    /// `None` when the token state or the policy does not belong to the configured connection: it
    /// is sealed under another state key version, or the tokens are for another server.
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
        let url = connection.content["server"]["url"]
            .as_str()
            .unwrap_or_default();
        let state_revision = response
            .state_revision
            .as_deref()
            .map_or(Ok(0), |text| revision(Some(text)))?;
        let token_state = match (&response.token_state, auth["issuer"].as_str()) {
            (Some(envelope), Some(issuer)) => {
                let opened = mcp_objects::open_token_state(
                    connection.state_key,
                    &McpObjectContext::token_state(target.scope, state_revision, key_version),
                    envelope,
                    ExpectedTokenState {
                        issuer,
                        server_origin: &mcp_objects::server_origin(url)?,
                    },
                );
                match opened {
                    Err(CryptoError::InvalidProfile) => return Ok(None),
                    opened => Some(opened?),
                }
            }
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

    pub(super) fn same_credential(&self, other: &Self) -> bool {
        let value = |access: &Self| {
            access
                .credential
                .as_ref()
                .map(|(name, value)| (name.clone(), value.expose_secret().to_owned()))
        };
        value(self) == value(other)
    }

    pub(super) fn connect(&self, network: &Network) -> Result<UpstreamClient, CallError> {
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

    /// The server's current tools, without those that its transport makes unusable.
    pub(super) async fn list_tools(
        &self,
        upstream: &mut UpstreamClient,
    ) -> Result<ToolList, CallError> {
        let pages = upstream
            .list_tools()
            .await
            .map_err(|error| self.upstream_failure(error))?;
        Ok(ToolList::read(&pages)?)
    }

    /// The grant scope decides with the member's classification first, then the hints of the
    /// list that was fetched with the same credential.
    pub(super) fn covers(&self, tool: &Value) -> bool {
        let classification = self.policy.as_value()["classifications"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|classification| classification["tool"] == tool["name"])
            .and_then(|classification| classification["access"].as_str())
            .and_then(McpToolAccess::from_name);
        let name = tool["name"].as_str().unwrap_or_default();
        mcp_objects::tool_access(&tool["annotations"], classification)
            .is_ok_and(|access| mcp_objects::scope_includes(&self.grant_scope, name, access))
    }

    /// Server text leaves this process only after the scan.
    pub(super) fn release(&self, result: Result<Value, UpstreamError>) -> Result<Value, CallError> {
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

fn mcp_key(key: &Value) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    mcp_objects::decode_key(key["value"].as_str().unwrap_or_default())
}
