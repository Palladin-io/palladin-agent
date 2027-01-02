use palladin_crypto::{
    AgentWrappedVaultKey, EncryptedCredential, EncryptedReasonEnvelope, MemberSecretEnvelope,
    ScriptExecutionEncryptedPackage, ScriptExecutionParameter, VaultEntryKeyEnvelope,
    VaultSigningKeyChainItem, grant_methods,
};
use serde::{Deserialize, Deserializer, Serialize, de};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentVisibleField {
    pub label: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySearchItem {
    pub entry_id: String,
    pub vault_id: String,
    pub label: String,
    /// The Entry has a type added after this runtime; only its name is known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsupported_entry_type: bool,
    pub url_domain: Option<String>,
    pub description: Option<String>,
    #[serde(default)]
    pub agent_fields: Vec<AgentVisibleField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_execution: Option<ScriptExecutionDiscovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_method: Option<SignInMethod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_in_methods: Vec<SignInAlternative>,
}

/// Federated sign-in published by the user for this Entry. `provider_entry`
/// names the provider Credential an Agent may request through the normal grant
/// flow; it is a reference only and never carries access by itself.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInMethod {
    pub provider: String,
    pub provider_entry: Option<SignInProviderEntry>,
}

/// One explicit choice. The reference never conveys a grant or selects an account.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInAlternative {
    pub id: String,
    pub provider: String,
    pub provider_entry: Option<SignInProviderEntry>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignInProviderEntry {
    pub vault_id: String,
    pub entry_id: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptExecutionDiscovery {
    pub contract_version: u16,
    pub script_revision: String,
    pub description: String,
    pub parameters: Vec<ScriptExecutionParameter>,
    pub return_result_to_agent: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySearchResult {
    pub items: Vec<EntrySearchItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptExecutionVaultEntry {
    pub entry_id: String,
    pub entry_revision: String,
    #[serde(deserialize_with = "deserialize_delivery_policy")]
    pub delivery_policy: u16,
    pub entry_key: VaultEntryKeyEnvelope,
    pub member_secret: MemberSecretEnvelope,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptExecutionPackageResponse {
    pub status: String,
    pub authorization_source: String,
    pub organization_id: String,
    pub vault_id: String,
    pub agent_id: String,
    pub agent_access_epoch: u32,
    pub script_entry_id: String,
    pub script_revision: String,
    pub grant_id: String,
    pub query_count: u32,
    pub query_limit: Option<u32>,
    pub expires_at: Option<String>,
    pub script_package: Option<ScriptExecutionEncryptedPackage>,
    pub agent_wrapped_vault_key: Option<AgentWrappedVaultKey>,
    pub vault_entries: Option<Vec<ScriptExecutionVaultEntry>>,
}

impl ScriptExecutionPackageResponse {
    pub(crate) fn validate(self) -> Result<Self, de::value::Error> {
        let direct = self.authorization_source == "scriptExecution"
            && self.script_package.is_some()
            && self.agent_wrapped_vault_key.is_none()
            && self.vault_entries.is_none();
        let full = self.authorization_source == "full"
            && self.script_package.is_none()
            && self.agent_wrapped_vault_key.is_some()
            && self.vault_entries.is_some();
        if self.status != "granted"
            || self.agent_access_epoch == 0
            || self.query_count == 0
            || !(direct || full)
        {
            return Err(de::Error::custom(
                "invalid Script execution package response",
            ));
        }
        Ok(self)
    }
}

fn deserialize_delivery_policy<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    GrantDeliveryPolicyWire::deserialize(deserializer)?.into_code()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CredentialMethod {
    Get,
    Exec,
    Inject,
    Hermes,
    Playwright,
}

impl CredentialMethod {
    pub(crate) const fn backend_name(self) -> &'static str {
        match self {
            Self::Get => "Get",
            Self::Exec => "Exec",
            Self::Inject => "Inject",
            Self::Hermes => "Hermes",
            Self::Playwright => "Playwright",
        }
    }

    /// The GrantMethods bit of palladin-protocol `contracts/grant-methods/v1`.
    #[must_use]
    pub const fn bit(self) -> u16 {
        match self {
            Self::Get => grant_methods::GET,
            Self::Exec => grant_methods::EXEC,
            Self::Inject => grant_methods::INJECT,
            Self::Hermes => grant_methods::HERMES,
            Self::Playwright => grant_methods::PLAYWRIGHT,
        }
    }

    /// Inject, Hermes and Playwright deliver to an origin that must match the Entry URL.
    #[must_use]
    pub const fn is_origin_bound(self) -> bool {
        grant_methods::is_origin_bound(self.bit())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GetCredentialOptions {
    pub encrypted_reason: Option<EncryptedReasonEnvelope>,
    pub method: Option<CredentialMethod>,
    pub requested_methods: Vec<CredentialMethod>,
}

/// Decodes `approvedMethods` against the GrantMethods registry: a FULL Grant may also approve
/// Call, a granular Grant only credential delivery methods; unregistered bits fail closed.
fn approved_methods_for<E: de::Error>(
    grant_type: CredentialGrantType,
    bits: u16,
) -> Result<u16, E> {
    let allowed = match grant_type {
        CredentialGrantType::Granular => grant_methods::CREDENTIAL_DELIVERY_MASK,
        CredentialGrantType::Full => grant_methods::FULL_GRANT_MASK,
    };
    (bits & grant_methods::CREDENTIAL_DELIVERY_MASK != 0 && bits & !allowed == 0)
        .then_some(bits)
        .ok_or_else(|| E::custom("approved methods contain unsupported bits"))
}

#[derive(Debug, Eq, PartialEq)]
pub enum CredentialAccess {
    Granted {
        organization_id: String,
        vault_id: String,
        grant_id: String,
        agent_id: String,
        agent_access_epoch: u32,
        approved_methods: u16,
        entry_id: String,
        grant_type: CredentialGrantType,
        delivery_policy: u16,
        expires_at: Option<String>,
        material: CredentialCiphertext,
        inject_discovery_binding: Option<Box<InjectDiscoveryBinding>>,
    },
    Pending {
        grant_id: String,
        created: Option<bool>,
        poll_interval_ms: Option<u64>,
        max_wait_ms: Option<u64>,
        /// The active grant that this pending request would widen; it keeps working meanwhile.
        upgrades_grant_id: Option<String>,
    },
    Denied,
    /// A member refused to widen the active grant `upgrades_grant_id`, which stays active.
    UpgradeDenied {
        grant_id: String,
        upgrades_grant_id: String,
    },
    Revoked,
    Expired,
    Consumed,
    /// The active grant `grant_id` does not allow the method. A request with a reason asks a
    /// member to widen it.
    MethodNotAllowed {
        grant_id: Option<String>,
        approved_methods: Option<u16>,
    },
    /// An active FULL grant lacks the method. Only a member can change a FULL grant.
    FullGrantMethodNotAllowed {
        grant_id: String,
    },
    ScriptExecOnly,
    /// Credit Card and Passkey Entries: the Agent may only use them through Inject.
    InjectOnly,
    Unavailable,
    Blocked,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct InjectDiscoveryBinding {
    pub entry_revision: String,
    pub agent_discovery_revision: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum CredentialCiphertext {
    Granular(Box<EncryptedCredential>),
    Full {
        agent_wrapped_vault_key: Box<AgentWrappedVaultKey>,
        entry_key: Box<VaultEntryKeyEnvelope>,
        member_secret: Box<MemberSecretEnvelope>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum CredentialGrantType {
    Full,
    Granular,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
enum GrantDeliveryPolicy {
    Standard,
    ExecOnly,
    InjectOnly,
}

impl GrantDeliveryPolicy {
    const fn code(self) -> u16 {
        match self {
            Self::Standard => 0,
            Self::ExecOnly => 1,
            Self::InjectOnly => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(untagged)]
enum GrantDeliveryPolicyWire {
    Named(GrantDeliveryPolicy),
    Numeric(u16),
}

impl GrantDeliveryPolicyWire {
    fn into_code<E: de::Error>(self) -> Result<u16, E> {
        let code = match self {
            Self::Named(policy) => policy.code(),
            Self::Numeric(code) => code,
        };
        (code <= 2)
            .then_some(code)
            .ok_or_else(|| E::custom("delivery policy is unsupported"))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialAccessWire {
    access: String,
    organization_id: Option<String>,
    vault_id: Option<String>,
    agent_id: Option<String>,
    agent_access_epoch: Option<u32>,
    approved_methods: Option<u16>,
    entry_id: Option<String>,
    grant_type: Option<CredentialGrantType>,
    delivery_policy: Option<GrantDeliveryPolicyWire>,
    #[serde(default, deserialize_with = "deserialize_nullable_field")]
    expires_at: NullableField<String>,
    grant_envelope: Option<Box<EncryptedCredential>>,
    agent_wrapped_vault_key: Option<Box<AgentWrappedVaultKey>>,
    entry_key: Option<Box<VaultEntryKeyEnvelope>>,
    member_secret: Option<Box<MemberSecretEnvelope>>,
    inject_discovery_binding: Option<Box<InjectDiscoveryBinding>>,
    grant_id: Option<String>,
    created: Option<bool>,
    poll_interval_ms: Option<u64>,
    max_wait_ms: Option<u64>,
    upgrades_grant_id: Option<String>,
    code: Option<String>,
}

#[derive(Debug, Default)]
enum NullableField<T> {
    #[default]
    Missing,
    Present(Option<T>),
}

impl<T> NullableField<T> {
    const fn is_absent_or_null(&self) -> bool {
        matches!(self, Self::Missing | Self::Present(None))
    }
}

fn deserialize_nullable_field<'de, D, T>(deserializer: D) -> Result<NullableField<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(NullableField::Present)
}

impl<'de> Deserialize<'de> for CredentialAccess {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = CredentialAccessWire::deserialize(deserializer)?;
        let delivery_policy = wire
            .delivery_policy
            .map(GrantDeliveryPolicyWire::into_code)
            .transpose()?;
        let delivery_fields_absent = wire.organization_id.is_none()
            && wire.vault_id.is_none()
            && wire.agent_id.is_none()
            && wire.agent_access_epoch.is_none()
            && wire.entry_id.is_none()
            && wire.grant_type.is_none()
            && delivery_policy.is_none()
            && wire.expires_at.is_absent_or_null()
            && wire.grant_envelope.is_none()
            && wire.agent_wrapped_vault_key.is_none()
            && wire.entry_key.is_none()
            && wire.member_secret.is_none();
        let granted_fields_absent = delivery_fields_absent && wire.approved_methods.is_none();
        let timing_fields_absent =
            wire.created.is_none() && wire.poll_interval_ms.is_none() && wire.max_wait_ms.is_none();
        let upgrade_fields_absent = wire.upgrades_grant_id.is_none() && wire.code.is_none();
        let pending_fields_absent =
            wire.grant_id.is_none() && timing_fields_absent && upgrade_fields_absent;
        match wire.access.as_str() {
            "granted"
                if upgrade_fields_absent
                    && wire.created.is_none()
                    && wire.poll_interval_ms.is_none()
                    && wire.max_wait_ms.is_none() =>
            {
                let grant_type = wire
                    .grant_type
                    .ok_or_else(|| de::Error::missing_field("grantType"))?;
                let material = match grant_type {
                    CredentialGrantType::Granular
                        if wire.agent_wrapped_vault_key.is_none()
                            && wire.entry_key.is_none()
                            && wire.member_secret.is_none() =>
                    {
                        CredentialCiphertext::Granular(
                            wire.grant_envelope
                                .ok_or_else(|| de::Error::missing_field("grantEnvelope"))?,
                        )
                    }
                    CredentialGrantType::Full if wire.grant_envelope.is_none() => {
                        CredentialCiphertext::Full {
                            agent_wrapped_vault_key: wire
                                .agent_wrapped_vault_key
                                .ok_or_else(|| de::Error::missing_field("agentWrappedVaultKey"))?,
                            entry_key: wire
                                .entry_key
                                .ok_or_else(|| de::Error::missing_field("entryKey"))?,
                            member_secret: wire
                                .member_secret
                                .ok_or_else(|| de::Error::missing_field("memberSecret"))?,
                        }
                    }
                    _ => return Err(de::Error::custom("invalid credential material set")),
                };
                Ok(Self::Granted {
                    organization_id: wire
                        .organization_id
                        .ok_or_else(|| de::Error::missing_field("organizationId"))?,
                    vault_id: wire
                        .vault_id
                        .ok_or_else(|| de::Error::missing_field("vaultId"))?,
                    grant_id: wire
                        .grant_id
                        .ok_or_else(|| de::Error::missing_field("grantId"))?,
                    agent_id: wire
                        .agent_id
                        .ok_or_else(|| de::Error::missing_field("agentId"))?,
                    agent_access_epoch: wire
                        .agent_access_epoch
                        .ok_or_else(|| de::Error::missing_field("agentAccessEpoch"))?,
                    approved_methods: approved_methods_for(
                        grant_type,
                        wire.approved_methods
                            .ok_or_else(|| de::Error::missing_field("approvedMethods"))?,
                    )?,
                    entry_id: wire
                        .entry_id
                        .ok_or_else(|| de::Error::missing_field("entryId"))?,
                    grant_type,
                    delivery_policy: delivery_policy
                        .ok_or_else(|| de::Error::missing_field("deliveryPolicy"))?,
                    expires_at: match wire.expires_at {
                        NullableField::Present(value) => value,
                        NullableField::Missing => {
                            return Err(de::Error::missing_field("expiresAt"));
                        }
                    },
                    material,
                    inject_discovery_binding: wire.inject_discovery_binding,
                })
            }
            "pending" if granted_fields_absent && wire.code.is_none() => Ok(Self::Pending {
                grant_id: wire
                    .grant_id
                    .ok_or_else(|| de::Error::missing_field("grantId"))?,
                created: wire.created,
                poll_interval_ms: wire.poll_interval_ms,
                max_wait_ms: wire.max_wait_ms,
                upgrades_grant_id: wire.upgrades_grant_id,
            }),
            "denied" if granted_fields_absent && pending_fields_absent && upgrade_fields_absent => {
                Ok(Self::Denied)
            }
            "denied" if granted_fields_absent && wire.code.is_none() && timing_fields_absent => {
                Ok(Self::UpgradeDenied {
                    grant_id: wire
                        .grant_id
                        .ok_or_else(|| de::Error::missing_field("grantId"))?,
                    upgrades_grant_id: wire
                        .upgrades_grant_id
                        .ok_or_else(|| de::Error::missing_field("upgradesGrantId"))?,
                })
            }
            "revoked" if granted_fields_absent && pending_fields_absent => Ok(Self::Revoked),
            "expired" if granted_fields_absent && pending_fields_absent => Ok(Self::Expired),
            "consumed" if granted_fields_absent && pending_fields_absent => Ok(Self::Consumed),
            "method-not-allowed"
                // It names the active grant and the methods that grant allows.
                if delivery_fields_absent
                    && timing_fields_absent
                    && wire.upgrades_grant_id.is_none() =>
            {
                match wire.code.as_deref() {
                    None => Ok(Self::MethodNotAllowed {
                        grant_id: wire.grant_id,
                        approved_methods: wire.approved_methods,
                    }),
                    Some("full-grant-method-not-allowed") => Ok(Self::FullGrantMethodNotAllowed {
                        grant_id: wire
                            .grant_id
                            .ok_or_else(|| de::Error::missing_field("grantId"))?,
                    }),
                    Some(_) => Err(de::Error::custom("unknown method denial code")),
                }
            }
            "script-exec-only" if granted_fields_absent && pending_fields_absent => {
                Ok(Self::ScriptExecOnly)
            }
            "inject-only" if granted_fields_absent && pending_fields_absent => Ok(Self::InjectOnly),
            "unavailable" if granted_fields_absent && pending_fields_absent => {
                Ok(Self::Unavailable)
            }
            "blocked" if granted_fields_absent && pending_fields_absent => Ok(Self::Blocked),
            _ => Err(de::Error::custom("invalid credential access response")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StaleReasonCode {
    LoginRejected,
    AuthFailed,
    #[default]
    Manual,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportCredentialStaleInput {
    pub vault_id: String,
    pub entry_id: String,
    pub code: StaleReasonCode,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentRegistrationResult {
    Pending {
        agent_id: String,
    },
    Active {
        agent_id: String,
        name: Option<String>,
    },
    Deactivated {
        agent_id: String,
    },
    InvalidKey,
    Unreachable {
        error: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RegistrationBody {
    pub agent_id: String,
    pub name: Option<String>,
    pub status: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialRequestBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_reason: Option<&'a EncryptedReasonEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_methods: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_discovery_binding: Option<bool>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GrantStatus {
    Pending,
    Active,
    Denied,
    Revoked,
    Expired,
    Consumed,
    /// Replaced by another grant of this Agent, such as an approved upgrade request.
    Superseded,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum GrantRequestType {
    Enrollment,
    AccessRequest,
    /// Asks to widen the active grant named by `upgrades_grant_id`.
    UpgradeRequest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GrantStatusResponse {
    pub grant_id: String,
    pub status: GrantStatus,
    pub expires_at: Option<String>,
    pub query_limit: Option<u32>,
    pub created: Option<bool>,
    pub poll_interval_ms: Option<u64>,
    pub max_wait_ms: Option<u64>,
    pub request_type: Option<GrantRequestType>,
    pub upgrades_grant_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentVaultDiscoveryEnvelope {
    pub protocol_version: u16,
    pub organization_id: String,
    pub vault_id: String,
    pub agent_id: String,
    pub vdk_version: u32,
    pub wrapped_vdk: X25519WrappedKey,
    pub manifest_revision: String,
    pub manifest_signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct X25519WrappedKey {
    pub descriptor: X25519WrapperDescriptor,
    pub encoded_sealed_key_package: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct X25519WrapperDescriptor {
    pub protocol_version: u16,
    pub wrapper_suite_id: String,
    pub purpose: String,
    pub scope: EnvelopeScopeContract,
    pub resource_revision: String,
    pub wrapped_key_version: u32,
    pub member_key_generation: Option<u32>,
    pub recipient_key_kind: String,
    pub recipient_key_version: u32,
    pub recipient_fingerprint: String,
    pub parent_descriptor_hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeScopeContract {
    pub organization_id: String,
    pub vault_id: String,
    pub entry_id: Option<String>,
    pub grant_or_request_id: Option<String>,
    pub agent_id: Option<String>,
    pub member_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultManifest {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    pub wrapper_suite_id: String,
    pub signature_suite_id: String,
    pub organization_id: String,
    pub vault_id: String,
    pub agent_id: String,
    pub agent_x25519_fingerprint: String,
    /// Frozen format only; the hybrid format names the Agent signing key below instead.
    #[serde(default)]
    pub agent_ed25519_fingerprint: Option<String>,
    #[serde(default)]
    pub agent_signing_key_suite_id: Option<String>,
    #[serde(default)]
    pub agent_signing_key_version: Option<u32>,
    #[serde(default)]
    pub agent_signing_key_fingerprint: Option<String>,
    pub vault_signing_public_key: String,
    pub vault_signing_key_fingerprint: String,
    pub manifest_signing_key_version: u32,
    pub vault_agent_message_public_key: String,
    pub vault_agent_message_key_fingerprint: String,
    /// Present exactly on successor manifests that publish the message key's suite.
    #[serde(default)]
    pub vault_agent_message_key_suite_id: Option<String>,
    pub agent_message_key_version: u32,
    pub vdk_version: u32,
    pub agent_wrapped_vdk_digest: String,
    pub manifest_revision: String,
    pub issued_at: String,
    pub minimum_agent_runtime_protocol: u16,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentVaultManifestItem {
    pub envelope: AgentVaultDiscoveryEnvelope,
    pub manifest: VaultManifest,
    /// The Vault's append-only signing key history, base generation first.
    #[serde(default)]
    pub vault_signing_key_chain: Vec<VaultSigningKeyChainItem>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentVaultManifestsResponse {
    pub agent_access_epoch: u32,
    pub items: Vec<AgentVaultManifestItem>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentDiscoveryEnvelopeDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    pub purpose: String,
    pub scope: EnvelopeScopeContract,
    pub resource_revision: String,
    pub key_version: u32,
    pub member_key_generation: Option<u32>,
    pub binding: EmptyEnvelopeBinding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EmptyEnvelopeBinding {}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentDiscoveryEnvelope {
    pub descriptor: AgentDiscoveryEnvelopeDescriptor,
    pub encoded_suite_payload: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum AgentDiscoverySyncItem {
    #[serde(rename = "head")]
    Head {
        entry_id: String,
        agent_discovery_revision: String,
        agent_discovery: AgentDiscoveryEnvelope,
    },
    #[serde(rename = "tombstone")]
    Tombstone {
        entry_id: String,
        agent_discovery_revision: Option<String>,
        agent_discovery: Option<AgentDiscoveryEnvelope>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentDiscoverySnapshotResponse {
    pub snapshot_base_sequence: String,
    pub items: Vec<AgentDiscoverySyncItem>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentDiscoveryDeltaResponse {
    pub delta_upper_bound: String,
    pub applied_through_sequence: String,
    pub items: Vec<AgentDiscoverySyncItem>,
    pub continuation_cursor: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentDiscoverySnapshotBody<'a> {
    pub vault_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentDiscoveryDeltaBody<'a> {
    pub vault_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_sequence: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation_cursor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EncryptionKeyRotationBody<'a> {
    pub wrapper_suite_id: &'a str,
    pub public_key: &'a str,
    pub key_binding_signature: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_suite_id: Option<&'a str>,
}

/// Backend view of the Agent's registered encryption key. `previous_key_envelope_count` is the
/// number of envelopes that still address the replaced key; the replaced private key is
/// deleted locally only when it is zero.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentEncryptionKeyStatus {
    pub wrapper_suite_id: String,
    pub key_version: u32,
    pub key_fingerprint: String,
    /// Counted by the Vault replica on `GET`; the registering `POST` does not report it.
    #[serde(default)]
    pub previous_key_envelope_count: Option<u64>,
}

/// The hybrid signing key (generation 2) with the Ed25519 continuity signature over it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SigningKeyPublicationBody<'a> {
    pub signature_suite_id: &'a str,
    pub key_version: u32,
    pub public_key: &'a str,
    pub continuity_signature: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SigningKeyRotationBody<'a> {
    pub signing_key: SigningKeyPublicationBody<'a>,
}

/// Backend view of the Agent's request signing key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AgentSigningKeyStatus {
    pub signature_suite_id: String,
    pub key_version: u32,
    pub key_fingerprint: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct StartBrowserPairingBody<'a> {
    pub hostname: &'a str,
    pub pairing_id: &'a str,
    pub encryption_public_key: &'a str,
    pub signing_public_key: &'a str,
    pub signing_key: SigningKeyPublicationBody<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r#type: Option<&'a str>,
    pub key_protection: &'a str,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StartBrowserPairingResponse {
    pub pairing_id: String,
    pub approval_url: String,
    pub expires_at: String,
    pub poll_interval_milliseconds: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserPairingCredentialEnvelopeResponse {
    pub suite: String,
    pub kem_ciphertext: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserPairingStatusResponse {
    pub status: String,
    pub organization_id: Option<String>,
    pub agent_id: Option<String>,
    pub api_key_id: Option<String>,
    pub credential: Option<BrowserPairingCredentialEnvelopeResponse>,
    pub display_name: Option<String>,
    pub r#type: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct StaleRequestBody {
    pub code: StaleReasonCode,
}

#[cfg(test)]
mod tests {
    use super::{
        AgentDiscoverySnapshotResponse, AgentVaultManifestsResponse, CredentialAccess,
        CredentialCiphertext, CredentialGrantType, GrantRequestType, GrantStatus,
        GrantStatusResponse,
    };

    const GRANTED: &str = r#"{
        "access":"granted",
        "organizationId":"organization",
        "vaultId":"vault",
        "grantId":"grant",
        "agentId":"agent",
        "entryId":"entry",
        "approvedMethods":"get, exec, inject",
        "label":"Example",
        "grantEnvelopeRevision":"3",
        "entryRevision":"12",
        "protocolVersion":2,
        "algorithmSuite":1,
        "grantKeyVersion":4,
        "memberKeyGeneration":5,
        "recipientAgentKeyVersion":6,
        "fieldIds":["password","username"],
        "ciphertext":"ciphertext",
        "nonce":"nonce",
        "agentWrappedGrantDek":"wrapped",
        "agentWrapperSuite":1,
        "agentKeyFingerprint":"fingerprint",
        "envelopeExpiresAt":null,
        "envelopeRemainingUses":5,
        "urlDomain":"example.com"
    }"#;

    #[test]
    fn granted_rejects_the_superseded_flat_v2_contract() {
        assert!(serde_json::from_str::<CredentialAccess>(GRANTED).is_err());
    }

    #[test]
    fn approved_methods_decode_the_grant_methods_v1_cases() {
        let cases: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/grant-methods/v1/cases.json"
        ))
        .expect("cases");
        let registry: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/grant-methods/v1/registry.json"
        ))
        .expect("registry");
        assert_eq!(
            registry["credentialDeliveryMask"],
            palladin_crypto::grant_methods::CREDENTIAL_DELIVERY_MASK
        );
        assert_eq!(
            registry["grantTypes"]["full"]["allowedMask"],
            palladin_crypto::grant_methods::FULL_GRANT_MASK
        );
        let decode = |case: &serde_json::Value| {
            let grant_type = match case["grantType"].as_str() {
                Some("granular") => CredentialGrantType::Granular,
                Some("full") => CredentialGrantType::Full,
                _ => return None,
            };
            let bits = u16::try_from(case["approvedMethods"].as_u64()?).ok()?;
            Some(super::approved_methods_for::<serde_json::Error>(grant_type, bits).is_ok())
        };
        for case in cases["valid"].as_array().expect("valid") {
            assert_eq!(decode(case), Some(true), "{}", case["id"]);
        }
        // The remaining invalid cases are request or delivery-policy failures that
        // palladin-crypto rejects before it opens any payload.
        for id in [
            "zero-mask",
            "unregistered-bit-64",
            "unregistered-bit-64-full",
            "call-in-granular",
        ] {
            let case = cases["invalid"]
                .as_array()
                .expect("invalid")
                .iter()
                .find(|case| case["id"] == id)
                .expect(id);
            assert_eq!(decode(case), Some(false), "{id}");
        }
    }

    #[test]
    fn approved_methods_follow_the_grant_methods_registry() {
        let granted = |grant_type, approved: serde_json::Value| {
            let mut value = granted_granular_json();
            value["approvedMethods"] = approved;
            if grant_type == CredentialGrantType::Full {
                value["grantType"] = serde_json::json!("full");
                value["grantEnvelope"] = serde_json::Value::Null;
                value["agentWrappedVaultKey"] = serde_json::json!({
                    "wrappedVaultKey": {
                        "descriptor": {
                            "protocolVersion": 2, "wrapperSuiteId": "palladin-x25519-sealed-box-v1",
                            "purpose": "agentVaultKey",
                            "scope": {"organizationId": "o", "vaultId": "v"},
                            "resourceRevision": "1", "wrappedKeyVersion": 1,
                            "recipientKeyKind": "agentEncryption", "recipientKeyVersion": 1,
                            "recipientFingerprint": "f"
                        },
                        "encodedSealedKeyPackage": "k"
                    },
                    "vaultSigningKeyVersion": 1, "vaultSigningKeyFingerprint": "f",
                    "producerSignature": "s"
                });
                let entry_scope =
                    serde_json::json!({"organizationId": "o", "vaultId": "v", "entryId": "e"});
                value["entryKey"] = serde_json::json!({
                    "descriptor": {
                        "protocolVersion": 2, "cryptoSuiteId": "palladin-vault-xchacha-v1",
                        "purpose": "entryDekByVaultKey", "scope": entry_scope.clone(),
                        "resourceRevision": "1", "keyVersion": 1, "memberKeyGeneration": 1,
                        "binding": {"wrappingVaultKeyVersion": 1}
                    },
                    "encodedSuitePayload": "e"
                });
                value["memberSecret"] = serde_json::json!({
                    "descriptor": {
                        "protocolVersion": 2, "cryptoSuiteId": "palladin-vault-xchacha-v1",
                        "purpose": "memberSecret", "scope": entry_scope,
                        "resourceRevision": "1", "keyVersion": 1, "memberKeyGeneration": 1,
                        "binding": {"operation": 2}
                    },
                    "encodedSuitePayload": "m"
                });
            }
            serde_json::from_value::<CredentialAccess>(value)
        };
        for approved in [1_u16, 7, 16, 17, 21, 32, 48, 55] {
            assert!(
                matches!(
                    granted(CredentialGrantType::Granular, approved.into()),
                    Ok(CredentialAccess::Granted { approved_methods, .. }) if approved_methods == approved
                ),
                "granular {approved}"
            );
        }
        for approved in [9_u16, 15, 63] {
            assert!(
                matches!(
                    granted(CredentialGrantType::Full, approved.into()),
                    Ok(CredentialAccess::Granted { approved_methods, .. }) if approved_methods == approved
                ),
                "FULL {approved}"
            );
        }
        for approved in [0_u16, 8, 9, 64, 65, 127] {
            assert!(
                granted(CredentialGrantType::Granular, approved.into()).is_err(),
                "granular {approved}"
            );
        }
        for approved in [0_u16, 8, 64, 127] {
            assert!(
                granted(CredentialGrantType::Full, approved.into()).is_err(),
                "FULL {approved}"
            );
        }
        for named in ["get", "get, exec, inject", "hermes"] {
            assert!(granted(CredentialGrantType::Granular, named.into()).is_err());
        }
    }

    #[test]
    fn granted_rejects_legacy_or_incomplete_envelopes() {
        let legacy = r#"{"access":"granted","entryId":"entry","label":"Example","urlDomain":null,"ciphertext":"ciphertext","nonce":"nonce","wrappedDek":"wrapped"}"#;
        assert!(serde_json::from_str::<CredentialAccess>(legacy).is_err());

        let unknown = GRANTED.replace(
            r#""urlDomain":"example.com""#,
            r#""urlDomain":"example.com","legacyField":"rejected""#,
        );
        assert!(serde_json::from_str::<CredentialAccess>(&unknown).is_err());
    }

    #[test]
    fn pending_accepts_the_backend_record_shape_without_weakening_the_union() {
        let pending = r#"{
            "access":"pending","organizationId":null,"vaultId":null,"agentId":null,
            "agentAccessEpoch":null,"approvedMethods":null,"entryId":null,
            "grantType":null,"deliveryPolicy":null,"expiresAt":null,
            "grantEnvelope":null,"agentWrappedVaultKey":null,"entryKey":null,
            "memberSecret":null,
            "grantId":"77777777-7777-4777-8777-777777777777","created":true,
            "pollIntervalMs":30000,"maxWaitMs":180000
        }"#;
        assert!(matches!(
            serde_json::from_str::<CredentialAccess>(pending).expect("pending"),
            CredentialAccess::Pending {
                created: Some(true),
                ..
            }
        ));

        let confused = pending.replace(
            r#""organizationId":null"#,
            r#""organizationId":"organization""#,
        );
        assert!(serde_json::from_str::<CredentialAccess>(&confused).is_err());

        let confused = pending.replace(
            r#""expiresAt":null"#,
            r#""expiresAt":"2026-08-28T12:00:00Z""#,
        );
        assert!(serde_json::from_str::<CredentialAccess>(&confused).is_err());
    }

    /// A refusal or pending answer as the backend writes it, with its empty delivery fields.
    fn backend_answer(fields: serde_json::Value) -> Result<CredentialAccess, serde_json::Error> {
        let mut answer = serde_json::json!({
            "organizationId": null, "vaultId": null, "agentId": null, "agentAccessEpoch": null,
            "approvedMethods": null, "entryId": null, "grantType": null, "deliveryPolicy": null,
            "expiresAt": null, "grantEnvelope": null, "agentWrappedVaultKey": null,
            "entryKey": null, "memberSecret": null, "grantId": null, "created": null,
            "pollIntervalMs": null, "maxWaitMs": null
        });
        for (name, value) in fields.as_object().expect("fields") {
            answer[name] = value.clone();
        }
        serde_json::from_value(answer)
    }

    const REQUEST: &str = "77777777-7777-4777-8777-777777777777";
    const CURRENT: &str = "66666666-6666-4666-8666-666666666666";

    #[test]
    fn upgrade_answers_name_the_request_and_the_grant_it_widens() {
        assert_eq!(
            backend_answer(serde_json::json!({
                "access": "pending", "grantId": REQUEST, "created": true,
                "upgradesGrantId": CURRENT
            }))
            .expect("pending upgrade"),
            CredentialAccess::Pending {
                grant_id: REQUEST.to_owned(),
                created: Some(true),
                poll_interval_ms: None,
                max_wait_ms: None,
                upgrades_grant_id: Some(CURRENT.to_owned()),
            }
        );
        assert_eq!(
            backend_answer(serde_json::json!({
                "access": "denied", "grantId": REQUEST, "upgradesGrantId": CURRENT
            }))
            .expect("denied upgrade"),
            CredentialAccess::UpgradeDenied {
                grant_id: REQUEST.to_owned(),
                upgrades_grant_id: CURRENT.to_owned(),
            }
        );
        assert_eq!(
            backend_answer(serde_json::json!({ "access": "denied" })).expect("denied"),
            CredentialAccess::Denied
        );
        for confused in [
            serde_json::json!({ "access": "denied", "grantId": REQUEST }),
            serde_json::json!({ "access": "denied", "upgradesGrantId": CURRENT }),
            serde_json::json!({ "access": "revoked", "upgradesGrantId": CURRENT }),
        ] {
            assert!(backend_answer(confused).is_err());
        }
    }

    #[test]
    fn a_method_denial_tells_a_granular_grant_from_a_full_grant() {
        assert_eq!(
            backend_answer(serde_json::json!({
                "access": "method-not-allowed", "approvedMethods": 2, "grantId": CURRENT
            }))
            .expect("granular denial"),
            CredentialAccess::MethodNotAllowed {
                grant_id: Some(CURRENT.to_owned()),
                approved_methods: Some(2),
            }
        );
        assert_eq!(
            backend_answer(serde_json::json!({ "access": "method-not-allowed" }))
                .expect("legacy denial"),
            CredentialAccess::MethodNotAllowed {
                grant_id: None,
                approved_methods: None,
            }
        );
        assert_eq!(
            backend_answer(serde_json::json!({
                "access": "method-not-allowed", "approvedMethods": 3, "grantId": CURRENT,
                "code": "full-grant-method-not-allowed"
            }))
            .expect("FULL denial"),
            CredentialAccess::FullGrantMethodNotAllowed {
                grant_id: CURRENT.to_owned(),
            }
        );
        for confused in [
            serde_json::json!({ "access": "method-not-allowed", "code": "other" }),
            serde_json::json!({
                "access": "method-not-allowed", "code": "full-grant-method-not-allowed"
            }),
            serde_json::json!({ "access": "method-not-allowed", "entryId": "entry" }),
        ] {
            assert!(backend_answer(confused).is_err());
        }
    }

    #[test]
    fn a_grant_status_names_a_superseded_grant_and_an_upgrade_request() {
        let status: GrantStatusResponse = serde_json::from_value(serde_json::json!({
            "grantId": REQUEST, "status": "superseded", "expiresAt": null, "queryLimit": null
        }))
        .expect("superseded");
        assert_eq!(status.status, GrantStatus::Superseded);
        let requested: GrantStatusResponse = serde_json::from_value(serde_json::json!({
            "grantId": REQUEST, "status": "pending", "requestType": "upgradeRequest",
            "upgradesGrantId": CURRENT
        }))
        .expect("upgrade request");
        assert_eq!(
            requested.request_type,
            Some(GrantRequestType::UpgradeRequest)
        );
        assert_eq!(requested.upgrades_grant_id.as_deref(), Some(CURRENT));
    }

    fn granted_granular_json() -> serde_json::Value {
        let scope = serde_json::json!({
            "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
            "vaultId": "11112222-3333-4444-8555-666677778888",
            "entryId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "grantOrRequestId": "12345678-1234-4234-8234-1234567890ab",
            "agentId": "fedcba98-7654-4321-8765-abcdefabcdef"
        });
        serde_json::json!({
            "access": "granted",
            "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
            "vaultId": "11112222-3333-4444-8555-666677778888",
            "grantId": "12345678-1234-4234-8234-1234567890ab",
            "agentId": "fedcba98-7654-4321-8765-abcdefabcdef",
            "agentAccessEpoch": 1,
            "approvedMethods": 4,
            "entryId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "grantType": "granular",
            "deliveryPolicy": "standard",
            "expiresAt": null,
            "grantEnvelope": {
                "descriptor": {
                    "protocolVersion": 2,
                    "cryptoSuiteId": "palladin-vault-xchacha-v1",
                    "purpose": "grantPayload",
                    "scope": scope.clone(),
                    "resourceRevision": "1",
                    "keyVersion": 1,
                    "memberKeyGeneration": 1,
                    "binding": {
                        "entryRevision": "1",
                        "wrapperSuiteId": "palladin-x25519-sealed-box-v1",
                        "recipientKeyVersion": 1,
                        "recipientKeyFingerprint": "fingerprint",
                        "approvedMethods": 4,
                        "deliveryPolicy": 0,
                        "fieldSetCommitment": "commitment",
                        "expiresAt": null,
                        "remainingUses": 1
                    }
                },
                "encodedSuitePayload": "payload",
                "wrappedGrantDek": {
                    "descriptor": {
                        "protocolVersion": 2,
                        "wrapperSuiteId": "palladin-x25519-sealed-box-v1",
                        "purpose": "grantDek",
                        "scope": scope,
                        "resourceRevision": "1",
                        "wrappedKeyVersion": 1,
                        "memberKeyGeneration": 1,
                        "recipientKeyKind": "agentEncryption",
                        "recipientKeyVersion": 1,
                        "recipientFingerprint": "fingerprint",
                        "parentDescriptorHash": "hash"
                    },
                    "encodedSealedKeyPackage": "wrapped"
                },
                "fieldIds": ["credential.username"]
            },
            "created": null,
            "pollIntervalMs": null,
            "maxWaitMs": null
        })
    }

    #[test]
    fn granted_accepts_current_backend_named_enums() {
        let granted = granted_granular_json();

        let mut bound = granted.clone();
        bound["injectDiscoveryBinding"] = serde_json::json!({
            "entryRevision": "2", "agentDiscoveryRevision": "1", "futureMetadata": true
        });
        let CredentialAccess::Granted {
            inject_discovery_binding: Some(binding),
            ..
        } = serde_json::from_value::<CredentialAccess>(bound).expect("additive API metadata")
        else {
            panic!("expected bound grant")
        };
        assert_eq!(binding.entry_revision, "2");
        assert_eq!(binding.agent_discovery_revision.as_deref(), Some("1"));

        assert!(matches!(
            serde_json::from_value::<CredentialAccess>(granted).expect("current granted response"),
            CredentialAccess::Granted {
                approved_methods: 4,
                ..
            }
        ));
    }

    #[test]
    fn full_granted_requires_a_disjoint_complete_material_set() {
        let entry_scope = serde_json::json!({
            "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
            "vaultId": "11112222-3333-4444-8555-666677778888",
            "entryId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "grantOrRequestId": null,
            "agentId": null,
            "memberId": null
        });
        // key-wrapper v1 omits absent wrapper fields; an explicit null is malformed.
        let wrapper_scope = serde_json::json!({
            "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
            "vaultId": "11112222-3333-4444-8555-666677778888",
            "grantOrRequestId": "12345678-1234-4234-8234-1234567890ab",
            "agentId": "fedcba98-7654-4321-8765-abcdefabcdef"
        });
        let mut granted = serde_json::json!({
            "access": "granted",
            "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
            "vaultId": "11112222-3333-4444-8555-666677778888",
            "grantId": "12345678-1234-4234-8234-1234567890ab",
            "agentId": "fedcba98-7654-4321-8765-abcdefabcdef",
            "agentAccessEpoch": 7,
            "approvedMethods": 1,
            "entryId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "grantType": "full",
            "deliveryPolicy": "standard",
            "expiresAt": null,
            "agentWrappedVaultKey": {
                "wrappedVaultKey": {
                    "descriptor": {
                        "protocolVersion": 2,
                        "wrapperSuiteId": "palladin-x25519-sealed-box-v1",
                        "purpose": "agentVaultKey",
                        "scope": wrapper_scope,
                        "resourceRevision": "7",
                        "wrappedKeyVersion": 3,
                        "recipientKeyKind": "agentEncryption",
                        "recipientKeyVersion": 2,
                        "recipientFingerprint": "fingerprint"
                    },
                    "encodedSealedKeyPackage": "wrapped-vault-key"
                },
                "vaultSigningKeyVersion": 5,
                "vaultSigningKeyFingerprint": "signing-fingerprint",
                "producerSignature": "producer-signature"
            },
            "entryKey": {
                "descriptor": {
                    "protocolVersion": 2,
                    "cryptoSuiteId": "palladin-vault-xchacha-v1",
                    "purpose": "entryDekByVaultKey",
                    "scope": entry_scope.clone(),
                    "resourceRevision": "1",
                    "keyVersion": 4,
                    "memberKeyGeneration": 5,
                    "binding": { "wrappingVaultKeyVersion": 3 }
                },
                "encodedSuitePayload": "entry-key"
            },
            "memberSecret": {
                "descriptor": {
                    "protocolVersion": 2,
                    "cryptoSuiteId": "palladin-vault-xchacha-v1",
                    "purpose": "memberSecret",
                    "scope": entry_scope,
                    "resourceRevision": "9",
                    "keyVersion": 4,
                    "memberKeyGeneration": 5,
                    "binding": { "operation": 2 }
                },
                "encodedSuitePayload": "member-secret"
            }
        });

        assert!(matches!(
            serde_json::from_value::<CredentialAccess>(granted.clone())
                .expect("complete FULL response"),
            CredentialAccess::Granted {
                grant_type: CredentialGrantType::Full,
                material: CredentialCiphertext::Full { .. },
                ..
            }
        ));

        let mut named_operation = granted.clone();
        named_operation["memberSecret"]["descriptor"]["binding"]["operation"] =
            serde_json::json!("updated");
        assert!(matches!(
            serde_json::from_value::<CredentialAccess>(named_operation)
                .expect("FULL response with the backend enum wire format"),
            CredentialAccess::Granted {
                grant_type: CredentialGrantType::Full,
                material: CredentialCiphertext::Full { .. },
                ..
            }
        ));

        let mut unknown_operation = granted.clone();
        unknown_operation["memberSecret"]["descriptor"]["binding"]["operation"] =
            serde_json::json!("rotated");
        assert!(serde_json::from_value::<CredentialAccess>(unknown_operation).is_err());
        let mut missing_expiry = granted.clone();
        missing_expiry
            .as_object_mut()
            .expect("FULL response object")
            .remove("expiresAt");
        assert!(serde_json::from_value::<CredentialAccess>(missing_expiry).is_err());

        granted
            .as_object_mut()
            .expect("FULL response object")
            .insert(
                "grantEnvelope".to_owned(),
                serde_json::json!({
                    "descriptor": {
                        "protocolVersion": 2,
                        "cryptoSuiteId": "palladin-vault-xchacha-v1",
                        "purpose": "grantPayload",
                        "scope": {
                            "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
                            "vaultId": "11112222-3333-4444-8555-666677778888",
                            "entryId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                            "grantOrRequestId": "12345678-1234-4234-8234-1234567890ab",
                            "agentId": "fedcba98-7654-4321-8765-abcdefabcdef",
                            "memberId": null
                        },
                        "resourceRevision": "1",
                        "keyVersion": 1,
                        "memberKeyGeneration": 1,
                        "binding": {
                            "entryRevision": "1",
                            "wrapperSuiteId": "palladin-x25519-sealed-box-v1",
                            "recipientKeyVersion": 2,
                            "recipientKeyFingerprint": "fingerprint",
                            "approvedMethods": 1,
                            "deliveryPolicy": 0,
                            "fieldSetCommitment": "commitment",
                            "expiresAt": null,
                            "remainingUses": null
                        }
                    },
                    "encodedSuitePayload": "payload",
                    "wrappedGrantDek": {
                        "descriptor": {
                            "protocolVersion": 2,
                            "wrapperSuiteId": "palladin-x25519-sealed-box-v1",
                            "purpose": "grantDek",
                            "scope": {
                                "organizationId": "00112233-4455-4677-8899-aabbccddeeff",
                                "vaultId": "11112222-3333-4444-8555-666677778888",
                                "entryId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                                "grantOrRequestId": "12345678-1234-4234-8234-1234567890ab",
                                "agentId": "fedcba98-7654-4321-8765-abcdefabcdef",
                                "memberId": null
                            },
                            "resourceRevision": "1",
                            "wrappedKeyVersion": 1,
                            "memberKeyGeneration": 1,
                            "recipientKeyKind": "agentEncryption",
                            "recipientKeyVersion": 2,
                            "recipientFingerprint": "fingerprint",
                            "parentDescriptorHash": "hash"
                        },
                        "encodedSealedKeyPackage": "wrapped-grant-dek"
                    },
                    "fieldIds": ["key.value"]
                }),
            );
        assert!(serde_json::from_value::<CredentialAccess>(granted).is_err());
    }

    #[test]
    fn discovery_snapshot_contract_cannot_embed_entry_history() {
        let snapshot = serde_json::json!({
            "snapshotBaseSequence":"10",
            "items":[],
            "nextCursor":null,
            "history":[{"entryId":"secret-history"}]
        });

        assert!(serde_json::from_value::<AgentDiscoverySnapshotResponse>(snapshot).is_err());
    }

    #[test]
    fn manifest_list_requires_the_authenticated_agent_access_epoch_wrapper() {
        let response = serde_json::from_str::<AgentVaultManifestsResponse>(
            r#"{"agentAccessEpoch":7,"items":[]}"#,
        )
        .expect("current manifest response");
        assert_eq!(response.agent_access_epoch, 7);

        for rejected in [
            r#"{"items":[]}"#,
            r#"{"agentAccessEpoch":7,"items":[],"nextCursor":null}"#,
        ] {
            assert!(serde_json::from_str::<AgentVaultManifestsResponse>(rejected).is_err());
        }
    }
}
