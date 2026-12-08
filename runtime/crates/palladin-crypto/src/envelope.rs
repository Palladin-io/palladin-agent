use std::collections::BTreeMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretSlice};
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    AgentEncryptionKeys, CryptoError, EncodedSuitePayload, EnvelopeBinding, EnvelopeDescriptor,
    EnvelopePurpose, EnvelopeScope, InstantBinding, RecipientKeyKind, SecretBytes,
    SignatureProfile, SigningKeyPublication, VAULT_XCHACHA_V1, WrapperContext, WrapperPurpose,
    WrapperSuite, XChaChaVaultSuite, compute_field_set_commitment, verify_vault_producer_signature,
};

const GRANT_PAYLOAD_PURPOSE: u16 = 10;
const MEMBER_SECRET_PURPOSE: u16 = 6;
const ENTRY_DEK_BY_VAULT_KEY_PURPOSE: u16 = 8;

#[derive(Deserialize)]
#[serde(untagged)]
enum ProtocolCodeWire {
    Numeric(u16),
    Named(String),
}

fn deserialize_protocol_code<'de, D>(
    deserializer: D,
    expected_name: &str,
    expected_code: u16,
) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    match ProtocolCodeWire::deserialize(deserializer)? {
        ProtocolCodeWire::Numeric(value) => Ok(value),
        ProtocolCodeWire::Named(value) if value == expected_name => Ok(expected_code),
        ProtocolCodeWire::Named(_) => Err(de::Error::custom("unsupported protocol enum value")),
    }
}

/// key-wrapper v1 `absentFields`: an absent field is omitted, an explicit `null` is malformed.
pub(crate) fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn deserialize_wrapper_scope<'de, D>(deserializer: D) -> Result<GrantEnvelopeScope, D::Error>
where
    D: Deserializer<'de>,
{
    let scope = Map::<String, Value>::deserialize(deserializer)?;
    if scope.values().any(Value::is_null) {
        return Err(de::Error::custom("explicit null in a key-wrapper scope"));
    }
    serde_json::from_value(Value::Object(scope)).map_err(de::Error::custom)
}

fn deserialize_grant_payload_purpose<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_protocol_code(deserializer, "grantPayload", GRANT_PAYLOAD_PURPOSE)
}

fn deserialize_grant_dek_purpose<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_protocol_code(deserializer, "grantDek", WrapperPurpose::GrantDek as u16)
}

fn deserialize_agent_vault_key_purpose<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_protocol_code(
        deserializer,
        "agentVaultKey",
        WrapperPurpose::AgentVaultKey as u16,
    )
}

fn deserialize_entry_dek_purpose<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_protocol_code(
        deserializer,
        "entryDekByVaultKey",
        ENTRY_DEK_BY_VAULT_KEY_PURPOSE,
    )
}

fn deserialize_member_secret_purpose<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_protocol_code(deserializer, "memberSecret", MEMBER_SECRET_PURPOSE)
}

fn deserialize_entry_operation<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    let operation = match ProtocolCodeWire::deserialize(deserializer)? {
        ProtocolCodeWire::Numeric(value) => value,
        ProtocolCodeWire::Named(value) => match value.as_str() {
            "created" => 1,
            "updated" => 2,
            "archived" => 3,
            "restored" => 4,
            "deleted" => 5,
            _ => return Err(de::Error::custom("unsupported entry operation")),
        },
    };

    (1..=5)
        .contains(&operation)
        .then_some(operation)
        .ok_or_else(|| de::Error::custom("unsupported entry operation"))
}
fn deserialize_agent_recipient_kind<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_protocol_code(
        deserializer,
        "agentEncryption",
        RecipientKeyKind::AgentEncryption as u16,
    )
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptedCredential {
    pub descriptor: GrantEnvelopeDescriptor,
    pub encoded_suite_payload: String,
    pub wrapped_grant_dek: WrappedGrantDek,
    pub field_ids: Vec<String>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentWrappedVaultKey {
    pub wrapped_vault_key: AgentVaultKeyWrapper,
    pub vault_signing_key_version: u32,
    pub vault_signing_key_fingerprint: String,
    /// Successor format only; absent on the frozen Ed25519 format.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub signature_suite_id: Option<String>,
    pub producer_signature: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedAgentWrappedVaultKey<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_suite_id: Option<&'a str>,
    vault_signing_key_version: u32,
    vault_signing_key_fingerprint: &'a str,
    wrapped_vault_key: Value,
}

/// The wrapper as its producer signed it. The successor format omits every absent descriptor
/// field and unselected scope identifier (key-wrapper v1 `absentFields`). The frozen Ed25519 format
/// keeps the transcript every stored wrapper was signed over: those fields written as `null`
/// (client-signing-keys v1 `frozenCanonicalization`), although the wire never carries a `null`.
fn signed_wrapper(wrapper: &AgentVaultKeyWrapper, frozen: bool) -> Result<Value, CryptoError> {
    let mut value = serde_json::to_value(wrapper).map_err(|_| CryptoError::InvalidEncoding)?;
    if frozen {
        return Ok(value);
    }
    let descriptor = value
        .get_mut("descriptor")
        .and_then(Value::as_object_mut)
        .ok_or(CryptoError::InvalidEncoding)?;
    descriptor.retain(|_, field| !field.is_null());
    descriptor
        .get_mut("scope")
        .and_then(Value::as_object_mut)
        .ok_or(CryptoError::InvalidEncoding)?
        .retain(|_, field| !field.is_null());
    Ok(value)
}

impl AgentWrappedVaultKey {
    /// RFC 8785 bytes of the object without `producerSignature`, as its producer signed it.
    pub fn producer_canonical(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let wrapped_vault_key =
            signed_wrapper(&self.wrapped_vault_key, self.signature_suite_id.is_none())?;
        serde_jcs::to_vec(&UnsignedAgentWrappedVaultKey {
            signature_suite_id: self.signature_suite_id.as_deref(),
            vault_signing_key_version: self.vault_signing_key_version,
            vault_signing_key_fingerprint: &self.vault_signing_key_fingerprint,
            wrapped_vault_key,
        })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::InvalidEncoding)
    }
}

/// Verifies the producer signature with the pinned Vault signing key of the FULL grant's Vault.
pub fn verify_agent_wrapped_vault_key_producer(
    value: &AgentWrappedVaultKey,
    vault_signing_key: &SigningKeyPublication,
) -> Result<(), CryptoError> {
    verify_vault_producer_signature(
        vault_signing_key,
        SignatureProfile::AgentWrappedVaultKey,
        value.signature_suite_id.as_deref(),
        value.vault_signing_key_version,
        &value.vault_signing_key_fingerprint,
        &value.producer_signature,
        &value.producer_canonical()?,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentVaultKeyWrapper {
    pub descriptor: AgentVaultKeyWrapperDescriptor,
    pub encoded_sealed_key_package: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentVaultKeyWrapperDescriptor {
    pub protocol_version: u16,
    pub wrapper_suite_id: String,
    #[serde(deserialize_with = "deserialize_agent_vault_key_purpose")]
    pub purpose: u16,
    #[serde(deserialize_with = "deserialize_wrapper_scope")]
    pub scope: GrantEnvelopeScope,
    pub resource_revision: String,
    pub wrapped_key_version: u32,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub member_key_generation: Option<u32>,
    #[serde(deserialize_with = "deserialize_agent_recipient_kind")]
    pub recipient_key_kind: u16,
    pub recipient_key_version: u32,
    pub recipient_fingerprint: String,
    #[serde(default, deserialize_with = "deserialize_present")]
    pub parent_descriptor_hash: Option<String>,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultEntryKeyEnvelope {
    pub descriptor: VaultEntryKeyDescriptor,
    pub encoded_suite_payload: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultEntryKeyDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    #[serde(deserialize_with = "deserialize_entry_dek_purpose")]
    pub purpose: u16,
    pub scope: GrantEnvelopeScope,
    pub resource_revision: String,
    pub key_version: u32,
    pub member_key_generation: Option<u32>,
    pub binding: VaultKeyBinding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultKeyBinding {
    pub wrapping_vault_key_version: u32,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberSecretEnvelope {
    pub descriptor: MemberSecretDescriptor,
    pub encoded_suite_payload: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberSecretDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    #[serde(deserialize_with = "deserialize_member_secret_purpose")]
    pub purpose: u16,
    pub scope: GrantEnvelopeScope,
    pub resource_revision: String,
    pub key_version: u32,
    pub member_key_generation: Option<u32>,
    pub binding: MemberSecretBinding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberSecretBinding {
    #[serde(deserialize_with = "deserialize_entry_operation")]
    pub operation: u16,
}

impl std::fmt::Debug for AgentWrappedVaultKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AgentWrappedVaultKey([REDACTED])")
    }
}

impl std::fmt::Debug for AgentVaultKeyWrapper {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AgentVaultKeyWrapper([REDACTED])")
    }
}

impl std::fmt::Debug for VaultEntryKeyEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("VaultEntryKeyEnvelope([REDACTED])")
    }
}

impl std::fmt::Debug for MemberSecretEnvelope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MemberSecretEnvelope([REDACTED])")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WrappedGrantDek {
    pub descriptor: WrappedGrantDekDescriptor,
    pub encoded_sealed_key_package: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WrappedGrantDekDescriptor {
    pub protocol_version: u16,
    pub wrapper_suite_id: String,
    #[serde(deserialize_with = "deserialize_grant_dek_purpose")]
    pub purpose: u16,
    pub scope: GrantEnvelopeScope,
    pub resource_revision: String,
    pub wrapped_key_version: u32,
    pub member_key_generation: Option<u32>,
    #[serde(deserialize_with = "deserialize_agent_recipient_kind")]
    pub recipient_key_kind: u16,
    pub recipient_key_version: u32,
    pub recipient_fingerprint: String,
    pub parent_descriptor_hash: Option<String>,
}

impl WrappedGrantDek {
    pub fn from_context(context: &WrapperContext, sealed_key_package: &[u8]) -> Self {
        Self {
            descriptor: WrappedGrantDekDescriptor {
                protocol_version: context.protocol_version,
                wrapper_suite_id: context.wrapper_suite_id.clone(),
                purpose: context.purpose as u16,
                scope: GrantEnvelopeScope {
                    organization_id: format_uuid(context.scope.organization_id),
                    vault_id: format_uuid(context.scope.vault_id),
                    entry_id: context.scope.entry_id.map(format_uuid),
                    grant_or_request_id: context.scope.grant_or_request_id.map(format_uuid),
                    agent_id: context.scope.agent_id.map(format_uuid),
                    member_id: context.scope.member_id.map(format_uuid),
                },
                resource_revision: context.resource_revision.to_string(),
                wrapped_key_version: context.wrapped_key_version,
                member_key_generation: context.member_key_generation,
                recipient_key_kind: context.recipient_key_kind as u16,
                recipient_key_version: context.recipient_key_version,
                recipient_fingerprint: URL_SAFE_NO_PAD.encode(context.recipient_fingerprint),
                parent_descriptor_hash: context
                    .parent_descriptor_hash
                    .map(|hash| URL_SAFE_NO_PAD.encode(hash)),
            },
            encoded_sealed_key_package: URL_SAFE_NO_PAD.encode(sealed_key_package),
        }
    }
}

impl std::fmt::Debug for EncryptedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EncryptedCredential([REDACTED])")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantEnvelopeDescriptor {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    #[serde(deserialize_with = "deserialize_grant_payload_purpose")]
    pub purpose: u16,
    pub scope: GrantEnvelopeScope,
    pub resource_revision: String,
    pub key_version: u32,
    pub member_key_generation: Option<u32>,
    pub binding: GrantEnvelopeBinding,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantEnvelopeScope {
    pub organization_id: String,
    pub vault_id: String,
    pub entry_id: Option<String>,
    pub grant_or_request_id: Option<String>,
    pub agent_id: Option<String>,
    pub member_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantEnvelopeBinding {
    pub entry_revision: String,
    pub wrapper_suite_id: String,
    pub recipient_key_version: u32,
    pub recipient_key_fingerprint: String,
    pub approved_methods: u16,
    pub delivery_policy: u16,
    pub field_set_commitment: String,
    pub expires_at: Option<String>,
    pub remaining_uses: Option<u32>,
}

pub struct CredentialEnvelopeContext<'a> {
    pub organization_id: &'a str,
    pub vault_id: &'a str,
    pub grant_id: &'a str,
    pub agent_id: &'a str,
    pub entry_id: &'a str,
    pub approved_methods: u16,
    pub requested_vault_id: &'a str,
    pub requested_entry_id: &'a str,
    pub requested_method: u16,
}

pub struct FullCredentialEnvelopeContext<'a> {
    pub organization_id: &'a str,
    pub vault_id: &'a str,
    pub grant_id: &'a str,
    pub agent_id: &'a str,
    pub agent_access_epoch: u32,
    pub trusted_agent_access_epoch: u32,
    pub entry_id: &'a str,
    pub approved_methods: u16,
    pub delivery_policy: u16,
    pub expires_at: Option<&'a str>,
    pub requested_vault_id: &'a str,
    pub requested_entry_id: &'a str,
    pub requested_method: u16,
}

pub struct FullScriptMemberSecretContext<'a> {
    pub organization_id: &'a str,
    pub vault_id: &'a str,
    pub grant_id: &'a str,
    pub agent_id: &'a str,
    pub agent_access_epoch: u32,
    pub entry_id: &'a str,
    pub entry_revision: &'a str,
    pub expires_at: Option<&'a str>,
}
pub struct DecryptedCredential {
    plaintext: SecretSlice<u8>,
    grant_expires_at: Option<InstantBinding>,
}

impl DecryptedCredential {
    /// Only for plaintext that this crate has already authenticated and decrypted.
    pub(crate) fn from_authenticated_plaintext(plaintext: SecretSlice<u8>) -> Self {
        Self {
            plaintext,
            grant_expires_at: None,
        }
    }

    #[must_use]
    pub fn expose_for_authorized_operation(&self) -> &[u8] {
        self.plaintext.expose_secret()
    }

    /// Remaining authenticated grant lifetime at the point of use. A lifetime grant returns
    /// `None`; an expired bounded grant always fails closed even if it decrypted earlier.
    pub fn remaining_validity_at(
        &self,
        now: OffsetDateTime,
    ) -> Result<Option<std::time::Duration>, CryptoError> {
        let Some(expires_at) = self.grant_expires_at else {
            return Ok(None);
        };
        let expires_at = OffsetDateTime::from_unix_timestamp(expires_at.unix_seconds)
            .and_then(|value| value.replace_nanosecond(expires_at.nanosecond))
            .map_err(|_| CryptoError::InvalidDescriptor)?;
        if expires_at <= now {
            return Err(CryptoError::StaleInput);
        }
        std::time::Duration::try_from(expires_at - now)
            .map(Some)
            .map_err(|_| CryptoError::StaleInput)
    }
}

impl std::fmt::Debug for DecryptedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DecryptedCredential([REDACTED])")
    }
}

pub fn decrypt_credential(
    envelope: &EncryptedCredential,
    keys: &AgentEncryptionKeys,
    outer: &CredentialEnvelopeContext<'_>,
) -> Result<DecryptedCredential, CryptoError> {
    decrypt_credential_at(envelope, keys, outer, OffsetDateTime::now_utc())
}

pub fn decrypt_full_credential(
    wrapped_vault_key: &AgentWrappedVaultKey,
    entry_key: &VaultEntryKeyEnvelope,
    member_secret: &MemberSecretEnvelope,
    keys: &AgentEncryptionKeys,
    outer: &FullCredentialEnvelopeContext<'_>,
) -> Result<DecryptedCredential, CryptoError> {
    decrypt_full_credential_at(
        wrapped_vault_key,
        entry_key,
        member_secret,
        keys,
        outer,
        OffsetDateTime::now_utc(),
    )
}

pub fn decrypt_full_script_member_secret(
    wrapped_vault_key: &AgentWrappedVaultKey,
    entry_key: &VaultEntryKeyEnvelope,
    member_secret: &MemberSecretEnvelope,
    keys: &AgentEncryptionKeys,
    outer: &FullScriptMemberSecretContext<'_>,
) -> Result<SecretBytes, CryptoError> {
    let grant_expires_at = outer.expires_at.map(parse_instant).transpose()?;
    let now = OffsetDateTime::now_utc();
    if grant_expires_at.is_some_and(|expires_at| {
        (expires_at.unix_seconds, expires_at.nanosecond) <= (now.unix_timestamp(), now.nanosecond())
    }) {
        return Err(CryptoError::StaleInput);
    }

    let organization_id = parse_uuid(outer.organization_id)?;
    let vault_id = parse_uuid(outer.vault_id)?;
    let grant_id = parse_uuid(outer.grant_id)?;
    let agent_id = parse_uuid(outer.agent_id)?;
    let entry_id = parse_uuid(outer.entry_id)?;
    let entry_revision = parse_nonzero_u64(outer.entry_revision)?;
    if outer.agent_access_epoch == 0 {
        return Err(CryptoError::InvalidDescriptor);
    }

    let wrapper = &wrapped_vault_key.wrapped_vault_key;
    let wire_wrapper = &wrapper.descriptor;
    let wrapper_scope = parse_scope(&wire_wrapper.scope)?;
    let expected_wrapper_scope = EnvelopeScope {
        organization_id,
        vault_id,
        entry_id: None,
        grant_or_request_id: Some(grant_id),
        agent_id: Some(agent_id),
        member_id: None,
    };
    let recipient_fingerprint = decode_fixed::<32>(&wire_wrapper.recipient_fingerprint)?;
    if wire_wrapper.protocol_version != 2
        || wire_wrapper.purpose != WrapperPurpose::AgentVaultKey as u16
        || wrapper_scope != expected_wrapper_scope
        || parse_nonzero_u64(&wire_wrapper.resource_revision)?
            != u64::from(outer.agent_access_epoch)
        || wire_wrapper.wrapped_key_version == 0
        || wire_wrapper.member_key_generation.is_some()
        || wire_wrapper.recipient_key_kind != RecipientKeyKind::AgentEncryption as u16
        || wire_wrapper.recipient_key_version == 0
        || wire_wrapper.parent_descriptor_hash.is_some()
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let recipient = keys
        .select(
            &wire_wrapper.wrapper_suite_id,
            RecipientKeyKind::AgentEncryption,
            &recipient_fingerprint,
        )
        .map_err(|_| CryptoError::InvalidDescriptor)?;
    let wrapper_context = WrapperContext {
        protocol_version: wire_wrapper.protocol_version,
        wrapper_suite_id: wire_wrapper.wrapper_suite_id.clone(),
        purpose: WrapperPurpose::AgentVaultKey,
        scope: expected_wrapper_scope,
        resource_revision: u64::from(outer.agent_access_epoch),
        wrapped_key_version: wire_wrapper.wrapped_key_version,
        member_key_generation: None,
        recipient_key_kind: RecipientKeyKind::AgentEncryption,
        recipient_key_version: wire_wrapper.recipient_key_version,
        recipient_fingerprint,
        parent_descriptor_hash: None,
    };
    let vault_key = wrapper_context.open(
        &decode_base64url(&wrapper.encoded_sealed_key_package)?,
        recipient,
    )?;

    let entry_descriptor =
        vault_entry_key_descriptor(entry_key, organization_id, vault_id, entry_id)?;
    let EnvelopeBinding::VaultKey {
        wrapping_vault_key_version,
    } = &entry_descriptor.binding
    else {
        return Err(CryptoError::InvalidDescriptor);
    };
    if *wrapping_vault_key_version != wire_wrapper.wrapped_key_version {
        return Err(CryptoError::StaleInput);
    }
    let entry_aad = entry_descriptor.canonical_aad()?;
    let entry_payload =
        EncodedSuitePayload::from_bytes(decode_base64url(&entry_key.encoded_suite_payload)?)?;
    let entry_wrapper_key =
        XChaChaVaultSuite::derive_key(vault_key.expose_secret(), &entry_descriptor)?;
    let entry_dek = XChaChaVaultSuite::open(&entry_wrapper_key, &entry_payload, &entry_aad)?;
    if entry_dek.expose_secret().len() != 32 {
        return Err(CryptoError::InvalidLength);
    }

    let secret_descriptor =
        member_secret_descriptor(member_secret, organization_id, vault_id, entry_id)?;
    if secret_descriptor.resource_revision != entry_revision
        || secret_descriptor.key_version != entry_descriptor.key_version
        || secret_descriptor.member_key_generation != entry_descriptor.member_key_generation
    {
        return Err(CryptoError::StaleInput);
    }
    let secret_aad = secret_descriptor.canonical_aad()?;
    let secret_payload =
        EncodedSuitePayload::from_bytes(decode_base64url(&member_secret.encoded_suite_payload)?)?;
    let secret_key = XChaChaVaultSuite::derive_key(entry_dek.expose_secret(), &secret_descriptor)?;
    let plaintext = XChaChaVaultSuite::open(&secret_key, &secret_payload, &secret_aad)?;
    validate_full_script_member_secret(plaintext.expose_secret())?;
    Ok(SecretBytes::new(plaintext.expose_secret().to_vec()))
}
pub fn decrypt_full_credential_at(
    wrapped_vault_key: &AgentWrappedVaultKey,
    entry_key: &VaultEntryKeyEnvelope,
    member_secret: &MemberSecretEnvelope,
    keys: &AgentEncryptionKeys,
    outer: &FullCredentialEnvelopeContext<'_>,
    now: OffsetDateTime,
) -> Result<DecryptedCredential, CryptoError> {
    validate_full_delivery_policy(outer)?;
    let grant_expires_at = outer
        .expires_at
        .map(parse_instant)
        .transpose()
        .map_err(full_grant_binding_error)?;
    if grant_expires_at.is_some_and(|expires_at| {
        (expires_at.unix_seconds, expires_at.nanosecond) <= (now.unix_timestamp(), now.nanosecond())
    }) {
        return Err(CryptoError::StaleInput);
    }

    let organization_id = parse_uuid(outer.organization_id).map_err(full_grant_binding_error)?;
    let vault_id = parse_uuid(outer.vault_id).map_err(full_grant_binding_error)?;
    let grant_id = parse_uuid(outer.grant_id).map_err(full_grant_binding_error)?;
    let agent_id = parse_uuid(outer.agent_id).map_err(full_grant_binding_error)?;
    let entry_id = parse_uuid(outer.entry_id).map_err(full_grant_binding_error)?;
    if vault_id != parse_uuid(outer.requested_vault_id).map_err(full_grant_binding_error)?
        || entry_id != parse_uuid(outer.requested_entry_id).map_err(full_grant_binding_error)?
        || outer.agent_access_epoch == 0
        || outer.agent_access_epoch != outer.trusted_agent_access_epoch
    {
        return Err(CryptoError::InvalidDescriptor);
    }

    let wrapper = &wrapped_vault_key.wrapped_vault_key;
    let wire_wrapper = &wrapper.descriptor;
    let wrapper_scope = parse_scope(&wire_wrapper.scope).map_err(full_grant_binding_error)?;
    let expected_wrapper_scope = EnvelopeScope {
        organization_id,
        vault_id,
        entry_id: None,
        grant_or_request_id: Some(grant_id),
        agent_id: Some(agent_id),
        member_id: None,
    };
    let recipient_fingerprint = decode_fixed::<32>(&wire_wrapper.recipient_fingerprint)
        .map_err(full_grant_vault_key_error)?;
    if wire_wrapper.protocol_version != 2
        || wire_wrapper.purpose != WrapperPurpose::AgentVaultKey as u16
        || wrapper_scope != expected_wrapper_scope
        || parse_nonzero_u64(&wire_wrapper.resource_revision).map_err(full_grant_binding_error)?
            != u64::from(outer.agent_access_epoch)
        || wire_wrapper.wrapped_key_version == 0
        || wire_wrapper.member_key_generation.is_some()
        || wire_wrapper.recipient_key_kind != RecipientKeyKind::AgentEncryption as u16
        || wire_wrapper.recipient_key_version == 0
        || wire_wrapper.parent_descriptor_hash.is_some()
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let recipient = keys
        .select(
            &wire_wrapper.wrapper_suite_id,
            RecipientKeyKind::AgentEncryption,
            &recipient_fingerprint,
        )
        .map_err(|_| CryptoError::InvalidDescriptor)?;
    let wrapper_context = WrapperContext {
        protocol_version: wire_wrapper.protocol_version,
        wrapper_suite_id: wire_wrapper.wrapper_suite_id.clone(),
        purpose: WrapperPurpose::AgentVaultKey,
        scope: expected_wrapper_scope,
        resource_revision: u64::from(outer.agent_access_epoch),
        wrapped_key_version: wire_wrapper.wrapped_key_version,
        member_key_generation: None,
        recipient_key_kind: RecipientKeyKind::AgentEncryption,
        recipient_key_version: wire_wrapper.recipient_key_version,
        recipient_fingerprint,
        parent_descriptor_hash: None,
    };
    let sealed_vault_key = decode_base64url(&wrapper.encoded_sealed_key_package)
        .map_err(full_grant_vault_key_error)?;
    let vault_key = wrapper_context
        .open(&sealed_vault_key, recipient)
        .map_err(|error| full_grant_vault_key_error(error.into()))?;

    let entry_descriptor =
        vault_entry_key_descriptor(entry_key, organization_id, vault_id, entry_id)
            .map_err(full_grant_entry_key_error)?;
    let EnvelopeBinding::VaultKey {
        wrapping_vault_key_version,
    } = &entry_descriptor.binding
    else {
        return Err(CryptoError::InvalidDescriptor);
    };
    if *wrapping_vault_key_version != wire_wrapper.wrapped_key_version {
        return Err(CryptoError::StaleInput);
    }
    let entry_aad = entry_descriptor
        .canonical_aad()
        .map_err(full_grant_entry_key_error)?;
    let entry_payload = EncodedSuitePayload::from_bytes(
        decode_base64url(&entry_key.encoded_suite_payload).map_err(full_grant_entry_key_error)?,
    )
    .map_err(full_grant_entry_key_error)?;
    let entry_wrapper_key =
        XChaChaVaultSuite::derive_key(vault_key.expose_secret(), &entry_descriptor)?;
    let entry_dek = XChaChaVaultSuite::open(&entry_wrapper_key, &entry_payload, &entry_aad)
        .map_err(full_grant_entry_key_error)?;
    if entry_dek.expose_secret().len() != 32 {
        return Err(CryptoError::InvalidLength);
    }

    let secret_descriptor =
        member_secret_descriptor(member_secret, organization_id, vault_id, entry_id)
            .map_err(full_grant_member_secret_descriptor_error)?;
    if secret_descriptor.key_version != entry_descriptor.key_version
        || secret_descriptor.member_key_generation != entry_descriptor.member_key_generation
    {
        return Err(CryptoError::StaleInput);
    }
    let secret_aad = secret_descriptor
        .canonical_aad()
        .map_err(full_grant_member_secret_descriptor_error)?;
    let secret_payload = EncodedSuitePayload::from_bytes(
        decode_base64url(&member_secret.encoded_suite_payload)
            .map_err(full_grant_member_secret_ciphertext_error)?,
    )
    .map_err(full_grant_member_secret_ciphertext_error)?;
    let secret_key = XChaChaVaultSuite::derive_key(entry_dek.expose_secret(), &secret_descriptor)?;
    let plaintext = XChaChaVaultSuite::open(&secret_key, &secret_payload, &secret_aad)
        .map_err(full_grant_member_secret_ciphertext_error)?;
    let normalized = normalize_full_member_secret(
        plaintext.expose_secret(),
        outer.requested_method,
        outer.delivery_policy,
    )
    .map_err(full_grant_member_secret_plaintext_error)?;
    Ok(DecryptedCredential {
        plaintext: normalized.plaintext.into(),
        grant_expires_at,
    })
}

fn full_grant_binding_error(error: CryptoError) -> CryptoError {
    match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidFullGrantBindingEncoding,
        error => error,
    }
}

fn full_grant_vault_key_error(error: CryptoError) -> CryptoError {
    match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidFullGrantVaultKeyEncoding,
        error => error,
    }
}

fn full_grant_entry_key_error(error: CryptoError) -> CryptoError {
    match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidFullGrantEntryKeyEncoding,
        error => error,
    }
}

fn full_grant_member_secret_descriptor_error(error: CryptoError) -> CryptoError {
    match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidFullGrantMemberSecretDescriptorEncoding,
        error => error,
    }
}

fn full_grant_member_secret_ciphertext_error(error: CryptoError) -> CryptoError {
    match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidFullGrantMemberSecretCiphertextEncoding,
        error => error,
    }
}

fn full_grant_member_secret_plaintext_error(error: CryptoError) -> CryptoError {
    match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidFullGrantMemberSecretPlaintextEncoding,
        error => error,
    }
}
fn validate_full_delivery_policy(
    outer: &FullCredentialEnvelopeContext<'_>,
) -> Result<(), CryptoError> {
    if !matches!(outer.requested_method, 1 | 2 | 4)
        || outer.approved_methods == 0
        || outer.approved_methods & !0b111 != 0
        || outer.approved_methods & outer.requested_method != outer.requested_method
        || outer.delivery_policy > 2
        || (outer.delivery_policy == 1 && outer.requested_method != 2)
        || (outer.delivery_policy == 2 && outer.requested_method != 4)
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(())
}

fn vault_entry_key_descriptor(
    envelope: &VaultEntryKeyEnvelope,
    organization_id: [u8; 16],
    vault_id: [u8; 16],
    entry_id: [u8; 16],
) -> Result<EnvelopeDescriptor, CryptoError> {
    let wire = &envelope.descriptor;
    let scope = parse_scope(&wire.scope)?;
    if wire.protocol_version != 2
        || wire.crypto_suite_id != VAULT_XCHACHA_V1
        || wire.purpose != ENTRY_DEK_BY_VAULT_KEY_PURPOSE
        || scope.organization_id != organization_id
        || scope.vault_id != vault_id
        || scope.entry_id != Some(entry_id)
        || scope.grant_or_request_id.is_some()
        || scope.agent_id.is_some()
        || scope.member_id.is_some()
        || wire.member_key_generation.is_none()
        || wire.binding.wrapping_vault_key_version == 0
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(EnvelopeDescriptor {
        protocol_version: wire.protocol_version,
        crypto_suite_id: wire.crypto_suite_id.clone(),
        purpose: EnvelopePurpose::EntryDekByVaultKey,
        scope,
        resource_revision: parse_nonzero_u64(&wire.resource_revision)?,
        key_version: wire.key_version,
        member_key_generation: wire.member_key_generation,
        binding: EnvelopeBinding::VaultKey {
            wrapping_vault_key_version: wire.binding.wrapping_vault_key_version,
        },
    })
}

fn member_secret_descriptor(
    envelope: &MemberSecretEnvelope,
    organization_id: [u8; 16],
    vault_id: [u8; 16],
    entry_id: [u8; 16],
) -> Result<EnvelopeDescriptor, CryptoError> {
    let wire = &envelope.descriptor;
    let scope = parse_scope(&wire.scope)?;
    if wire.protocol_version != 2
        || wire.crypto_suite_id != VAULT_XCHACHA_V1
        || wire.purpose != MEMBER_SECRET_PURPOSE
        || scope.organization_id != organization_id
        || scope.vault_id != vault_id
        || scope.entry_id != Some(entry_id)
        || scope.grant_or_request_id.is_some()
        || scope.agent_id.is_some()
        || scope.member_id.is_some()
        || wire.member_key_generation.is_none()
        || !matches!(wire.binding.operation, 1..=5)
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(EnvelopeDescriptor {
        protocol_version: wire.protocol_version,
        crypto_suite_id: wire.crypto_suite_id.clone(),
        purpose: EnvelopePurpose::MemberSecret,
        scope,
        resource_revision: parse_nonzero_u64(&wire.resource_revision)?,
        key_version: wire.key_version,
        member_key_generation: wire.member_key_generation,
        binding: EnvelopeBinding::MemberSecret {
            operation: wire.binding.operation,
        },
    })
}

pub fn decrypt_credential_at(
    envelope: &EncryptedCredential,
    keys: &AgentEncryptionKeys,
    outer: &CredentialEnvelopeContext<'_>,
    now: OffsetDateTime,
) -> Result<DecryptedCredential, CryptoError> {
    let descriptor = to_descriptor(envelope, outer, now)?;
    let aad = descriptor.canonical_aad()?;
    let parent_descriptor_hash: [u8; 32] = Sha256::digest(&aad).into();
    let fingerprint = decode_fixed::<32>(&envelope.descriptor.binding.recipient_key_fingerprint)?;
    let wrapped_descriptor = &envelope.wrapped_grant_dek.descriptor;
    let wrapper_scope = parse_scope(&wrapped_descriptor.scope)?;
    let wrapper_fingerprint = decode_fixed::<32>(&wrapped_descriptor.recipient_fingerprint)?;
    let wrapper_parent_hash = wrapped_descriptor
        .parent_descriptor_hash
        .as_deref()
        .map(decode_fixed::<32>)
        .transpose()?;
    if wrapped_descriptor.protocol_version != descriptor.protocol_version
        || wrapped_descriptor.wrapper_suite_id != envelope.descriptor.binding.wrapper_suite_id
        || wrapped_descriptor.purpose != WrapperPurpose::GrantDek as u16
        || wrapper_scope != descriptor.scope
        || parse_nonzero_u64(&wrapped_descriptor.resource_revision)? != descriptor.resource_revision
        || wrapped_descriptor.wrapped_key_version != descriptor.key_version
        || wrapped_descriptor.member_key_generation != descriptor.member_key_generation
        || wrapped_descriptor.recipient_key_kind != RecipientKeyKind::AgentEncryption as u16
        || wrapped_descriptor.recipient_key_version
            != envelope.descriptor.binding.recipient_key_version
        || wrapper_fingerprint != fingerprint
        || wrapper_parent_hash != Some(parent_descriptor_hash)
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let recipient = keys
        .select(
            &wrapped_descriptor.wrapper_suite_id,
            RecipientKeyKind::AgentEncryption,
            &fingerprint,
        )
        .map_err(|_| CryptoError::InvalidDescriptor)?;
    let wrapper_context = WrapperContext {
        protocol_version: descriptor.protocol_version,
        wrapper_suite_id: wrapped_descriptor.wrapper_suite_id.clone(),
        purpose: WrapperPurpose::GrantDek,
        scope: descriptor.scope.clone(),
        resource_revision: descriptor.resource_revision,
        wrapped_key_version: descriptor.key_version,
        member_key_generation: descriptor.member_key_generation,
        recipient_key_kind: RecipientKeyKind::AgentEncryption,
        recipient_key_version: envelope.descriptor.binding.recipient_key_version,
        recipient_fingerprint: fingerprint,
        parent_descriptor_hash: Some(parent_descriptor_hash),
    };
    let grant_dek = wrapper_context.open(
        &decode_base64url(&envelope.wrapped_grant_dek.encoded_sealed_key_package)?,
        recipient,
    )?;
    let payload =
        EncodedSuitePayload::from_bytes(decode_base64url(&envelope.encoded_suite_payload)?)?;
    let payload_key = XChaChaVaultSuite::derive_key(grant_dek.expose_secret(), &descriptor)?;
    let plaintext = XChaChaVaultSuite::open(&payload_key, &payload, &aad)?;
    let normalized = normalize_grant_payload(
        plaintext.expose_secret(),
        &envelope.field_ids,
        outer.requested_method,
    )
    .map_err(|error| match error {
        CryptoError::InvalidEncoding => CryptoError::InvalidGrantPayloadEncoding,
        error => error,
    })?;
    let grant_expires_at = match &descriptor.binding {
        EnvelopeBinding::Grant { expires_at, .. } => *expires_at,
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    Ok(DecryptedCredential {
        plaintext: normalized.plaintext.into(),
        grant_expires_at,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GrantPayload {
    schema: String,
    entry_type: String,
    fields: Vec<GrantField>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantField {
    id: String,
    kind: String,
    mode: String,
    #[serde(default, deserialize_with = "present_label")]
    label: Option<String>,
    value: Value,
}

fn present_label<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

const GRANT_PAYLOAD_V3: &str = "palladin.grant-payload.v3";

/// GrantPayload v3 carries the Member's label on every custom field and only
/// there; older schemas carry none. The label selects among granted fields and
/// is never an identifier or authorization evidence.
#[must_use]
pub fn is_valid_grant_field_label(schema: &str, field_id: &str, label: Option<&str>) -> bool {
    match (
        schema == GRANT_PAYLOAD_V3 && is_custom_field_id(field_id),
        label,
    ) {
        (true, Some(label)) => {
            let length = label.encode_utf16().count();
            (1..=128).contains(&length) && unicode_normalization::is_nfc(label)
        }
        (false, None) => true,
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LegacyMobileGrantPayload {
    entry_type: u8,
    fields: BTreeMap<String, LegacyMobileGrantField>,
    schema_version: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyMobileGrantField {
    access: String,
    value: Value,
}

impl Drop for GrantPayload {
    fn drop(&mut self) {
        self.schema.zeroize();
        self.entry_type.zeroize();
    }
}

impl Drop for LegacyMobileGrantPayload {
    fn drop(&mut self) {
        for (mut id, mut field) in std::mem::take(&mut self.fields) {
            id.zeroize();
            field.access.zeroize();
            zeroize_json(&mut field.value);
        }
    }
}

impl Drop for LegacyMobileGrantField {
    fn drop(&mut self) {
        self.access.zeroize();
        zeroize_json(&mut self.value);
    }
}

impl Drop for GrantField {
    fn drop(&mut self) {
        self.id.zeroize();
        self.kind.zeroize();
        self.mode.zeroize();
        self.label.zeroize();
        zeroize_json(&mut self.value);
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DerivedTotpValue {
    code: String,
    expires_in: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScriptReference {
    env: String,
    vault_id: String,
    entry_id: String,
    field_id: String,
}

impl Drop for DerivedTotpValue {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

impl Drop for ScriptReference {
    fn drop(&mut self) {
        self.env.zeroize();
        self.vault_id.zeroize();
        self.entry_id.zeroize();
        self.field_id.zeroize();
    }
}

struct NormalizedGrant {
    plaintext: Vec<u8>,
}

fn normalize_full_member_secret(
    plaintext: &[u8],
    requested_method: u16,
    delivery_policy: u16,
) -> Result<NormalizedGrant, CryptoError> {
    let text = std::str::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)?;
    let secret =
        SensitiveJson(serde_json::from_str(text).map_err(|_| CryptoError::InvalidEncoding)?);
    let mut canonical =
        serde_json::to_string(&secret.0).map_err(|_| CryptoError::InvalidEncoding)?;
    let is_canonical = canonical == text;
    canonical.zeroize();
    if !is_canonical {
        return Err(CryptoError::InvalidEncoding);
    }
    let projected = match secret.0.get("schema") {
        Some(Value::String(schema)) if schema == "palladin.member-secret.v1" => secret,
        Some(_) => return Err(CryptoError::InvalidEncoding),
        None => canonical_member_secret_projection(&secret.0)?,
    };
    normalize_projected_member_secret(&projected, requested_method, delivery_policy)
}

fn canonical_member_secret_projection(value: &Value) -> Result<SensitiveJson, CryptoError> {
    let object = value.as_object().ok_or(CryptoError::InvalidEncoding)?;
    require_allowed_keys(
        object,
        &[
            "agentVisibilityPolicy",
            "content",
            "entryType",
            "memberLabel",
        ],
        &[
            "agentLabel",
            "agentVisibilityPolicy",
            "content",
            "description",
            "entryType",
            "memberLabel",
        ],
    )?;
    let entry_type_code = object
        .get("entryType")
        .and_then(Value::as_u64)
        .ok_or(CryptoError::InvalidEncoding)?;
    let entry_type = match entry_type_code {
        0 => "key",
        1 => "credential",
        2 => "script",
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    if object.get("memberLabel").and_then(Value::as_str).is_none()
        || !is_optional_string_or_absent(object.get("agentLabel"))
        || !is_optional_string_or_absent(object.get("description"))
    {
        return Err(CryptoError::InvalidEncoding);
    }

    let content = object
        .get("content")
        .and_then(Value::as_object)
        .ok_or(CryptoError::InvalidEncoding)?;
    let (required_content, allowed_content): (&[&str], &[&str]) = match entry_type {
        "key" => (
            &["fields", "v", "value"],
            &["fields", "notes", "url", "v", "value"],
        ),
        "credential" => (
            &["fields", "password", "username", "v"],
            &[
                "fields", "notes", "password", "totp", "url", "username", "v",
            ],
        ),
        "script" => (
            &["fields", "interpreter", "refs", "script", "v"],
            &["fields", "interpreter", "notes", "refs", "script", "v"],
        ),
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    require_allowed_keys(content, required_content, allowed_content)?;
    if content.get("v").and_then(Value::as_u64) != Some(2) {
        return Err(CryptoError::InvalidDescriptor);
    }

    let custom_fields = content
        .get("fields")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidEncoding)?;
    let mut legacy_custom_fields = Vec::with_capacity(custom_fields.len());
    let mut custom_policy_ids = Vec::with_capacity(custom_fields.len());
    for field in custom_fields {
        let field = field.as_object().ok_or(CryptoError::InvalidEncoding)?;
        require_exact_keys(field, &["id", "label", "type", "value"])?;
        let id = field
            .get("id")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidEncoding)?;
        let parsed_id = uuid::Uuid::parse_str(id).map_err(|_| CryptoError::InvalidDescriptor)?;
        if parsed_id.to_string() != id || custom_policy_ids.iter().any(|existing| existing == id) {
            return Err(CryptoError::InvalidDescriptor);
        }
        let field_type = field
            .get("type")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidEncoding)?;
        if !matches!(
            field_type,
            "text" | "multiline" | "concealed" | "totp" | "unknown"
        ) || field.get("label").and_then(Value::as_str).is_none()
        {
            return Err(CryptoError::InvalidDescriptor);
        }
        let policy_id = format!("custom:{id}");
        custom_policy_ids.push(policy_id.clone());
        legacy_custom_fields.push(serde_json::json!({
            "id": policy_id,
            "label": field["label"].clone(),
            "type": field_type,
            "value": field["value"].clone(),
        }));
    }

    let policy = object
        .get("agentVisibilityPolicy")
        .and_then(Value::as_object)
        .ok_or(CryptoError::InvalidEncoding)?;
    require_exact_keys(policy, &["discoveryEnabled", "fields", "schemaVersion"])?;
    if policy.get("schemaVersion").and_then(Value::as_u64) != Some(1) {
        return Err(CryptoError::InvalidDescriptor);
    }
    let discovery_enabled = policy
        .get("discoveryEnabled")
        .and_then(Value::as_bool)
        .ok_or(CryptoError::InvalidEncoding)?;
    if discovery_enabled
        && object
            .get("agentLabel")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let fields = policy
        .get("fields")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidEncoding)?;
    let expected_builtins: &[&str] = match entry_type {
        "key" => &[
            "common.agent-label",
            "common.capabilities",
            "common.description",
            "common.entry-type",
            "common.icon-reference",
            "common.member-label",
            "common.search-fields",
            "key.notes",
            "key.url",
            "key.value",
        ],
        "credential" => &[
            "common.agent-label",
            "common.capabilities",
            "common.description",
            "common.entry-type",
            "common.icon-reference",
            "common.member-label",
            "common.search-fields",
            "credential.notes",
            "credential.password",
            "credential.totp",
            "credential.url",
            "credential.url-domain",
            "credential.username",
        ],
        "script" => &[
            "common.agent-label",
            "common.capabilities",
            "common.description",
            "common.entry-type",
            "common.icon-reference",
            "common.member-label",
            "common.search-fields",
            "script.interpreter",
            "script.notes",
            "script.refs",
            "script.source",
        ],
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    let mut canonical_access = Map::new();
    let mut previous_id: Option<String> = None;
    for field in fields {
        let field = field.as_object().ok_or(CryptoError::InvalidEncoding)?;
        require_exact_keys(field, &["access", "fieldId"])?;
        let field_id = field
            .get("fieldId")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidEncoding)?;
        if previous_id
            .as_deref()
            .is_some_and(|previous| previous >= field_id)
            || canonical_access.contains_key(field_id)
        {
            return Err(CryptoError::InvalidDescriptor);
        }
        let access = field
            .get("access")
            .and_then(Value::as_u64)
            .filter(|access| *access <= 4)
            .ok_or(CryptoError::InvalidDescriptor)?;
        let is_builtin = expected_builtins.contains(&field_id);
        let is_known_custom = custom_policy_ids.iter().any(|id| id == field_id);
        if !is_builtin && !is_known_custom {
            return Err(CryptoError::InvalidDescriptor);
        }
        canonical_access.insert(field_id.to_owned(), Value::from(access));
        previous_id = Some(field_id.to_owned());
    }
    if expected_builtins
        .iter()
        .any(|field_id| !canonical_access.contains_key(*field_id))
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    for custom_id in &custom_policy_ids {
        canonical_access
            .entry(custom_id.clone())
            .or_insert_with(|| Value::from(0));
    }
    for (field_id, expected) in [
        ("common.member-label", 0),
        ("common.agent-label", 1),
        ("common.entry-type", 1),
        ("common.capabilities", 1),
        ("common.icon-reference", 0),
        ("common.search-fields", 0),
    ] {
        if canonical_access.get(field_id).and_then(Value::as_u64) != Some(expected) {
            return Err(CryptoError::InvalidDescriptor);
        }
    }
    if !matches!(
        canonical_access
            .get("common.description")
            .and_then(Value::as_u64),
        Some(0 | 1)
    ) {
        return Err(CryptoError::InvalidDescriptor);
    }

    let mut legacy_access = Map::new();
    for (field_id, access) in &canonical_access {
        let mut access = access.as_u64().ok_or(CryptoError::InvalidDescriptor)?;
        let legacy_id = match field_id.as_str() {
            "common.member-label" => Some("memberLabel"),
            "common.agent-label" => Some("agentLabel"),
            "common.description" => Some("description"),
            "common.entry-type" => Some("entryType"),
            "common.icon-reference" => Some("icon"),
            "common.capabilities" | "common.search-fields" => None,
            "credential.url-domain" => Some("credential.urlDomain"),
            "key.notes" | "credential.notes" | "script.notes" => Some("notes"),
            "key.url" => Some("key.url"),
            other => Some(other),
        };
        let Some(legacy_id) = legacy_id else { continue };
        if !discovery_enabled && matches!(legacy_id, "agentLabel" | "entryType") {
            access = 0;
        }
        let mode = match access {
            0 => "never",
            1 => "discovery",
            2 => "onGrantValue",
            3 => "onGrantDerived",
            4 => "onGrantRuntime",
            _ => return Err(CryptoError::InvalidDescriptor),
        };
        legacy_access.insert(legacy_id.to_owned(), Value::String(mode.to_owned()));
    }
    legacy_access.insert("color".to_owned(), Value::String("never".to_owned()));

    let optional = |name: &str| content.get(name).cloned().unwrap_or(Value::Null);
    let mut legacy_content = Map::new();
    legacy_content.insert(
        "customFields".to_owned(),
        Value::Array(legacy_custom_fields),
    );
    match entry_type {
        "key" => {
            legacy_content.insert("value".to_owned(), content["value"].clone());
            legacy_content.insert("url".to_owned(), optional("url"));
            legacy_content.insert("notes".to_owned(), optional("notes"));
        }
        "credential" => {
            legacy_content.insert("username".to_owned(), content["username"].clone());
            legacy_content.insert("password".to_owned(), content["password"].clone());
            legacy_content.insert("url".to_owned(), optional("url"));
            legacy_content.insert("urlDomain".to_owned(), Value::Null);
            legacy_content.insert("totp".to_owned(), optional("totp"));
            legacy_content.insert("notes".to_owned(), optional("notes"));
        }
        "script" => {
            legacy_content.insert("source".to_owned(), content["script"].clone());
            legacy_content.insert("interpreter".to_owned(), content["interpreter"].clone());
            legacy_content.insert("refs".to_owned(), content["refs"].clone());
            legacy_content.insert("notes".to_owned(), optional("notes"));
        }
        _ => return Err(CryptoError::InvalidDescriptor),
    }

    let mut projected = Map::new();
    projected.insert(
        "schema".to_owned(),
        Value::String("palladin.member-secret.v1".to_owned()),
    );
    projected.insert("memberLabel".to_owned(), object["memberLabel"].clone());
    projected.insert(
        "agentLabel".to_owned(),
        if discovery_enabled {
            object.get("agentLabel").cloned().unwrap_or(Value::Null)
        } else {
            Value::Null
        },
    );
    projected.insert("discoverable".to_owned(), Value::Bool(discovery_enabled));
    projected.insert(
        "description".to_owned(),
        object.get("description").cloned().unwrap_or(Value::Null),
    );
    projected.insert("icon".to_owned(), Value::Null);
    projected.insert("color".to_owned(), Value::Null);
    projected.insert("agentFieldAccess".to_owned(), Value::Object(legacy_access));
    projected.insert("entryType".to_owned(), Value::String(entry_type.to_owned()));
    projected.insert("content".to_owned(), Value::Object(legacy_content));
    Ok(SensitiveJson(Value::Object(projected)))
}

fn normalize_projected_member_secret(
    projected: &SensitiveJson,
    requested_method: u16,
    _delivery_policy: u16,
) -> Result<NormalizedGrant, CryptoError> {
    let object = projected
        .0
        .as_object()
        .ok_or(CryptoError::InvalidEncoding)?;
    require_exact_keys(
        object,
        &[
            "agentFieldAccess",
            "agentLabel",
            "color",
            "content",
            "description",
            "discoverable",
            "entryType",
            "icon",
            "memberLabel",
            "schema",
        ],
    )?;
    if object.get("schema").and_then(Value::as_str) != Some("palladin.member-secret.v1")
        || object.get("memberLabel").and_then(Value::as_str).is_none()
        || !is_optional_string(object.get("agentLabel"))
        || !is_optional_string(object.get("description"))
        || !is_optional_string(object.get("color"))
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let discoverable = object
        .get("discoverable")
        .and_then(Value::as_bool)
        .ok_or(CryptoError::InvalidEncoding)?;
    let entry_type = object
        .get("entryType")
        .and_then(Value::as_str)
        .ok_or(CryptoError::InvalidEncoding)?;
    if !matches!(entry_type, "key" | "credential" | "script" | "creditCard") {
        return Err(CryptoError::InvalidDescriptor);
    }
    let content = object
        .get("content")
        .and_then(Value::as_object)
        .ok_or(CryptoError::InvalidEncoding)?;
    validate_member_content(entry_type, content)?;
    let custom_fields = content
        .get("customFields")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidEncoding)?;
    let custom_ids = validate_custom_fields(custom_fields)?;
    let access = object
        .get("agentFieldAccess")
        .and_then(Value::as_object)
        .ok_or(CryptoError::InvalidEncoding)?;
    validate_agent_field_access(
        entry_type,
        access,
        custom_fields,
        &custom_ids,
        discoverable,
        object.get("agentLabel"),
    )?;

    let mut field_ids: Vec<(&str, String)> = access
        .iter()
        .filter_map(|(field_id, mode)| match mode.as_str() {
            Some("onGrantValue" | "onGrantDerived" | "onGrantRuntime") => {
                public_grant_field_id(entry_type, field_id).map(|id| (field_id.as_str(), id))
            }
            _ => None,
        })
        .collect();
    field_ids.sort_unstable_by(|left, right| left.1.cmp(&right.1));
    if field_ids.is_empty() {
        return Err(CryptoError::InvalidDescriptor);
    }
    // FULL grants open MemberSecret, whose TOTP value is source material rather
    // than a precomputed code. Keep it in the existing runtime-only V2 path.
    let runtime_totp = matches!(entry_type, "key" | "credential");
    // Install the wiping owner before any fallible field conversion: a later
    // invalid TOTP source must also wipe earlier password/value clones.
    let mut fields = SensitiveValues(Vec::new());
    for (policy_id, payload_id) in field_ids {
        let mode = match access.get(policy_id).and_then(Value::as_str) {
            Some("onGrantValue") => "value",
            Some("onGrantDerived") => "derived",
            Some("onGrantRuntime") => "runtime",
            _ => return Err(CryptoError::InvalidDescriptor),
        };
        let (kind, value) =
            member_secret_field(entry_type, object, content, custom_fields, &payload_id)?;
        let value = if runtime_totp && kind == "totp" && !value.is_null() {
            member_totp_runtime_source(value)?
        } else {
            value
        };
        let mut field = serde_json::json!({
            "id": payload_id,
            "kind": kind,
            "mode": mode,
            "value": null,
        });
        field["value"] = value;
        fields.0.push(field);
    }
    let mut projected = SensitiveJson(serde_json::json!({
        "schema": if runtime_totp { "palladin.grant-payload.v2" } else { "palladin.grant-payload.v1" },
        "entryType": entry_type,
        "fields": [],
    }));
    projected.0["fields"] = Value::Array(std::mem::take(&mut fields.0));
    let projected_bytes =
        Zeroizing::new(serde_json::to_vec(&projected.0).map_err(|_| CryptoError::InvalidEncoding)?);
    let custom_labels = custom_fields
        .iter()
        .filter_map(|field| {
            let object = field.as_object()?;
            Some((
                object.get("id")?.as_str()?.to_owned(),
                object.get("label")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    normalize_grant_payload_with_labels(
        &projected_bytes,
        &projected_field_ids(&projected.0)?,
        requested_method,
        &custom_labels,
    )
}

/// Convert the authenticated MemberSecret TOTP shape to the existing runtime
/// source contract. Presentation metadata never enters the delivered source.
fn member_totp_runtime_source(value: Value) -> Result<Value, CryptoError> {
    let value = SensitiveJson(value);
    let object = value.0.as_object().ok_or(CryptoError::InvalidEncoding)?;
    require_allowed_keys(
        object,
        &["secret", "algorithm", "digits", "period"],
        &[
            "secret",
            "algorithm",
            "digits",
            "period",
            "issuer",
            "account",
        ],
    )?;
    if !is_optional_string_or_absent(object.get("issuer"))
        || !is_optional_string_or_absent(object.get("account"))
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let mut source = SensitiveJson(serde_json::json!({
        "source": "totp",
        "secret": object["secret"],
        "algorithm": object["algorithm"],
        "digits": object["digits"],
        "period": object["period"],
    }));
    crate::validate_runtime_totp_source(&source.0)?;
    Ok(std::mem::take(&mut source.0))
}

fn public_grant_field_id(entry_type: &str, field_id: &str) -> Option<String> {
    let registered = match (entry_type, field_id) {
        ("key", "key.value" | "key.url")
        | (
            "credential",
            "credential.username" | "credential.password" | "credential.url" | "credential.totp",
        )
        | ("script", "script.source" | "script.refs") => field_id.to_owned(),
        ("key" | "credential" | "script", "notes") => format!("{entry_type}.notes"),
        ("key" | "credential" | "script", custom) if is_custom_field_id(custom) => {
            custom.to_owned()
        }
        _ => return None,
    };
    Some(registered)
}

fn require_allowed_keys(
    object: &Map<String, Value>,
    required: &[&str],
    allowed: &[&str],
) -> Result<(), CryptoError> {
    if required.iter().any(|key| !object.contains_key(*key))
        || object.keys().any(|key| !allowed.contains(&key.as_str()))
    {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(())
}

fn is_optional_string_or_absent(value: Option<&Value>) -> bool {
    matches!(value, None | Some(Value::Null | Value::String(_)))
}

fn require_exact_keys(object: &Map<String, Value>, expected: &[&str]) -> Result<(), CryptoError> {
    if object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key)) {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(())
}

pub(crate) fn validate_raw_member_secret(plaintext: &[u8]) -> Result<(), CryptoError> {
    let text = std::str::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)?;
    let secret = SensitiveJson(
        serde_json::from_str::<Value>(text).map_err(|_| CryptoError::InvalidEncoding)?,
    );
    let mut canonical =
        serde_json::to_string(&secret.0).map_err(|_| CryptoError::InvalidEncoding)?;
    let is_canonical = canonical == text;
    canonical.zeroize();
    if !is_canonical {
        return Err(CryptoError::InvalidEncoding);
    }
    let object = secret.0.as_object().ok_or(CryptoError::InvalidEncoding)?;
    require_exact_keys(
        object,
        &[
            "agentFieldAccess",
            "agentLabel",
            "color",
            "content",
            "description",
            "discoverable",
            "entryType",
            "icon",
            "memberLabel",
            "schema",
        ],
    )?;
    if object.get("schema").and_then(Value::as_str) != Some("palladin.member-secret.v1")
        || object.get("memberLabel").and_then(Value::as_str).is_none()
        || !is_optional_string(object.get("agentLabel"))
        || !is_optional_string(object.get("description"))
        || !is_optional_string(object.get("color"))
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let discoverable = object
        .get("discoverable")
        .and_then(Value::as_bool)
        .ok_or(CryptoError::InvalidEncoding)?;
    let entry_type = object
        .get("entryType")
        .and_then(Value::as_str)
        .ok_or(CryptoError::InvalidEncoding)?;
    let content = object
        .get("content")
        .and_then(Value::as_object)
        .ok_or(CryptoError::InvalidEncoding)?;
    validate_member_content(entry_type, content)?;
    let custom_fields = content
        .get("customFields")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidEncoding)?;
    let custom_ids = validate_custom_fields(custom_fields)?;
    let access = object
        .get("agentFieldAccess")
        .and_then(Value::as_object)
        .ok_or(CryptoError::InvalidEncoding)?;
    validate_agent_field_access(
        entry_type,
        access,
        custom_fields,
        &custom_ids,
        discoverable,
        object.get("agentLabel"),
    )
}

fn validate_full_script_member_secret(plaintext: &[u8]) -> Result<(), CryptoError> {
    let text = std::str::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)?;
    let secret = SensitiveJson(
        serde_json::from_str::<Value>(text).map_err(|_| CryptoError::InvalidEncoding)?,
    );
    let mut canonical =
        serde_json::to_string(&secret.0).map_err(|_| CryptoError::InvalidEncoding)?;
    let is_canonical = canonical == text;
    canonical.zeroize();
    if !is_canonical {
        return Err(CryptoError::InvalidEncoding);
    }

    let object = secret.0.as_object().ok_or(CryptoError::InvalidEncoding)?;
    match object.get("schema") {
        Some(Value::String(schema)) if schema == "palladin.member-secret.v1" => {
            validate_raw_member_secret(plaintext)
        }
        None if object.get("entryType").is_some_and(Value::is_u64) => {
            canonical_member_secret_projection(&secret.0).map(|_| ())
        }
        _ => Err(CryptoError::InvalidEncoding),
    }
}
fn is_optional_string(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Null | Value::String(_)))
}

fn validate_member_content(
    entry_type: &str,
    content: &Map<String, Value>,
) -> Result<(), CryptoError> {
    let expected = match entry_type {
        "key" => &["customFields", "notes", "url", "value"][..],
        "credential" => &[
            "customFields",
            "notes",
            "password",
            "totp",
            "url",
            "urlDomain",
            "username",
        ][..],
        "script" => {
            let base = ["customFields", "interpreter", "notes", "refs", "source"];
            if content.len() == base.len() {
                require_exact_keys(content, &base)?;
            } else {
                require_exact_keys(
                    content,
                    &[
                        "customFields",
                        "execution",
                        "interpreter",
                        "notes",
                        "refs",
                        "source",
                    ],
                )?;
                let metadata: crate::ScriptExecutionMetadata = serde_json::from_value(
                    content
                        .get("execution")
                        .cloned()
                        .ok_or(CryptoError::InvalidEncoding)?,
                )
                .map_err(|_| CryptoError::InvalidEncoding)?;
                metadata.validate()?;
            }
            &[][..]
        }
        "creditCard" => &[
            "billingAddress",
            "cardNumber",
            "cardholderName",
            "customFields",
            "expiryMonth",
            "expiryYear",
            "notes",
        ][..],
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    if entry_type != "script" {
        require_exact_keys(content, expected)?;
    }
    let required_strings: &[&str] = match entry_type {
        "key" => &["value"],
        "credential" => &["username", "password"],
        "script" => &["source", "interpreter"],
        "creditCard" => &["cardholderName", "cardNumber", "expiryMonth", "expiryYear"],
        _ => &[],
    };
    if required_strings
        .iter()
        .any(|key| content.get(*key).and_then(Value::as_str).is_none())
        || content
            .get("customFields")
            .and_then(Value::as_array)
            .is_none()
        || !is_optional_string(content.get("notes"))
        || (entry_type == "key" && !is_optional_string(content.get("url")))
        || (entry_type == "credential"
            && (!is_optional_string(content.get("url"))
                || !is_optional_string(content.get("urlDomain"))))
        || (entry_type == "script" && content.get("refs").and_then(Value::as_array).is_none())
        || (entry_type == "creditCard" && !is_optional_string(content.get("billingAddress")))
    {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(())
}

fn validate_custom_fields(fields: &[Value]) -> Result<Vec<String>, CryptoError> {
    let mut ids = Vec::with_capacity(fields.len());
    for field in fields {
        let object = field.as_object().ok_or(CryptoError::InvalidEncoding)?;
        require_exact_keys(object, &["id", "label", "type", "value"])?;
        let id = object
            .get("id")
            .and_then(Value::as_str)
            .ok_or(CryptoError::InvalidEncoding)?;
        let Some(uuid) = id.strip_prefix("custom:") else {
            return Err(CryptoError::InvalidDescriptor);
        };
        parse_uuid(uuid)?;
        if object.get("label").and_then(Value::as_str).is_none()
            || object.get("type").and_then(Value::as_str).is_none()
            || ids.iter().any(|existing| existing == id)
        {
            return Err(CryptoError::InvalidEncoding);
        }
        ids.push(id.to_owned());
    }
    Ok(ids)
}

fn validate_agent_field_access(
    entry_type: &str,
    access: &Map<String, Value>,
    custom_fields: &[Value],
    custom_ids: &[String],
    discoverable: bool,
    agent_label: Option<&Value>,
) -> Result<(), CryptoError> {
    let builtins: &[&str] = match entry_type {
        "key" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "key.value",
            "key.url",
            "notes",
        ],
        "credential" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "credential.username",
            "credential.password",
            "credential.url",
            "credential.urlDomain",
            "credential.totp",
            "notes",
        ],
        "script" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "script.source",
            "script.interpreter",
            "script.refs",
            "notes",
        ],
        "creditCard" => &[
            "memberLabel",
            "agentLabel",
            "description",
            "icon",
            "color",
            "entryType",
            "creditCard.cardholderName",
            "creditCard.cardNumber",
            "creditCard.expiryMonth",
            "creditCard.expiryYear",
            "creditCard.billingAddress",
            "notes",
        ],
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    if access.len() != builtins.len() + custom_ids.len()
        || builtins.iter().any(|field| !access.contains_key(*field))
        || custom_ids.iter().any(|field| !access.contains_key(field))
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let agent_label_access = access.get("agentLabel").and_then(Value::as_str);
    let entry_type_access = access.get("entryType").and_then(Value::as_str);
    if (!discoverable
        && (!matches!(agent_label, Some(Value::Null))
            || agent_label_access != Some("never")
            || entry_type_access != Some("never")))
        || (discoverable
            && (agent_label
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                || agent_label_access != Some("discovery")
                || entry_type_access != Some("discovery")))
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    for (field_id, value) in access {
        let mode = value.as_str().ok_or(CryptoError::InvalidEncoding)?;
        let allowed = allowed_access_modes(entry_type, custom_fields, field_id)?;
        if !allowed.contains(&mode) {
            return Err(CryptoError::InvalidDescriptor);
        }
    }
    Ok(())
}

fn allowed_access_modes(
    entry_type: &str,
    custom_fields: &[Value],
    field_id: &str,
) -> Result<&'static [&'static str], CryptoError> {
    let allowed = match field_id {
        "memberLabel" | "icon" | "color" => &["never"][..],
        "agentLabel" | "entryType" | "description" => &["never", "discovery"][..],
        "key.value" | "key.url" | "credential.password" | "credential.url" => {
            &["never", "onGrantValue"][..]
        }
        "credential.username" | "credential.urlDomain" => {
            &["never", "discovery", "onGrantValue"][..]
        }
        "credential.totp" => &["never", "onGrantDerived"][..],
        "script.source" | "script.refs" => &["never", "onGrantRuntime"][..],
        "script.interpreter" => &["never", "discovery", "onGrantRuntime"][..],
        "creditCard.cardholderName"
        | "creditCard.cardNumber"
        | "creditCard.expiryMonth"
        | "creditCard.expiryYear"
        | "creditCard.billingAddress" => &["never", "onGrantRuntime"][..],
        "notes" if matches!(entry_type, "script" | "creditCard") => {
            &["never", "onGrantRuntime"][..]
        }
        "notes" => &["never", "onGrantValue", "onGrantRuntime"][..],
        custom if custom.starts_with("custom:") => {
            let field = custom_fields
                .iter()
                .filter_map(Value::as_object)
                .find(|object| object.get("id").and_then(Value::as_str) == Some(custom))
                .ok_or(CryptoError::InvalidDescriptor)?;
            let field_type = field
                .get("type")
                .and_then(Value::as_str)
                .ok_or(CryptoError::InvalidDescriptor)?;
            match field_type {
                SIGN_IN_FIELD_TYPE | "palladin.signin.v2"
                    if entry_type == "credential"
                        && is_sign_in_method_value(field.get("value")) =>
                {
                    &["never", "discovery"][..]
                }
                "totp" => &["never", "onGrantDerived"][..],
                "text" | "multiline" | "concealed"
                    if matches!(entry_type, "script" | "creditCard") =>
                {
                    &["never", "onGrantRuntime"][..]
                }
                "text" | "multiline" | "concealed" => &["never", "discovery", "onGrantValue"][..],
                _ => &["never"][..],
            }
        }
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    Ok(allowed)
}

const SIGN_IN_FIELD_TYPE: &str = "palladin.signin.v1";

/// Mirrors `signInMethodValueSchema` in palladin-crypto: Discovery is allowed
/// only for an exact, well-formed value; anything else stays `never`.
fn is_sign_in_method_value(value: Option<&Value>) -> bool {
    let Some(object) = value.and_then(Value::as_object) else {
        return false;
    };
    if require_exact_keys(object, &["account", "entry", "provider"]).is_err() {
        return false;
    }
    let provider_valid = matches!(
        object.get("provider").and_then(Value::as_str),
        Some("google" | "apple" | "microsoft" | "github" | "facebook")
    );
    let account_valid = match object.get("account") {
        Some(Value::Null) => true,
        Some(Value::String(account)) => is_sign_in_account(account),
        _ => false,
    };
    let entry_valid = match object.get("entry") {
        Some(Value::Null) => true,
        Some(Value::Object(entry)) => {
            require_exact_keys(entry, &["entryId", "vaultId"]).is_ok()
                && ["entryId", "vaultId"].iter().all(|key| {
                    entry
                        .get(*key)
                        .and_then(Value::as_str)
                        .is_some_and(is_lowercase_versioned_uuid)
                })
        }
        _ => false,
    };
    provider_valid && account_valid && entry_valid
}

fn is_sign_in_account(account: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;

    let normalized = account.nfc().collect::<String>();
    (1..=256).contains(&account.encode_utf16().count())
        && normalized.trim_matches(is_ecmascript_whitespace) == account
}

/// The ECMAScript `String.prototype.trim` set used by the TypeScript schema; it
/// differs from `char::is_whitespace` (U+FEFF is included, U+0085 is not).
fn is_ecmascript_whitespace(character: char) -> bool {
    matches!(
        character,
        '\u{0009}'..='\u{000D}'
            | '\u{0020}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

fn is_lowercase_versioned_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            14 => (b'1'..=b'8').contains(byte),
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

fn member_secret_field(
    entry_type: &str,
    root: &Map<String, Value>,
    content: &Map<String, Value>,
    custom_fields: &[Value],
    field_id: &str,
) -> Result<(&'static str, Value), CryptoError> {
    let value = match field_id {
        "notes" | "key.notes" | "credential.notes" | "script.notes" => content.get("notes"),
        "key.value" => content.get("value"),
        "key.url" => content.get("url"),
        "credential.username" => content.get("username"),
        "credential.password" => content.get("password"),
        "credential.url" => content.get("url"),
        "credential.urlDomain" => content.get("urlDomain"),
        "credential.totp" => content.get("totp"),
        "script.source" => content.get("source"),
        "script.interpreter" => content.get("interpreter"),
        "script.refs" => content.get("refs"),
        "creditCard.cardholderName" => content.get("cardholderName"),
        "creditCard.cardNumber" => content.get("cardNumber"),
        "creditCard.expiryMonth" => content.get("expiryMonth"),
        "creditCard.expiryYear" => content.get("expiryYear"),
        "creditCard.billingAddress" => content.get("billingAddress"),
        custom if custom.starts_with("custom:") => custom_fields.iter().find_map(|field| {
            let object = field.as_object()?;
            (object.get("id")?.as_str()? == custom)
                .then(|| object.get("value"))
                .flatten()
        }),
        "memberLabel" | "agentLabel" | "description" | "icon" | "color" | "entryType" => {
            root.get(field_id)
        }
        _ => None,
    }
    .ok_or(CryptoError::InvalidDescriptor)?
    .clone();
    let custom_kind = custom_fields.iter().find_map(|field| {
        let object = field.as_object()?;
        (object.get("id")?.as_str()? == field_id)
            .then(|| object.get("type")?.as_str())
            .flatten()
    });
    let kind = match (field_id, custom_kind) {
        (_, Some("text")) => "text",
        (_, Some("multiline")) => "multiline",
        (_, Some("concealed")) => "concealed",
        (_, Some("totp")) => "totp",
        ("key.value" | "credential.password" | "creditCard.cardNumber", None) => "concealed",
        ("key.url" | "credential.url", None) => "url",
        ("credential.totp", None) => "totp",
        ("notes" | "key.notes" | "credential.notes" | "script.notes", None) => "multiline",
        ("script.source", None) => "script",
        ("script.interpreter", None) => "interpreter",
        ("script.refs", None) => "refs",
        (_, None) if matches!(entry_type, "key" | "credential" | "creditCard") => "text",
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    Ok((kind, value))
}

fn projected_field_ids(projected: &Value) -> Result<Vec<String>, CryptoError> {
    projected
        .get("fields")
        .and_then(Value::as_array)
        .ok_or(CryptoError::InvalidEncoding)?
        .iter()
        .map(|field| {
            field
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or(CryptoError::InvalidEncoding)
        })
        .collect()
}

struct SensitiveJson(Value);

impl Drop for SensitiveJson {
    fn drop(&mut self) {
        zeroize_json(&mut self.0);
    }
}

struct SensitiveValues(Vec<Value>);

#[cfg(test)]
thread_local! {
    static WIPED_SENSITIVE_VALUES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Drop for SensitiveValues {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(zeroize_json);
        #[cfg(test)]
        WIPED_SENSITIVE_VALUES.with(|count| count.set(count.get() + self.0.len()));
    }
}

fn normalize_grant_payload(
    plaintext: &[u8],
    envelope_field_ids: &[String],
    requested_method: u16,
) -> Result<NormalizedGrant, CryptoError> {
    normalize_grant_payload_with_labels(
        plaintext,
        envelope_field_ids,
        requested_method,
        &BTreeMap::new(),
    )
}

// Grant payloads carry no labels; a FULL MemberSecret does, and label selectors
// such as `exec --env NAME=label` depend on them reaching the parsed credential.
fn normalize_grant_payload_with_labels(
    plaintext: &[u8],
    envelope_field_ids: &[String],
    requested_method: u16,
    custom_labels: &BTreeMap<String, String>,
) -> Result<NormalizedGrant, CryptoError> {
    let text = std::str::from_utf8(plaintext).map_err(|_| CryptoError::InvalidEncoding)?;
    let canonical_value =
        SensitiveJson(serde_json::from_str(text).map_err(|_| CryptoError::InvalidEncoding)?);
    let mut canonical =
        serde_json::to_string(&canonical_value.0).map_err(|_| CryptoError::InvalidEncoding)?;
    let is_canonical = canonical == text;
    canonical.zeroize();
    if !is_canonical {
        return Err(CryptoError::InvalidEncoding);
    }
    let legacy_mobile = canonical_value.0.as_object().is_some_and(|object| {
        object.contains_key("schemaVersion") && !object.contains_key("schema")
    });
    if legacy_mobile {
        return normalize_legacy_mobile_grant_payload(text, envelope_field_ids, requested_method);
    }
    let mut payload: GrantPayload =
        serde_json::from_str(text).map_err(|_| CryptoError::InvalidEncoding)?;
    // v3 is v2 plus custom field labels, so it keeps operation-time TOTP sources.
    let runtime_totp = matches!(
        payload.schema.as_str(),
        "palladin.grant-payload.v2" | GRANT_PAYLOAD_V3
    );
    if !matches!(
        payload.schema.as_str(),
        "palladin.grant-payload.v1" | "palladin.grant-payload.v2" | GRANT_PAYLOAD_V3
    ) || !matches!(payload.entry_type.as_str(), "key" | "credential" | "script")
        || payload.fields.is_empty()
        || !matches!(requested_method, 1 | 2 | 4)
        || (payload.entry_type == "script" && requested_method != 2)
        || (requested_method == 4 && !matches!(payload.entry_type.as_str(), "key" | "credential"))
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let payload_ids: Vec<&str> = payload
        .fields
        .iter()
        .map(|field| field.id.as_str())
        .collect();
    if payload_ids.windows(2).any(|pair| pair[0] >= pair[1])
        || envelope_field_ids
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            != payload_ids
    {
        return Err(CryptoError::InvalidDescriptor);
    }

    let mut normalized = SensitiveJson(Value::Object(Map::new()));
    let normalized_object = normalized
        .0
        .as_object_mut()
        .ok_or(CryptoError::InvalidEncoding)?;
    let mut custom_fields = SensitiveValues(Vec::new());
    let mut has_inject_origin = false;
    for mut field in payload.fields.drain(..) {
        let expected = expected_field(&payload.entry_type, &field.id, &field.kind)?;
        if field.mode != expected
            || !is_valid_grant_field_label(&payload.schema, &field.id, field.label.as_deref())
        {
            return Err(CryptoError::InvalidDescriptor);
        }
        if field.mode == "runtime" && !(payload.entry_type == "script" && requested_method == 2) {
            return Err(CryptoError::InvalidDescriptor);
        }
        match field.kind.as_str() {
            "text" | "multiline" | "concealed" | "url" | "script" => {
                let value = match std::mem::take(&mut field.value) {
                    Value::String(value) => value,
                    Value::Null
                        if matches!(
                            field.id.as_str(),
                            "key.url"
                                | "key.notes"
                                | "credential.url"
                                | "credential.notes"
                                | "script.notes"
                        ) =>
                    {
                        continue;
                    }
                    _ => return Err(CryptoError::InvalidEncoding),
                };
                let value = Zeroizing::new(value);
                if matches!(field.id.as_str(), "key.url" | "credential.url") {
                    has_inject_origin = !value.is_empty();
                }
                insert_scalar_field(
                    normalized_object,
                    &mut custom_fields.0,
                    &field,
                    &value,
                    custom_labels,
                )?;
            }
            "totp" => {
                if field.value.is_null() && field.id == "credential.totp" {
                    continue;
                }
                if runtime_totp {
                    crate::validate_runtime_totp_source(&field.value)?;
                    let mut value = custom_field(&field, Value::Null, custom_labels);
                    value["value"] = std::mem::take(&mut field.value);
                    if field.id == "credential.totp" {
                        value["label"] = Value::String("totp".to_owned());
                    }
                    custom_fields.0.push(value);
                    continue;
                }
                let raw_value = std::mem::take(&mut field.value);
                let mut value: DerivedTotpValue =
                    serde_json::from_value(raw_value).map_err(|_| CryptoError::InvalidEncoding)?;
                validate_derived_totp(&value)?;
                let code = Zeroizing::new(std::mem::take(&mut value.code));
                custom_fields.0.push(derived_totp_field(&field, &code));
            }
            "refs" => {
                let references: Vec<ScriptReference> =
                    serde_json::from_value(std::mem::take(&mut field.value))
                        .map_err(|_| CryptoError::InvalidEncoding)?;
                let mut converted = Vec::with_capacity(references.len());
                for reference in references {
                    validate_reference(&reference)?;
                    let mut converted_reference = serde_json::json!({
                        "env": reference.env,
                        "vaultId": reference.vault_id,
                        "entryId": reference.entry_id,
                    });
                    let object = converted_reference
                        .as_object_mut()
                        .ok_or(CryptoError::InvalidEncoding)?;
                    object.insert(
                        "fieldId".to_owned(),
                        Value::String(reference.field_id.clone()),
                    );
                    converted.push(converted_reference);
                }
                normalized_object.insert("refs".to_owned(), Value::Array(converted));
            }
            _ => return Err(CryptoError::InvalidDescriptor),
        }
    }
    if !custom_fields.0.is_empty() {
        normalized_object.insert(
            "fields".to_owned(),
            Value::Array(std::mem::take(&mut custom_fields.0)),
        );
    }
    if requested_method == 4 && !has_inject_origin {
        return Err(CryptoError::InvalidDescriptor);
    }
    let plaintext = serde_json::to_vec(&normalized.0).map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(NormalizedGrant { plaintext })
}

#[cfg(test)]
#[path = "runtime_totp_tests.rs"]
mod runtime_totp_tests;

#[cfg(test)]
#[path = "grant_payload_v3_tests.rs"]
mod grant_payload_v3_tests;

fn normalize_legacy_mobile_grant_payload(
    text: &str,
    envelope_field_ids: &[String],
    requested_method: u16,
) -> Result<NormalizedGrant, CryptoError> {
    let mut payload: LegacyMobileGrantPayload =
        serde_json::from_str(text).map_err(|_| CryptoError::InvalidEncoding)?;
    if payload.schema_version != 1
        || payload.entry_type != 1
        || payload.fields.len() > 256
        || requested_method != 4
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    let payload_ids = payload
        .fields
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    if envelope_field_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        != payload_ids
    {
        return Err(CryptoError::InvalidDescriptor);
    }

    let mut normalized = SensitiveJson(Value::Object(Map::new()));
    let normalized_object = normalized
        .0
        .as_object_mut()
        .ok_or(CryptoError::InvalidEncoding)?;
    let mut has_url = false;

    for (mut raw_id, mut field) in std::mem::take(&mut payload.fields) {
        if !matches!(raw_id.as_str(), "password" | "url" | "username")
            || field.access != "onGrantValue"
        {
            return Err(CryptoError::InvalidDescriptor);
        }
        let value = match std::mem::take(&mut field.value) {
            Value::String(value) => Zeroizing::new(value),
            _ => return Err(CryptoError::InvalidEncoding),
        };
        has_url |= raw_id == "url";
        normalized_object.insert(raw_id.clone(), Value::String(value.as_str().to_owned()));
        raw_id.zeroize();
    }
    if !has_url {
        return Err(CryptoError::InvalidDescriptor);
    }
    let plaintext = serde_json::to_vec(&normalized.0).map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(NormalizedGrant { plaintext })
}

fn expected_field(entry_type: &str, id: &str, kind: &str) -> Result<&'static str, CryptoError> {
    let mapping = match (entry_type, id) {
        ("key", "key.value") => ("concealed", "value"),
        ("key", "key.url") => ("url", "value"),
        ("key", "key.notes") => ("multiline", "value"),
        ("credential", "credential.username") => ("text", "value"),
        ("credential", "credential.password") => ("concealed", "value"),
        ("credential", "credential.url") => ("url", "value"),
        ("credential", "credential.notes") => ("multiline", "value"),
        ("credential", "credential.totp") => ("totp", "derived"),
        ("script", "script.source") => ("script", "runtime"),
        ("script", "script.refs") => ("refs", "runtime"),
        ("script", "script.notes") => ("multiline", "runtime"),
        (_, custom) if is_custom_field_id(custom) => {
            return match kind {
                "text" | "multiline" | "concealed" if entry_type == "script" => Ok("runtime"),
                "text" | "multiline" | "concealed" => Ok("value"),
                "totp" => Ok("derived"),
                _ => Err(CryptoError::InvalidDescriptor),
            };
        }
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    if mapping.0 != kind {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(mapping.1)
}

fn insert_scalar_field(
    normalized: &mut Map<String, Value>,
    custom_fields: &mut Vec<Value>,
    field: &GrantField,
    value: &str,
    custom_labels: &BTreeMap<String, String>,
) -> Result<(), CryptoError> {
    let target = match field.id.as_str() {
        "key.value" => "value",
        "key.url" => "url",
        "key.notes" => "notes",
        "credential.username" => "username",
        "credential.password" => "password",
        "credential.url" => "url",
        "credential.notes" => "notes",
        "script.source" => "script",
        "script.notes" => "notes",
        custom if is_custom_field_id(custom) => {
            custom_fields.push(custom_field(
                field,
                Value::String(value.to_owned()),
                custom_labels,
            ));
            return Ok(());
        }
        _ => return Err(CryptoError::InvalidDescriptor),
    };
    normalized.insert(target.to_owned(), Value::String(value.to_owned()));
    Ok(())
}

fn custom_field(
    field: &GrantField,
    value: Value,
    custom_labels: &BTreeMap<String, String>,
) -> Value {
    let label = field
        .label
        .as_ref()
        .or_else(|| custom_labels.get(&field.id))
        .unwrap_or(&field.id);
    serde_json::json!({
        "id": field.id.strip_prefix("custom:").unwrap_or(&field.id),
        "label": label,
        "type": field.kind,
        "value": value,
        "agentVisible": true,
    })
}

fn derived_totp_field(field: &GrantField, code: &str) -> Value {
    serde_json::json!({
        "id": field.id,
        "label": field.id,
        "type": "text",
        "value": code,
        "agentVisible": true,
    })
}

fn validate_derived_totp(value: &DerivedTotpValue) -> Result<(), CryptoError> {
    if value.code.is_empty()
        || value.code.len() > 16
        || !value.code.bytes().all(|byte| byte.is_ascii_digit())
        || value.expires_in == 0
        || value.expires_in > 120
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(())
}

fn validate_reference(reference: &ScriptReference) -> Result<(), CryptoError> {
    if reference.env.is_empty()
        || reference.env.len() > 128
        || !reference.env.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_uppercase() || (index > 0 && byte.is_ascii_digit())
        })
        || parse_uuid(&reference.vault_id).is_err()
        || parse_uuid(&reference.entry_id).is_err()
        || !is_field_id(&reference.field_id)
    {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(())
}

fn is_custom_field_id(value: &str) -> bool {
    value
        .strip_prefix("custom:")
        .is_some_and(|uuid| parse_uuid(uuid).is_ok())
}

fn is_field_id(value: &str) -> bool {
    matches!(
        value,
        "key.value"
            | "key.url"
            | "key.notes"
            | "credential.username"
            | "credential.password"
            | "credential.url"
            | "credential.totp"
            | "credential.notes"
    ) || is_custom_field_id(value)
}

fn to_descriptor(
    envelope: &EncryptedCredential,
    outer: &CredentialEnvelopeContext<'_>,
    now: OffsetDateTime,
) -> Result<EnvelopeDescriptor, CryptoError> {
    let wire = &envelope.descriptor;
    let binding = &wire.binding;
    if wire.protocol_version != 2
        || wire.crypto_suite_id != VAULT_XCHACHA_V1
        || wire.purpose != GRANT_PAYLOAD_PURPOSE
        || WrapperSuite::from_id(&binding.wrapper_suite_id).is_err()
        || binding.approved_methods != outer.approved_methods
        || outer.requested_method == 0
        || binding.approved_methods & outer.requested_method != outer.requested_method
        || binding.approved_methods & !0b111 != 0
        || binding.delivery_policy > 2
        || (binding.delivery_policy == 1 && outer.requested_method != 2)
        || (binding.delivery_policy == 2 && outer.requested_method != 4)
        || wire.member_key_generation.is_none()
        || envelope.field_ids.is_empty()
    {
        return Err(CryptoError::InvalidDescriptor);
    }

    let organization_id = parse_uuid(&wire.scope.organization_id)?;
    let vault_id = parse_uuid(&wire.scope.vault_id)?;
    let entry_id = parse_required_uuid(wire.scope.entry_id.as_deref())?;
    let grant_id = parse_required_uuid(wire.scope.grant_or_request_id.as_deref())?;
    let agent_id = parse_required_uuid(wire.scope.agent_id.as_deref())?;
    if wire.scope.member_id.is_some()
        || organization_id != parse_uuid(outer.organization_id)?
        || vault_id != parse_uuid(outer.vault_id)?
        || entry_id != parse_uuid(outer.entry_id)?
        || vault_id != parse_uuid(outer.requested_vault_id)?
        || entry_id != parse_uuid(outer.requested_entry_id)?
        || grant_id != parse_uuid(outer.grant_id)?
        || agent_id != parse_uuid(outer.agent_id)?
    {
        return Err(CryptoError::InvalidDescriptor);
    }

    let field_ids: Vec<&str> = envelope.field_ids.iter().map(String::as_str).collect();
    let expected_commitment = compute_field_set_commitment(field_ids)?;
    if expected_commitment != decode_fixed::<32>(&binding.field_set_commitment)? {
        return Err(CryptoError::AuthenticationFailed);
    }
    let expires_at = binding
        .expires_at
        .as_deref()
        .map(parse_instant)
        .transpose()?;
    if binding.remaining_uses == Some(0) {
        return Err(CryptoError::InvalidDescriptor);
    }
    if expires_at.is_some_and(|expires_at| {
        (expires_at.unix_seconds, expires_at.nanosecond) <= (now.unix_timestamp(), now.nanosecond())
    }) {
        return Err(CryptoError::InvalidDescriptor);
    }
    let resource_revision = parse_nonzero_u64(&wire.resource_revision)?;
    let entry_revision = parse_nonzero_u64(&binding.entry_revision)?;
    let fingerprint = decode_fixed::<32>(&binding.recipient_key_fingerprint)?;
    if binding.recipient_key_version == 0 || fingerprint == [0; 32] {
        return Err(CryptoError::InvalidDescriptor);
    }

    Ok(EnvelopeDescriptor {
        protocol_version: wire.protocol_version,
        crypto_suite_id: wire.crypto_suite_id.clone(),
        purpose: EnvelopePurpose::GrantPayload,
        scope: EnvelopeScope {
            organization_id,
            vault_id,
            entry_id: Some(entry_id),
            grant_or_request_id: Some(grant_id),
            agent_id: Some(agent_id),
            member_id: None,
        },
        resource_revision,
        key_version: wire.key_version,
        member_key_generation: wire.member_key_generation,
        binding: EnvelopeBinding::Grant {
            entry_revision,
            wrapper_suite_id: binding.wrapper_suite_id.clone(),
            recipient_agent_key_version: binding.recipient_key_version,
            recipient_agent_key_fingerprint: fingerprint,
            approved_methods: binding.approved_methods,
            delivery_policy: binding.delivery_policy,
            field_set_commitment: expected_commitment,
            expires_at,
            remaining_uses: binding.remaining_uses,
        },
    })
}

fn parse_instant(value: &str) -> Result<InstantBinding, CryptoError> {
    let instant =
        OffsetDateTime::parse(value, &Rfc3339).map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(InstantBinding {
        unix_seconds: instant.unix_timestamp(),
        nanosecond: instant.nanosecond(),
    })
}

fn parse_nonzero_u64(value: &str) -> Result<u64, CryptoError> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if parsed == 0 || parsed.to_string() != value {
        return Err(CryptoError::InvalidDescriptor);
    }
    Ok(parsed)
}

fn parse_required_uuid(value: Option<&str>) -> Result<[u8; 16], CryptoError> {
    parse_uuid(value.ok_or(CryptoError::InvalidDescriptor)?)
}

fn parse_scope(scope: &GrantEnvelopeScope) -> Result<EnvelopeScope, CryptoError> {
    Ok(EnvelopeScope {
        organization_id: parse_uuid(&scope.organization_id)?,
        vault_id: parse_uuid(&scope.vault_id)?,
        entry_id: scope.entry_id.as_deref().map(parse_uuid).transpose()?,
        grant_or_request_id: scope
            .grant_or_request_id
            .as_deref()
            .map(parse_uuid)
            .transpose()?,
        agent_id: scope.agent_id.as_deref().map(parse_uuid).transpose()?,
        member_id: scope.member_id.as_deref().map(parse_uuid).transpose()?,
    })
}

fn parse_uuid(value: &str) -> Result<[u8; 16], CryptoError> {
    if value.len() != 36
        || value.as_bytes().get(8) != Some(&b'-')
        || value.as_bytes().get(13) != Some(&b'-')
        || value.as_bytes().get(18) != Some(&b'-')
        || value.as_bytes().get(23) != Some(&b'-')
    {
        return Err(CryptoError::InvalidEncoding);
    }
    let compact: String = value
        .chars()
        .filter(|character| *character != '-')
        .collect();
    let decoded = hex::decode(compact).map_err(|_| CryptoError::InvalidEncoding)?;
    decoded.try_into().map_err(|_| CryptoError::InvalidLength)
}

fn format_uuid(value: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        value[0],
        value[1],
        value[2],
        value[3],
        value[4],
        value[5],
        value[6],
        value[7],
        value[8],
        value[9],
        value[10],
        value[11],
        value[12],
        value[13],
        value[14],
        value[15]
    )
}

fn decode_base64url(value: &str) -> Result<Vec<u8>, CryptoError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(decoded)
}

fn decode_fixed<const SIZE: usize>(value: &str) -> Result<[u8; SIZE], CryptoError> {
    decode_base64url(value)?
        .try_into()
        .map_err(|_| CryptoError::InvalidLength)
}

fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(zeroize_json),
        Value::Object(values) => {
            for (mut key, mut value) in std::mem::take(values) {
                key.zeroize();
                zeroize_json(&mut value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use secrecy::{ExposeSecret, SecretBox};
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

    use super::{
        AgentVaultKeyWrapper, AgentVaultKeyWrapperDescriptor, AgentWrappedVaultKey,
        CredentialEnvelopeContext, CryptoError, DecryptedCredential, EncryptedCredential,
        FullCredentialEnvelopeContext, FullScriptMemberSecretContext, GrantEnvelopeBinding,
        GrantEnvelopeDescriptor, GrantEnvelopeScope, MemberSecretBinding, MemberSecretDescriptor,
        MemberSecretEnvelope, VaultEntryKeyDescriptor, VaultEntryKeyEnvelope, VaultKeyBinding,
        WrappedGrantDek, WrappedGrantDekDescriptor, decrypt_full_credential_at,
        decrypt_full_script_member_secret, normalize_full_member_secret, normalize_grant_payload,
        parse_nonzero_u64, parse_uuid, to_descriptor, verify_agent_wrapped_vault_key_producer,
    };
    use crate::{
        AgentEncryptionKeys, Ed25519Identity, EncryptionIdentity, EnvelopeBinding,
        EnvelopeDescriptor, EnvelopePurpose, EnvelopeScope, RecipientKeyKind,
        SIGNATURE_SUITE_ED25519_V1, SigningKeyPublication, VAULT_XCHACHA_V1, WrapperContext,
        WrapperPurpose, XChaChaVaultSuite, compute_field_set_commitment, compute_key_fingerprint,
    };

    #[test]
    fn full_wrapper_producer_signature_is_verified_before_unwrap() {
        let signer = Ed25519Identity::from_seed(vec![0x51; 32]).expect("signer");
        let fingerprint =
            compute_key_fingerprint(signer.public_key(), RecipientKeyKind::VaultSigning);
        let mut wrapped = AgentWrappedVaultKey {
            wrapped_vault_key: AgentVaultKeyWrapper {
                descriptor: AgentVaultKeyWrapperDescriptor {
                    protocol_version: 2,
                    wrapper_suite_id: "palladin-xwing-v1".to_owned(),
                    purpose: 5,
                    scope: GrantEnvelopeScope {
                        organization_id: "00112233-4455-4677-8899-aabbccddeeff".to_owned(),
                        vault_id: "11112222-3333-4444-8555-666677778888".to_owned(),
                        entry_id: None,
                        grant_or_request_id: Some(
                            "12345678-1234-4234-8234-1234567890ab".to_owned(),
                        ),
                        agent_id: Some("fedcba98-7654-4321-8765-abcdefabcdef".to_owned()),
                        member_id: None,
                    },
                    resource_revision: "7".to_owned(),
                    wrapped_key_version: 3,
                    member_key_generation: None,
                    recipient_key_kind: 1,
                    recipient_key_version: 2,
                    recipient_fingerprint: URL_SAFE_NO_PAD.encode([0x41_u8; 32]),
                    parent_descriptor_hash: None,
                },
                encoded_sealed_key_package: URL_SAFE_NO_PAD.encode([0x31_u8; 120]),
            },
            vault_signing_key_version: 5,
            vault_signing_key_fingerprint: URL_SAFE_NO_PAD.encode(fingerprint),
            signature_suite_id: None,
            producer_signature: String::new(),
        };
        let vault_signing_key = SigningKeyPublication {
            signature_suite_id: SIGNATURE_SUITE_ED25519_V1.to_owned(),
            key_kind: 3,
            key_version: 5,
            public_key: URL_SAFE_NO_PAD.encode(signer.public_key()),
        };
        let canonical = wrapped.producer_canonical().expect("canonical wrapper");
        let mut input = b"PLDNV2SIG:AGENT-WRAPPED-VAULT-KEY:".to_vec();
        input.extend_from_slice(&2_u16.to_be_bytes());
        input.extend_from_slice(&canonical);
        wrapped.producer_signature = URL_SAFE_NO_PAD.encode(signer.sign(&input));

        verify_agent_wrapped_vault_key_producer(&wrapped, &vault_signing_key)
            .expect("signed wrapper");
        wrapped.wrapped_vault_key.encoded_sealed_key_package =
            URL_SAFE_NO_PAD.encode([0x32_u8; 120]);
        assert_eq!(
            verify_agent_wrapped_vault_key_producer(&wrapped, &vault_signing_key),
            Err(CryptoError::AuthenticationFailed),
        );
    }

    #[test]
    fn full_grant_unwraps_vault_key_only_inside_native_crypto_and_projects_member_policy() {
        const ORGANIZATION_ID: &str = "00112233-4455-4677-8899-aabbccddeeff";
        const VAULT_ID: &str = "11112222-3333-4444-8555-666677778888";
        const GRANT_ID: &str = "12345678-1234-4234-8234-1234567890ab";
        const AGENT_ID: &str = "fedcba98-7654-4321-8765-abcdefabcdef";
        const ENTRY_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

        let identity =
            AgentEncryptionKeys::new(EncryptionIdentity::generate().expect("identity"), None)
                .expect("keys");
        let organization_id = parse_uuid(ORGANIZATION_ID).expect("organization");
        let vault_id = parse_uuid(VAULT_ID).expect("vault");
        let grant_id = parse_uuid(GRANT_ID).expect("grant");
        let agent_id = parse_uuid(AGENT_ID).expect("agent");
        let entry_id = parse_uuid(ENTRY_ID).expect("entry");
        let fingerprint = identity
            .current()
            .fingerprint(RecipientKeyKind::AgentEncryption);
        let vault_key = SecretBox::new(Box::new([0x21; 32]));
        let wrapper_scope = EnvelopeScope {
            organization_id,
            vault_id,
            entry_id: None,
            grant_or_request_id: Some(grant_id),
            agent_id: Some(agent_id),
            member_id: None,
        };
        let wrapper_context = WrapperContext {
            protocol_version: 2,
            wrapper_suite_id: identity.current().suite_id().to_owned(),
            purpose: WrapperPurpose::AgentVaultKey,
            scope: wrapper_scope,
            resource_revision: 7,
            wrapped_key_version: 3,
            member_key_generation: None,
            recipient_key_kind: RecipientKeyKind::AgentEncryption,
            recipient_key_version: 2,
            recipient_fingerprint: fingerprint,
            parent_descriptor_hash: None,
        };
        let sealed_vault_key = wrapper_context
            .seal(&vault_key, &identity.current().recipient_public_key())
            .expect("wrapped vault key");
        let wire_scope = GrantEnvelopeScope {
            organization_id: ORGANIZATION_ID.to_owned(),
            vault_id: VAULT_ID.to_owned(),
            entry_id: None,
            grant_or_request_id: Some(GRANT_ID.to_owned()),
            agent_id: Some(AGENT_ID.to_owned()),
            member_id: None,
        };
        let wrapped_vault_key = AgentWrappedVaultKey {
            wrapped_vault_key: AgentVaultKeyWrapper {
                descriptor: AgentVaultKeyWrapperDescriptor {
                    protocol_version: 2,
                    wrapper_suite_id: identity.current().suite_id().to_owned(),
                    purpose: 5,
                    scope: wire_scope,
                    resource_revision: "7".to_owned(),
                    wrapped_key_version: 3,
                    member_key_generation: None,
                    recipient_key_kind: 1,
                    recipient_key_version: 2,
                    recipient_fingerprint: URL_SAFE_NO_PAD.encode(fingerprint),
                    parent_descriptor_hash: None,
                },
                encoded_sealed_key_package: URL_SAFE_NO_PAD.encode(sealed_vault_key.as_bytes()),
            },
            vault_signing_key_version: 1,
            vault_signing_key_fingerprint: URL_SAFE_NO_PAD.encode([0_u8; 32]),
            signature_suite_id: None,
            producer_signature: URL_SAFE_NO_PAD.encode([0_u8; 64]),
        };

        let entry_scope = EnvelopeScope {
            organization_id,
            vault_id,
            entry_id: Some(entry_id),
            grant_or_request_id: None,
            agent_id: None,
            member_id: None,
        };
        let entry_descriptor = EnvelopeDescriptor {
            protocol_version: 2,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: EnvelopePurpose::EntryDekByVaultKey,
            scope: entry_scope.clone(),
            resource_revision: 1,
            key_version: 4,
            member_key_generation: Some(5),
            binding: EnvelopeBinding::VaultKey {
                wrapping_vault_key_version: 3,
            },
        };
        let entry_dek = [0x31; 32];
        let entry_key = XChaChaVaultSuite::derive_key(vault_key.expose_secret(), &entry_descriptor)
            .expect("entry wrapper key");
        let entry_payload = XChaChaVaultSuite::seal(
            &entry_key,
            &entry_dek,
            &entry_descriptor.canonical_aad().expect("entry AAD"),
        )
        .expect("entry payload");
        let entry_wire_scope = GrantEnvelopeScope {
            organization_id: ORGANIZATION_ID.to_owned(),
            vault_id: VAULT_ID.to_owned(),
            entry_id: Some(ENTRY_ID.to_owned()),
            grant_or_request_id: None,
            agent_id: None,
            member_id: None,
        };
        let entry_envelope = VaultEntryKeyEnvelope {
            descriptor: VaultEntryKeyDescriptor {
                protocol_version: 2,
                crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
                purpose: 8,
                scope: entry_wire_scope.clone(),
                resource_revision: "1".to_owned(),
                key_version: 4,
                member_key_generation: Some(5),
                binding: VaultKeyBinding {
                    wrapping_vault_key_version: 3,
                },
            },
            encoded_suite_payload: URL_SAFE_NO_PAD.encode(entry_payload.as_bytes()),
        };

        let secret_descriptor = EnvelopeDescriptor {
            protocol_version: 2,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            purpose: EnvelopePurpose::MemberSecret,
            scope: entry_scope,
            resource_revision: 9,
            key_version: 4,
            member_key_generation: Some(5),
            binding: EnvelopeBinding::MemberSecret { operation: 2 },
        };
        let member_plaintext = serde_json::to_vec(&serde_json::json!({
            "agentLabel": null,
            "agentVisibilityPolicy": {
                "discoveryEnabled": false,
                "fields": [
                    { "access": 1, "fieldId": "common.agent-label" },
                    { "access": 1, "fieldId": "common.capabilities" },
                    { "access": 0, "fieldId": "common.description" },
                    { "access": 1, "fieldId": "common.entry-type" },
                    { "access": 0, "fieldId": "common.icon-reference" },
                    { "access": 0, "fieldId": "common.member-label" },
                    { "access": 0, "fieldId": "common.search-fields" },
                    { "access": 0, "fieldId": "key.notes" },
                    { "access": 0, "fieldId": "key.url" },
                    { "access": 2, "fieldId": "key.value" }
                ],
                "schemaVersion": 1
            },
            "content": {
                "fields": [],
                "v": 2,
                "value": "fixture-sensitive-value"
            },
            "description": null,
            "entryType": 0,
            "memberLabel": "Member-only label"
        }))
        .expect("canonical member secret");
        let secret_key = XChaChaVaultSuite::derive_key(&entry_dek, &secret_descriptor)
            .expect("member secret key");
        let secret_payload = XChaChaVaultSuite::seal(
            &secret_key,
            &member_plaintext,
            &secret_descriptor.canonical_aad().expect("secret AAD"),
        )
        .expect("secret payload");
        let secret_envelope = MemberSecretEnvelope {
            descriptor: MemberSecretDescriptor {
                protocol_version: 2,
                crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
                purpose: 6,
                scope: entry_wire_scope,
                resource_revision: "9".to_owned(),
                key_version: 4,
                member_key_generation: Some(5),
                binding: MemberSecretBinding { operation: 2 },
            },
            encoded_suite_payload: URL_SAFE_NO_PAD.encode(secret_payload.as_bytes()),
        };

        let credential = decrypt_full_credential_at(
            &wrapped_vault_key,
            &entry_envelope,
            &secret_envelope,
            &identity,
            &FullCredentialEnvelopeContext {
                organization_id: ORGANIZATION_ID,
                vault_id: VAULT_ID,
                grant_id: GRANT_ID,
                agent_id: AGENT_ID,
                agent_access_epoch: 7,
                trusted_agent_access_epoch: 7,
                entry_id: ENTRY_ID,
                approved_methods: 1,
                delivery_policy: 0,
                expires_at: None,
                requested_vault_id: VAULT_ID,
                requested_entry_id: ENTRY_ID,
                requested_method: 1,
            },
            OffsetDateTime::now_utc(),
        )
        .expect("full credential");
        let credential_digest = Sha256::digest(credential.expose_for_authorized_operation());
        let expected_plaintext = serde_json::to_vec(&serde_json::json!({
            "value": "fixture-sensitive-value"
        }))
        .expect("projected credential");
        let expected_digest = Sha256::digest(expected_plaintext);
        assert_eq!(credential_digest, expected_digest);

        let script_member_secret = decrypt_full_script_member_secret(
            &wrapped_vault_key,
            &entry_envelope,
            &secret_envelope,
            &identity,
            &FullScriptMemberSecretContext {
                organization_id: ORGANIZATION_ID,
                vault_id: VAULT_ID,
                grant_id: GRANT_ID,
                agent_id: AGENT_ID,
                agent_access_epoch: 7,
                entry_id: ENTRY_ID,
                entry_revision: "9",
                expires_at: None,
            },
        )
        .expect("raw FULL member secret for local script execution");
        assert_eq!(
            Sha256::digest(script_member_secret.expose_for_crypto_operation()),
            Sha256::digest(&member_plaintext)
        );

        assert!(matches!(
            decrypt_full_script_member_secret(
                &wrapped_vault_key,
                &entry_envelope,
                &secret_envelope,
                &identity,
                &FullScriptMemberSecretContext {
                    organization_id: ORGANIZATION_ID,
                    vault_id: VAULT_ID,
                    grant_id: GRANT_ID,
                    agent_id: AGENT_ID,
                    agent_access_epoch: 7,
                    entry_id: ENTRY_ID,
                    entry_revision: "8",
                    expires_at: None,
                },
            ),
            Err(CryptoError::StaleInput)
        ));
        let context = FullCredentialEnvelopeContext {
            organization_id: ORGANIZATION_ID,
            vault_id: VAULT_ID,
            grant_id: GRANT_ID,
            agent_id: AGENT_ID,
            agent_access_epoch: 7,
            trusted_agent_access_epoch: 7,
            entry_id: ENTRY_ID,
            approved_methods: 1,
            delivery_policy: 0,
            expires_at: None,
            requested_vault_id: VAULT_ID,
            requested_entry_id: ENTRY_ID,
            requested_method: 1,
        };
        let mut wrong_epoch = wrapped_vault_key.clone();
        wrong_epoch.wrapped_vault_key.descriptor.resource_revision = "8".to_owned();
        assert!(matches!(
            decrypt_full_credential_at(
                &wrong_epoch,
                &entry_envelope,
                &secret_envelope,
                &identity,
                &context,
                OffsetDateTime::now_utc(),
            ),
            Err(CryptoError::InvalidDescriptor)
        ));

        let stale_anchor_context = FullCredentialEnvelopeContext {
            organization_id: ORGANIZATION_ID,
            vault_id: VAULT_ID,
            grant_id: GRANT_ID,
            agent_id: AGENT_ID,
            agent_access_epoch: 7,
            trusted_agent_access_epoch: 8,
            entry_id: ENTRY_ID,
            approved_methods: 1,
            delivery_policy: 0,
            expires_at: None,
            requested_vault_id: VAULT_ID,
            requested_entry_id: ENTRY_ID,
            requested_method: 1,
        };
        assert!(matches!(
            decrypt_full_credential_at(
                &wrapped_vault_key,
                &entry_envelope,
                &secret_envelope,
                &identity,
                &stale_anchor_context,
                OffsetDateTime::now_utc(),
            ),
            Err(CryptoError::InvalidDescriptor)
        ));

        let mut wrong_grant = wrapped_vault_key.clone();
        wrong_grant
            .wrapped_vault_key
            .descriptor
            .scope
            .grant_or_request_id = Some("87654321-4321-4321-8321-ba0987654321".to_owned());
        assert!(matches!(
            decrypt_full_credential_at(
                &wrong_grant,
                &entry_envelope,
                &secret_envelope,
                &identity,
                &context,
                OffsetDateTime::now_utc(),
            ),
            Err(CryptoError::InvalidDescriptor)
        ));
    }

    #[test]
    fn full_projection_accepts_the_pinned_member_secret_payload() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../contracts/vault-v2/fixtures/v2/vectors/envelopes.json"
        ))
        .expect("pinned envelope fixture");
        let plaintext = fixture["aeadVectors"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|vector| vector["id"] == "member-secret")
            .and_then(|vector| vector["plaintextCanonical"].as_str())
            .expect("pinned MemberSecret plaintext");

        let normalized = normalize_full_member_secret(plaintext.as_bytes(), 1, 0)
            .expect("canonical MemberSecret projection");

        assert_eq!(
            normalized.plaintext,
            br#"{"password":"not-a-real-password","url":"postgresql://fixture.invalid"}"#
        );
    }

    #[test]
    fn full_projection_keeps_custom_field_labels_for_label_selectors() {
        let plaintext = serde_json::to_string(&serde_json::json!({
            "agentFieldAccess": {
                "agentLabel": "discovery",
                "color": "never",
                "credential.password": "onGrantValue",
                "credential.totp": "never",
                "credential.url": "onGrantValue",
                "credential.urlDomain": "discovery",
                "credential.username": "onGrantValue",
                "custom:11111111-1111-4111-8111-111111111111": "onGrantValue",
                "custom:22222222-2222-4222-8222-222222222222": "onGrantValue",
                "description": "never",
                "entryType": "discovery",
                "icon": "never",
                "memberLabel": "never",
                "notes": "never"
            },
            "agentLabel": "Fixture login",
            "color": null,
            "content": {
                "customFields": [
                    {
                        "id": "custom:11111111-1111-4111-8111-111111111111",
                        "label": "auth_token",
                        "type": "concealed",
                        "value": "fixture-token"
                    },
                    {
                        "id": "custom:22222222-2222-4222-8222-222222222222",
                        "label": "ct0",
                        "type": "text",
                        "value": "fixture-ct0"
                    }
                ],
                "notes": null,
                "password": "fixture-password",
                "totp": null,
                "url": "https://fixture.invalid/login",
                "urlDomain": "fixture.invalid",
                "username": "fixture-user"
            },
            "description": null,
            "discoverable": true,
            "entryType": "credential",
            "icon": null,
            "memberLabel": "Member-only fixture label",
            "schema": "palladin.member-secret.v1"
        }))
        .expect("canonical MemberSecret with custom fields");

        let normalized =
            normalize_full_member_secret(plaintext.as_bytes(), 2, 0).expect("FULL exec projection");
        let projected: Value =
            serde_json::from_slice(&normalized.plaintext).expect("projected exec credential");
        let labels: Vec<(&str, &str)> = projected["fields"]
            .as_array()
            .expect("custom fields")
            .iter()
            .map(|field| {
                (
                    field["label"].as_str().expect("label"),
                    field["value"].as_str().expect("value"),
                )
            })
            .collect();

        assert_eq!(
            labels,
            [("auth_token", "fixture-token"), ("ct0", "fixture-ct0")]
        );
    }

    #[test]
    fn full_projection_accepts_the_current_web_member_secret_contract_for_inject() {
        let plaintext = serde_json::to_string(&serde_json::json!({
            "agentFieldAccess": {
                "agentLabel": "discovery",
                "color": "never",
                "credential.password": "onGrantValue",
                "credential.totp": "never",
                "credential.url": "onGrantValue",
                "credential.urlDomain": "discovery",
                "credential.username": "onGrantValue",
                "description": "never",
                "entryType": "discovery",
                "icon": "never",
                "memberLabel": "never",
                "notes": "never"
            },
            "agentLabel": "Fixture login",
            "color": null,
            "content": {
                "customFields": [],
                "notes": null,
                "password": "fixture-password",
                "totp": null,
                "url": "https://fixture.invalid/login",
                "urlDomain": "fixture.invalid",
                "username": "fixture-user"
            },
            "description": null,
            "discoverable": true,
            "entryType": "credential",
            "icon": null,
            "memberLabel": "Member-only fixture label",
            "schema": "palladin.member-secret.v1"
        }))
        .expect("canonical current Web MemberSecret");

        let normalized = normalize_full_member_secret(plaintext.as_bytes(), 4, 0)
            .expect("current Web MemberSecret projection");
        let projected: Value =
            serde_json::from_slice(&normalized.plaintext).expect("projected Inject credential");

        assert_eq!(projected["username"], "fixture-user");
        assert_eq!(projected["password"], "fixture-password");
    }

    const SIGN_IN_FIELD: &str = "custom:22222222-2222-4222-8222-222222222222";

    fn sign_in_member_secret(entry_type: &str, value: &Value, access: &str) -> String {
        let (builtins, content) = if entry_type == "credential" {
            (
                serde_json::json!({
                    "credential.password": "onGrantValue",
                    "credential.totp": "never",
                    "credential.url": "onGrantValue",
                    "credential.urlDomain": "discovery",
                    "credential.username": "onGrantValue",
                }),
                serde_json::json!({
                    "notes": null,
                    "password": "fixture-password",
                    "totp": null,
                    "url": "https://app.fixture.invalid/login",
                    "urlDomain": "app.fixture.invalid",
                    "username": "fixture-user",
                }),
            )
        } else {
            (
                serde_json::json!({ "key.url": "never", "key.value": "onGrantValue" }),
                serde_json::json!({ "notes": null, "url": null, "value": "fixture-key" }),
            )
        };
        let mut access_map = serde_json::json!({
            "agentLabel": "discovery",
            "color": "never",
            "description": "never",
            "entryType": "discovery",
            "icon": "never",
            "memberLabel": "never",
            "notes": "never",
            SIGN_IN_FIELD: access,
        });
        let mut content = content;
        for (key, mode) in builtins.as_object().expect("builtins") {
            access_map[key] = mode.clone();
        }
        content["customFields"] = serde_json::json!([{
            "id": SIGN_IN_FIELD,
            "label": "Sign-in method",
            "type": "palladin.signin.v1",
            "value": value,
        }]);
        serde_json::to_string(&serde_json::json!({
            "agentFieldAccess": access_map,
            "agentLabel": "Fixture service",
            "color": null,
            "content": content,
            "description": null,
            "discoverable": true,
            "entryType": entry_type,
            "icon": null,
            "memberLabel": "Member-only fixture label",
            "schema": "palladin.member-secret.v1",
        }))
        .expect("canonical MemberSecret")
    }

    fn linked_sign_in() -> Value {
        serde_json::json!({
            "provider": "google",
            "account": "work@corp.example",
            "entry": {
                "vaultId": "44444444-4444-4444-8444-444444444444",
                "entryId": "55555555-5555-4555-8555-555555555555",
            },
        })
    }

    #[test]
    fn full_projection_accepts_a_discoverable_sign_in_method_without_delivering_it() {
        for value in [
            linked_sign_in(),
            serde_json::json!({ "provider": "apple", "account": null, "entry": null }),
        ] {
            for access in ["never", "discovery"] {
                let plaintext = sign_in_member_secret("credential", &value, access);
                let normalized = normalize_full_member_secret(plaintext.as_bytes(), 4, 0)
                    .expect("sign-in method with an allowed policy");
                let projected = String::from_utf8(normalized.plaintext.to_vec()).expect("UTF-8");
                assert!(!projected.contains("work@corp.example"));
                assert!(!projected.contains("google"));
                assert!(!projected.contains(SIGN_IN_FIELD));
            }
        }
    }

    #[test]
    fn full_projection_accepts_v2_sign_in_without_delivering_it() {
        let plaintext = sign_in_member_secret("credential", &linked_sign_in(), "discovery")
            .replace("palladin.signin.v1", "palladin.signin.v2");
        let normalized =
            normalize_full_member_secret(plaintext.as_bytes(), 4, 0).expect("v2 method");
        let projected = String::from_utf8(normalized.plaintext.to_vec()).unwrap();
        assert!(!projected.contains("work@corp.example"));
        assert!(!projected.contains(SIGN_IN_FIELD));
    }

    #[test]
    fn v2_sign_in_cannot_deliver_account_or_bypass_credential_policy() {
        for (entry_type, access, value) in [
            ("credential", "onGrantValue", linked_sign_in()),
            ("credential", "onGrantRuntime", linked_sign_in()),
            ("credential", "onGrantDerived", linked_sign_in()),
            ("key", "discovery", linked_sign_in()),
            (
                "credential",
                "discovery",
                serde_json::json!({"provider":"google","account":" untrimmed ","entry":null}),
            ),
        ] {
            let plaintext = sign_in_member_secret(entry_type, &value, access)
                .replace("palladin.signin.v1", "palladin.signin.v2");
            assert!(normalize_full_member_secret(plaintext.as_bytes(), 4, 0).is_err());
        }
    }

    #[test]
    fn sign_in_method_never_permits_on_grant_delivery() {
        for access in ["onGrantValue", "onGrantDerived", "onGrantRuntime"] {
            let plaintext = sign_in_member_secret("credential", &linked_sign_in(), access);
            assert!(matches!(
                normalize_full_member_secret(plaintext.as_bytes(), 4, 0),
                Err(CryptoError::InvalidDescriptor)
            ));
        }
    }

    #[test]
    fn sign_in_discovery_requires_a_well_formed_value_on_a_credential() {
        let entry = linked_sign_in()["entry"].clone();
        let malformed = [
            serde_json::json!({ "provider": "myspace", "account": null, "entry": null }),
            serde_json::json!({ "provider": "google", "account": null }),
            serde_json::json!({ "provider": "google", "account": null, "entry": null, "token": "x" }),
            serde_json::json!({ "provider": "google", "account": "", "entry": null }),
            serde_json::json!({ "provider": "google", "account": " padded", "entry": null }),
            serde_json::json!({ "provider": "google", "account": "\u{FEFF}bom", "entry": null }),
            serde_json::json!({ "provider": "google", "account": "e\u{0301}", "entry": null }),
            serde_json::json!({ "provider": "google", "account": "a".repeat(257), "entry": null }),
            serde_json::json!({ "provider": "google", "account": null, "entry": {
                "vaultId": entry["vaultId"], "entryId": "55555555-5555-4555-8555-55555555555A" } }),
            serde_json::json!({ "provider": "google", "account": null, "entry": {
                "vaultId": entry["vaultId"], "entryId": "55555555-5555-0555-8555-555555555555" } }),
            serde_json::json!({ "provider": "google", "account": null, "entry": {
                "vaultId": entry["vaultId"], "entryId": entry["entryId"], "x": 1 } }),
            Value::String("google".to_owned()),
        ];
        for value in malformed {
            let plaintext = sign_in_member_secret("credential", &value, "discovery");
            assert!(
                matches!(
                    normalize_full_member_secret(plaintext.as_bytes(), 4, 0),
                    Err(CryptoError::InvalidDescriptor)
                ),
                "{value}"
            );
            let private = sign_in_member_secret("credential", &value, "never");
            normalize_full_member_secret(private.as_bytes(), 4, 0)
                .expect("an unrecognized value stays preserved as never");
        }
        let account = serde_json::json!({
            "provider": "github", "account": "a".repeat(256), "entry": null,
        });
        normalize_full_member_secret(
            sign_in_member_secret("credential", &account, "discovery").as_bytes(),
            4,
            0,
        )
        .expect("account at the length limit");

        let key = sign_in_member_secret("key", &linked_sign_in(), "discovery");
        assert!(matches!(
            normalize_full_member_secret(key.as_bytes(), 1, 0),
            Err(CryptoError::InvalidDescriptor)
        ));
    }

    #[test]
    fn plaintext_debug_is_redacted() {
        let plaintext = DecryptedCredential {
            plaintext: br#"{"urlDomain":"sensitive.example","password":"synthetic-plaintext"}"#
                .to_vec()
                .into(),
            grant_expires_at: None,
        };
        let debug = format!("{plaintext:?}");
        assert_eq!(debug, "DecryptedCredential([REDACTED])");
        assert!(!debug.contains("synthetic-plaintext"));
        assert!(!debug.contains("sensitive.example"));
    }

    #[test]
    fn decrypted_grant_is_rechecked_at_final_use_time() {
        let expires_at = OffsetDateTime::from_unix_timestamp(1_800_000_001).expect("expiry");
        let credential = DecryptedCredential {
            plaintext: b"fixture-sensitive-value".to_vec().into(),
            grant_expires_at: Some(crate::InstantBinding {
                unix_seconds: expires_at.unix_timestamp(),
                nanosecond: expires_at.nanosecond(),
            }),
        };
        assert_eq!(
            credential
                .remaining_validity_at(expires_at - Duration::SECOND)
                .expect("fresh grant"),
            Some(std::time::Duration::from_secs(1))
        );
        assert_eq!(
            credential.remaining_validity_at(expires_at),
            Err(CryptoError::StaleInput)
        );
    }

    #[test]
    fn grant_payload_is_strict_jcs_and_bound_to_field_ids() {
        let payload = br#"{"entryType":"key","fields":[{"id":"key.value","kind":"concealed","mode":"value","value":"fixture"}],"schema":"palladin.grant-payload.v1"}"#;
        let normalized = normalize_grant_payload(payload, &["key.value".to_owned()], 1)
            .expect("canonical payload");
        assert_eq!(normalized.plaintext, br#"{"value":"fixture"}"#);

        let non_canonical = br#"{ "entryType":"key","fields":[{"id":"key.value","kind":"concealed","mode":"value","value":"fixture"}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(non_canonical, &["key.value".to_owned()], 1),
            Err(CryptoError::InvalidEncoding)
        ));
        assert!(matches!(
            normalize_grant_payload(payload, &["notes".to_owned()], 1),
            Err(CryptoError::InvalidDescriptor)
        ));
    }

    #[test]
    fn production_decoder_consumes_the_public_cross_client_contract_vector() {
        let contract: Value = serde_json::from_str(include_str!(
            "../../../contracts/grant-payload/v1/vectors.json"
        ))
        .expect("GrantPayload contract JSON");
        let vector = &contract["vectors"][0];
        let plaintext = vector["plaintextCanonical"]
            .as_str()
            .expect("canonical plaintext");
        let field_ids = vector["fieldIds"]
            .as_array()
            .expect("field ids")
            .iter()
            .map(|value| value.as_str().expect("field id").to_owned())
            .collect::<Vec<_>>();
        let requested_method = vector["requestedMethod"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .expect("requested method");

        let normalized =
            normalize_grant_payload(plaintext.as_bytes(), &field_ids, requested_method)
                .expect("public contract vector");

        assert_eq!(
            normalized.plaintext,
            br#"{"password":"synthetic-secret","url":"https://example.test/login","username":"synthetic-user"}"#
        );
    }

    #[test]
    fn legacy_mobile_grant_payload_remains_supported() {
        let contract: Value = serde_json::from_str(include_str!(
            "../../../contracts/grant-payload/v1/vectors.json"
        ))
        .expect("GrantPayload contract JSON");
        let vector = &contract["compatibilityVectors"][0];
        let plaintext = vector["plaintextCanonical"]
            .as_str()
            .expect("legacy canonical plaintext");
        let field_ids = vector["fieldIds"]
            .as_array()
            .expect("legacy field ids")
            .iter()
            .map(|value| value.as_str().expect("legacy field id").to_owned())
            .collect::<Vec<_>>();
        let requested_method = vector["requestedMethod"]
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .expect("legacy requested method");

        let normalized =
            normalize_grant_payload(plaintext.as_bytes(), &field_ids, requested_method)
                .expect("legacy mobile GrantPayload");

        assert_eq!(
            normalized.plaintext,
            vector["normalizedCanonical"]
                .as_str()
                .expect("legacy normalized plaintext")
                .as_bytes()
        );
    }

    #[test]
    fn legacy_mobile_rejects_unpublished_script_shapes() {
        let custom_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let payload = format!(
            r#"{{"entryType":2,"fields":{{"refs":{{"access":"onGrantRuntime","value":[{{"entryId":"11112222-3333-4444-8555-666677778888","env":"TOKEN","field":"{custom_id}"}}]}}}},"schemaVersion":1}}"#,
        );

        assert!(normalize_grant_payload(payload.as_bytes(), &["refs".to_owned()], 2).is_err());
    }

    #[test]
    fn legacy_mobile_rejects_unpublished_nullable_fields() {
        let payload = br#"{"entryType":1,"fields":{"notes":{"access":"onGrantValue","value":null},"password":{"access":"onGrantValue","value":"fixture"},"totp":{"access":"onGrantDerived","value":null},"url":{"access":"onGrantValue","value":null},"urlDomain":{"access":"onGrantValue","value":"example.test"}},"schemaVersion":1}"#;
        let field_ids = ["notes", "password", "totp", "url", "urlDomain"].map(str::to_owned);

        assert!(normalize_grant_payload(payload, &field_ids, 4).is_err());

        let required_null = br#"{"entryType":1,"fields":{"password":{"access":"onGrantValue","value":null},"urlDomain":{"access":"onGrantValue","value":"example.test"}},"schemaVersion":1}"#;
        assert!(matches!(
            normalize_grant_payload(
                required_null,
                &["password".to_owned(), "urlDomain".to_owned()],
                4
            ),
            Err(CryptoError::InvalidEncoding)
        ));
    }

    #[test]
    fn legacy_mobile_compatibility_rejects_broadened_or_hybrid_payloads() {
        let contract: Value = serde_json::from_str(include_str!(
            "../../../contracts/grant-payload/v1/vectors.json"
        ))
        .expect("GrantPayload contract JSON");
        for vector in contract["rejectedExamples"]
            .as_array()
            .expect("rejected examples")
            .iter()
            .filter(|vector| {
                vector["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with("legacy-"))
            })
        {
            let plaintext =
                serde_json::to_vec(&vector["value"]).expect("rejected canonical plaintext");
            let field_ids = vector["fieldIds"]
                .as_array()
                .expect("rejected field ids")
                .iter()
                .map(|value| value.as_str().expect("rejected field id").to_owned())
                .collect::<Vec<_>>();
            let requested_method = vector["requestedMethod"]
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .expect("rejected requested method");

            assert!(
                normalize_grant_payload(&plaintext, &field_ids, requested_method).is_err(),
                "rejected compatibility vector {} was accepted",
                vector["id"]
            );
        }
    }

    #[test]
    fn fixture_local_grant_payload_is_not_the_production_application_dto() {
        let fixture_local = br#"{"approvedMethods":1,"entryRevision":"1","fields":{"password":"not-a-real-password","username":"fixture-user"}}"#;
        assert!(matches!(
            normalize_grant_payload(
                fixture_local,
                &["password".to_owned(), "username".to_owned()],
                1
            ),
            Err(CryptoError::InvalidEncoding)
        ));
    }

    #[test]
    fn duplicate_keys_and_runtime_fields_on_get_fail_closed() {
        let duplicate = br#"{"entryType":"key","entryType":"key","fields":[{"id":"key.value","kind":"concealed","mode":"value","value":"fixture"}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(duplicate, &["key.value".to_owned()], 1),
            Err(CryptoError::InvalidEncoding)
        ));
        let script = br#"{"entryType":"script","fields":[{"id":"script.source","kind":"script","mode":"runtime","value":"echo safe"}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(script, &["script.source".to_owned()], 1),
            Err(CryptoError::InvalidDescriptor)
        ));
    }

    #[test]
    fn inject_accepts_encrypted_origin_and_rejects_missing_origin_or_runtime_fields() {
        let inject = br#"{"entryType":"credential","fields":[{"id":"credential.password","kind":"concealed","mode":"value","value":"fixture"},{"id":"credential.url","kind":"url","mode":"value","value":"https://example.test/login"}],"schema":"palladin.grant-payload.v1"}"#;
        let normalized = normalize_grant_payload(
            inject,
            &[
                "credential.password".to_owned(),
                "credential.url".to_owned(),
            ],
            4,
        )
        .expect("inject payload with encrypted origin");
        assert_eq!(
            normalized.plaintext,
            br#"{"password":"fixture","url":"https://example.test/login"}"#
        );

        let missing_origin = br#"{"entryType":"credential","fields":[{"id":"credential.password","kind":"concealed","mode":"value","value":"fixture"}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(missing_origin, &["credential.password".to_owned()], 4),
            Err(CryptoError::InvalidDescriptor)
        ));

        let script = br#"{"entryType":"script","fields":[{"id":"script.source","kind":"script","mode":"runtime","value":"echo safe"}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(script, &["script.source".to_owned()], 4),
            Err(CryptoError::InvalidDescriptor)
        ));

        let fails_after_sensitive_url = br#"{"entryType":"credential","fields":[{"id":"credential.notes","kind":"text","mode":"value","value":"invalid-kind"},{"id":"credential.url","kind":"url","mode":"value","value":"https://drop-canary.example"}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(
                fails_after_sensitive_url,
                &["credential.notes".to_owned(), "credential.url".to_owned()],
                4
            ),
            Err(CryptoError::InvalidDescriptor)
        ));
    }

    #[test]
    fn nullable_builtin_fields_are_authenticated_as_absent_without_weakening_types() {
        let payload = br#"{"entryType":"credential","fields":[{"id":"credential.notes","kind":"multiline","mode":"value","value":null},{"id":"credential.password","kind":"concealed","mode":"value","value":"fixture"},{"id":"credential.totp","kind":"totp","mode":"derived","value":null},{"id":"credential.url","kind":"url","mode":"value","value":null}],"schema":"palladin.grant-payload.v1"}"#;
        let field_ids = [
            "credential.notes",
            "credential.password",
            "credential.totp",
            "credential.url",
        ]
        .map(str::to_owned);
        let normalized =
            normalize_grant_payload(payload, &field_ids, 1).expect("nullable built-ins");
        assert_eq!(normalized.plaintext, br#"{"password":"fixture"}"#);

        let wrong_type = br#"{"entryType":"credential","fields":[{"id":"credential.password","kind":"concealed","mode":"value","value":7}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(wrong_type, &["credential.password".to_owned()], 1),
            Err(CryptoError::InvalidEncoding)
        ));
    }

    #[test]
    fn current_contract_accepts_only_derived_totp_output() {
        let derived = br#"{"entryType":"credential","fields":[{"id":"credential.totp","kind":"totp","mode":"derived","value":{"code":"123456","expiresIn":30}}],"schema":"palladin.grant-payload.v1"}"#;
        let normalized = normalize_grant_payload(derived, &["credential.totp".to_owned()], 1)
            .expect("derived TOTP output");
        assert_eq!(
            normalized.plaintext,
            br#"{"fields":[{"agentVisible":true,"id":"credential.totp","label":"credential.totp","type":"text","value":"123456"}]}"#
        );

        let seed = br#"{"entryType":"credential","fields":[{"id":"credential.totp","kind":"totp","mode":"derived","value":{"account":null,"algorithm":"SHA1","digits":6,"issuer":null,"period":30,"secret":"JBSWY3DPEHPK3PXP"}}],"schema":"palladin.grant-payload.v1"}"#;
        assert!(matches!(
            normalize_grant_payload(seed, &["credential.totp".to_owned()], 1),
            Err(CryptoError::InvalidEncoding)
        ));
    }

    #[test]
    fn current_contract_closes_field_and_entry_type_vocabulary() {
        let notes = br#"{"entryType":"key","fields":[{"id":"key.notes","kind":"multiline","mode":"value","value":"fixture"}],"schema":"palladin.grant-payload.v1"}"#;
        let normalized =
            normalize_grant_payload(notes, &["key.notes".to_owned()], 1).expect("namespaced notes");
        assert_eq!(normalized.plaintext, br#"{"notes":"fixture"}"#);

        for (payload, field_id, method) in [
            (br#"{"entryType":"credential","fields":[{"id":"notes","kind":"multiline","mode":"value","value":"fixture"}],"schema":"palladin.grant-payload.v1"}"#.as_slice(), "notes", 1),
            (br#"{"entryType":"credential","fields":[{"id":"credential.urlDomain","kind":"text","mode":"value","value":"example.test"}],"schema":"palladin.grant-payload.v1"}"#.as_slice(), "credential.urlDomain", 4),
            (br#"{"entryType":"script","fields":[{"id":"script.interpreter","kind":"interpreter","mode":"runtime","value":"bash"}],"schema":"palladin.grant-payload.v1"}"#.as_slice(), "script.interpreter", 2),
            (br#"{"entryType":"creditCard","fields":[{"id":"creditCard.cardNumber","kind":"concealed","mode":"runtime","value":"4111111111111111"}],"schema":"palladin.grant-payload.v1"}"#.as_slice(), "creditCard.cardNumber", 4),
        ] {
            assert!(normalize_grant_payload(payload, &[field_id.to_owned()], method).is_err());
        }
    }

    #[test]
    fn canonical_totp_script_reference_preserves_its_field_id() {
        let payload = br#"{"entryType":"script","fields":[{"id":"script.refs","kind":"refs","mode":"runtime","value":[{"entryId":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","env":"TOTP_CODE","fieldId":"credential.totp","vaultId":"11112222-3333-4444-8555-666677778888"}]}],"schema":"palladin.grant-payload.v1"}"#;
        let normalized = normalize_grant_payload(payload, &["script.refs".to_owned()], 2)
            .expect("canonical TOTP reference");
        assert_eq!(
            normalized.plaintext,
            br#"{"refs":[{"entryId":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee","env":"TOTP_CODE","fieldId":"credential.totp","vaultId":"11112222-3333-4444-8555-666677778888"}]}"#
        );
    }

    #[test]
    fn expiry_is_checked_at_use_time_while_positive_server_use_count_is_not_mutated_locally() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
        let lifetime = wire_envelope(None, None);
        assert!(to_descriptor(&lifetime, &outer_context(), now).is_ok());

        let expired = wire_envelope(Some(now - Duration::SECOND), None);
        assert!(matches!(
            to_descriptor(&expired, &outer_context(), now),
            Err(CryptoError::InvalidDescriptor)
        ));

        let future = wire_envelope(Some(now + Duration::SECOND), None);
        assert!(to_descriptor(&future, &outer_context(), now).is_ok());

        let counted = wire_envelope(None, Some(1));
        assert!(to_descriptor(&counted, &outer_context(), now).is_ok());
        assert!(to_descriptor(&counted, &outer_context(), now).is_ok());

        let bounded_by_time_and_use_count = wire_envelope(Some(now + Duration::SECOND), Some(1));
        assert!(to_descriptor(&bounded_by_time_and_use_count, &outer_context(), now).is_ok());

        let exhausted = wire_envelope(Some(now + Duration::SECOND), Some(0));
        assert!(matches!(
            to_descriptor(&exhausted, &outer_context(), now),
            Err(CryptoError::InvalidDescriptor)
        ));
    }

    #[test]
    fn revision_strings_are_positive_canonical_decimals() {
        assert_eq!(parse_nonzero_u64("1"), Ok(1));
        for invalid in ["0", "01", "+1", " 1"] {
            assert!(parse_nonzero_u64(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn backend_named_protocol_enums_decode_to_authenticated_numeric_codes() {
        let mut value = serde_json::to_value(wire_envelope(None, Some(1))).expect("wire JSON");
        value["descriptor"]["purpose"] = serde_json::Value::String("grantPayload".to_owned());
        value["wrappedGrantDek"]["descriptor"]["purpose"] =
            serde_json::Value::String("grantDek".to_owned());
        value["wrappedGrantDek"]["descriptor"]["recipientKeyKind"] =
            serde_json::Value::String("agentEncryption".to_owned());

        let decoded: EncryptedCredential =
            serde_json::from_value(value.clone()).expect("current backend contract");
        assert_eq!(decoded.descriptor.purpose, 10);
        assert_eq!(
            decoded.wrapped_grant_dek.descriptor.purpose,
            WrapperPurpose::GrantDek as u16
        );
        assert_eq!(
            decoded.wrapped_grant_dek.descriptor.recipient_key_kind,
            RecipientKeyKind::AgentEncryption as u16
        );

        let mut algorithm_named = value.clone();
        algorithm_named["wrappedGrantDek"]["descriptor"]["recipientKeyKind"] =
            serde_json::Value::String("agentX25519".to_owned());
        assert!(serde_json::from_value::<EncryptedCredential>(algorithm_named).is_err());

        value["descriptor"]["purpose"] = serde_json::Value::String("unknown".to_owned());
        assert!(serde_json::from_value::<EncryptedCredential>(value).is_err());
    }

    fn wire_envelope(
        expires_at: Option<OffsetDateTime>,
        remaining_uses: Option<u32>,
    ) -> EncryptedCredential {
        let field_ids = vec!["key.value".to_owned()];
        let commitment = compute_field_set_commitment(["key.value"]).expect("commitment");
        EncryptedCredential {
            descriptor: GrantEnvelopeDescriptor {
                protocol_version: 2,
                crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
                purpose: 10,
                scope: GrantEnvelopeScope {
                    organization_id: "00112233-4455-4677-8899-aabbccddeeff".to_owned(),
                    vault_id: "11112222-3333-4444-8555-666677778888".to_owned(),
                    entry_id: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned()),
                    grant_or_request_id: Some("12345678-1234-4234-8234-1234567890ab".to_owned()),
                    agent_id: Some("fedcba98-7654-4321-8765-abcdefabcdef".to_owned()),
                    member_id: None,
                },
                resource_revision: "1".to_owned(),
                key_version: 1,
                member_key_generation: Some(1),
                binding: GrantEnvelopeBinding {
                    entry_revision: "1".to_owned(),
                    wrapper_suite_id: "palladin-xwing-v1".to_owned(),
                    recipient_key_version: 1,
                    recipient_key_fingerprint: URL_SAFE_NO_PAD.encode([7_u8; 32]),
                    approved_methods: 1,
                    delivery_policy: 0,
                    field_set_commitment: URL_SAFE_NO_PAD.encode(commitment),
                    expires_at: expires_at.map(|value| value.format(&Rfc3339).expect("RFC3339")),
                    remaining_uses,
                },
            },
            encoded_suite_payload: String::new(),
            wrapped_grant_dek: WrappedGrantDek {
                descriptor: WrappedGrantDekDescriptor {
                    protocol_version: 2,
                    wrapper_suite_id: "palladin-xwing-v1".to_owned(),
                    purpose: WrapperPurpose::GrantDek as u16,
                    scope: GrantEnvelopeScope {
                        organization_id: "00112233-4455-4677-8899-aabbccddeeff".to_owned(),
                        vault_id: "11112222-3333-4444-8555-666677778888".to_owned(),
                        entry_id: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned()),
                        grant_or_request_id: Some(
                            "12345678-1234-4234-8234-1234567890ab".to_owned(),
                        ),
                        agent_id: Some("fedcba98-7654-4321-8765-abcdefabcdef".to_owned()),
                        member_id: None,
                    },
                    resource_revision: "1".to_owned(),
                    wrapped_key_version: 1,
                    member_key_generation: Some(1),
                    recipient_key_kind: RecipientKeyKind::AgentEncryption as u16,
                    recipient_key_version: 1,
                    recipient_fingerprint: URL_SAFE_NO_PAD.encode([7_u8; 32]),
                    parent_descriptor_hash: Some(URL_SAFE_NO_PAD.encode([0_u8; 32])),
                },
                encoded_sealed_key_package: String::new(),
            },
            field_ids,
        }
    }

    fn outer_context() -> CredentialEnvelopeContext<'static> {
        CredentialEnvelopeContext {
            organization_id: "00112233-4455-4677-8899-aabbccddeeff",
            vault_id: "11112222-3333-4444-8555-666677778888",
            grant_id: "12345678-1234-4234-8234-1234567890ab",
            agent_id: "fedcba98-7654-4321-8765-abcdefabcdef",
            entry_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            approved_methods: 1,
            requested_vault_id: "11112222-3333-4444-8555-666677778888",
            requested_entry_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            requested_method: 1,
        }
    }
}
