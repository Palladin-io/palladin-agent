use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::host::ApiHost;

pub const PUBLIC_SCHEMA_VERSION: u32 = 3;
/// Profile config schema of an Agent whose signing key generation 2 is the hybrid
/// `palladin-ed25519-mldsa65-v1` key. It signs the profile binding; the registry and the
/// integrity trust state keep `PUBLIC_SCHEMA_VERSION`.
pub const HYBRID_PROFILE_SCHEMA_VERSION: u32 = 4;
pub const HYBRID_SIGNATURE_SUITE_ID: &str = "palladin-ed25519-mldsa65-v1";
pub const HYBRID_SIGNING_KEY_VERSION: u32 = 2;
const VAULT_SIGNING_KEY_KIND: u16 = 3;

const REGISTRY_DIGEST_DOMAIN: &[u8] = b"palladin.public-registry.v3\0";
const PROFILE_CONFIG_DIGEST_DOMAIN: &[u8] = b"palladin.public-profile-config.v3\0";
const HYBRID_PROFILE_CONFIG_DIGEST_DOMAIN: &[u8] = b"palladin.public-profile-config.v4\0";
const PROFILE_BINDING_DOMAIN: &[u8] = b"palladin.profile-binding.v1\0";
const HYBRID_PROFILE_BINDING_DOMAIN: &[u8] = b"palladin.profile-binding.v2\0";
const HYBRID_SIGNING_PUBLIC_KEY_BYTES: usize = 1984;
const HYBRID_SIGNATURE_BYTES: usize = 3373;
const SHA256_HEX_LENGTH: usize = 64;
const ED25519_PUBLIC_KEY_BYTES: usize = 32;
const ED25519_SIGNATURE_BYTES: usize = 64;
const X25519_PUBLIC_KEY_BYTES: usize = 32;
const MAX_ENCRYPTION_PUBLIC_KEY_BYTES: usize = 4096;
const SHA256_BYTES: usize = 32;
const MAX_AGENT_TYPE_CODE_POINTS: usize = 100;
const MAX_AGENT_TYPE_BYTES: usize = MAX_AGENT_TYPE_CODE_POINTS * 4;
const LEGACY_MAX_AGENT_TYPE_BYTES: usize = 128;
pub const MAX_VAULT_TRUST_ANCHORS: usize = 256;

fn deserialize_nullable_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicAgentEntry {
    pub name: String,
    pub identity_id: String,
    pub created_at: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicRegistry {
    pub schema_version: u32,
    pub default: String,
    pub agents: Vec<PublicAgentEntry>,
}

impl Default for PublicRegistry {
    fn default() -> Self {
        Self {
            schema_version: PUBLIC_SCHEMA_VERSION,
            default: "default".to_owned(),
            agents: Vec::new(),
        }
    }
}

impl PublicRegistry {
    fn validate(&self) -> Result<(), PublicStoreError> {
        if self.schema_version != PUBLIC_SCHEMA_VERSION
            || !is_profile_name(&self.default)
            || self.agents.iter().any(|agent| {
                !is_profile_name(&agent.name)
                    || !is_opaque_id(&agent.identity_id)
                    || !is_safe_public_text(&agent.created_at, 128)
                    || agent
                        .agent_type
                        .as_deref()
                        .is_some_and(|value| !is_safe_agent_type(value))
                    || agent
                        .config_digest
                        .as_deref()
                        .is_some_and(|value| !is_sha256_hex(value))
            })
        {
            return Err(PublicStoreError::InvalidPublicData);
        }

        let names = self
            .agents
            .iter()
            .map(|agent| agent.name.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let identity_ids = self
            .agents
            .iter()
            .map(|agent| agent.identity_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if names.len() != self.agents.len()
            || identity_ids.len() != self.agents.len()
            || (!self.agents.is_empty() && !names.contains(self.default.as_str()))
        {
            return Err(PublicStoreError::InvalidPublicData);
        }

        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicProfileConfig {
    pub schema_version: u32,
    pub identity_id: String,
    pub host: String,
    pub organization_credential_id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_nullable_string_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub retired_organization_credential_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub agent_active: bool,
    /// The Agent's currently registered encryption public key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_public_key: Option<String>,
    /// The replaced encryption public key, kept while envelopes still address it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_encryption_public_key: Option<String>,
    /// The key the Agent was registered with, sent as `X-Agent-Key` for its whole lifetime once
    /// the encryption key has been replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_public_key: Option<String>,
    /// The Ed25519 signing key (generation 1). It keeps signing the structures that have not
    /// migrated to a hybrid schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_public_key: Option<String>,
    /// Schema 4 only: the hybrid signing key that signs this profile and every request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key: Option<PublicSigningKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_trust_anchors: Vec<PublicVaultTrustAnchor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_cache: Option<PublicDiscoveryCacheCommitment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_trust_anchor: Option<PublicApproverTrustAnchor>,
    pub binding_signature: String,
}

/// Signature-suite v1 publication of the Agent signing key (key kind 2).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicSigningKey {
    pub signature_suite_id: String,
    pub key_version: u32,
    /// Canonical unpadded base64url of the exact suite public key.
    pub public_key: String,
}

impl PublicSigningKey {
    fn validate(&self) -> bool {
        self.signature_suite_id == HYBRID_SIGNATURE_SUITE_ID
            && self.key_version == HYBRID_SIGNING_KEY_VERSION
            && is_canonical_base64url(&self.public_key, HYBRID_SIGNING_PUBLIC_KEY_BYTES)
    }
}

/// Pinned organization approver key for Agent Submissions.
///
/// The first manifest is accepted from the authenticated backend; afterwards only manifests
/// signed by this key, or a continuity-signed next key version, may replace it. Binding it into
/// the signed profile and its trust-root digest makes a rolled-back or substituted pin fail
/// integrity verification.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicApproverTrustAnchor {
    pub organization_id: String,
    pub key_version: u32,
    pub manifest_revision: String,
    /// Absent for the Ed25519 key of v1/v2 manifests, so their commitment is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing_key_suite_id: Option<String>,
    pub signing_public_key: String,
    pub message_public_key: String,
    /// Suite published by a successor approver manifest; absent for v1 manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_key_suite_id: Option<String>,
}

impl PublicApproverTrustAnchor {
    fn validate(&self) -> bool {
        is_canonical_uuid(&self.organization_id)
            && self.key_version > 0
            && is_canonical_positive_revision(&self.manifest_revision)
            && signing_key_suite_bytes(self.signing_key_suite_id.as_deref())
                .is_some_and(|bytes| is_canonical_base64url(&self.signing_public_key, bytes))
            && match &self.message_key_suite_id {
                None => is_canonical_base64url(&self.message_public_key, X25519_PUBLIC_KEY_BYTES),
                Some(suite) => {
                    is_safe_public_text(suite, 64)
                        && URL_SAFE_NO_PAD
                            .decode(&self.message_public_key)
                            .is_ok_and(|key| {
                                (32..=MAX_ENCRYPTION_PUBLIC_KEY_BYTES).contains(&key.len())
                                    && URL_SAFE_NO_PAD.encode(key) == self.message_public_key
                            })
                }
            }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicDiscoveryCacheCommitment {
    pub generation: u64,
    pub ciphertext_sha256: String,
}

/// Public, integrity-bound trust state established through an independently confirmed pairing.
///
/// The signing key is public. Persisting it here is intentional; the profile binding signature
/// prevents an untrusted relay or local file mutation from silently substituting an anchor.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicVaultTrustAnchor {
    pub organization_id: String,
    pub vault_id: String,
    pub agent_access_epoch: u64,
    /// Absent for an Ed25519 Vault signing key, so anchors pinned before the hybrid suite keep
    /// their exact commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_signing_key_suite_id: Option<String>,
    pub vault_signing_public_key: String,
    pub vault_signing_key_fingerprint: String,
    pub manifest_revision: String,
    pub manifest_signing_key_version: u32,
    pub vdk_version: u32,
}

impl PublicVaultTrustAnchor {
    fn validate(&self) -> bool {
        is_canonical_uuid(&self.organization_id)
            && is_canonical_uuid(&self.vault_id)
            && self.agent_access_epoch > 0
            && signing_key_suite_bytes(self.vault_signing_key_suite_id.as_deref())
                .is_some_and(|bytes| is_canonical_base64url(&self.vault_signing_public_key, bytes))
            && is_canonical_base64url(&self.vault_signing_key_fingerprint, SHA256_BYTES)
            && signing_key_fingerprint_matches(
                self.vault_signing_key_suite_id.as_deref(),
                VAULT_SIGNING_KEY_KIND,
                &self.vault_signing_public_key,
                &self.vault_signing_key_fingerprint,
            )
            && is_canonical_positive_revision(&self.manifest_revision)
            && self.manifest_signing_key_version > 0
            && self.vdk_version > 0
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Read-only representation used by the explicit pre-production v2 -> v3 migration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyPublicAgentEntryV2 {
    pub name: String,
    pub identity_id: String,
    pub created_at: String,
    #[serde(rename = "type")]
    pub agent_type: Option<String>,
}

/// Read-only representation used by the explicit pre-production v2 -> v3 migration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyPublicRegistryV2 {
    pub schema_version: u32,
    pub default: String,
    pub agents: Vec<LegacyPublicAgentEntryV2>,
}

/// Read-only representation used by the explicit pre-production v2 -> v3 migration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyPublicProfileConfigV2 {
    pub schema_version: u32,
    pub host: String,
    pub organization_credential_id: String,
    #[serde(default)]
    pub retired_organization_credential_ids: Vec<String>,
    pub agent_id: Option<String>,
    pub encryption_public_key: Option<String>,
    pub signing_public_key: Option<String>,
}

impl PublicProfileConfig {
    fn validate(&self) -> Result<(), PublicStoreError> {
        self.validate_binding_fields()?;
        let signature_bytes = if self.is_hybrid() {
            HYBRID_SIGNATURE_BYTES
        } else {
            ED25519_SIGNATURE_BYTES
        };
        if !is_canonical_base64(&self.binding_signature, signature_bytes) {
            return Err(PublicStoreError::InvalidPublicData);
        }
        Ok(())
    }

    /// Profile schema 4: the binding is signed by the hybrid signing key it names.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        self.schema_version == HYBRID_PROFILE_SCHEMA_VERSION
    }

    fn validate_binding_fields(&self) -> Result<(), PublicStoreError> {
        let schema_consistent = match self.schema_version {
            PUBLIC_SCHEMA_VERSION => self.signing_key.is_none(),
            HYBRID_PROFILE_SCHEMA_VERSION => self
                .signing_key
                .as_ref()
                .is_some_and(PublicSigningKey::validate),
            _ => false,
        };
        if !schema_consistent
            || !is_opaque_id(&self.identity_id)
            || !is_opaque_id(&self.organization_credential_id)
            || self
                .retired_organization_credential_ids
                .iter()
                .any(|value| !is_opaque_id(value) || value == &self.organization_credential_id)
            || self
                .retired_organization_credential_ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.retired_organization_credential_ids.len()
            || self
                .agent_id
                .as_deref()
                .is_some_and(|value| !is_safe_public_text(value, 256))
            || (self.agent_active && self.agent_id.is_none())
            || !valid_optional_encryption_key(self.encryption_public_key.as_deref())
            || !valid_optional_encryption_key(self.previous_encryption_public_key.as_deref())
            || !valid_optional_encryption_key(self.registration_public_key.as_deref())
            || (self.previous_encryption_public_key.is_some()
                && self.previous_encryption_public_key == self.encryption_public_key)
            || !valid_optional_public_key(
                self.signing_public_key.as_deref(),
                ED25519_PUBLIC_KEY_BYTES,
            )
            || self.vault_trust_anchors.len() > MAX_VAULT_TRUST_ANCHORS
            || self
                .vault_trust_anchors
                .iter()
                .any(|anchor| !anchor.validate())
            || !self.vault_trust_anchors.windows(2).all(|pair| {
                pair[0].vault_id < pair[1].vault_id
                    && pair[0].agent_access_epoch == pair[1].agent_access_epoch
            })
            || self.discovery_cache.as_ref().is_some_and(|cache| {
                cache.generation == 0 || !is_sha256_hex(&cache.ciphertext_sha256)
            })
            || self
                .approver_trust_anchor
                .as_ref()
                .is_some_and(|anchor| !anchor.validate())
        {
            return Err(PublicStoreError::InvalidPublicData);
        }

        if self.encryption_public_key.is_none() || self.signing_public_key.is_none() {
            return Err(PublicStoreError::InvalidPublicData);
        }

        ApiHost::parse(&self.host).map_err(|_| PublicStoreError::InvalidPublicData)?;

        Ok(())
    }
}

impl LegacyPublicRegistryV2 {
    fn validate(&self) -> Result<(), PublicStoreError> {
        if self.schema_version != 2
            || !is_profile_name(&self.default)
            || self
                .agents
                .iter()
                .any(|agent| !is_profile_name(&agent.name) || !is_opaque_id(&agent.identity_id))
        {
            return Err(PublicStoreError::InvalidPublicData);
        }
        let names = self
            .agents
            .iter()
            .map(|agent| agent.name.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let identities = self
            .agents
            .iter()
            .map(|agent| agent.identity_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        if names.len() != self.agents.len()
            || identities.len() != self.agents.len()
            || (!self.agents.is_empty() && !names.contains(self.default.as_str()))
        {
            return Err(PublicStoreError::InvalidPublicData);
        }
        Ok(())
    }
}

impl LegacyPublicProfileConfigV2 {
    fn validate(&self) -> Result<(), PublicStoreError> {
        if self.schema_version != 2
            || !is_opaque_id(&self.organization_credential_id)
            || self
                .retired_organization_credential_ids
                .iter()
                .any(|value| !is_opaque_id(value) || value == &self.organization_credential_id)
            || self
                .retired_organization_credential_ids
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.retired_organization_credential_ids.len()
            || !legacy_host_is_valid(&self.host)
        {
            return Err(PublicStoreError::InvalidPublicData);
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum PublicStoreError {
    #[error("public store I/O operation failed")]
    Io(#[from] std::io::Error),
    #[error("public store contains invalid JSON or an unsupported field")]
    Json(#[from] serde_json::Error),
    #[error("public store contains invalid public data")]
    InvalidPublicData,
    #[error("atomic public store persistence failed")]
    Persist,
}

pub fn load_registry(path: &Path) -> Result<PublicRegistry, PublicStoreError> {
    let registry: PublicRegistry = load_json(path)?;
    registry.validate()?;
    Ok(registry)
}

pub fn save_registry(path: &Path, registry: &PublicRegistry) -> Result<(), PublicStoreError> {
    registry.validate()?;
    save_json_atomic(path, registry)
}

pub fn load_profile_config(path: &Path) -> Result<PublicProfileConfig, PublicStoreError> {
    let config: PublicProfileConfig = load_json(path)?;
    config.validate()?;
    Ok(config)
}

pub fn save_profile_config(
    path: &Path,
    config: &PublicProfileConfig,
) -> Result<(), PublicStoreError> {
    config.validate()?;
    save_json_atomic(path, config)
}

pub fn load_legacy_registry_v2(path: &Path) -> Result<LegacyPublicRegistryV2, PublicStoreError> {
    let registry: LegacyPublicRegistryV2 = load_json(path)?;
    registry.validate()?;
    Ok(registry)
}

pub fn load_legacy_profile_config_v2(
    path: &Path,
) -> Result<LegacyPublicProfileConfigV2, PublicStoreError> {
    let config: LegacyPublicProfileConfigV2 = load_json(path)?;
    config.validate()?;
    Ok(config)
}

/// Returns the stable SHA-256 commitment for every security-relevant registry field.
///
/// The encoding is domain-separated and length-prefixed. It deliberately does not hash the
/// serialized JSON representation, so whitespace and object-key ordering cannot change the
/// commitment.
pub fn registry_digest(registry: &PublicRegistry) -> Result<String, PublicStoreError> {
    registry.validate()?;
    let mut digest = CanonicalDigest::new(REGISTRY_DIGEST_DOMAIN);
    digest.u32(registry.schema_version);
    digest.text(&registry.default);
    digest.u64(registry.agents.len() as u64);
    for agent in &registry.agents {
        digest.text(&agent.name);
        digest.text(&agent.identity_id);
        digest.text(&agent.created_at);
        digest.optional_text(agent.agent_type.as_deref());
        digest.optional_text(agent.config_digest.as_deref());
    }
    Ok(digest.finish())
}

/// Returns the stable SHA-256 commitment for the complete public profile configuration,
/// including its identity binding and Ed25519 binding signature.
pub fn profile_config_digest(config: &PublicProfileConfig) -> Result<String, PublicStoreError> {
    config.validate()?;
    let mut digest = CanonicalDigest::new(if config.is_hybrid() {
        HYBRID_PROFILE_CONFIG_DIGEST_DOMAIN
    } else {
        PROFILE_CONFIG_DIGEST_DOMAIN
    });
    digest.u32(config.schema_version);
    digest.text(&config.identity_id);
    digest.text(&config.host);
    digest.text(&config.organization_credential_id);
    digest.u64(config.retired_organization_credential_ids.len() as u64);
    for retired in &config.retired_organization_credential_ids {
        digest.text(retired);
    }
    digest.optional_text(config.agent_id.as_deref());
    digest.optional_text(config.encryption_public_key.as_deref());
    digest.optional_text(config.signing_public_key.as_deref());
    // Preserve the pre-production v3 commitment for configs that have not yet observed an
    // active registration. The one-way extension is present only for the security-relevant
    // active state, so toggling either direction still invalidates the signed commitment.
    if config.agent_active {
        digest.u32(1);
    }
    append_trust_anchors_digest(&mut digest, &config.vault_trust_anchors);
    if let Some(cache) = &config.discovery_cache {
        digest.u32(4);
        digest.u64(cache.generation);
        digest.text(&cache.ciphertext_sha256);
    }
    if let Some(anchor) = &config.approver_trust_anchor {
        digest.u32(5);
        digest.text(&anchor.organization_id);
        digest.u32(anchor.key_version);
        digest.text(&anchor.manifest_revision);
        digest.text(&anchor.signing_public_key);
        digest.text(&anchor.message_public_key);
    }
    if let Some(suite) = config
        .approver_trust_anchor
        .as_ref()
        .and_then(|anchor| anchor.message_key_suite_id.as_ref())
    {
        digest.u32(7);
        digest.text(suite);
    }
    if let Some(suite) = config
        .approver_trust_anchor
        .as_ref()
        .and_then(|anchor| anchor.signing_key_suite_id.as_ref())
    {
        digest.u32(10);
        digest.text(suite);
    }
    if let Some(registration) = &config.registration_public_key {
        digest.u32(8);
        digest.text(registration);
    }
    if let Some(previous) = &config.previous_encryption_public_key {
        digest.u32(6);
        digest.text(previous);
    }
    if let Some(signing_key) = &config.signing_key {
        digest.u32(9);
        digest.text(&signing_key.signature_suite_id);
        digest.u32(signing_key.key_version);
        digest.text(&signing_key.public_key);
    }
    digest.text(&config.binding_signature);
    Ok(digest.finish())
}

/// Canonical bytes signed by the Agent's Ed25519 identity (schema 3) or hybrid signing key
/// (schema 4).
///
/// Every trust-tuple field is included. The signature itself is the sole excluded field, avoiding
/// a circular signing input.
pub fn profile_binding_bytes(config: &PublicProfileConfig) -> Result<Vec<u8>, PublicStoreError> {
    config.validate_binding_fields()?;
    let mut bytes = CanonicalBytes::new(if config.is_hybrid() {
        HYBRID_PROFILE_BINDING_DOMAIN
    } else {
        PROFILE_BINDING_DOMAIN
    });
    bytes.u32(config.schema_version);
    bytes.text(&config.identity_id);
    bytes.text(&config.host);
    bytes.text(&config.organization_credential_id);
    bytes.u64(config.retired_organization_credential_ids.len() as u64);
    for retired in &config.retired_organization_credential_ids {
        bytes.text(retired);
    }
    bytes.optional_text(config.agent_id.as_deref());
    bytes.optional_text(config.encryption_public_key.as_deref());
    bytes.optional_text(config.signing_public_key.as_deref());
    if config.agent_active {
        bytes.u32(1);
    }
    append_trust_anchors_bytes(&mut bytes, &config.vault_trust_anchors);
    if let Some(cache) = &config.discovery_cache {
        bytes.u32(4);
        bytes.u64(cache.generation);
        bytes.text(&cache.ciphertext_sha256);
    }
    if let Some(anchor) = &config.approver_trust_anchor {
        bytes.u32(5);
        bytes.text(&anchor.organization_id);
        bytes.u32(anchor.key_version);
        bytes.text(&anchor.manifest_revision);
        bytes.text(&anchor.signing_public_key);
        bytes.text(&anchor.message_public_key);
    }
    if let Some(suite) = config
        .approver_trust_anchor
        .as_ref()
        .and_then(|anchor| anchor.message_key_suite_id.as_ref())
    {
        bytes.u32(7);
        bytes.text(suite);
    }
    if let Some(suite) = config
        .approver_trust_anchor
        .as_ref()
        .and_then(|anchor| anchor.signing_key_suite_id.as_ref())
    {
        bytes.u32(10);
        bytes.text(suite);
    }
    if let Some(registration) = &config.registration_public_key {
        bytes.u32(8);
        bytes.text(registration);
    }
    if let Some(previous) = &config.previous_encryption_public_key {
        bytes.u32(6);
        bytes.text(previous);
    }
    if let Some(signing_key) = &config.signing_key {
        bytes.u32(9);
        bytes.text(&signing_key.signature_suite_id);
        bytes.u32(signing_key.key_version);
        bytes.text(&signing_key.public_key);
    }
    Ok(bytes.finish())
}

fn append_trust_anchors_digest(digest: &mut CanonicalDigest, anchors: &[PublicVaultTrustAnchor]) {
    // Preserve the existing v3 commitment byte-for-byte until a pairing establishes an anchor.
    if anchors.is_empty() {
        return;
    }
    digest.u32(3);
    digest.u64(anchors.len() as u64);
    for anchor in anchors {
        digest.text(&anchor.organization_id);
        digest.text(&anchor.vault_id);
        digest.u64(anchor.agent_access_epoch);
        digest.text(&anchor.vault_signing_public_key);
        digest.text(&anchor.vault_signing_key_fingerprint);
        digest.text(&anchor.manifest_revision);
        digest.u32(anchor.manifest_signing_key_version);
        digest.u32(anchor.vdk_version);
    }
    // Only anchors that name a suite extend the commitment; Ed25519 anchors keep theirs.
    for anchor in anchors {
        if let Some(suite) = &anchor.vault_signing_key_suite_id {
            digest.u32(11);
            digest.text(&anchor.vault_id);
            digest.text(suite);
        }
    }
}

fn append_trust_anchors_bytes(bytes: &mut CanonicalBytes, anchors: &[PublicVaultTrustAnchor]) {
    if anchors.is_empty() {
        return;
    }
    bytes.u32(3);
    bytes.u64(anchors.len() as u64);
    for anchor in anchors {
        bytes.text(&anchor.organization_id);
        bytes.text(&anchor.vault_id);
        bytes.u64(anchor.agent_access_epoch);
        bytes.text(&anchor.vault_signing_public_key);
        bytes.text(&anchor.vault_signing_key_fingerprint);
        bytes.text(&anchor.manifest_revision);
        bytes.u32(anchor.manifest_signing_key_version);
        bytes.u32(anchor.vdk_version);
    }
    for anchor in anchors {
        if let Some(suite) = &anchor.vault_signing_key_suite_id {
            bytes.u32(11);
            bytes.text(&anchor.vault_id);
            bytes.text(suite);
        }
    }
}

pub(crate) fn load_json<T: DeserializeOwned>(path: &Path) -> Result<T, PublicStoreError> {
    validate_private_parent(path)?;
    let file = open_regular_file_no_follow(path)?;
    Ok(serde_json::from_reader(BufReader::new(file))?)
}

pub(crate) fn save_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), PublicStoreError> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "store path has no parent")
    })?;
    validate_private_parent(path)?;

    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_file_metadata(&metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut temporary = NamedTempFile::new_in(parent)?;
    set_private_permissions(temporary.as_file())?;
    {
        let mut writer = BufWriter::new(temporary.as_file_mut());
        serde_json::to_writer_pretty(&mut writer, value)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    }
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|_| PublicStoreError::Persist)?;
    validate_private_file(path)?;
    sync_parent(parent)?;
    Ok(())
}

pub(crate) fn load_private_blob(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, PublicStoreError> {
    validate_private_parent(path)?;
    let file = open_regular_file_no_follow(path)?;
    if usize::try_from(file.metadata()?.len()).map_or(true, |length| length > max_bytes) {
        return Err(PublicStoreError::InvalidPublicData);
    }
    let mut bytes = Vec::new();
    BufReader::new(file)
        .take(
            u64::try_from(max_bytes)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(PublicStoreError::InvalidPublicData);
    }
    Ok(bytes)
}

pub(crate) fn save_private_blob_atomic(path: &Path, bytes: &[u8]) -> Result<(), PublicStoreError> {
    if bytes.is_empty() {
        return Err(PublicStoreError::InvalidPublicData);
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "store path has no parent")
    })?;
    validate_private_parent(path)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_file_metadata(&metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut temporary = NamedTempFile::new_in(parent)?;
    set_private_permissions(temporary.as_file())?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|_| PublicStoreError::Persist)?;
    validate_private_file(path)?;
    sync_parent(parent)?;
    Ok(())
}

struct CanonicalDigest(Sha256);

impl CanonicalDigest {
    fn new(domain: &[u8]) -> Self {
        let mut digest = Sha256::new();
        digest.update(domain);
        Self(digest)
    }

    fn u32(&mut self, value: u32) {
        self.0.update(value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.update(value.to_be_bytes());
    }

    fn text(&mut self, value: &str) {
        self.u64(value.len() as u64);
        self.0.update(value.as_bytes());
    }

    fn optional_text(&mut self, value: Option<&str>) {
        match value {
            Some(value) => {
                self.0.update([1]);
                self.text(value);
            }
            None => self.0.update([0]),
        }
    }

    fn finish(self) -> String {
        let bytes = self.0.finalize();
        let mut encoded = String::with_capacity(SHA256_HEX_LENGTH);
        for byte in bytes {
            use std::fmt::Write as _;
            write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
        }
        encoded
    }
}

struct CanonicalBytes(Vec<u8>);

impl CanonicalBytes {
    fn new(domain: &[u8]) -> Self {
        Self(domain.to_vec())
    }

    fn u32(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn text(&mut self, value: &str) {
        self.u64(value.len() as u64);
        self.0.extend_from_slice(value.as_bytes());
    }

    fn optional_text(&mut self, value: Option<&str>) {
        match value {
            Some(value) => {
                self.0.push(1);
                self.text(value);
            }
            None => self.0.push(0),
        }
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn is_safe_public_text(value: &str, maximum_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum_bytes
        && !value.chars().any(char::is_control)
        && value.trim() == value
}

fn is_safe_agent_type(value: &str) -> bool {
    is_safe_public_text(value, MAX_AGENT_TYPE_BYTES)
        && (value.chars().count() <= MAX_AGENT_TYPE_CODE_POINTS
            // Schema v3 registries written before browser pairing accepted any
            // safe type up to 128 UTF-8 bytes. Keep those signed registries
            // readable; all newly declared types are still limited to 100 code
            // points at the CLI/MCP/backend input boundaries.
            || value.len() <= LEGACY_MAX_AGENT_TYPE_BYTES)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == SHA256_HEX_LENGTH
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_optional_public_key(value: Option<&str>, expected_bytes: usize) -> bool {
    value.is_none_or(|value| is_canonical_base64(value, expected_bytes))
}

/// The exact length belongs to the key's suite and is checked against the stored private key
/// when the identity is loaded; the profile only bounds and canonicalizes it.
fn valid_optional_encryption_key(value: Option<&str>) -> bool {
    value.is_none_or(|value| {
        STANDARD.decode(value).is_ok_and(|decoded| {
            (32..=MAX_ENCRYPTION_PUBLIC_KEY_BYTES).contains(&decoded.len())
                && STANDARD.encode(decoded) == value
        })
    })
}

fn is_canonical_base64(value: &str, expected_bytes: usize) -> bool {
    STANDARD
        .decode(value)
        .is_ok_and(|decoded| decoded.len() == expected_bytes && STANDARD.encode(decoded) == value)
}

fn is_canonical_base64url(value: &str, expected_bytes: usize) -> bool {
    URL_SAFE_NO_PAD.decode(value).is_ok_and(|decoded| {
        decoded.len() == expected_bytes && URL_SAFE_NO_PAD.encode(decoded) == value
    })
}

fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

fn is_canonical_positive_revision(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|revision| revision > 0 && revision.to_string() == value)
}

/// The exact public key length of a signature-suite v1 suite; absent means the frozen Ed25519.
fn signing_key_suite_bytes(suite: Option<&str>) -> Option<usize> {
    match suite {
        None => Some(ED25519_PUBLIC_KEY_BYTES),
        Some(HYBRID_SIGNATURE_SUITE_ID) => Some(HYBRID_SIGNING_PUBLIC_KEY_BYTES),
        // An Ed25519 key is recorded without a suite; naming it would fork its commitment.
        Some(_) => None,
    }
}

/// Signature-suite v1 fingerprint; the frozen Ed25519 formula omits the suite.
fn signing_key_fingerprint_matches(
    suite: Option<&str>,
    key_kind: u16,
    public_key: &str,
    fingerprint: &str,
) -> bool {
    let (Ok(public_key), Ok(fingerprint)) = (
        URL_SAFE_NO_PAD.decode(public_key),
        URL_SAFE_NO_PAD.decode(fingerprint),
    ) else {
        return false;
    };
    let mut digest = Sha256::new();
    digest.update(b"PLDNV2FP");
    digest.update(2_u16.to_be_bytes());
    digest.update(key_kind.to_be_bytes());
    if let Some(suite) = suite {
        digest.update(u16::try_from(suite.len()).unwrap_or(u16::MAX).to_be_bytes());
        digest.update(suite.as_bytes());
    }
    digest.update(public_key);
    digest.finalize().as_slice() == fingerprint
}

fn legacy_host_is_valid(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    let local_http = url.scheme() == "http"
        && url.host_str().is_some_and(|host| {
            let host = host.to_ascii_lowercase();
            host == "localhost"
                || host.ends_with(".localhost")
                || host == "127.0.0.1"
                || matches!(host.as_str(), "::1" | "[::1]")
        });
    (url.scheme() == "https" || local_http)
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.host_str().is_some()
}

fn validate_private_parent(path: &Path) -> Result<(), PublicStoreError> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "store path has no parent")
    })?;
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(private_path_error("public store parent is not a real directory").into());
    }
    validate_private_directory_metadata(&metadata)?;
    Ok(())
}

fn open_regular_file_no_follow(path: &Path) -> Result<File, PublicStoreError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    validate_private_file_metadata(&file.metadata()?)?;
    Ok(file)
}

fn validate_private_file(path: &Path) -> Result<(), PublicStoreError> {
    let metadata = fs::symlink_metadata(path)?;
    validate_private_file_metadata(&metadata)
}

fn validate_private_file_metadata(metadata: &fs::Metadata) -> Result<(), PublicStoreError> {
    if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
        return Err(private_path_error("public store file is not a regular file").into());
    }
    #[cfg(unix)]
    validate_unix_metadata(metadata, 0o600, "public store file")?;
    Ok(())
}

fn validate_private_directory_metadata(_metadata: &fs::Metadata) -> Result<(), PublicStoreError> {
    #[cfg(unix)]
    validate_unix_metadata(_metadata, 0o700, "public store directory")?;
    Ok(())
}

#[cfg(unix)]
fn validate_unix_metadata(
    metadata: &fs::Metadata,
    expected_mode: u32,
    kind: &str,
) -> Result<(), PublicStoreError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o777 != expected_mode
    {
        return Err(private_path_error(&format!(
            "{kind} must be owned by the current user with mode {expected_mode:o}"
        ))
        .into());
    }
    Ok(())
}

fn private_path_error(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, message)
}

pub fn is_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
        && !matches!(
            name.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

pub fn is_opaque_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(unix)]
fn set_private_permissions(file: &File) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;

    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_permissions(_file: &File) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn sync_parent(parent: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?
        .sync_all()
}

#[cfg(not(unix))]
fn sync_parent(_parent: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use sha2::Digest;

    use super::{
        HYBRID_SIGNATURE_SUITE_ID, HYBRID_SIGNING_PUBLIC_KEY_BYTES, PUBLIC_SCHEMA_VERSION,
        PublicAgentEntry, PublicApproverTrustAnchor, PublicDiscoveryCacheCommitment,
        PublicProfileConfig, PublicRegistry, PublicVaultTrustAnchor, load_profile_config,
        load_registry, profile_binding_bytes, profile_config_digest, registry_digest,
        save_profile_config, save_registry,
    };

    fn fixture_config(host: &str) -> PublicProfileConfig {
        PublicProfileConfig {
            schema_version: PUBLIC_SCHEMA_VERSION,
            identity_id: "11111111111111111111111111111111".to_owned(),
            host: host.to_owned(),
            organization_credential_id: "22222222222222222222222222222222".to_owned(),
            retired_organization_credential_ids: Vec::new(),
            agent_id: Some("agent-public-id".to_owned()),
            agent_active: false,
            encryption_public_key: Some(
                base64::engine::general_purpose::STANDARD.encode([3_u8; 32]),
            ),
            previous_encryption_public_key: None,
            registration_public_key: None,
            signing_public_key: Some(base64::engine::general_purpose::STANDARD.encode([5_u8; 32])),
            vault_trust_anchors: Vec::new(),
            discovery_cache: None,
            approver_trust_anchor: None,
            signing_key: None,
            binding_signature: base64::engine::general_purpose::STANDARD.encode([7_u8; 64]),
        }
    }

    fn fixture_anchor(vault_id: &str) -> PublicVaultTrustAnchor {
        let signing_public_key = [11_u8; 32];
        let mut fingerprint_input = Vec::from(b"PLDNV2FP".as_slice());
        fingerprint_input.extend_from_slice(&2_u16.to_be_bytes());
        fingerprint_input.extend_from_slice(&3_u16.to_be_bytes());
        fingerprint_input.extend_from_slice(&signing_public_key);
        PublicVaultTrustAnchor {
            organization_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned(),
            vault_id: vault_id.to_owned(),
            agent_access_epoch: 7,
            vault_signing_key_suite_id: None,
            vault_signing_public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signing_public_key),
            vault_signing_key_fingerprint: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(fingerprint_input)),
            manifest_revision: "14".to_owned(),
            manifest_signing_key_version: 2,
            vdk_version: 3,
        }
    }

    #[test]
    fn discovery_cache_commitment_is_bound_by_profile_signature_input_and_digest() {
        let mut config = fixture_config("https://api.palladin.io");
        let binding_before = profile_binding_bytes(&config).expect("binding");
        let digest_before = profile_config_digest(&config).expect("digest");

        config.discovery_cache = Some(PublicDiscoveryCacheCommitment {
            generation: 3,
            ciphertext_sha256: "a".repeat(64),
        });

        assert_ne!(
            profile_binding_bytes(&config).expect("cache-bound binding"),
            binding_before
        );
        assert_ne!(
            profile_config_digest(&config).expect("cache-bound digest"),
            digest_before
        );

        config
            .discovery_cache
            .as_mut()
            .expect("commitment")
            .generation = 0;
        assert!(profile_binding_bytes(&config).is_err());
    }

    #[test]
    fn approver_trust_anchor_is_bound_by_profile_signature_input_and_digest() {
        let mut config = fixture_config("https://api.palladin.io");
        let binding_before = profile_binding_bytes(&config).expect("binding");
        let digest_before = profile_config_digest(&config).expect("digest");
        let encode =
            |bytes: [u8; 32]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        config.approver_trust_anchor = Some(PublicApproverTrustAnchor {
            organization_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned(),
            key_version: 1,
            manifest_revision: "1".to_owned(),
            signing_key_suite_id: None,
            signing_public_key: encode([12; 32]),
            message_public_key: encode([13; 32]),
            message_key_suite_id: None,
        });
        let binding_v1 = profile_binding_bytes(&config).expect("anchor-bound binding");
        let digest_v1 = profile_config_digest(&config).expect("anchor-bound digest");
        assert_ne!(binding_v1, binding_before);
        assert_ne!(digest_v1, digest_before);

        let anchor = config.approver_trust_anchor.as_mut().expect("anchor");
        anchor.manifest_revision = "2".to_owned();
        assert_ne!(profile_binding_bytes(&config).unwrap(), binding_v1);
        assert_ne!(profile_config_digest(&config).unwrap(), digest_v1);

        for corrupt in [
            |anchor: &mut PublicApproverTrustAnchor| anchor.key_version = 0,
            |anchor: &mut PublicApproverTrustAnchor| anchor.manifest_revision = "01".to_owned(),
            |anchor: &mut PublicApproverTrustAnchor| anchor.organization_id = "x".to_owned(),
            |anchor: &mut PublicApproverTrustAnchor| anchor.signing_public_key = "AA".to_owned(),
        ] {
            let mut invalid = config.clone();
            corrupt(invalid.approver_trust_anchor.as_mut().expect("anchor"));
            assert!(profile_binding_bytes(&invalid).is_err());
        }
    }

    fn private_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .expect("private tempdir");
        }
        directory
    }

    #[test]
    fn round_trips_public_registry_without_secret_fields() {
        let directory = private_tempdir();
        let path = directory.path().join("registry.json");
        let registry = PublicRegistry {
            schema_version: PUBLIC_SCHEMA_VERSION,
            default: "build".to_owned(),
            agents: vec![PublicAgentEntry {
                name: "build".to_owned(),
                identity_id: "11111111111111111111111111111111".to_owned(),
                created_at: "2026-07-12T00:00:00Z".to_owned(),
                agent_type: Some("coding".to_owned()),
                config_digest: Some("a".repeat(64)),
            }],
        };

        save_registry(&path, &registry).expect("save registry");
        let serialized = std::fs::read_to_string(&path).expect("read registry");
        let normalized = serialized.to_ascii_lowercase();
        let contains_sensitive_field_name =
            normalized.contains("apikey") || normalized.contains("privatekey");
        assert!(
            !contains_sensitive_field_name,
            "public registry serialized a sensitive field"
        );
        assert_eq!(load_registry(&path).expect("load registry"), registry);

        let replacement = PublicRegistry::default();
        save_registry(&path, &replacement).expect("atomically replace registry");
        assert_eq!(
            load_registry(&path).expect("load replaced registry"),
            replacement
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = std::fs::metadata(&path)
                .expect("registry metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn agent_type_uses_the_hundred_code_point_contract_not_an_ascii_byte_limit() {
        let directory = private_tempdir();
        let path = directory.path().join("registry.json");
        let mut registry = PublicRegistry {
            schema_version: PUBLIC_SCHEMA_VERSION,
            default: "build".to_owned(),
            agents: vec![PublicAgentEntry {
                name: "build".to_owned(),
                identity_id: "11111111111111111111111111111111".to_owned(),
                created_at: "2026-09-05T00:00:00Z".to_owned(),
                agent_type: Some("🦀".repeat(100)),
                config_digest: None,
            }],
        };

        save_registry(&path, &registry).expect("hundred-code-point type");
        assert_eq!(load_registry(&path).expect("load type"), registry);

        registry.agents[0].agent_type = Some("🦀".repeat(101));
        assert!(save_registry(&path, &registry).is_err());

        registry.agents[0].agent_type = Some("x".repeat(128));
        save_registry(&path, &registry).expect("legacy 128-byte type remains readable");

        registry.agents[0].agent_type = Some("x".repeat(129));
        assert!(save_registry(&path, &registry).is_err());
    }

    #[test]
    fn rejects_unknown_fields_in_public_registry() {
        let directory = private_tempdir();
        let path = directory.path().join("registry.json");
        std::fs::write(
            &path,
            r#"{"schemaVersion":1,"default":"default","agents":[],"apiKey":"forbidden"}"#,
        )
        .expect("write invalid fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("private fixture");
        }

        let error = load_registry(&path).expect_err("unknown field must fail");
        assert!(error.to_string().contains("invalid JSON"));
    }

    #[test]
    fn rejects_credentials_inside_public_host() {
        let directory = private_tempdir();
        let path = directory.path().join("config.json");
        let config = fixture_config("https://user:synthetic-password@example.test");

        let error = save_profile_config(&path, &config).expect_err("credential URL must fail");
        assert!(error.to_string().contains("invalid public data"));
        assert!(!path.exists());
    }

    #[cfg(feature = "local-development")]
    #[test]
    fn allows_cleartext_only_for_local_development() {
        for host in ["http://127.0.0.1:5000", "http://[::1]:5000"] {
            let directory = private_tempdir();
            let config = fixture_config(host);
            save_profile_config(&directory.path().join("config.json"), &config)
                .expect("local HTTP must be accepted");
        }
    }

    #[test]
    fn rejects_cleartext_remote_hosts() {
        for host in [
            "http://api.palladin.io",
            "http://192.168.1.10:5000",
            "http://notlocalhost.io",
            "http://localhost:5000",
            "http://api.dev.localhost:5000",
            "https://attacker.test",
        ] {
            let directory = private_tempdir();
            let config = fixture_config(host);
            save_profile_config(&directory.path().join("config.json"), &config)
                .expect_err("remote HTTP must be rejected");
        }
    }

    #[test]
    fn round_trips_valid_public_profile_config() {
        let directory = private_tempdir();
        let path = directory.path().join("config.json");
        let config = fixture_config("https://api.palladin.io");

        save_profile_config(&path, &config).expect("save public config");
        assert_eq!(
            load_profile_config(&path).expect("load public config"),
            config
        );
        let serialized = std::fs::read_to_string(path).expect("read config");
        assert!(
            !serialized.contains("vaultTrustAnchors"),
            "empty anchors must preserve the legacy v3 representation"
        );
    }

    /// Anchors pinned before the hybrid suite keep their exact JSON and commitment; a hybrid
    /// anchor names its suite and extends both.
    #[test]
    fn vault_signing_key_suite_extends_only_hybrid_anchor_commitments() {
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut config = fixture_config("https://api.palladin.io");
        config.vault_trust_anchors = vec![fixture_anchor("11111111-1111-4111-8111-111111111111")];
        // Computed with the anchor format that predates the suite field.
        assert_eq!(
            profile_config_digest(&config).expect("Ed25519 digest"),
            "b97bc1e791443ac31bdfbe5d2728f78cd2fd58657e1e4d47fa4911d2d3260e86"
        );
        let ed25519_json = serde_json::to_value(&config.vault_trust_anchors[0]).expect("JSON");
        assert!(ed25519_json.get("vaultSigningKeySuiteId").is_none());
        let binding = profile_binding_bytes(&config).expect("binding");
        let digest = profile_config_digest(&config).expect("digest");

        let hybrid_key = [21_u8; HYBRID_SIGNING_PUBLIC_KEY_BYTES];
        let mut fingerprint = sha2::Sha256::new();
        fingerprint.update(b"PLDNV2FP");
        fingerprint.update(2_u16.to_be_bytes());
        fingerprint.update(3_u16.to_be_bytes());
        fingerprint.update(
            u16::try_from(HYBRID_SIGNATURE_SUITE_ID.len())
                .expect("suite length")
                .to_be_bytes(),
        );
        fingerprint.update(HYBRID_SIGNATURE_SUITE_ID.as_bytes());
        fingerprint.update(hybrid_key);
        let mut hybrid = config.clone();
        let anchor = &mut hybrid.vault_trust_anchors[0];
        anchor.vault_signing_key_suite_id = Some(HYBRID_SIGNATURE_SUITE_ID.to_owned());
        anchor.vault_signing_public_key = encode(&hybrid_key);
        anchor.vault_signing_key_fingerprint = encode(&fingerprint.finalize());
        anchor.manifest_signing_key_version = 3;
        let hybrid_binding = profile_binding_bytes(&hybrid).expect("hybrid binding");
        assert_ne!(hybrid_binding, binding);
        assert_ne!(
            profile_config_digest(&hybrid).expect("hybrid digest"),
            digest
        );
        let json = serde_json::to_value(&hybrid.vault_trust_anchors[0]).expect("JSON");
        assert_eq!(json["vaultSigningKeySuiteId"], HYBRID_SIGNATURE_SUITE_ID);
        assert_eq!(
            serde_json::from_value::<PublicVaultTrustAnchor>(json).expect("round trip"),
            hybrid.vault_trust_anchors[0]
        );

        let mut suite_stripped = hybrid.clone();
        suite_stripped.vault_trust_anchors[0].vault_signing_key_suite_id = None;
        let mut ed25519_named = config.clone();
        ed25519_named.vault_trust_anchors[0].vault_signing_key_suite_id =
            Some("palladin-ed25519-v1".to_owned());
        let mut short_hybrid = config.clone();
        short_hybrid.vault_trust_anchors[0].vault_signing_key_suite_id =
            Some(HYBRID_SIGNATURE_SUITE_ID.to_owned());
        for invalid in [suite_stripped, ed25519_named, short_hybrid] {
            assert!(profile_binding_bytes(&invalid).is_err());
        }
    }

    #[test]
    fn approver_signing_key_suite_extends_only_hybrid_pins() {
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let mut config = fixture_config("https://api.palladin.io");
        config.approver_trust_anchor = Some(PublicApproverTrustAnchor {
            organization_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned(),
            key_version: 1,
            manifest_revision: "1".to_owned(),
            signing_key_suite_id: None,
            signing_public_key: encode(&[12; 32]),
            message_public_key: encode(&[13; 32]),
            message_key_suite_id: None,
        });
        let binding = profile_binding_bytes(&config).expect("Ed25519 pin");
        let mut hybrid = config.clone();
        let anchor = hybrid.approver_trust_anchor.as_mut().expect("anchor");
        anchor.signing_key_suite_id = Some(HYBRID_SIGNATURE_SUITE_ID.to_owned());
        anchor.signing_public_key = encode(&[14; HYBRID_SIGNING_PUBLIC_KEY_BYTES]);
        assert_ne!(profile_binding_bytes(&hybrid).expect("hybrid pin"), binding);

        let mut short_hybrid = config.clone();
        short_hybrid
            .approver_trust_anchor
            .as_mut()
            .expect("anchor")
            .signing_key_suite_id = Some(HYBRID_SIGNATURE_SUITE_ID.to_owned());
        assert!(profile_binding_bytes(&short_hybrid).is_err());
    }

    #[test]
    fn trust_anchor_fields_are_integrity_bound() {
        type AnchorMutation = (&'static str, Box<dyn Fn(&mut PublicVaultTrustAnchor)>);

        let mut config = fixture_config("https://api.palladin.io");
        config.vault_trust_anchors = vec![fixture_anchor("11111111-1111-4111-8111-111111111111")];
        let binding = profile_binding_bytes(&config).expect("binding");
        let digest = profile_config_digest(&config).expect("digest");
        let mutations: Vec<AnchorMutation> = vec![
            (
                "organizationId",
                Box::new(|anchor| {
                    anchor.organization_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_owned();
                }),
            ),
            (
                "vaultId",
                Box::new(|anchor| {
                    anchor.vault_id = "22222222-2222-4222-8222-222222222222".to_owned();
                }),
            ),
            (
                "agentAccessEpoch",
                Box::new(|anchor| anchor.agent_access_epoch += 1),
            ),
            (
                "vaultSigningPublicKey",
                Box::new(|anchor| {
                    let signing_public_key = [17_u8; 32];
                    let mut input = Vec::from(b"PLDNV2FP".as_slice());
                    input.extend_from_slice(&2_u16.to_be_bytes());
                    input.extend_from_slice(&3_u16.to_be_bytes());
                    input.extend_from_slice(&signing_public_key);
                    anchor.vault_signing_public_key =
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing_public_key);
                    anchor.vault_signing_key_fingerprint =
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(sha2::Sha256::digest(input));
                }),
            ),
            (
                "manifestRevision",
                Box::new(|anchor| anchor.manifest_revision = "15".to_owned()),
            ),
            (
                "manifestSigningKeyVersion",
                Box::new(|anchor| anchor.manifest_signing_key_version += 1),
            ),
            ("vdkVersion", Box::new(|anchor| anchor.vdk_version += 1)),
        ];

        for (field, mutation) in mutations {
            let mut changed = config.clone();
            mutation(&mut changed.vault_trust_anchors[0]);
            assert_ne!(
                profile_binding_bytes(&changed).expect(field),
                binding,
                "binding omitted {field}"
            );
            assert_ne!(
                profile_config_digest(&changed).expect(field),
                digest,
                "digest omitted {field}"
            );
        }
    }

    #[test]
    fn rejects_noncanonical_duplicate_or_unbounded_trust_anchors() {
        type InvalidAnchorMutation = Box<dyn Fn(&mut PublicVaultTrustAnchor)>;

        let valid = fixture_anchor("11111111-1111-4111-8111-111111111111");
        let invalid_mutations: Vec<InvalidAnchorMutation> = vec![
            Box::new(|anchor| anchor.organization_id.make_ascii_uppercase()),
            Box::new(|anchor| {
                anchor.vault_id = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA".to_owned();
            }),
            Box::new(|anchor| anchor.agent_access_epoch = 0),
            Box::new(|anchor| anchor.vault_signing_public_key.push('=')),
            Box::new(|anchor| anchor.vault_signing_key_fingerprint.push('=')),
            Box::new(|anchor| {
                anchor.vault_signing_key_fingerprint =
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([19_u8; 32]);
            }),
            Box::new(|anchor| anchor.manifest_revision = "014".to_owned()),
            Box::new(|anchor| anchor.manifest_revision = "0".to_owned()),
            Box::new(|anchor| anchor.manifest_signing_key_version = 0),
            Box::new(|anchor| anchor.vdk_version = 0),
        ];
        for mutation in invalid_mutations {
            let mut config = fixture_config("https://api.palladin.io");
            let mut anchor = valid.clone();
            mutation(&mut anchor);
            config.vault_trust_anchors.push(anchor);
            assert!(profile_binding_bytes(&config).is_err());
        }

        let mut duplicate = fixture_config("https://api.palladin.io");
        duplicate.vault_trust_anchors = vec![valid.clone(), valid.clone()];
        assert!(profile_binding_bytes(&duplicate).is_err());

        let mut different_epoch = fixture_config("https://api.palladin.io");
        let mut later_epoch = fixture_anchor("22222222-2222-4222-8222-222222222222");
        later_epoch.agent_access_epoch += 1;
        different_epoch.vault_trust_anchors = vec![valid.clone(), later_epoch];
        assert!(profile_binding_bytes(&different_epoch).is_err());

        let later = fixture_anchor("22222222-2222-4222-8222-222222222222");
        let mut reversed = fixture_config("https://api.palladin.io");
        reversed.vault_trust_anchors = vec![later, valid.clone()];
        assert!(profile_binding_bytes(&reversed).is_err());

        let mut excessive = fixture_config("https://api.palladin.io");
        excessive.vault_trust_anchors = (0..=super::MAX_VAULT_TRUST_ANCHORS)
            .map(|index| fixture_anchor(&format!("00000000-0000-4000-8000-{index:012x}")))
            .collect();
        assert!(profile_binding_bytes(&excessive).is_err());
    }

    #[test]
    fn rejects_active_registration_without_an_agent_id() {
        let directory = private_tempdir();
        let path = directory.path().join("config.json");
        let mut config = fixture_config("https://api.palladin.io");
        config.agent_id = None;
        config.agent_active = true;

        let error = save_profile_config(&path, &config).expect_err("active Agent requires an id");
        assert!(error.to_string().contains("invalid public data"));
        assert!(!path.exists());
    }

    #[test]
    fn canonical_commitments_change_for_every_bound_field() {
        type ConfigMutation = (&'static str, Box<dyn Fn(&mut PublicProfileConfig)>);
        type RegistryMutation = (&'static str, Box<dyn Fn(&mut PublicRegistry)>);

        let config = fixture_config("https://api.palladin.io");
        let original_binding = profile_binding_bytes(&config).expect("binding");
        let original_digest = profile_config_digest(&config).expect("config digest");
        let mut mutations: Vec<ConfigMutation> = vec![
            (
                "identityId",
                Box::new(|value| value.identity_id = "33333333333333333333333333333333".to_owned()),
            ),
            (
                "organizationCredentialId",
                Box::new(|value| {
                    value.organization_credential_id =
                        "44444444444444444444444444444444".to_owned();
                }),
            ),
            (
                "retiredOrganizationCredentialIds",
                Box::new(|value| {
                    value.retired_organization_credential_ids =
                        vec!["55555555555555555555555555555555".to_owned()];
                }),
            ),
            (
                "agentId",
                Box::new(|value| value.agent_id = Some("different-agent".to_owned())),
            ),
            (
                "agentActive",
                Box::new(|value| value.agent_active = !value.agent_active),
            ),
            (
                "encryptionPublicKey",
                Box::new(|value| {
                    value.encryption_public_key =
                        Some(base64::engine::general_purpose::STANDARD.encode([8_u8; 32]));
                }),
            ),
            (
                "signingPublicKey",
                Box::new(|value| {
                    value.signing_public_key =
                        Some(base64::engine::general_purpose::STANDARD.encode([9_u8; 32]));
                }),
            ),
        ];
        #[cfg(feature = "local-development")]
        mutations.push((
            "host",
            Box::new(|value| value.host = "http://127.0.0.1:5001".to_owned()),
        ));
        for (field, mutation) in mutations.drain(..) {
            let mut changed = config.clone();
            mutation(&mut changed);
            assert_ne!(
                profile_binding_bytes(&changed).expect(field),
                original_binding,
                "binding omitted {field}"
            );
            assert_ne!(
                profile_config_digest(&changed).expect(field),
                original_digest,
                "config digest omitted {field}"
            );
        }

        let mut changed = config.clone();
        changed.binding_signature = base64::engine::general_purpose::STANDARD.encode([8_u8; 64]);
        assert_eq!(
            profile_binding_bytes(&changed).expect("signature excluded"),
            original_binding
        );
        assert_ne!(
            profile_config_digest(&changed).expect("signature included"),
            original_digest
        );

        let registry = PublicRegistry {
            schema_version: PUBLIC_SCHEMA_VERSION,
            default: "build".to_owned(),
            agents: vec![PublicAgentEntry {
                name: "build".to_owned(),
                identity_id: config.identity_id.clone(),
                created_at: "2026-07-13T00:00:00Z".to_owned(),
                agent_type: Some("coding".to_owned()),
                config_digest: Some(original_digest),
            }],
        };
        let original_registry = registry_digest(&registry).expect("registry digest");
        let registry_mutations: Vec<RegistryMutation> = vec![
            (
                "default",
                Box::new(|value| {
                    value.agents.push(PublicAgentEntry {
                        name: "deploy".to_owned(),
                        identity_id: "66666666666666666666666666666666".to_owned(),
                        created_at: "2026-07-14T00:00:00Z".to_owned(),
                        agent_type: None,
                        config_digest: None,
                    });
                    value.default = "deploy".to_owned();
                }),
            ),
            (
                "name",
                Box::new(|value| {
                    value.agents[0].name = "builder".to_owned();
                    value.default = "builder".to_owned();
                }),
            ),
            (
                "identityId",
                Box::new(|value| {
                    value.agents[0].identity_id = "77777777777777777777777777777777".to_owned();
                }),
            ),
            (
                "createdAt",
                Box::new(|value| {
                    value.agents[0].created_at = "2026-07-15T00:00:00Z".to_owned();
                }),
            ),
            (
                "type",
                Box::new(|value| value.agents[0].agent_type = Some("deploy".to_owned())),
            ),
            (
                "configDigest",
                Box::new(|value| value.agents[0].config_digest = Some("b".repeat(64))),
            ),
            (
                "agents",
                Box::new(|value| {
                    value.agents.push(PublicAgentEntry {
                        name: "deploy".to_owned(),
                        identity_id: "88888888888888888888888888888888".to_owned(),
                        created_at: "2026-07-16T00:00:00Z".to_owned(),
                        agent_type: None,
                        config_digest: None,
                    });
                }),
            ),
        ];
        for (field, mutation) in registry_mutations {
            let mut changed = registry.clone();
            mutation(&mut changed);
            assert_ne!(
                registry_digest(&changed).expect(field),
                original_registry,
                "registry digest omitted {field}"
            );
        }

        let mut ordered = registry.clone();
        ordered.agents.push(PublicAgentEntry {
            name: "deploy".to_owned(),
            identity_id: "99999999999999999999999999999999".to_owned(),
            created_at: "2026-07-17T00:00:00Z".to_owned(),
            agent_type: None,
            config_digest: None,
        });
        let ordered_digest = registry_digest(&ordered).expect("ordered registry");
        ordered.agents.reverse();
        assert_ne!(
            registry_digest(&ordered).expect("reordered registry"),
            ordered_digest,
            "registry digest omitted agent ordering"
        );

        let mut invalid_schema = config;
        invalid_schema.schema_version = PUBLIC_SCHEMA_VERSION - 1;
        assert!(profile_binding_bytes(&invalid_schema).is_err());
        let mut invalid_registry_schema = registry;
        invalid_registry_schema.schema_version = PUBLIC_SCHEMA_VERSION - 1;
        assert!(registry_digest(&invalid_registry_schema).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_and_overly_permissive_public_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = private_tempdir();
        let real = directory.path().join("real-registry.json");
        save_registry(&real, &PublicRegistry::default()).expect("save real registry");

        let linked = directory.path().join("linked-registry.json");
        symlink(&real, &linked).expect("symlink fixture");
        assert!(load_registry(&linked).is_err(), "symlink must fail closed");

        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644))
            .expect("weaken fixture permissions");
        assert!(
            load_registry(&real).is_err(),
            "group/world-readable public state must fail closed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_parent_during_atomic_save() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = private_tempdir();
        let real_parent = directory.path().join("real-parent");
        std::fs::create_dir(&real_parent).expect("real parent");
        std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700))
            .expect("private real parent");
        let linked_parent = directory.path().join("linked-parent");
        symlink(&real_parent, &linked_parent).expect("parent symlink");

        assert!(
            save_profile_config(
                &linked_parent.join("config.json"),
                &fixture_config("https://api.palladin.io"),
            )
            .is_err(),
            "atomic save must not traverse a symlinked parent"
        );
        assert!(!real_parent.join("config.json").exists());
    }
}
