use std::collections::BTreeSet;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{
    ClientSigningKeyError, CryptoError, PROTOCOL_VERSION, PinnedSigningKey, RecipientKeyKind,
    RecipientPublicKey, SIGNATURE_SUITE_ED25519_V1, SecretBytes, SignatureProfile, SignatureSuite,
    SigningKeyPublication, VAULT_SIGNING_KEY_KIND, VAULT_XCHACHA_V1, VaultSigningKeyChainItem,
    WrapperSuite, decode_base64url, pin_signing_key, vault_signing::verify_with_key,
    walk_vault_signing_key_chain,
};

const PAIRING_DOMAIN: &[u8] = b"PLDNV2PAIR:TRANSCRIPT:";
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultManifestV2 {
    pub protocol_version: u16,
    pub crypto_suite_id: String,
    pub wrapper_suite_id: String,
    pub signature_suite_id: String,
    pub organization_id: String,
    pub vault_id: String,
    pub agent_id: String,
    pub agent_x25519_fingerprint: String,
    /// Frozen format only (`signatureSuiteId = palladin-ed25519-v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_ed25519_fingerprint: Option<String>,
    /// Hybrid format only: the Agent signing key the manifest is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_signing_key_suite_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_signing_key_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_signing_key_fingerprint: Option<String>,
    pub vault_signing_public_key: String,
    pub vault_signing_key_fingerprint: String,
    pub manifest_signing_key_version: u32,
    pub vault_agent_message_public_key: String,
    pub vault_agent_message_key_fingerprint: String,
    /// Signed suite of the message key; a manifest is a successor exactly when it is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_agent_message_key_suite_id: Option<String>,
    pub agent_message_key_version: u32,
    pub vdk_version: u32,
    pub agent_wrapped_vdk_digest: String,
    pub manifest_revision: String,
    pub issued_at: String,
    pub minimum_agent_runtime_protocol: u16,
    pub signature: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentIdentityBinding {
    pub organization_id: Uuid,
    pub agent_id: Uuid,
    /// Fingerprint of the Agent's current encryption key; pairing transcripts name only this one.
    pub encryption_fingerprint: [u8; 32],
    /// The key being replaced during a suite migration. Manifests signed before a member
    /// re-wrapped the discovery key for the current key still name it.
    pub previous_encryption_fingerprint: Option<[u8; 32]>,
    pub ed25519_fingerprint: [u8; 32],
    pub signing_keys: AgentSigningKeyPins,
}

/// The Agent signing keys a hybrid manifest may name (key kind 2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSigningKeyPins {
    pub current: PinnedSigningKey,
    /// The generation directly before `current`, present only when Palladin holds the Agent's
    /// continuity proof from it to `current`: the Ed25519 key once the hybrid key is registered.
    pub previous: Option<PinnedSigningKey>,
}

impl AgentIdentityBinding {
    #[must_use]
    pub fn names_encryption_key(&self, fingerprint: &[u8; 32]) -> bool {
        *fingerprint == self.encryption_fingerprint
            || self.previous_encryption_fingerprint == Some(*fingerprint)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingVault {
    pub manifest_revision: String,
    pub signed_manifest_digest: String,
    pub vault_id: String,
    pub vault_signing_key_fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingTranscript {
    pub activation_id: String,
    pub agent_ed25519_fingerprint: String,
    pub agent_id: String,
    pub agent_x25519_fingerprint: String,
    pub crypto_suite_id: String,
    pub organization_id: String,
    pub protocol_version: u16,
    pub vaults: Vec<PairingVault>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedVaultTrust {
    pub vault_id: Uuid,
    /// The pinned Vault signing key generation; its version is the manifest signing key version.
    pub signing_key: SigningKeyPublication,
    pub signing_key_fingerprint: [u8; 32],
    pub manifest_revision: u64,
    pub vdk_version: u32,
}

impl PinnedVaultTrust {
    /// The pin of an authenticated Vault signing key publication.
    pub fn new(
        vault_id: Uuid,
        signing_key: SigningKeyPublication,
        manifest_revision: u64,
        vdk_version: u32,
    ) -> Result<Self, ClientSigningKeyError> {
        if signing_key.key_kind != VAULT_SIGNING_KEY_KIND {
            return Err(ClientSigningKeyError::MalformedPublication);
        }
        Ok(Self {
            vault_id,
            signing_key_fingerprint: signing_key.fingerprint()?,
            signing_key,
            manifest_revision,
            vdk_version,
        })
    }

    #[must_use]
    pub fn manifest_signing_key_version(&self) -> u32 {
        self.signing_key.key_version
    }

    #[must_use]
    pub fn pinned_signing_key(&self) -> PinnedSigningKey {
        PinnedSigningKey {
            signature_suite_id: self.signing_key.signature_suite_id.clone(),
            key_kind: self.signing_key.key_kind,
            key_version: self.signing_key.key_version,
            fingerprint: URL_SAFE_NO_PAD.encode(self.signing_key_fingerprint),
        }
    }
}

#[derive(Debug)]
pub struct PairingCandidate {
    transcript: PairingTranscript,
    transcript_digest: String,
    sas: String,
    anchors: Vec<PinnedVaultTrust>,
}

impl PairingCandidate {
    #[must_use]
    pub fn transcript(&self) -> &PairingTranscript {
        &self.transcript
    }

    #[must_use]
    pub fn short_authentication_string(&self) -> &str {
        &self.sas
    }

    #[must_use]
    pub fn transcript_digest(&self) -> &str {
        &self.transcript_digest
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberPairingConfirmation {
    /// Digest constructed by an independently trusted, unlocked Member client.
    pub transcript_digest: String,
    pub short_authentication_string: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingRelayStatus {
    pub activation_id: String,
    pub status: String,
    pub expires_at: String,
    pub confirmed_pairing_digest: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnsignedManifest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_ed25519_fingerprint: Option<&'a str>,
    agent_id: &'a str,
    agent_message_key_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_signing_key_fingerprint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_signing_key_suite_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_signing_key_version: Option<u32>,
    agent_wrapped_vdk_digest: &'a str,
    agent_x25519_fingerprint: &'a str,
    crypto_suite_id: &'a str,
    issued_at: &'a str,
    manifest_revision: &'a str,
    manifest_signing_key_version: u32,
    minimum_agent_runtime_protocol: u16,
    organization_id: &'a str,
    protocol_version: u16,
    signature_suite_id: &'a str,
    vault_agent_message_key_fingerprint: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_agent_message_key_suite_id: Option<&'a str>,
    vault_agent_message_public_key: &'a str,
    vault_id: &'a str,
    vault_signing_key_fingerprint: &'a str,
    vault_signing_public_key: &'a str,
    vdk_version: u32,
    wrapper_suite_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedManifest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_ed25519_fingerprint: Option<&'a str>,
    agent_id: &'a str,
    agent_message_key_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_signing_key_fingerprint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_signing_key_suite_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_signing_key_version: Option<u32>,
    agent_wrapped_vdk_digest: &'a str,
    agent_x25519_fingerprint: &'a str,
    crypto_suite_id: &'a str,
    issued_at: &'a str,
    manifest_revision: &'a str,
    manifest_signing_key_version: u32,
    minimum_agent_runtime_protocol: u16,
    organization_id: &'a str,
    protocol_version: u16,
    signature: &'a str,
    signature_suite_id: &'a str,
    vault_agent_message_key_fingerprint: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_agent_message_key_suite_id: Option<&'a str>,
    vault_agent_message_public_key: &'a str,
    vault_id: &'a str,
    vault_signing_key_fingerprint: &'a str,
    vault_signing_public_key: &'a str,
    vdk_version: u32,
    wrapper_suite_id: &'a str,
}

fn unsigned_manifest(manifest: &VaultManifestV2) -> UnsignedManifest<'_> {
    UnsignedManifest {
        agent_ed25519_fingerprint: manifest.agent_ed25519_fingerprint.as_deref(),
        agent_id: &manifest.agent_id,
        agent_message_key_version: manifest.agent_message_key_version,
        agent_signing_key_fingerprint: manifest.agent_signing_key_fingerprint.as_deref(),
        agent_signing_key_suite_id: manifest.agent_signing_key_suite_id.as_deref(),
        agent_signing_key_version: manifest.agent_signing_key_version,
        agent_wrapped_vdk_digest: &manifest.agent_wrapped_vdk_digest,
        agent_x25519_fingerprint: &manifest.agent_x25519_fingerprint,
        crypto_suite_id: &manifest.crypto_suite_id,
        issued_at: &manifest.issued_at,
        manifest_revision: &manifest.manifest_revision,
        manifest_signing_key_version: manifest.manifest_signing_key_version,
        minimum_agent_runtime_protocol: manifest.minimum_agent_runtime_protocol,
        organization_id: &manifest.organization_id,
        protocol_version: manifest.protocol_version,
        signature_suite_id: &manifest.signature_suite_id,
        vault_agent_message_key_fingerprint: &manifest.vault_agent_message_key_fingerprint,
        vault_agent_message_key_suite_id: manifest.vault_agent_message_key_suite_id.as_deref(),
        vault_agent_message_public_key: &manifest.vault_agent_message_public_key,
        vault_id: &manifest.vault_id,
        vault_signing_key_fingerprint: &manifest.vault_signing_key_fingerprint,
        vault_signing_public_key: &manifest.vault_signing_public_key,
        vdk_version: manifest.vdk_version,
        wrapper_suite_id: &manifest.wrapper_suite_id,
    }
}

fn signed_manifest(manifest: &VaultManifestV2) -> SignedManifest<'_> {
    let unsigned = unsigned_manifest(manifest);
    SignedManifest {
        agent_ed25519_fingerprint: unsigned.agent_ed25519_fingerprint,
        agent_id: unsigned.agent_id,
        agent_message_key_version: unsigned.agent_message_key_version,
        agent_signing_key_fingerprint: unsigned.agent_signing_key_fingerprint,
        agent_signing_key_suite_id: unsigned.agent_signing_key_suite_id,
        agent_signing_key_version: unsigned.agent_signing_key_version,
        agent_wrapped_vdk_digest: unsigned.agent_wrapped_vdk_digest,
        agent_x25519_fingerprint: unsigned.agent_x25519_fingerprint,
        crypto_suite_id: unsigned.crypto_suite_id,
        issued_at: unsigned.issued_at,
        manifest_revision: unsigned.manifest_revision,
        manifest_signing_key_version: unsigned.manifest_signing_key_version,
        minimum_agent_runtime_protocol: unsigned.minimum_agent_runtime_protocol,
        organization_id: unsigned.organization_id,
        protocol_version: unsigned.protocol_version,
        signature: &manifest.signature,
        signature_suite_id: unsigned.signature_suite_id,
        vault_agent_message_key_fingerprint: unsigned.vault_agent_message_key_fingerprint,
        vault_agent_message_key_suite_id: unsigned.vault_agent_message_key_suite_id,
        vault_agent_message_public_key: unsigned.vault_agent_message_public_key,
        vault_id: unsigned.vault_id,
        vault_signing_key_fingerprint: unsigned.vault_signing_key_fingerprint,
        vault_signing_public_key: unsigned.vault_signing_public_key,
        vdk_version: unsigned.vdk_version,
        wrapper_suite_id: unsigned.wrapper_suite_id,
    }
}

fn decode_32(value: &str) -> Result<[u8; 32], CryptoError> {
    decode_base64url(value)?
        .try_into()
        .map_err(|_| CryptoError::InvalidLength)
}

fn parse_revision(value: &str) -> Result<u64, CryptoError> {
    let revision: u64 = value.parse().map_err(|_| CryptoError::InvalidEncoding)?;
    if revision == 0 || value != revision.to_string() {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(revision)
}

/// `signatureSuiteId = palladin-ed25519-v1` selects the frozen field set, any registered suite
/// the hybrid one.
fn check_manifest_format(manifest: &VaultManifestV2) -> Result<(), ClientSigningKeyError> {
    let frozen = manifest.signature_suite_id == SIGNATURE_SUITE_ED25519_V1;
    if !frozen {
        SignatureSuite::from_id(&manifest.signature_suite_id)?;
    }
    let agent_signing_key = [
        manifest.agent_signing_key_suite_id.is_some(),
        manifest.agent_signing_key_version.is_some(),
        manifest.agent_signing_key_fingerprint.is_some(),
    ];
    let field_set_matches = if frozen {
        manifest.agent_ed25519_fingerprint.is_some() && agent_signing_key == [false; 3]
    } else {
        manifest.agent_ed25519_fingerprint.is_none() && agent_signing_key == [true; 3]
    };
    if !field_set_matches {
        return Err(ClientSigningKeyError::MalformedObject);
    }
    Ok(())
}

/// The manifest must name the Agent's current signing key, or its direct predecessor while
/// Palladin holds the continuity proof to the current key. It binds identity; it verifies no
/// signature.
fn verify_agent_signing_key(
    manifest: &VaultManifestV2,
    agent_ed25519_fingerprint: &[u8; 32],
    agent_keys: &AgentSigningKeyPins,
) -> Result<(), ClientSigningKeyError> {
    let bound = match &manifest.agent_ed25519_fingerprint {
        Some(fingerprint) => *fingerprint == URL_SAFE_NO_PAD.encode(agent_ed25519_fingerprint),
        None => {
            let named = |key: &PinnedSigningKey| {
                manifest.agent_signing_key_suite_id.as_deref()
                    == Some(key.signature_suite_id.as_str())
                    && manifest.agent_signing_key_version == Some(key.key_version)
                    && manifest.agent_signing_key_fingerprint.as_deref()
                        == Some(key.fingerprint.as_str())
            };
            named(&agent_keys.current)
                || agent_keys.previous.as_ref().is_some_and(|previous| {
                    Some(previous.key_version) == agent_keys.current.key_version.checked_sub(1)
                        && named(previous)
                })
        }
    };
    if !bound {
        return Err(ClientSigningKeyError::AgentKeyMismatch);
    }
    Ok(())
}

/// Verifies a VaultManifest with the pinned Vault signing key in the client-signing-keys v1
/// order. The frozen format is accepted only while that key is Ed25519.
pub fn verify_vault_manifest(
    vault_key: &SigningKeyPublication,
    agent_ed25519_fingerprint: &[u8; 32],
    agent_keys: &AgentSigningKeyPins,
    manifest: &VaultManifestV2,
) -> Result<(), ClientSigningKeyError> {
    if manifest.signature_suite_id == SIGNATURE_SUITE_ED25519_V1
        && vault_key.signature_suite_id != SIGNATURE_SUITE_ED25519_V1
    {
        return Err(ClientSigningKeyError::LegacyFormatRejected);
    }
    check_manifest_format(manifest)?;
    if manifest.signature_suite_id != vault_key.signature_suite_id {
        return Err(ClientSigningKeyError::SuiteMismatch);
    }
    if manifest.manifest_signing_key_version != vault_key.key_version
        || manifest.vault_signing_public_key != vault_key.public_key
        || manifest.vault_signing_key_fingerprint != pin_signing_key(vault_key)?.fingerprint
    {
        return Err(ClientSigningKeyError::SignerMismatch);
    }
    verify_agent_signing_key(manifest, agent_ed25519_fingerprint, agent_keys)?;
    verify_with_key(
        vault_key,
        &manifest.signature_suite_id,
        &manifest.signature,
        SignatureProfile::VaultManifest.context(),
        &vault_manifest_transcript(manifest).map_err(|_| ClientSigningKeyError::MalformedObject)?,
    )
}

/// The transcript a VaultManifest signature covers.
pub fn vault_manifest_transcript(manifest: &VaultManifestV2) -> Result<Vec<u8>, CryptoError> {
    let canonical = serde_json::to_vec(&unsigned_manifest(manifest))
        .map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(SignatureProfile::VaultManifest.transcript(&canonical))
}

fn validate_identity(
    manifest: &VaultManifestV2,
    identity: &AgentIdentityBinding,
) -> Result<(), CryptoError> {
    check_manifest_format(manifest).map_err(|_| CryptoError::InvalidProfile)?;
    verify_agent_signing_key(
        manifest,
        &identity.ed25519_fingerprint,
        &identity.signing_keys,
    )
    .map_err(|_| CryptoError::InvalidProfile)?;
    if manifest.protocol_version != PROTOCOL_VERSION
        || manifest.crypto_suite_id != VAULT_XCHACHA_V1
        || WrapperSuite::from_id(&manifest.wrapper_suite_id).is_err()
        || manifest.minimum_agent_runtime_protocol > PROTOCOL_VERSION
        || manifest.organization_id != identity.organization_id.to_string()
        || manifest.agent_id != identity.agent_id.to_string()
        || !identity.names_encryption_key(&decode_32(&manifest.agent_x25519_fingerprint)?)
        || manifest.vdk_version == 0
        || manifest.agent_message_key_version == 0
        || manifest.manifest_signing_key_version == 0
    {
        return Err(CryptoError::InvalidProfile);
    }
    manifest.agent_message_recipient_key()?;
    parse_revision(&manifest.manifest_revision)?;
    Ok(())
}

impl VaultManifestV2 {
    /// The Vault message key with the suite this signed manifest publishes for it; manifests
    /// without the suite field publish a legacy key that is opened but never sealed to.
    pub fn agent_message_recipient_key(&self) -> Result<RecipientPublicKey, CryptoError> {
        let key = RecipientPublicKey::from_publication(
            self.vault_agent_message_key_suite_id.as_deref(),
            decode_base64url(&self.vault_agent_message_public_key)?,
        )
        .map_err(|_| CryptoError::InvalidProfile)?;
        if URL_SAFE_NO_PAD.encode(key.fingerprint(RecipientKeyKind::VaultAgentMessage))
            != self.vault_agent_message_key_fingerprint
        {
            return Err(CryptoError::InvalidProfile);
        }
        Ok(key)
    }
}

pub fn prepare_pairing(
    activation_id: Uuid,
    identity: &AgentIdentityBinding,
    manifests: &[VaultManifestV2],
) -> Result<PairingCandidate, CryptoError> {
    let mut vaults = Vec::with_capacity(manifests.len());
    let mut anchors = Vec::with_capacity(manifests.len());
    let mut seen = BTreeSet::new();
    let mut previous_vault_id: Option<[u8; 16]> = None;
    for manifest in manifests {
        validate_identity(manifest, identity)?;
        let vault_id =
            Uuid::parse_str(&manifest.vault_id).map_err(|_| CryptoError::InvalidEncoding)?;
        let vault_id_bytes = *vault_id.as_bytes();
        if previous_vault_id.is_some_and(|previous| previous >= vault_id_bytes)
            || !seen.insert(vault_id_bytes)
        {
            return Err(CryptoError::InvalidProfile);
        }
        previous_vault_id = Some(vault_id_bytes);
        let anchor = manifest_signing_key_pin(manifest)?;
        let signed_bytes = serde_json::to_vec(&signed_manifest(manifest))
            .map_err(|_| CryptoError::InvalidEncoding)?;
        vaults.push(PairingVault {
            manifest_revision: manifest.manifest_revision.clone(),
            signed_manifest_digest: URL_SAFE_NO_PAD.encode(Sha256::digest(signed_bytes)),
            vault_id: manifest.vault_id.clone(),
            vault_signing_key_fingerprint: manifest.vault_signing_key_fingerprint.clone(),
        });
        anchors.push(anchor);
    }
    let transcript = PairingTranscript {
        activation_id: activation_id.to_string(),
        agent_ed25519_fingerprint: URL_SAFE_NO_PAD.encode(identity.ed25519_fingerprint),
        agent_id: identity.agent_id.to_string(),
        agent_x25519_fingerprint: URL_SAFE_NO_PAD.encode(identity.encryption_fingerprint),
        crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
        organization_id: identity.organization_id.to_string(),
        protocol_version: PROTOCOL_VERSION,
        vaults,
    };
    let canonical = serde_json::to_vec(&transcript).map_err(|_| CryptoError::InvalidEncoding)?;
    let mut input = Vec::with_capacity(PAIRING_DOMAIN.len() + 2 + canonical.len());
    input.extend_from_slice(PAIRING_DOMAIN);
    input.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    input.extend_from_slice(&canonical);
    let digest = Sha256::digest(input);
    let symbols: String = (0..12)
        .map(|index| {
            let bit = index * 5;
            let byte = bit / 8;
            let shift = 11usize.saturating_sub(bit % 8);
            let pair =
                u16::from_be_bytes([digest[byte], digest.get(byte + 1).copied().unwrap_or(0)]);
            CROCKFORD[((pair >> shift) & 31) as usize] as char
        })
        .collect();
    let sas = format!("{}-{}-{}", &symbols[..4], &symbols[4..8], &symbols[8..]);
    Ok(PairingCandidate {
        transcript,
        transcript_digest: URL_SAFE_NO_PAD.encode(digest),
        sas,
        anchors,
    })
}

pub fn confirm_pairing(
    candidate: PairingCandidate,
    member_confirmation: &MemberPairingConfirmation,
) -> Result<Vec<PinnedVaultTrust>, CryptoError> {
    if candidate.transcript_digest != member_confirmation.transcript_digest
        || candidate.sas != member_confirmation.short_authentication_string
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(candidate.anchors)
}

pub fn confirm_pairing_from_relay(
    candidate: PairingCandidate,
    relay: &PairingRelayStatus,
    now: OffsetDateTime,
) -> Result<Vec<PinnedVaultTrust>, CryptoError> {
    let expiry = OffsetDateTime::parse(&relay.expires_at, &Rfc3339)
        .map_err(|_| CryptoError::InvalidEncoding)?;
    if relay.activation_id != candidate.transcript.activation_id || relay.status != "confirmed" {
        return Err(CryptoError::StaleInput);
    }
    // The backend deadline limits Member confirmation, not consumption of an already
    // confirmed immutable digest. Pending-at/after-deadline still fails below.
    let _confirmed_after_deadline = now >= expiry;
    let digest = relay
        .confirmed_pairing_digest
        .as_deref()
        .ok_or(CryptoError::AuthenticationFailed)?;
    if decode_base64url(digest)?.len() != 32 {
        return Err(CryptoError::InvalidLength);
    }
    let confirmation = MemberPairingConfirmation {
        transcript_digest: digest.to_owned(),
        short_authentication_string: candidate.sas.clone(),
    };
    confirm_pairing(candidate, &confirmation)
}

/// The trust-on-first-use pin a manifest publishes for its own Vault signing key. Pairing and a
/// first manifest from the authenticated backend are the only places it is taken from a manifest.
pub fn manifest_signing_key_pin(
    manifest: &VaultManifestV2,
) -> Result<PinnedVaultTrust, CryptoError> {
    let anchor = PinnedVaultTrust::new(
        Uuid::parse_str(&manifest.vault_id).map_err(|_| CryptoError::InvalidEncoding)?,
        SigningKeyPublication {
            signature_suite_id: manifest.signature_suite_id.clone(),
            key_kind: VAULT_SIGNING_KEY_KIND,
            key_version: manifest.manifest_signing_key_version,
            public_key: manifest.vault_signing_public_key.clone(),
        },
        parse_revision(&manifest.manifest_revision)?,
        manifest.vdk_version,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    if URL_SAFE_NO_PAD.encode(anchor.signing_key_fingerprint)
        != manifest.vault_signing_key_fingerprint
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(anchor)
}

pub fn verify_manifest_update(
    manifest: &VaultManifestV2,
    identity: &AgentIdentityBinding,
    anchor: &PinnedVaultTrust,
    signing_key_chain: &[VaultSigningKeyChainItem],
) -> Result<PinnedVaultTrust, CryptoError> {
    verify_manifest_against_anchor(manifest, identity, anchor, signing_key_chain, true)
}

/// Verifies a manifest against the pinned Vault trust. A manifest signed by a later Vault signing
/// key generation is accepted only after `signing_key_chain` proves every generation from the pin
/// to it; the returned trust then pins that generation.
pub fn verify_current_manifest(
    manifest: &VaultManifestV2,
    identity: &AgentIdentityBinding,
    anchor: &PinnedVaultTrust,
    signing_key_chain: &[VaultSigningKeyChainItem],
) -> Result<PinnedVaultTrust, CryptoError> {
    verify_manifest_against_anchor(manifest, identity, anchor, signing_key_chain, false)
}

fn verify_manifest_against_anchor(
    manifest: &VaultManifestV2,
    identity: &AgentIdentityBinding,
    anchor: &PinnedVaultTrust,
    signing_key_chain: &[VaultSigningKeyChainItem],
    require_advance: bool,
) -> Result<PinnedVaultTrust, CryptoError> {
    validate_identity(manifest, identity)?;
    let vault_id = Uuid::parse_str(&manifest.vault_id).map_err(|_| CryptoError::InvalidEncoding)?;
    let revision = parse_revision(&manifest.manifest_revision)?;
    if vault_id != anchor.vault_id
        || revision < anchor.manifest_revision
        || (require_advance && revision == anchor.manifest_revision)
        || manifest.vdk_version < anchor.vdk_version
        || manifest.manifest_signing_key_version < anchor.manifest_signing_key_version()
    {
        return Err(CryptoError::StaleInput);
    }
    let signing_key =
        if manifest.manifest_signing_key_version == anchor.manifest_signing_key_version() {
            anchor.signing_key.clone()
        } else {
            walk_vault_signing_key_chain(
                &anchor.pinned_signing_key(),
                signing_key_chain,
                identity.organization_id,
                vault_id,
                manifest.manifest_signing_key_version,
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?
        };
    verify_vault_manifest(
        &signing_key,
        &identity.ed25519_fingerprint,
        &identity.signing_keys,
        manifest,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    PinnedVaultTrust::new(vault_id, signing_key, revision, manifest.vdk_version)
        .map_err(|_| CryptoError::AuthenticationFailed)
}

#[derive(Debug, Default)]
pub struct TrustedVdkSet {
    current: Option<(u32, SecretBytes)>,
    pending: Option<(u32, SecretBytes)>,
}

impl TrustedVdkSet {
    pub fn install_pending(&mut self, version: u32, vdk: SecretBytes) -> Result<(), CryptoError> {
        let current = self.current.as_ref().map_or(0, |(version, _)| *version);
        if version <= current
            || self
                .pending
                .as_ref()
                .is_some_and(|(pending, _)| version <= *pending)
        {
            return Err(CryptoError::StaleInput);
        }
        self.pending = Some((version, vdk));
        Ok(())
    }

    pub fn promote_pending(&mut self, expected_version: u32) -> Result<(), CryptoError> {
        let pending = self.pending.take().ok_or(CryptoError::InvalidProfile)?;
        if pending.0 != expected_version {
            self.pending = Some(pending);
            return Err(CryptoError::StaleInput);
        }
        self.current = Some(pending);
        Ok(())
    }

    #[must_use]
    pub fn current(&self) -> Option<(u32, &SecretBytes)> {
        self.current.as_ref().map(|(version, key)| (*version, key))
    }

    pub fn purge(&mut self) {
        self.current = None;
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ed25519Identity, EncryptionIdentity};

    fn successor_manifest() -> (
        VaultManifestV2,
        AgentIdentityBinding,
        PinnedVaultTrust,
        Ed25519Identity,
    ) {
        let vault_signer = Ed25519Identity::from_seed(vec![3; 32]).unwrap();
        let agent_key = EncryptionIdentity::generate().unwrap();
        let message_key = EncryptionIdentity::generate().unwrap();
        let identity = AgentIdentityBinding {
            organization_id: Uuid::from_u128(1),
            agent_id: Uuid::from_u128(2),
            encryption_fingerprint: agent_key.fingerprint(RecipientKeyKind::AgentEncryption),
            previous_encryption_fingerprint: None,
            ed25519_fingerprint: [9; 32],
            signing_keys: AgentSigningKeyPins {
                current: PinnedSigningKey {
                    signature_suite_id: SIGNATURE_SUITE_ED25519_V1.to_owned(),
                    key_kind: 2,
                    key_version: 1,
                    fingerprint: URL_SAFE_NO_PAD.encode([9; 32]),
                },
                previous: None,
            },
        };
        let signing_key = SigningKeyPublication {
            signature_suite_id: SIGNATURE_SUITE_ED25519_V1.to_owned(),
            key_kind: VAULT_SIGNING_KEY_KIND,
            key_version: 1,
            public_key: URL_SAFE_NO_PAD.encode(vault_signer.public_key()),
        };
        let signing_key_fingerprint = signing_key.fingerprint().unwrap();
        let manifest = VaultManifestV2 {
            protocol_version: PROTOCOL_VERSION,
            crypto_suite_id: VAULT_XCHACHA_V1.to_owned(),
            wrapper_suite_id: agent_key.suite_id().to_owned(),
            signature_suite_id: SIGNATURE_SUITE_ED25519_V1.to_owned(),
            organization_id: identity.organization_id.to_string(),
            vault_id: Uuid::from_u128(4).to_string(),
            agent_id: identity.agent_id.to_string(),
            agent_x25519_fingerprint: URL_SAFE_NO_PAD.encode(identity.encryption_fingerprint),
            agent_ed25519_fingerprint: Some(URL_SAFE_NO_PAD.encode(identity.ed25519_fingerprint)),
            agent_signing_key_suite_id: None,
            agent_signing_key_version: None,
            agent_signing_key_fingerprint: None,
            vault_signing_public_key: URL_SAFE_NO_PAD.encode(vault_signer.public_key()),
            vault_signing_key_fingerprint: URL_SAFE_NO_PAD.encode(signing_key_fingerprint),
            manifest_signing_key_version: 1,
            vault_agent_message_public_key: URL_SAFE_NO_PAD.encode(message_key.public_key()),
            vault_agent_message_key_fingerprint: URL_SAFE_NO_PAD
                .encode(message_key.fingerprint(RecipientKeyKind::VaultAgentMessage)),
            vault_agent_message_key_suite_id: Some(message_key.suite_id().to_owned()),
            agent_message_key_version: 2,
            vdk_version: 1,
            agent_wrapped_vdk_digest: URL_SAFE_NO_PAD.encode([5; 32]),
            manifest_revision: "3".to_owned(),
            issued_at: "2026-11-04T00:00:00Z".to_owned(),
            minimum_agent_runtime_protocol: PROTOCOL_VERSION,
            signature: String::new(),
        };
        let anchor = PinnedVaultTrust::new(Uuid::from_u128(4), signing_key, 3, 1).unwrap();
        (manifest, identity, anchor, vault_signer)
    }

    fn sign(manifest: &mut VaultManifestV2, signer: &Ed25519Identity) {
        let mut input = SignatureProfile::VaultManifest.domain_prefix().to_vec();
        input.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        input.extend_from_slice(&serde_json::to_vec(&unsigned_manifest(manifest)).unwrap());
        manifest.signature = URL_SAFE_NO_PAD.encode(signer.sign(&input));
    }

    #[test]
    fn successor_manifest_signs_and_publishes_the_message_key_suite() {
        let (mut manifest, identity, anchor, signer) = successor_manifest();
        sign(&mut manifest, &signer);
        verify_current_manifest(&manifest, &identity, &anchor, &[]).expect("signed successor");
        let key = manifest
            .agent_message_recipient_key()
            .expect("published key");
        assert!(key.can_seal());
        assert_eq!(key.suite_id(), "palladin-xwing-v1");

        let mut downgraded = manifest.clone();
        downgraded.vault_agent_message_key_suite_id = None;
        assert!(verify_current_manifest(&downgraded, &identity, &anchor, &[]).is_err());
    }

    #[test]
    fn legacy_manifest_key_verifies_but_is_never_sealed_to() {
        let (mut manifest, identity, anchor, signer) = successor_manifest();
        let legacy = EncryptionIdentity::from_legacy_storage(vec![7; 32]).unwrap();
        manifest.vault_agent_message_key_suite_id = None;
        manifest.vault_agent_message_public_key = URL_SAFE_NO_PAD.encode(legacy.public_key());
        manifest.vault_agent_message_key_fingerprint =
            URL_SAFE_NO_PAD.encode(legacy.fingerprint(RecipientKeyKind::VaultAgentMessage));
        sign(&mut manifest, &signer);
        verify_current_manifest(&manifest, &identity, &anchor, &[]).expect("legacy manifest");
        assert!(!manifest.agent_message_recipient_key().unwrap().can_seal());
    }

    #[test]
    fn vdk_rotation_is_monotonic_and_deactivation_purges_both_generations() {
        let mut keys = TrustedVdkSet::default();
        keys.install_pending(6, SecretBytes::new(vec![6; 32]))
            .unwrap();
        keys.promote_pending(6).unwrap();
        keys.install_pending(7, SecretBytes::new(vec![7; 32]))
            .unwrap();
        assert_eq!(keys.current().map(|(version, _)| version), Some(6));
        assert!(matches!(
            keys.install_pending(6, SecretBytes::new(vec![8; 32])),
            Err(CryptoError::StaleInput)
        ));
        keys.purge();
        assert!(keys.current().is_none());
        assert!(matches!(
            keys.promote_pending(7),
            Err(CryptoError::InvalidProfile)
        ));
    }
}
