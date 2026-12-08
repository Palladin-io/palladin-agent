//! palladin-protocol `contracts/client-signing-keys/v1`: the Vault signing key chain and the
//! signatures the Vault signing key makes. Member clients sign; the Agent only verifies, always
//! with the suite of its pinned Vault signing key, never the suite a signed object names.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    PROTOCOL_VERSION, PinnedSigningKey, SIGNATURE_SUITE_ED25519_V1, SignatureProfile,
    SignatureSuite, SignatureSuiteError, SigningKeyPublication, verify_with_suite,
};

pub const VAULT_SIGNING_KEY_KIND: u16 = 3;
const CONTINUITY_CONTEXT: &str = "PLDNV2SIG:VAULT-SIGNING-KEY-CONTINUITY:";
const ED25519_PUBLIC_KEY_BYTES: usize = 32;

/// Contract error codes of client-signing-keys v1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ClientSigningKeyError {
    #[error("unsupported-suite")]
    UnsupportedSuite,
    #[error("malformed-publication")]
    MalformedPublication,
    #[error("malformed-object")]
    MalformedObject,
    #[error("signer-mismatch")]
    SignerMismatch,
    #[error("suite-mismatch")]
    SuiteMismatch,
    #[error("malformed-signature")]
    MalformedSignature,
    #[error("verification-failed")]
    VerificationFailed,
    #[error("legacy-format-rejected")]
    LegacyFormatRejected,
    #[error("continuity-missing")]
    ContinuityMissing,
    #[error("continuity-invalid")]
    ContinuityInvalid,
    #[error("key-reuse")]
    KeyReuse,
    #[error("agent-key-mismatch")]
    AgentKeyMismatch,
}

impl From<SignatureSuiteError> for ClientSigningKeyError {
    fn from(error: SignatureSuiteError) -> Self {
        match error {
            SignatureSuiteError::UnsupportedSuite | SignatureSuiteError::SuiteNotWritable => {
                Self::UnsupportedSuite
            }
            SignatureSuiteError::MalformedPublication => Self::MalformedPublication,
            SignatureSuiteError::SignerMismatch => Self::SignerMismatch,
            SignatureSuiteError::SuiteMismatch => Self::SuiteMismatch,
            SignatureSuiteError::InvalidContext => Self::MalformedObject,
            SignatureSuiteError::MalformedSignature => Self::MalformedSignature,
            SignatureSuiteError::VerificationFailed => Self::VerificationFailed,
        }
    }
}

/// One generation of a Vault's append-only signing key history (`vaultSigningKeyChain`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultSigningKeyChainItem {
    pub signature_suite_id: String,
    pub key_kind: u16,
    pub key_version: u32,
    pub public_key: String,
    /// Signed by the previous generation; absent only on the base generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuity_signature: Option<String>,
}

impl VaultSigningKeyChainItem {
    #[must_use]
    pub fn publication(&self) -> SigningKeyPublication {
        SigningKeyPublication {
            signature_suite_id: self.signature_suite_id.clone(),
            key_kind: self.key_kind,
            key_version: self.key_version,
            public_key: self.public_key.clone(),
        }
    }
}

/// The trust anchor of an authenticated publication.
pub fn pin_signing_key(
    publication: &SigningKeyPublication,
) -> Result<PinnedSigningKey, ClientSigningKeyError> {
    Ok(PinnedSigningKey {
        signature_suite_id: publication.signature_suite_id.clone(),
        key_kind: publication.key_kind,
        key_version: publication.key_version,
        fingerprint: URL_SAFE_NO_PAD.encode(publication.fingerprint()?),
    })
}

/// Verifies with the suite of `key`; `signature_suite_id` is only compared with it.
pub(crate) fn verify_with_key(
    key: &SigningKeyPublication,
    signature_suite_id: &str,
    signature: &str,
    context: &str,
    transcript: &[u8],
) -> Result<(), ClientSigningKeyError> {
    verify_with_suite(
        &pin_signing_key(key)?,
        key,
        signature_suite_id,
        signature,
        context,
        transcript,
    )
    .map_err(ClientSigningKeyError::from)
}

/// The Ed25519 key of a publication: the key itself or a hybrid key's trailing component.
pub(crate) fn ed25519_component(
    publication: &SigningKeyPublication,
) -> Result<Vec<u8>, ClientSigningKeyError> {
    let key = URL_SAFE_NO_PAD
        .decode(&publication.public_key)
        .map_err(|_| ClientSigningKeyError::MalformedPublication)?;
    let start = key
        .len()
        .checked_sub(ED25519_PUBLIC_KEY_BYTES)
        .ok_or(ClientSigningKeyError::MalformedPublication)?;
    Ok(key[start..].to_vec())
}

/// `context || u16be(2) || organizationId[16] || vaultId[16] || u16be(len) || previousSuite ||
/// u32be(previousKeyVersion) || previousFingerprint[32] || u16be(len) || nextSuite ||
/// u32be(nextKeyVersion) || nextFingerprint[32]`.
pub fn vault_signing_key_continuity_transcript(
    organization_id: Uuid,
    vault_id: Uuid,
    previous: &SigningKeyPublication,
    next: &SigningKeyPublication,
) -> Result<Vec<u8>, ClientSigningKeyError> {
    let mut transcript = CONTINUITY_CONTEXT.as_bytes().to_vec();
    transcript.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    transcript.extend_from_slice(organization_id.as_bytes());
    transcript.extend_from_slice(vault_id.as_bytes());
    for publication in [previous, next] {
        let suite = publication.signature_suite_id.as_bytes();
        let length =
            u16::try_from(suite.len()).map_err(|_| ClientSigningKeyError::UnsupportedSuite)?;
        transcript.extend_from_slice(&length.to_be_bytes());
        transcript.extend_from_slice(suite);
        transcript.extend_from_slice(&publication.key_version.to_be_bytes());
        transcript.extend_from_slice(&publication.fingerprint()?);
    }
    Ok(transcript)
}

/// Moves a pinned Vault signing key to the generation `target_version` of the Vault's chain.
/// Every generation after the pin must be proven by its direct predecessor; a missing generation
/// fails closed and the new key is never an Ed25519 key or a reused Ed25519 component.
pub fn walk_vault_signing_key_chain(
    pinned: &PinnedSigningKey,
    chain: &[VaultSigningKeyChainItem],
    organization_id: Uuid,
    vault_id: Uuid,
    target_version: u32,
) -> Result<SigningKeyPublication, ClientSigningKeyError> {
    if target_version < pinned.key_version || pinned.key_kind != VAULT_SIGNING_KEY_KIND {
        return Err(ClientSigningKeyError::SignerMismatch);
    }
    // One generation per version: an ambiguous history must not pick a convenient duplicate.
    if !chain
        .windows(2)
        .all(|pair| pair[0].key_version < pair[1].key_version)
    {
        return Err(ClientSigningKeyError::MalformedObject);
    }
    let generation = |version: u32| chain.iter().find(|item| item.key_version == version);
    let mut previous = generation(pinned.key_version)
        .ok_or(ClientSigningKeyError::ContinuityMissing)?
        .publication();
    if previous.key_kind != VAULT_SIGNING_KEY_KIND {
        return Err(ClientSigningKeyError::MalformedPublication);
    }
    let anchor = pin_signing_key(&previous)?;
    if anchor.signature_suite_id != pinned.signature_suite_id
        || anchor.fingerprint != pinned.fingerprint
    {
        return Err(ClientSigningKeyError::SignerMismatch);
    }
    for version in (pinned.key_version..target_version).map(|version| version + 1) {
        let item = generation(version).ok_or(ClientSigningKeyError::ContinuityMissing)?;
        let continuity_signature = item
            .continuity_signature
            .as_deref()
            .ok_or(ClientSigningKeyError::ContinuityMissing)?;
        let next = item.publication();
        if SignatureSuite::from_id(&next.signature_suite_id)? == SignatureSuite::Ed25519V1 {
            return Err(ClientSigningKeyError::LegacyFormatRejected);
        }
        if next.key_kind != VAULT_SIGNING_KEY_KIND {
            return Err(ClientSigningKeyError::MalformedPublication);
        }
        next.fingerprint()?;
        if ed25519_component(&next)? == ed25519_component(&previous)? {
            return Err(ClientSigningKeyError::KeyReuse);
        }
        let transcript =
            vault_signing_key_continuity_transcript(organization_id, vault_id, &previous, &next)?;
        verify_with_key(
            &previous,
            &previous.signature_suite_id,
            continuity_signature,
            CONTINUITY_CONTEXT,
            &transcript,
        )
        .map_err(|_| ClientSigningKeyError::ContinuityInvalid)?;
        previous = next;
    }
    Ok(previous)
}

/// Verifies the ProducerSignature of an AgentWrappedVaultKey or ScriptExecutionPackage over the
/// canonical object without `producerSignature`. An object without `signatureSuiteId` is the
/// frozen Ed25519 format, accepted only while the pinned Vault signing key is Ed25519.
pub fn verify_vault_producer_signature(
    vault_key: &SigningKeyPublication,
    profile: SignatureProfile,
    signature_suite_id: Option<&str>,
    vault_signing_key_version: u32,
    vault_signing_key_fingerprint: &str,
    producer_signature: &str,
    canonical: &[u8],
) -> Result<(), ClientSigningKeyError> {
    let signature_suite_id = match signature_suite_id {
        None if vault_key.signature_suite_id != SIGNATURE_SUITE_ED25519_V1 => {
            return Err(ClientSigningKeyError::LegacyFormatRejected);
        }
        None => SIGNATURE_SUITE_ED25519_V1,
        Some(suite) => {
            if SignatureSuite::from_id(suite)? == SignatureSuite::Ed25519V1 {
                return Err(ClientSigningKeyError::UnsupportedSuite);
            }
            suite
        }
    };
    if signature_suite_id != vault_key.signature_suite_id {
        return Err(ClientSigningKeyError::SuiteMismatch);
    }
    if vault_signing_key_version != vault_key.key_version
        || vault_signing_key_fingerprint != pin_signing_key(vault_key)?.fingerprint
    {
        return Err(ClientSigningKeyError::SignerMismatch);
    }
    verify_with_key(
        vault_key,
        signature_suite_id,
        producer_signature,
        profile.context(),
        &profile.transcript(canonical),
    )
}
