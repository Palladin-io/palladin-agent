//! Agent Entry Submission v1 (`palladin-agent-submission`).
//!
//! An Agent proposes a new Entry, or a new revision of an Entry it is granted, without the
//! backend or the operator seeing the secret. A fresh per-submission DEK encrypts the payload
//! under an identity-bound AAD and is sealed once for the authoring Agent and once for the
//! organization approver group, whose key is pinned through a signed, rotation-continuous
//! manifest chain.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use secrecy::{ExposeSecret, SecretBox, SecretSlice, SecretString};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

mod v2;
pub use v2::{
    OpenedSubmissionV2, SubmissionContentV2, SubmissionCustomFieldV2, build_agent_submission_v2,
    open_agent_submission_v2,
};

use crate::{
    AgentEncryptionKeys, AgentSigningAuthority, AgentSigningIdentity, DecryptedCredential,
    EncryptionIdentity, EnvelopeScope, PROTOCOL_VERSION, RecipientKeyKind, RecipientPublicKey,
    SIGNATURE_SUITE_ED25519_V1, SignatureProfile, SignatureSuite, SigningKeyPublication,
    WrapperContext, WrapperPurpose, WrapperSuite,
    hybrid_signing::verify_agent_structure,
    key_wrapper::OpenError,
    vault_signing::{ed25519_component, verify_with_key},
};

const CONTRACT_VERSION: u64 = 1;
const SUBMISSION_SCHEMA_V1: &str = "palladin.agent-entry-submission.v1";
/// Successor that names the suite of each wrapped DEK (key-wrapper recipient key publication).
const SUBMISSION_SCHEMA_V2: &str = "palladin.agent-entry-submission.v2";
/// Successor signed by the Agent's hybrid key; names the signing key inside the signed bytes.
const SUBMISSION_SCHEMA_V3: &str = "palladin.agent-entry-submission.v3";
const SUBMISSION_CONTEXT: &str = "PLDNSUB1SIG:AGENT-SUBMISSION:";
const PAYLOAD_SCHEMA: &str = "palladin.agent-submission-payload.v1";
const MANIFEST_SCHEMA_V1: &str = "palladin.organization-approver-manifest.v1";
const MANIFEST_SCHEMA_V2: &str = "palladin.organization-approver-manifest.v2";
/// Hybrid successor (client-signing-keys v1): the signing key and signature name their suite.
const MANIFEST_SCHEMA_V3: &str = "palladin.organization-approver-manifest.v3";
const APPROVER_SIGNING_KEY_KIND: u16 = 7;
const SUBMISSION_SUITE_FIELDS: [&str; 2] = ["agentWrappedDekSuiteId", "approverWrappedDekSuiteId"];
const SUBMISSION_SIGNING_FIELDS: [&str; 2] = ["signatureSuiteId", "agentSigningKeyVersion"];
const PAYLOAD_AAD_PREFIX: &[u8] = b"PLDNSUB1AAD";
const IDENTITY_HASH_PREFIX: &[u8] = b"PLDNSUB1ID";
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;

const LABEL_MAX_BYTES: usize = 256;
const USERNAME_MAX_BYTES: usize = 1024;
const PASSWORD_MAX_BYTES: usize = 4096;
const KEY_VALUE_MAX_BYTES: usize = 16_384;
const URL_MAX_BYTES: usize = 2048;
const NOTES_MAX_BYTES: usize = 8192;
const PAYLOAD_PLAINTEXT_MAX_BYTES: usize = 32_768;
/// Decoding bound for hostile input; anything above the contract limit is rejected as too large.
const MAX_TRANSPORT_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_ENCODED_PAYLOAD_BYTES: usize = PAYLOAD_PLAINTEXT_MAX_BYTES + NONCE_BYTES + TAG_BYTES;

const TRANSPORT_FIELDS: [&str; 20] = [
    "schema",
    "contractVersion",
    "protocolVersion",
    "organizationId",
    "submissionId",
    "agentId",
    "submissionKind",
    "entryType",
    "target",
    "submissionRevision",
    "agentAccessEpoch",
    "agentKeyVersion",
    "agentKeyFingerprint",
    "approverKeyVersion",
    "approverMessageKeyFingerprint",
    "approverManifestRevision",
    "encodedPayload",
    "encodedAgentWrappedDek",
    "encodedApproverWrappedDek",
    "agentSignature",
];
const MANIFEST_REQUIRED_FIELDS: [&str; 14] = [
    "schema",
    "contractVersion",
    "protocolVersion",
    "organizationId",
    "keyVersion",
    "manifestRevision",
    "approverSetRevision",
    "approverSetDigest",
    "messagePublicKey",
    "messageKeyFingerprint",
    "signingPublicKey",
    "signingKeyFingerprint",
    "issuedAt",
    "signature",
];
const MANIFEST_CONDITIONAL_FIELDS: [&str; 2] =
    ["continuitySignature", "previousSigningKeyFingerprint"];
const MANIFEST_V3_FIELDS: [&str; 3] =
    ["messageKeySuiteId", "signingKeySuiteId", "signatureSuiteId"];
const MANIFEST_V3_CONTINUITY_FIELDS: [&str; 3] = [
    "continuitySignature",
    "previousSigningKeyFingerprint",
    "previousSigningKeySuiteId",
];
const SIGNATURE_FIELDS: [&str; 3] = ["signature", "continuitySignature", "agentSignature"];

/// Contract error codes. Every variant is value-free and safe to show to an operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SubmissionError {
    #[error("submission has an invalid field value or encoding")]
    InvalidField,
    #[error("submission field exceeds its size limit")]
    FieldTooLarge,
    #[error("submission has an unknown field")]
    UnknownField,
    #[error("submission is missing a required field")]
    MissingField,
    #[error("submission target is invalid")]
    InvalidTarget,
    #[error("submission entry type is not supported")]
    UnsupportedEntryType,
    #[error("submission schema or contract version is not supported")]
    UnsupportedVersion,
    #[error("submission input is invalid")]
    InvalidInput,
    #[error("submission Agent signature is invalid")]
    InvalidAgentSignature,
    #[error("submission organization or Agent does not match the authenticated context")]
    ContextMismatch,
    #[error("submission recipient key does not match the trusted key")]
    RecipientKeyMismatch,
    #[error("submission was made for an earlier Agent access epoch")]
    StaleAccessEpoch,
    #[error("submission key wrapper could not be opened")]
    WrapperOpenFailed,
    #[error("submission key wrapper context does not match")]
    WrapperContextMismatch,
    #[error("submission payload authentication failed")]
    PayloadAuthFailed,
    #[error("submission inner identity does not match its envelope")]
    IdentityMismatch,
    #[error("approver manifest belongs to another organization")]
    ManifestOrganizationMismatch,
    #[error("approver manifest key fingerprint does not match")]
    ManifestFingerprintMismatch,
    #[error("approver manifest signature is invalid")]
    ManifestSignatureInvalid,
    #[error("approver manifest rotation continuity is invalid")]
    ManifestContinuityInvalid,
    #[error("approver manifest skips a key version")]
    ManifestKeyVersionSkip,
    #[error("the approver key was re-created and requires explicit operator re-trust")]
    ManifestReintroductionRequired,
    #[error("approver manifest revision does not advance")]
    ManifestRollback,
    #[error("approver manifest names an unsupported signature suite")]
    ManifestUnsupportedSuite,
    #[error("approver manifest signature suite does not match its signing key")]
    ManifestSuiteMismatch,
    #[error("approver manifest uses a frozen format after the hybrid key was pinned")]
    ManifestLegacyFormatRejected,
    #[error("approver manifest reuses the previous Ed25519 key")]
    ManifestKeyReuse,
    #[error("submission re-wrap does not advance the revision by one")]
    RevisionReplay,
    #[error("submission re-wrap changed the encrypted payload or identity")]
    RewrapChangedPayload,
    #[error("cryptographic random generation failed")]
    RandomGenerationFailed,
    #[error("a recipient key still uses a read-only suite and must be republished first")]
    KeyMigrationPending,
}

impl SubmissionError {
    /// The exact error code used by the contract conformance vectors.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidField => "invalid-field",
            Self::FieldTooLarge => "field-too-large",
            Self::UnknownField => "unknown-field",
            Self::MissingField => "missing-field",
            Self::InvalidTarget => "invalid-target",
            Self::UnsupportedEntryType => "unsupported-entry-type",
            Self::UnsupportedVersion => "unsupported-version",
            Self::InvalidInput => "invalid-input",
            Self::InvalidAgentSignature => "invalid-agent-signature",
            Self::ContextMismatch => "context-mismatch",
            Self::RecipientKeyMismatch => "recipient-key-mismatch",
            Self::StaleAccessEpoch => "stale-access-epoch",
            Self::WrapperOpenFailed => "wrapper-open-failed",
            Self::WrapperContextMismatch => "wrapper-context-mismatch",
            Self::PayloadAuthFailed => "payload-auth-failed",
            Self::IdentityMismatch => "identity-mismatch",
            Self::ManifestOrganizationMismatch => "manifest-organization-mismatch",
            Self::ManifestFingerprintMismatch => "manifest-fingerprint-mismatch",
            Self::ManifestSignatureInvalid => "manifest-signature-invalid",
            Self::ManifestContinuityInvalid => "manifest-continuity-invalid",
            Self::ManifestKeyVersionSkip => "manifest-key-version-skip",
            Self::ManifestReintroductionRequired => "manifest-reintroduction-required",
            Self::ManifestRollback => "manifest-rollback",
            Self::ManifestUnsupportedSuite => "manifest-unsupported-suite",
            Self::ManifestSuiteMismatch => "manifest-suite-mismatch",
            Self::ManifestLegacyFormatRejected => "manifest-legacy-format-rejected",
            Self::ManifestKeyReuse => "manifest-key-reuse",
            Self::RevisionReplay => "revision-replay",
            Self::KeyMigrationPending => "key-migration-pending",
            Self::RewrapChangedPayload => "rewrap-changed-payload",
            Self::RandomGenerationFailed => "random-generation-failed",
        }
    }

    /// Whether the error means the approver key chain cannot be trusted.
    #[must_use]
    pub const fn is_untrusted_approver_key(self) -> bool {
        matches!(
            self,
            Self::ManifestOrganizationMismatch
                | Self::ManifestFingerprintMismatch
                | Self::ManifestSignatureInvalid
                | Self::ManifestContinuityInvalid
                | Self::ManifestKeyVersionSkip
                | Self::ManifestReintroductionRequired
                | Self::ManifestRollback
                | Self::ManifestUnsupportedSuite
                | Self::ManifestSuiteMismatch
                | Self::ManifestLegacyFormatRejected
                | Self::ManifestKeyReuse
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionKind {
    New,
    Update,
}

impl SubmissionKind {
    const fn wire(self) -> u64 {
        match self {
            Self::New => 1,
            Self::Update => 2,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Update => "update",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmissionEntryType {
    Key,
    Credential,
}

impl SubmissionEntryType {
    const fn wire(self) -> u64 {
        match self {
            Self::Key => 0,
            Self::Credential => 1,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Credential => "credential",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SubmissionTarget {
    New {
        /// Advisory only; never an authority for recipients or the decision.
        suggested_vault_id: Option<Uuid>,
    },
    Update {
        vault_id: Uuid,
        entry_id: Uuid,
        expected_entry_revision: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubmissionIdentity {
    pub organization_id: Uuid,
    pub submission_id: Uuid,
    pub agent_id: Uuid,
    pub entry_type: SubmissionEntryType,
    pub target: SubmissionTarget,
}

impl SubmissionIdentity {
    #[must_use]
    pub const fn kind(&self) -> SubmissionKind {
        match self.target {
            SubmissionTarget::New { .. } => SubmissionKind::New,
            SubmissionTarget::Update { .. } => SubmissionKind::Update,
        }
    }

    fn to_value(&self) -> Value {
        let target = match &self.target {
            SubmissionTarget::New { suggested_vault_id } => {
                let mut target = Map::new();
                target.insert("kind".into(), json!("new"));
                if let Some(vault_id) = suggested_vault_id {
                    target.insert("suggestedVaultId".into(), json!(vault_id.to_string()));
                }
                Value::Object(target)
            }
            SubmissionTarget::Update {
                vault_id,
                entry_id,
                expected_entry_revision,
            } => json!({
                "kind": "update",
                "vaultId": vault_id.to_string(),
                "entryId": entry_id.to_string(),
                "expectedEntryRevision": expected_entry_revision.to_string(),
            }),
        };
        json!({
            "contractVersion": CONTRACT_VERSION,
            "protocolVersion": PROTOCOL_VERSION,
            "organizationId": self.organization_id.to_string(),
            "submissionId": self.submission_id.to_string(),
            "agentId": self.agent_id.to_string(),
            "submissionKind": self.kind().wire(),
            "entryType": self.entry_type.wire(),
            "target": target,
        })
    }

    /// RFC 8785 bytes of the identity object.
    pub fn canonical(&self) -> Result<Vec<u8>, SubmissionError> {
        canonical_json(&self.to_value())
    }

    pub fn descriptor_hash(&self) -> Result<[u8; 32], SubmissionError> {
        let mut hasher = Sha256::new();
        hasher.update(IDENTITY_HASH_PREFIX);
        hasher.update(self.canonical()?);
        Ok(hasher.finalize().into())
    }

    pub fn payload_aad(&self) -> Result<Vec<u8>, SubmissionError> {
        let mut aad = PAYLOAD_AAD_PREFIX.to_vec();
        aad.extend_from_slice(&self.canonical()?);
        Ok(aad)
    }
}

/// The complete transport object of an `AgentEntrySubmission`.
#[derive(Clone, Eq, PartialEq)]
pub struct AgentEntrySubmission {
    pub identity: SubmissionIdentity,
    pub submission_revision: u64,
    pub agent_access_epoch: u64,
    pub agent_key_version: u32,
    pub agent_key_fingerprint: [u8; 32],
    pub approver_key_version: u32,
    pub approver_message_key_fingerprint: [u8; 32],
    pub approver_manifest_revision: u64,
    /// Signed suites of the two wrapped DEKs; absent on v1 submissions, which use the legacy
    /// suite for both.
    wrapped_dek_suites: Option<(WrapperSuite, WrapperSuite)>,
    /// The signing key a v3 submission names; absent on the frozen Ed25519 schemas.
    signing_key: Option<(SignatureSuite, u32)>,
    encoded_payload: Vec<u8>,
    agent_wrapped_dek: Vec<u8>,
    approver_wrapped_dek: Vec<u8>,
    agent_signature: Vec<u8>,
}

impl std::fmt::Debug for AgentEntrySubmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgentEntrySubmission")
            .field("submission_id", &self.identity.submission_id)
            .field("kind", &self.identity.kind())
            .field("submission_revision", &self.submission_revision)
            .field("approver_key_version", &self.approver_key_version)
            .finish_non_exhaustive()
    }
}

impl AgentEntrySubmission {
    /// Strictly decodes a transport object: unknown or missing fields, unknown enum values and
    /// non-canonical encodings are rejected before any signature or key is used.
    pub fn from_value(value: &Value) -> Result<Self, SubmissionError> {
        let object = value.as_object().ok_or(SubmissionError::InvalidField)?;
        let schema = object.get("schema").and_then(Value::as_str);
        let hybrid = schema == Some(SUBMISSION_SCHEMA_V3);
        let successor = hybrid || schema == Some(SUBMISSION_SCHEMA_V2);
        if hybrid {
            let required = [
                TRANSPORT_FIELDS.as_slice(),
                &SUBMISSION_SUITE_FIELDS,
                &SUBMISSION_SIGNING_FIELDS,
            ]
            .concat();
            check_fields(object, &required, &[])?;
            check_header(object, SUBMISSION_SCHEMA_V3)?;
        } else if successor {
            let required = [TRANSPORT_FIELDS.as_slice(), &SUBMISSION_SUITE_FIELDS].concat();
            check_fields(object, &required, &[])?;
            check_header(object, SUBMISSION_SCHEMA_V2)?;
        } else {
            check_fields(object, &TRANSPORT_FIELDS, &[])?;
            check_header(object, SUBMISSION_SCHEMA_V1)?;
        }
        let signing_key = hybrid
            .then(|| {
                // An Ed25519 Agent keeps the frozen schemas; v3 always names a hybrid suite.
                let suite = SignatureSuite::from_id(text(object, "signatureSuiteId")?)
                    .ok()
                    .filter(|suite| suite.id() != SIGNATURE_SUITE_ED25519_V1)
                    .ok_or(SubmissionError::UnsupportedVersion)?;
                Ok::<_, SubmissionError>((suite, positive_u32(object, "agentSigningKeyVersion")?))
            })
            .transpose()?;
        let wrapped_dek_suites = successor
            .then(|| {
                Ok::<_, SubmissionError>((
                    suite(object, "agentWrappedDekSuiteId")?,
                    suite(object, "approverWrappedDekSuiteId")?,
                ))
            })
            .transpose()?;
        let (agent_suite, approver_suite) =
            wrapped_dek_suites.unwrap_or((WrapperSuite::LEGACY, WrapperSuite::LEGACY));
        let organization_id = uuid(object, "organizationId")?;
        let submission_id = uuid(object, "submissionId")?;
        let agent_id = uuid(object, "agentId")?;
        let submission_revision = positive_decimal(object, "submissionRevision")?;
        let agent_access_epoch = positive_decimal(object, "agentAccessEpoch")?;
        let approver_manifest_revision = positive_decimal(object, "approverManifestRevision")?;
        let agent_key_version = positive_u32(object, "agentKeyVersion")?;
        let approver_key_version = positive_u32(object, "approverKeyVersion")?;
        let agent_key_fingerprint = base64_array(object, "agentKeyFingerprint")?;
        let approver_message_key_fingerprint =
            base64_array(object, "approverMessageKeyFingerprint")?;
        let agent_wrapped_dek = base64_exact(
            object,
            "encodedAgentWrappedDek",
            agent_suite.package_bytes(),
        )?;
        let approver_wrapped_dek = base64_exact(
            object,
            "encodedApproverWrappedDek",
            approver_suite.package_bytes(),
        )?;
        let agent_signature = base64_exact(
            object,
            "agentSignature",
            signing_key.map_or(64, |(suite, _)| suite.signature_bytes()),
        )?;
        let encoded_payload =
            base64_bounded(object, "encodedPayload", MAX_TRANSPORT_PAYLOAD_BYTES)?;
        if encoded_payload.len() < NONCE_BYTES + TAG_BYTES {
            return Err(SubmissionError::InvalidField);
        }
        // Larger ciphertext cannot hold a plaintext within the contract limit.
        if encoded_payload.len() > MAX_ENCODED_PAYLOAD_BYTES {
            return Err(SubmissionError::FieldTooLarge);
        }
        let kind = match object.get("submissionKind").and_then(Value::as_u64) {
            Some(1) => Some(SubmissionKind::New),
            Some(2) => Some(SubmissionKind::Update),
            _ => None,
        };
        let target_object = object
            .get("target")
            .and_then(Value::as_object)
            .ok_or(SubmissionError::InvalidField)?;
        let kind = kind
            .filter(|kind| target_object.get("kind").and_then(Value::as_str) == Some(kind.name()))
            .ok_or(SubmissionError::InvalidTarget)?;
        let entry_type = match object.get("entryType").and_then(Value::as_u64) {
            Some(0) => SubmissionEntryType::Key,
            Some(1) => SubmissionEntryType::Credential,
            _ => return Err(SubmissionError::UnsupportedEntryType),
        };
        let target = match kind {
            SubmissionKind::New => {
                check_fields(target_object, &["kind"], &["suggestedVaultId"])?;
                SubmissionTarget::New {
                    suggested_vault_id: target_object
                        .contains_key("suggestedVaultId")
                        .then(|| uuid(target_object, "suggestedVaultId"))
                        .transpose()?,
                }
            }
            SubmissionKind::Update => {
                check_fields(
                    target_object,
                    &["kind", "vaultId", "entryId", "expectedEntryRevision"],
                    &[],
                )?;
                SubmissionTarget::Update {
                    vault_id: uuid(target_object, "vaultId")?,
                    entry_id: uuid(target_object, "entryId")?,
                    expected_entry_revision: positive_decimal(
                        target_object,
                        "expectedEntryRevision",
                    )?,
                }
            }
        };
        Ok(Self {
            identity: SubmissionIdentity {
                organization_id,
                submission_id,
                agent_id,
                entry_type,
                target,
            },
            submission_revision,
            agent_access_epoch,
            agent_key_version,
            agent_key_fingerprint,
            approver_key_version,
            approver_message_key_fingerprint,
            approver_manifest_revision,
            wrapped_dek_suites,
            signing_key,
            encoded_payload,
            agent_wrapped_dek,
            approver_wrapped_dek,
            agent_signature,
        })
    }

    fn agent_suite(&self) -> WrapperSuite {
        self.wrapped_dek_suites
            .map_or(WrapperSuite::LEGACY, |(agent, _)| agent)
    }

    fn approver_suite(&self) -> WrapperSuite {
        self.wrapped_dek_suites
            .map_or(WrapperSuite::LEGACY, |(_, approver)| approver)
    }

    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut value = self.unsigned_value();
        if let Value::Object(object) = &mut value {
            object.insert(
                "agentSignature".into(),
                json!(URL_SAFE_NO_PAD.encode(&self.agent_signature)),
            );
        }
        value
    }

    fn unsigned_value(&self) -> Value {
        let mut value = self.identity.to_value();
        let Value::Object(object) = &mut value else {
            unreachable!("identity is always encoded as an object");
        };
        let encode = |bytes: &[u8]| json!(URL_SAFE_NO_PAD.encode(bytes));
        match self.wrapped_dek_suites {
            Some((agent, approver)) => {
                object.insert("schema".into(), json!(SUBMISSION_SCHEMA_V2));
                object.insert("agentWrappedDekSuiteId".into(), json!(agent.id()));
                object.insert("approverWrappedDekSuiteId".into(), json!(approver.id()));
            }
            None => {
                object.insert("schema".into(), json!(SUBMISSION_SCHEMA_V1));
            }
        }
        if let Some((suite, key_version)) = self.signing_key {
            object.insert("schema".into(), json!(SUBMISSION_SCHEMA_V3));
            object.insert("signatureSuiteId".into(), json!(suite.id()));
            object.insert("agentSigningKeyVersion".into(), json!(key_version));
        }
        object.insert(
            "submissionRevision".into(),
            json!(self.submission_revision.to_string()),
        );
        object.insert(
            "agentAccessEpoch".into(),
            json!(self.agent_access_epoch.to_string()),
        );
        object.insert("agentKeyVersion".into(), json!(self.agent_key_version));
        object.insert(
            "agentKeyFingerprint".into(),
            encode(&self.agent_key_fingerprint),
        );
        object.insert(
            "approverKeyVersion".into(),
            json!(self.approver_key_version),
        );
        object.insert(
            "approverMessageKeyFingerprint".into(),
            encode(&self.approver_message_key_fingerprint),
        );
        object.insert(
            "approverManifestRevision".into(),
            json!(self.approver_manifest_revision.to_string()),
        );
        object.insert("encodedPayload".into(), encode(&self.encoded_payload));
        object.insert(
            "encodedAgentWrappedDek".into(),
            encode(&self.agent_wrapped_dek),
        );
        object.insert(
            "encodedApproverWrappedDek".into(),
            encode(&self.approver_wrapped_dek),
        );
        value
    }

    /// Verifies a frozen v1/v2 submission with the Agent's Ed25519 key and a v3 submission only
    /// with the registered hybrid key it names. Approver clients additionally reject frozen
    /// schemas once the Agent's hybrid key is registered; the Agent opens its own either way.
    pub fn verify_agent_signature(
        &self,
        authority: AgentSigningAuthority<'_>,
    ) -> Result<(), SubmissionError> {
        verify_agent_structure(
            authority,
            self.signing_key
                .map(|(suite, version)| (suite.id(), version)),
            &self.agent_signature,
            SUBMISSION_CONTEXT,
            &self.signature_input()?,
        )
        .map_err(|_| SubmissionError::InvalidAgentSignature)
    }

    /// Name of the signing key a v3 submission carries; `None` for the frozen schemas.
    #[must_use]
    pub fn signing_key(&self) -> Option<(&'static str, u32)> {
        self.signing_key
            .map(|(suite, key_version)| (suite.id(), key_version))
    }

    fn signature_input(&self) -> Result<Vec<u8>, SubmissionError> {
        let mut input = SUBMISSION_CONTEXT.as_bytes().to_vec();
        input.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        input.extend_from_slice(&canonical_json(&self.unsigned_value())?);
        Ok(input)
    }

    fn wrapper_context(
        &self,
        recipient_key_kind: RecipientKeyKind,
    ) -> Result<WrapperContext, SubmissionError> {
        let (recipient_key_version, recipient_fingerprint, suite) = match recipient_key_kind {
            RecipientKeyKind::AgentEncryption => (
                self.agent_key_version,
                self.agent_key_fingerprint,
                self.agent_suite(),
            ),
            _ => (
                self.approver_key_version,
                self.approver_message_key_fingerprint,
                self.approver_suite(),
            ),
        };
        Ok(WrapperContext {
            protocol_version: PROTOCOL_VERSION,
            wrapper_suite_id: suite.id().to_owned(),
            purpose: WrapperPurpose::SubmissionDek,
            scope: EnvelopeScope {
                organization_id: *self.identity.organization_id.as_bytes(),
                vault_id: [0; 16],
                entry_id: None,
                grant_or_request_id: Some(*self.identity.submission_id.as_bytes()),
                agent_id: Some(*self.identity.agent_id.as_bytes()),
                member_id: None,
            },
            resource_revision: self.submission_revision,
            wrapped_key_version: 1,
            member_key_generation: None,
            recipient_key_kind,
            recipient_key_version,
            recipient_fingerprint,
            parent_descriptor_hash: Some(self.identity.descriptor_hash()?),
        })
    }
}

/// Which recipient opens the submission and with which locally held private key.
pub enum SubmissionRecipient<'a> {
    Agent {
        key_version: u32,
        keys: &'a AgentEncryptionKeys,
        /// The Agent's current access epoch from an authority other than this submission.
        access_epoch: u64,
    },
    ApproverGroup {
        key_version: u32,
        identity: &'a EncryptionIdentity,
    },
}

/// Expected values from an authority independent of the submission being opened.
pub struct SubmissionAuthority<'a> {
    pub organization_id: Uuid,
    pub agent_id: Uuid,
    /// The authoring Agent's signing keys from the Agent directory or the Agent's own profile.
    pub agent_signing: AgentSigningAuthority<'a>,
    pub recipient: SubmissionRecipient<'a>,
}

#[derive(Clone)]
pub enum SubmissionContent {
    /// For an update only the changed fields are present; the approver merges them into the
    /// target revision. A new credential requires a username.
    Credential {
        username: Option<SecretString>,
        password: SecretString,
        url: Option<String>,
        notes: Option<SecretString>,
    },
    Key {
        value: SecretString,
        url: Option<String>,
        notes: Option<SecretString>,
    },
}

impl std::fmt::Debug for SubmissionContent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Credential { .. } => "SubmissionContent::Credential([REDACTED])",
            Self::Key { .. } => "SubmissionContent::Key([REDACTED])",
        })
    }
}

impl SubmissionContent {
    #[must_use]
    pub const fn entry_type(&self) -> SubmissionEntryType {
        match self {
            Self::Credential { .. } => SubmissionEntryType::Credential,
            Self::Key { .. } => SubmissionEntryType::Key,
        }
    }

    #[must_use]
    pub fn url(&self) -> Option<&str> {
        match self {
            Self::Credential { url, .. } | Self::Key { url, .. } => url.as_deref(),
        }
    }

    #[must_use]
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::Credential { username, .. } => username.as_ref().map(ExposeSecret::expose_secret),
            Self::Key { .. } => None,
        }
    }

    fn to_value(&self) -> Value {
        let mut content = Map::new();
        let (url, notes) = match self {
            Self::Credential {
                username,
                password,
                url,
                notes,
            } => {
                if let Some(username) = username {
                    content.insert("username".into(), json!(username.expose_secret()));
                }
                content.insert("password".into(), json!(password.expose_secret()));
                (url, notes)
            }
            Self::Key { value, url, notes } => {
                content.insert("value".into(), json!(value.expose_secret()));
                (url, notes)
            }
        };
        if let Some(url) = url {
            content.insert("url".into(), json!(url));
        }
        if let Some(notes) = notes {
            content.insert("notes".into(), json!(notes.expose_secret()));
        }
        Value::Object(content)
    }

    fn from_value(
        kind: SubmissionKind,
        entry_type: SubmissionEntryType,
        value: &Value,
    ) -> Result<Self, SubmissionError> {
        let object = value.as_object().ok_or(SubmissionError::InvalidField)?;
        let (required, optional): (&[&str], &[&str]) = match (kind, entry_type) {
            (SubmissionKind::New, SubmissionEntryType::Credential) => {
                (&["username", "password"], &["url", "notes"])
            }
            (SubmissionKind::Update, SubmissionEntryType::Credential) => {
                (&["password"], &["username", "url", "notes"])
            }
            (_, SubmissionEntryType::Key) => (&["value"], &["url", "notes"]),
        };
        check_fields(object, required, optional)?;
        for (key, value) in object {
            payload_string(value, content_limit(key))?;
        }
        if entry_type == SubmissionEntryType::Credential
            && let Some(url) = object.get("url").and_then(Value::as_str)
            && !is_https_url(url)
        {
            return Err(SubmissionError::InvalidField);
        }
        let required_text = |key: &str| -> Result<SecretString, SubmissionError> {
            object
                .get(key)
                .and_then(Value::as_str)
                .map(|value| SecretString::from(value.to_owned()))
                .ok_or(SubmissionError::MissingField)
        };
        let optional_text = |key: &str| object.get(key).and_then(Value::as_str).map(str::to_owned);
        let url = optional_text("url");
        let notes = optional_text("notes").map(SecretString::from);
        Ok(match entry_type {
            SubmissionEntryType::Credential => Self::Credential {
                username: object
                    .contains_key("username")
                    .then(|| required_text("username"))
                    .transpose()?,
                password: required_text("password")?,
                url,
                notes,
            },
            SubmissionEntryType::Key => Self::Key {
                value: required_text("value")?,
                url,
                notes,
            },
        })
    }
}

/// A verified and decrypted submission. Only produced by `open_agent_submission`.
pub struct OpenedSubmission {
    pub identity: SubmissionIdentity,
    /// Required for a new Entry; for an update it proposes a rename.
    pub label: Option<String>,
    pub content: SubmissionContent,
}

impl std::fmt::Debug for OpenedSubmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenedSubmission")
            .field("submission_id", &self.identity.submission_id)
            .field("label", &"[REDACTED]")
            .field("content", &self.content)
            .finish()
    }
}

impl OpenedSubmission {
    /// Converts the authenticated payload into the flat credential shape consumed by Inject.
    pub fn into_inject_credential(self) -> Result<DecryptedCredential, SubmissionError> {
        let mut value = self.content.to_value();
        let plaintext = serde_json::to_vec(&value).map_err(|_| SubmissionError::InvalidField);
        zeroize_json(&mut value);
        Ok(DecryptedCredential::from_authenticated_plaintext(
            SecretSlice::from(plaintext?),
        ))
    }
}

/// Approver key state pinned in the Agent's signed profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedApproverTrust {
    pub organization_id: Uuid,
    pub key_version: u32,
    pub manifest_revision: u64,
    /// `palladin-ed25519-v1` for v1/v2 manifests, the hybrid suite once a v3 manifest is pinned.
    pub signing_key_suite: SignatureSuite,
    pub signing_public_key: Vec<u8>,
    /// The message key with the suite its signed manifest publishes.
    pub message_public_key: RecipientPublicKey,
}

impl PinnedApproverTrust {
    fn signing_key(&self) -> SigningKeyPublication {
        approver_signing_key(
            self.signing_key_suite,
            self.key_version,
            &self.signing_public_key,
        )
    }

    #[must_use]
    pub fn signing_key_fingerprint(&self) -> [u8; 32] {
        self.signing_key_suite
            .fingerprint(&self.signing_public_key, APPROVER_SIGNING_KEY_KIND)
    }

    #[must_use]
    pub fn message_key_fingerprint(&self) -> [u8; 32] {
        self.message_public_key
            .fingerprint(RecipientKeyKind::OrganizationApproverMessage)
    }
}

fn approver_signing_key(
    suite: SignatureSuite,
    key_version: u32,
    public_key: &[u8],
) -> SigningKeyPublication {
    SigningKeyPublication {
        signature_suite_id: suite.id().to_owned(),
        key_kind: APPROVER_SIGNING_KEY_KIND,
        key_version,
        public_key: URL_SAFE_NO_PAD.encode(public_key),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrganizationApproverManifest {
    pub organization_id: Uuid,
    pub key_version: u32,
    pub manifest_revision: u64,
    message_public_key: RecipientPublicKey,
    message_key_fingerprint: [u8; 32],
    /// Ed25519 for the frozen schemas v1 and v2; the hybrid suite for v3.
    signing_key_suite: SignatureSuite,
    signing_public_key: Vec<u8>,
    signing_key_fingerprint: [u8; 32],
    previous_signing_key_fingerprint: Option<[u8; 32]>,
    /// v3 only: the suite of the key the continuity signature is made with.
    previous_signing_key_suite_id: Option<String>,
    signature: String,
    continuity_signature: Option<String>,
    unsigned_canonical: Vec<u8>,
}

impl OrganizationApproverManifest {
    pub fn from_value(value: &Value) -> Result<Self, SubmissionError> {
        let object = value.as_object().ok_or(SubmissionError::InvalidField)?;
        let schema = object.get("schema").and_then(Value::as_str);
        let hybrid = schema == Some(MANIFEST_SCHEMA_V3);
        let signing_key_suite = if hybrid {
            let required = [MANIFEST_REQUIRED_FIELDS.as_slice(), &MANIFEST_V3_FIELDS].concat();
            check_fields(object, &required, &MANIFEST_V3_CONTINUITY_FIELDS)?;
            let continuity = MANIFEST_V3_CONTINUITY_FIELDS
                .iter()
                .filter(|field| object.contains_key(**field))
                .count();
            if continuity != 0 && continuity != MANIFEST_V3_CONTINUITY_FIELDS.len() {
                return Err(SubmissionError::MissingField);
            }
            check_header(object, MANIFEST_SCHEMA_V3)?;
            let signed_with = signature_suite(object, "signatureSuiteId")?;
            let signing_key_suite = signature_suite(object, "signingKeySuiteId")?;
            if signed_with != signing_key_suite {
                return Err(SubmissionError::ManifestSuiteMismatch);
            }
            if signing_key_suite == SignatureSuite::Ed25519V1 {
                return Err(SubmissionError::ManifestUnsupportedSuite);
            }
            signing_key_suite
        } else if schema == Some(MANIFEST_SCHEMA_V2) {
            let required = [MANIFEST_REQUIRED_FIELDS.as_slice(), &["messageKeySuiteId"]].concat();
            check_fields(object, &required, &MANIFEST_CONDITIONAL_FIELDS)?;
            check_header(object, MANIFEST_SCHEMA_V2)?;
            SignatureSuite::Ed25519V1
        } else {
            check_fields(
                object,
                &MANIFEST_REQUIRED_FIELDS,
                &MANIFEST_CONDITIONAL_FIELDS,
            )?;
            check_header(object, MANIFEST_SCHEMA_V1)?;
            SignatureSuite::Ed25519V1
        };
        let message_key_suite = (schema != Some(MANIFEST_SCHEMA_V1))
            .then(|| suite(object, "messageKeySuiteId"))
            .transpose()?
            .unwrap_or(WrapperSuite::LEGACY);
        let key_version = positive_u32(object, "keyVersion")?;
        let manifest_revision = positive_decimal(object, "manifestRevision")?;
        positive_decimal(object, "approverSetRevision")?;
        base64_array::<32>(object, "approverSetDigest")?;
        if !is_instant(text(object, "issuedAt")?) {
            return Err(SubmissionError::InvalidField);
        }
        // The frozen formats keep their exact Ed25519 signature encoding; a hybrid signature is
        // bounded here and its exact suite length is checked when it is verified.
        let signature_field = |field: &str| -> Result<String, SubmissionError> {
            if hybrid {
                base64_bounded(
                    object,
                    field,
                    SignatureSuite::Ed25519MlDsa65V1.signature_bytes(),
                )?;
            } else {
                base64_array::<64>(object, field)?;
            }
            Ok(text(object, field)?.to_owned())
        };
        let mut unsigned = object.clone();
        for field in SIGNATURE_FIELDS {
            unsigned.remove(field);
        }
        Ok(Self {
            organization_id: uuid(object, "organizationId")?,
            key_version,
            manifest_revision,
            message_public_key: RecipientPublicKey::new(
                message_key_suite.id(),
                base64_exact(
                    object,
                    "messagePublicKey",
                    message_key_suite.public_key_bytes(),
                )?,
            )
            .map_err(|_| SubmissionError::InvalidField)?,
            message_key_fingerprint: base64_array(object, "messageKeyFingerprint")?,
            signing_key_suite,
            signing_public_key: base64_exact(
                object,
                "signingPublicKey",
                signing_key_suite.public_key_bytes(),
            )?,
            signing_key_fingerprint: base64_array(object, "signingKeyFingerprint")?,
            previous_signing_key_fingerprint: object
                .contains_key("previousSigningKeyFingerprint")
                .then(|| base64_array(object, "previousSigningKeyFingerprint"))
                .transpose()?,
            previous_signing_key_suite_id: object
                .contains_key("previousSigningKeySuiteId")
                .then(|| text(object, "previousSigningKeySuiteId").map(str::to_owned))
                .transpose()?,
            signature: signature_field("signature")?,
            continuity_signature: object
                .contains_key("continuitySignature")
                .then(|| signature_field("continuitySignature"))
                .transpose()?,
            unsigned_canonical: canonical_json(&Value::Object(unsigned))?,
        })
    }

    #[must_use]
    pub const fn signing_key_fingerprint(&self) -> [u8; 32] {
        self.signing_key_fingerprint
    }

    fn signing_key(&self) -> SigningKeyPublication {
        approver_signing_key(
            self.signing_key_suite,
            self.key_version,
            &self.signing_public_key,
        )
    }

    /// Verifies with `key` in its own suite.
    fn verify_signature(
        &self,
        profile: SignatureProfile,
        signature: &str,
        key: &SigningKeyPublication,
        error: SubmissionError,
    ) -> Result<(), SubmissionError> {
        verify_with_key(
            key,
            &key.signature_suite_id,
            signature,
            profile.context(),
            &profile.transcript(&self.unsigned_canonical),
        )
        .map_err(|_| error)
    }

    fn pin(&self) -> PinnedApproverTrust {
        PinnedApproverTrust {
            organization_id: self.organization_id,
            key_version: self.key_version,
            manifest_revision: self.manifest_revision,
            signing_key_suite: self.signing_key_suite,
            signing_public_key: self.signing_public_key.clone(),
            message_public_key: self.message_public_key.clone(),
        }
    }
}

/// Verifies an ascending manifest batch against the current pin and returns the next pin.
///
/// Without a pin the first manifest is a trust-on-first-use introduction from the authenticated
/// backend, the same boundary as a first Vault manifest. Every later manifest must be signed by
/// the pinned key, or be exactly the next key version with a continuity signature by it.
pub fn verify_approver_manifest_chain(
    manifests: &[OrganizationApproverManifest],
    organization_id: Uuid,
    pinned: Option<&PinnedApproverTrust>,
) -> Result<Option<PinnedApproverTrust>, SubmissionError> {
    if pinned.is_some_and(|pin| pin.organization_id != organization_id) {
        return Err(SubmissionError::ManifestOrganizationMismatch);
    }
    let mut current = pinned.cloned();
    for manifest in manifests {
        if manifest.organization_id != organization_id {
            return Err(SubmissionError::ManifestOrganizationMismatch);
        }
        if manifest
            .message_public_key
            .fingerprint(RecipientKeyKind::OrganizationApproverMessage)
            != manifest.message_key_fingerprint
        {
            return Err(SubmissionError::ManifestFingerprintMismatch);
        }
        current = Some(advance_approver_pin(current.as_ref(), manifest)?);
    }
    Ok(current)
}

/// The signing key rules for one manifest after `current` (client-signing-keys v1 for the hybrid
/// schema); the caller has bound the message key to its fingerprint.
fn advance_approver_pin(
    current: Option<&PinnedApproverTrust>,
    manifest: &OrganizationApproverManifest,
) -> Result<PinnedApproverTrust, SubmissionError> {
    // Once a hybrid key is pinned, the frozen schemas are history only.
    if manifest.signing_key_suite == SignatureSuite::Ed25519V1
        && current.is_some_and(|pin| pin.signing_key_suite != SignatureSuite::Ed25519V1)
    {
        return Err(SubmissionError::ManifestLegacyFormatRejected);
    }
    let signing_key = manifest.signing_key();
    if manifest
        .signing_key_suite
        .fingerprint(&manifest.signing_public_key, APPROVER_SIGNING_KEY_KIND)
        != manifest.signing_key_fingerprint
    {
        return Err(SubmissionError::ManifestFingerprintMismatch);
    }
    manifest.verify_signature(
        SignatureProfile::ApproverManifest,
        &manifest.signature,
        &signing_key,
        SubmissionError::ManifestSignatureInvalid,
    )?;
    // Continuity is present only on the manifest that introduces a key version by rotation.
    let has_continuity = manifest.continuity_signature.is_some();
    if has_continuity != manifest.previous_signing_key_fingerprint.is_some()
        || (has_continuity && manifest.key_version == 1)
    {
        return Err(SubmissionError::ManifestContinuityInvalid);
    }
    let Some(pin) = current else {
        return Ok(manifest.pin());
    };
    if manifest.manifest_revision <= pin.manifest_revision {
        return Err(SubmissionError::ManifestRollback);
    }
    if manifest.key_version == pin.key_version {
        if manifest.signing_key_fingerprint != pin.signing_key_fingerprint()
            || manifest.signing_key_suite != pin.signing_key_suite
            || has_continuity
        {
            return Err(SubmissionError::ManifestSignatureInvalid);
        }
        // A different message key needs a rotation; it must never replace a pinned one.
        if manifest.message_public_key != pin.message_public_key {
            return Err(SubmissionError::ManifestFingerprintMismatch);
        }
    } else if Some(manifest.key_version) == pin.key_version.checked_add(1) {
        if !has_continuity {
            return Err(SubmissionError::ManifestReintroductionRequired);
        }
        let (Some(previous), Some(continuity)) = (
            manifest.previous_signing_key_fingerprint,
            manifest.continuity_signature.as_ref(),
        ) else {
            return Err(SubmissionError::ManifestContinuityInvalid);
        };
        let pinned_key = pin.signing_key();
        if previous != pin.signing_key_fingerprint()
            || (manifest.signing_key_suite != SignatureSuite::Ed25519V1
                && manifest.previous_signing_key_suite_id.as_deref()
                    != Some(pinned_key.signature_suite_id.as_str()))
        {
            return Err(SubmissionError::ManifestContinuityInvalid);
        }
        if manifest.signing_key_suite != SignatureSuite::Ed25519V1
            && ed25519_component(&signing_key) == ed25519_component(&pinned_key)
        {
            return Err(SubmissionError::ManifestKeyReuse);
        }
        manifest.verify_signature(
            SignatureProfile::ApproverContinuity,
            continuity,
            &pinned_key,
            SubmissionError::ManifestContinuityInvalid,
        )?;
    } else {
        return Err(SubmissionError::ManifestKeyVersionSkip);
    }
    Ok(manifest.pin())
}

/// Explicit operator re-trust of a re-bootstrapped approver key.
///
/// Accepts only the manifest whose signing key fingerprint the operator confirmed, and only when
/// it is exactly the re-bootstrap that ordinary verification refused: every earlier manifest
/// still verifies against the pin and this one is `pinned + 1` without continuity. It then
/// restarts trust-on-first-use from that manifest and verifies the remainder of the batch.
pub fn reintroduce_approver_manifest(
    manifests: &[OrganizationApproverManifest],
    organization_id: Uuid,
    pinned: &PinnedApproverTrust,
    confirmed_signing_key_fingerprint: &[u8; 32],
) -> Result<PinnedApproverTrust, SubmissionError> {
    let index = manifests
        .iter()
        .position(|manifest| {
            manifest.signing_key_fingerprint == *confirmed_signing_key_fingerprint
                && manifest.continuity_signature.is_none()
        })
        .ok_or(SubmissionError::ManifestReintroductionRequired)?;
    let before =
        verify_approver_manifest_chain(&manifests[..index], organization_id, Some(pinned))?
            .ok_or(SubmissionError::ManifestReintroductionRequired)?;
    let candidate = &manifests[index];
    if candidate.organization_id != organization_id
        || candidate.manifest_revision <= before.manifest_revision
        || Some(candidate.key_version) != before.key_version.checked_add(1)
    {
        return Err(SubmissionError::ManifestReintroductionRequired);
    }
    verify_approver_manifest_chain(&manifests[index..], organization_id, None)?
        .ok_or(SubmissionError::ManifestReintroductionRequired)
}

/// Finds the re-bootstrap manifest that requires operator re-trust, for display only.
#[must_use]
pub fn approver_reintroduction_candidate(
    manifests: &[OrganizationApproverManifest],
    pinned: Option<&PinnedApproverTrust>,
) -> Option<[u8; 32]> {
    let pinned = pinned?;
    manifests
        .iter()
        .find(|manifest| {
            manifest.continuity_signature.is_none()
                && manifest.key_version > pinned.key_version
                && manifest.manifest_revision > pinned.manifest_revision
        })
        .map(|manifest| manifest.signing_key_fingerprint)
}

pub struct SubmissionBuildContext<'a> {
    pub identity: SubmissionIdentity,
    pub agent_access_epoch: u64,
    pub agent_key_version: u32,
    pub agent_encryption_key: &'a RecipientPublicKey,
    pub agent_signing: &'a AgentSigningIdentity,
    pub approver: &'a PinnedApproverTrust,
}

/// Encrypts a fresh submission with a new random DEK and nonce, wraps the DEK for the Agent and
/// the pinned approver key, and signs the transport object with the Agent's Ed25519 key.
pub fn build_agent_submission(
    context: &SubmissionBuildContext<'_>,
    label: Option<&str>,
    content: &SubmissionContent,
) -> Result<AgentEntrySubmission, SubmissionError> {
    if context.identity.entry_type != content.entry_type() {
        return Err(SubmissionError::InvalidInput);
    }
    if context.identity.organization_id != context.approver.organization_id {
        return Err(SubmissionError::ContextMismatch);
    }
    let plaintext = payload_plaintext(&context.identity, label, content)?;
    if plaintext.len() > PAYLOAD_PLAINTEXT_MAX_BYTES {
        return Err(SubmissionError::InvalidInput);
    }
    let mut dek = Zeroizing::new([0_u8; 32]);
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(dek.as_mut()).map_err(|_| SubmissionError::RandomGenerationFailed)?;
    getrandom::fill(&mut nonce).map_err(|_| SubmissionError::RandomGenerationFailed)?;
    let dek = SecretBox::new(Box::new(*dek));
    let encoded_payload = encrypt_payload(&context.identity, &dek, &nonce, plaintext.as_slice())?;
    seal_revision(
        context.identity.clone(),
        encoded_payload,
        &dek,
        1,
        context.agent_access_epoch,
        context.agent_key_version,
        context.agent_encryption_key,
        context.agent_signing,
        context.approver,
    )
}

/// Re-wraps the unchanged DEK and payload of a stored submission for a rotated approver key.
///
/// The organization comes from the pinned approver key and `agent_id` from the local profile,
/// never from the stored envelope being re-wrapped.
pub fn rewrap_agent_submission(
    stored: &AgentEntrySubmission,
    agent_id: Uuid,
    current_access_epoch: u64,
    current_agent_key_version: u32,
    agent_keys: &AgentEncryptionKeys,
    agent_signing: &AgentSigningIdentity,
    approver: &PinnedApproverTrust,
) -> Result<AgentEntrySubmission, SubmissionError> {
    if approver.key_version <= stored.approver_key_version {
        return Err(SubmissionError::RecipientKeyMismatch);
    }
    let hybrid = agent_signing.hybrid().map(|hybrid| hybrid.publication());
    let authority = SubmissionAuthority {
        organization_id: approver.organization_id,
        agent_id,
        agent_signing: AgentSigningAuthority {
            ed25519: agent_signing.public_key(),
            hybrid: hybrid.as_ref(),
        },
        recipient: SubmissionRecipient::Agent {
            key_version: current_agent_key_version,
            keys: agent_keys,
            access_epoch: current_access_epoch,
        },
    };
    let (dek, _) = open_dek(stored, &authority)?;
    let next_revision = stored
        .submission_revision
        .checked_add(1)
        .ok_or(SubmissionError::RevisionReplay)?;
    let candidate = seal_revision(
        stored.identity.clone(),
        stored.encoded_payload.clone(),
        &dek,
        next_revision,
        stored.agent_access_epoch,
        current_agent_key_version,
        &agent_keys.current().recipient_public_key(),
        agent_signing,
        approver,
    )?;
    verify_rewrap(stored, &candidate, approver.key_version)?;
    Ok(candidate)
}

/// The re-wrap acceptance rule shared by the backend and approver clients.
pub fn verify_rewrap(
    stored: &AgentEntrySubmission,
    candidate: &AgentEntrySubmission,
    current_approver_key_version: u32,
) -> Result<(), SubmissionError> {
    if Some(candidate.submission_revision) != stored.submission_revision.checked_add(1) {
        return Err(SubmissionError::RevisionReplay);
    }
    // A re-wrap exists only for an approver key rotation, never to bump the revision alone.
    if candidate.approver_key_version != current_approver_key_version
        || candidate.approver_key_version <= stored.approver_key_version
    {
        return Err(SubmissionError::RecipientKeyMismatch);
    }
    if candidate.encoded_payload != stored.encoded_payload || candidate.identity != stored.identity
    {
        return Err(SubmissionError::RewrapChangedPayload);
    }
    // A re-wrap may move a frozen Ed25519 submission to the hybrid schema, never back.
    if stored.signing_key.is_some() && candidate.signing_key.is_none() {
        return Err(SubmissionError::InvalidAgentSignature);
    }
    Ok(())
}

/// Verifies the Agent signature and every binding against the independent authority, opens the
/// recipient's wrapped DEK and decrypts the identity-bound payload.
pub fn open_agent_submission(
    submission: &AgentEntrySubmission,
    authority: &SubmissionAuthority<'_>,
) -> Result<OpenedSubmission, SubmissionError> {
    let mut payload = decrypt_submission_payload(submission, authority)?;
    let opened = parse_payload(&payload, &submission.identity);
    zeroize_json(&mut payload);
    opened
}

fn decrypt_submission_payload(
    submission: &AgentEntrySubmission,
    authority: &SubmissionAuthority<'_>,
) -> Result<Value, SubmissionError> {
    let (dek, _) = open_dek(submission, authority)?;
    let sealed = &submission.encoded_payload;
    if sealed.len() < NONCE_BYTES + TAG_BYTES {
        return Err(SubmissionError::PayloadAuthFailed);
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek.expose_secret()));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&sealed[..NONCE_BYTES]),
                Payload {
                    msg: &sealed[NONCE_BYTES..],
                    aad: &submission.identity.payload_aad()?,
                },
            )
            .map_err(|_| SubmissionError::PayloadAuthFailed)?,
    );
    if plaintext.len() > PAYLOAD_PLAINTEXT_MAX_BYTES {
        return Err(SubmissionError::FieldTooLarge);
    }
    serde_json::from_slice(&plaintext).map_err(|_| SubmissionError::InvalidField)
}

/// The payload rules shared by the builder and every opener (`validationOrder`, last step).
fn parse_payload(
    payload: &Value,
    identity: &SubmissionIdentity,
) -> Result<OpenedSubmission, SubmissionError> {
    let object = payload.as_object().ok_or(SubmissionError::InvalidField)?;
    check_fields(object, &["schema", "identity", "content"], &["label"])?;
    if object.get("schema").and_then(Value::as_str) != Some(PAYLOAD_SCHEMA) {
        return Err(SubmissionError::InvalidField);
    }
    let inner_identity = object
        .get("identity")
        .filter(|value| value.is_object())
        .ok_or(SubmissionError::InvalidField)?;
    let content = object
        .get("content")
        .filter(|value| value.is_object())
        .ok_or(SubmissionError::InvalidField)?;
    let label = match object.get("label") {
        None if identity.kind() == SubmissionKind::New => {
            return Err(SubmissionError::MissingField);
        }
        None => None,
        Some(label) => Some(payload_string(label, LABEL_MAX_BYTES)?.to_owned()),
    };
    let content = SubmissionContent::from_value(identity.kind(), identity.entry_type, content)?;
    if canonical_json(inner_identity)? != identity.canonical()? {
        return Err(SubmissionError::IdentityMismatch);
    }
    Ok(OpenedSubmission {
        identity: identity.clone(),
        label,
        content,
    })
}

fn open_dek<'a>(
    submission: &AgentEntrySubmission,
    authority: &SubmissionAuthority<'a>,
) -> Result<(SecretBox<[u8; 32]>, &'a EncryptionIdentity), SubmissionError> {
    submission.verify_agent_signature(authority.agent_signing)?;
    if submission.identity.organization_id != authority.organization_id
        || submission.identity.agent_id != authority.agent_id
    {
        return Err(SubmissionError::ContextMismatch);
    }
    let (kind, key_version, identity, declared_version, wrapped) = match authority.recipient {
        SubmissionRecipient::Agent {
            key_version, keys, ..
        } => {
            let identity = keys
                .select(
                    submission.agent_suite().id(),
                    RecipientKeyKind::AgentEncryption,
                    &submission.agent_key_fingerprint,
                )
                .map_err(|_| SubmissionError::RecipientKeyMismatch)?;
            // `key_version` is the current key's version from the authenticated state. A pending
            // submission sealed before a rotation names the previous key, which is older.
            let is_previous = keys
                .previous()
                .is_some_and(|previous| std::ptr::eq(previous, identity));
            if is_previous && submission.agent_key_version >= key_version {
                return Err(SubmissionError::RecipientKeyMismatch);
            }
            (
                RecipientKeyKind::AgentEncryption,
                if is_previous {
                    submission.agent_key_version
                } else {
                    key_version
                },
                identity,
                submission.agent_key_version,
                &submission.agent_wrapped_dek,
            )
        }
        SubmissionRecipient::ApproverGroup {
            key_version,
            identity,
        } => {
            if identity.suite_id() != submission.approver_suite().id()
                || identity
                    .fingerprint(RecipientKeyKind::OrganizationApproverMessage)
                    .ct_eq(&submission.approver_message_key_fingerprint)
                    .unwrap_u8()
                    != 1
            {
                return Err(SubmissionError::RecipientKeyMismatch);
            }
            (
                RecipientKeyKind::OrganizationApproverMessage,
                key_version,
                identity,
                submission.approver_key_version,
                &submission.approver_wrapped_dek,
            )
        }
    };
    if declared_version != key_version {
        return Err(SubmissionError::RecipientKeyMismatch);
    }
    // The epoch is outside the AAD and wrapper context; only this comparison stops pre-approval
    // use of a submission made before the Agent's access changed.
    if let SubmissionRecipient::Agent { access_epoch, .. } = authority.recipient
        && submission.agent_access_epoch != access_epoch
    {
        return Err(SubmissionError::StaleAccessEpoch);
    }
    let context = submission.wrapper_context(kind)?;
    let dek = context
        .open_classified(wrapped, identity)
        .map_err(|error| match error {
            OpenError::ContextMismatch => SubmissionError::WrapperContextMismatch,
            OpenError::Wrapper(_) => SubmissionError::WrapperOpenFailed,
        })?;
    Ok((dek, identity))
}

fn encrypt_payload(
    identity: &SubmissionIdentity,
    dek: &SecretBox<[u8; 32]>,
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>, SubmissionError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek.expose_secret()));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &identity.payload_aad()?,
            },
        )
        .map_err(|_| SubmissionError::InvalidInput)?;
    let mut encoded = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
    encoded.extend_from_slice(nonce);
    encoded.extend_from_slice(&ciphertext);
    Ok(encoded)
}

#[allow(clippy::too_many_arguments)]
fn seal_revision(
    identity: SubmissionIdentity,
    encoded_payload: Vec<u8>,
    dek: &SecretBox<[u8; 32]>,
    submission_revision: u64,
    agent_access_epoch: u64,
    agent_key_version: u32,
    agent_encryption_key: &RecipientPublicKey,
    agent_signing: &AgentSigningIdentity,
    approver: &PinnedApproverTrust,
) -> Result<AgentEntrySubmission, SubmissionError> {
    let approver_key = &approver.message_public_key;
    // Both copies are sealed only to keys published with an active suite.
    if !agent_encryption_key.can_seal() || !approver_key.can_seal() {
        return Err(SubmissionError::KeyMigrationPending);
    }
    let suite_of = |key: &RecipientPublicKey| {
        WrapperSuite::from_id(key.suite_id()).map_err(|_| SubmissionError::InvalidInput)
    };
    let mut submission = AgentEntrySubmission {
        identity,
        submission_revision,
        agent_access_epoch,
        agent_key_version,
        agent_key_fingerprint: agent_encryption_key.fingerprint(RecipientKeyKind::AgentEncryption),
        approver_key_version: approver.key_version,
        approver_message_key_fingerprint: approver.message_key_fingerprint(),
        approver_manifest_revision: approver.manifest_revision,
        wrapped_dek_suites: Some((suite_of(agent_encryption_key)?, suite_of(approver_key)?)),
        encoded_payload,
        agent_wrapped_dek: Vec::new(),
        approver_wrapped_dek: Vec::new(),
        signing_key: agent_signing
            .structure_signing_key()
            .map(|(suite, key_version)| {
                SignatureSuite::from_id(suite)
                    .map(|suite| (suite, key_version))
                    .map_err(|_| SubmissionError::InvalidInput)
            })
            .transpose()?,
        agent_signature: Vec::new(),
    };
    let wrap = |kind, recipient: &RecipientPublicKey, submission: &AgentEntrySubmission| {
        submission
            .wrapper_context(kind)?
            .seal(dek, recipient)
            .map(|sealed| sealed.as_bytes().to_vec())
            .map_err(|_| SubmissionError::InvalidInput)
    };
    submission.agent_wrapped_dek = wrap(
        RecipientKeyKind::AgentEncryption,
        agent_encryption_key,
        &submission,
    )?;
    submission.approver_wrapped_dek = wrap(
        RecipientKeyKind::OrganizationApproverMessage,
        approver_key,
        &submission,
    )?;
    sign_submission(&mut submission, agent_signing)?;
    Ok(submission)
}

fn sign_submission(
    submission: &mut AgentEntrySubmission,
    agent_signing: &AgentSigningIdentity,
) -> Result<(), SubmissionError> {
    let input = submission.signature_input()?;
    submission.agent_signature = agent_signing
        .sign_structure(SUBMISSION_CONTEXT, &input)
        .map_err(|_| SubmissionError::InvalidInput)?;
    Ok(())
}

fn payload_plaintext(
    identity: &SubmissionIdentity,
    label: Option<&str>,
    content: &SubmissionContent,
) -> Result<Zeroizing<Vec<u8>>, SubmissionError> {
    let mut payload = json!({
        "schema": PAYLOAD_SCHEMA,
        "identity": identity.to_value(),
        "content": content.to_value(),
    });
    if let (Some(label), Value::Object(object)) = (label, &mut payload) {
        object.insert("label".into(), json!(label));
    }
    // Build with exactly the rules every opener enforces, before anything is encrypted.
    let valid = parse_payload(&payload, identity).map(|_| ());
    let plaintext = canonical_json(&payload).map(Zeroizing::new);
    zeroize_json(&mut payload);
    valid.map_err(|_| SubmissionError::InvalidInput)?;
    plaintext
}

fn canonical_json(value: &Value) -> Result<Vec<u8>, SubmissionError> {
    serde_jcs::to_vec(value).map_err(|_| SubmissionError::InvalidField)
}

fn check_fields(
    object: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), SubmissionError> {
    if object
        .keys()
        .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(SubmissionError::UnknownField);
    }
    if required.iter().any(|key| !object.contains_key(*key)) {
        return Err(SubmissionError::MissingField);
    }
    Ok(())
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str, SubmissionError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(SubmissionError::InvalidField)
}

fn number(object: &Map<String, Value>, key: &str) -> Result<u64, SubmissionError> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .ok_or(SubmissionError::InvalidField)
}

fn number_u32(object: &Map<String, Value>, key: &str) -> Result<u32, SubmissionError> {
    u32::try_from(number(object, key)?).map_err(|_| SubmissionError::InvalidField)
}

fn decimal(object: &Map<String, Value>, key: &str) -> Result<u64, SubmissionError> {
    let value = text(object, key)?;
    value
        .parse::<u64>()
        .ok()
        .filter(|parsed| parsed.to_string() == value)
        .ok_or(SubmissionError::InvalidField)
}

fn uuid(object: &Map<String, Value>, key: &str) -> Result<Uuid, SubmissionError> {
    let value = text(object, key)?;
    Uuid::parse_str(value)
        .ok()
        .filter(|parsed| parsed.to_string() == value)
        .ok_or(SubmissionError::InvalidField)
}

fn base64_bounded(
    object: &Map<String, Value>,
    key: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, SubmissionError> {
    let value = text(object, key)?;
    if value.len() > max_bytes.div_ceil(3) * 4 {
        return Err(SubmissionError::InvalidField);
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .filter(|decoded| decoded.len() <= max_bytes && URL_SAFE_NO_PAD.encode(decoded) == value)
        .ok_or(SubmissionError::InvalidField)
}

fn base64_array<const N: usize>(
    object: &Map<String, Value>,
    key: &str,
) -> Result<[u8; N], SubmissionError> {
    base64_bounded(object, key, N)?
        .try_into()
        .map_err(|_| SubmissionError::InvalidField)
}

fn check_header(object: &Map<String, Value>, schema: &str) -> Result<(), SubmissionError> {
    if object.get("schema").and_then(Value::as_str) != Some(schema)
        || object.get("contractVersion").and_then(Value::as_u64) != Some(CONTRACT_VERSION)
        || object.get("protocolVersion").and_then(Value::as_u64)
            != Some(u64::from(PROTOCOL_VERSION))
    {
        return Err(SubmissionError::UnsupportedVersion);
    }
    Ok(())
}

fn positive_decimal(object: &Map<String, Value>, key: &str) -> Result<u64, SubmissionError> {
    match decimal(object, key)? {
        0 => Err(SubmissionError::InvalidField),
        value => Ok(value),
    }
}

fn positive_u32(object: &Map<String, Value>, key: &str) -> Result<u32, SubmissionError> {
    match number_u32(object, key)? {
        0 => Err(SubmissionError::InvalidField),
        value => Ok(value),
    }
}

fn signature_suite(
    object: &Map<String, Value>,
    field: &str,
) -> Result<SignatureSuite, SubmissionError> {
    SignatureSuite::from_id(text(object, field)?)
        .map_err(|_| SubmissionError::ManifestUnsupportedSuite)
}

fn suite(object: &Map<String, Value>, field: &str) -> Result<WrapperSuite, SubmissionError> {
    WrapperSuite::from_id(text(object, field)?).map_err(|_| SubmissionError::InvalidField)
}

fn base64_exact(
    object: &Map<String, Value>,
    key: &str,
    length: usize,
) -> Result<Vec<u8>, SubmissionError> {
    let decoded = base64_bounded(object, key, length)?;
    if decoded.len() == length {
        Ok(decoded)
    } else {
        Err(SubmissionError::InvalidField)
    }
}

/// `YYYY-MM-DDTHH:mm:ss[.f{1,6}]Z` that is also a real calendar instant.
fn is_instant(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|part| part.iter().all(u8::is_ascii_digit))
    };
    if bytes.len() < 20 {
        return false;
    }
    let fixed = digits(0..4)
        && bytes[4] == b'-'
        && digits(5..7)
        && bytes[7] == b'-'
        && digits(8..10)
        && bytes[10] == b'T'
        && digits(11..13)
        && bytes[13] == b':'
        && digits(14..16)
        && bytes[16] == b':'
        && digits(17..19)
        && bytes.last() == Some(&b'Z');
    let fraction = &bytes[19..bytes.len() - 1];
    let fraction_valid = fraction.is_empty()
        || (fraction.len() >= 2
            && fraction.len() <= 7
            && fraction[0] == b'.'
            && fraction[1..].iter().all(u8::is_ascii_digit));
    fixed
        && fraction_valid
        && time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
            .is_ok()
}

fn is_https_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https" && url.host_str().is_some_and(|host| !host.is_empty())
    })
}

/// A payload string is non-empty NFC UTF-8 within its byte limit. Vault protocol 2 rejects
/// non-NFC strings, so such a submission could never be approved; it is never normalized.
fn payload_string(value: &Value, max_bytes: usize) -> Result<&str, SubmissionError> {
    let text = value
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or(SubmissionError::InvalidField)?;
    if text.len() > max_bytes {
        return Err(SubmissionError::FieldTooLarge);
    }
    if !unicode_normalization::is_nfc(text) {
        return Err(SubmissionError::InvalidField);
    }
    Ok(text)
}

fn content_limit(key: &str) -> usize {
    match key {
        "username" => USERNAME_MAX_BYTES,
        "password" => PASSWORD_MAX_BYTES,
        "value" => KEY_VALUE_MAX_BYTES,
        "url" => URL_MAX_BYTES,
        _ => NOTES_MAX_BYTES,
    }
}

fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        Value::Object(object) => object.values_mut().for_each(zeroize_json),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod builder_vector_tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../contracts/agent-submission/v1/fixture.json");

    fn input(fixture: &Value, name: &str) -> Vec<u8> {
        hex::decode(fixture["deterministicInputs"][name].as_str().unwrap()).unwrap()
    }

    /// The builder's own payload, AEAD and signing steps reproduce the fixture byte for byte when
    /// fed the fixture's deterministic DEK, nonce and Agent key (wraps use fresh randomness).
    #[test]
    fn builder_steps_reproduce_fixture_bytes() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let expected = &fixture["expectedPlaintext"];
        let submission = AgentEntrySubmission::from_value(&fixture["submissions"][0]).unwrap();
        let content = SubmissionContent::Credential {
            username: Some(SecretString::from(
                expected["content"]["username"].as_str().unwrap().to_owned(),
            )),
            password: SecretString::from(
                expected["content"]["password"].as_str().unwrap().to_owned(),
            ),
            url: Some(expected["content"]["url"].as_str().unwrap().to_owned()),
            notes: None,
        };
        let plaintext =
            payload_plaintext(&submission.identity, expected["label"].as_str(), &content).unwrap();
        assert_eq!(*plaintext, serde_jcs::to_vec(expected).unwrap());

        let dek: [u8; 32] = input(&fixture, "submissionDek").try_into().unwrap();
        let nonce: [u8; NONCE_BYTES] = input(&fixture, "payloadNonce").try_into().unwrap();
        let encoded = encrypt_payload(
            &submission.identity,
            &SecretBox::new(Box::new(dek)),
            &nonce,
            &plaintext,
        )
        .unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(encoded),
            fixture["submissions"][0]["encodedPayload"]
                .as_str()
                .unwrap()
        );

        let signing = AgentSigningIdentity::new(
            crate::Ed25519Identity::from_seed(input(&fixture, "agentEd25519Seed")).unwrap(),
            None,
        );
        for value in fixture["submissions"].as_array().unwrap() {
            let mut resigned = AgentEntrySubmission::from_value(value).unwrap();
            resigned.agent_signature = Vec::new();
            sign_submission(&mut resigned, &signing).unwrap();
            assert_eq!(
                resigned.to_value(),
                *value,
                "Ed25519 signature is byte-identical"
            );
        }
    }
}

#[cfg(test)]
mod instant_tests {
    use super::is_instant;

    #[test]
    fn instants_are_strict_and_never_panic_on_hostile_input() {
        for valid in [
            "2026-10-29T08:00:00Z",
            "2026-10-29T08:00:00.1Z",
            "2026-10-29T08:00:00.123456Z",
        ] {
            assert!(is_instant(valid), "{valid}");
        }
        for invalid in [
            "",
            "Z",
            "2026-10-29 08:00:00",
            "2026-10-29T08:00:00",
            "2026-10-29T08:00:00+00:00",
            "2026-10-29T08:00:00.Z",
            "2026-10-29T08:00:00.1234567Z",
            "2026-02-30T08:00:00Z",
            "2026-10-29T25:00:00Z",
            "2026-10-29t08:00:00z",
            "2026-10-29T08:00:00.12éZ",
        ] {
            assert!(!is_instant(invalid), "{invalid}");
        }
    }
}

/// palladin-protocol `contracts/client-signing-keys/v1` approver vectors. The fixture's message
/// keys are synthetic bytes without matching fingerprints, so these vectors exercise the signing
/// key rules after the message key binding that `verify_approver_manifest_chain` enforces first.
#[cfg(test)]
mod client_signing_key_vector_tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../contracts/client-signing-keys/v1/fixture.json");

    fn pin(vector: &Value) -> PinnedApproverTrust {
        let pin = &vector["pin"];
        let first = &vector["manifests"][0];
        let decode = |value: &Value| URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap();
        PinnedApproverTrust {
            organization_id: Uuid::parse_str(first["organizationId"].as_str().unwrap()).unwrap(),
            key_version: u32::try_from(pin["keyVersion"].as_u64().unwrap()).unwrap(),
            manifest_revision: pin["manifestRevision"].as_str().unwrap().parse().unwrap(),
            signing_key_suite: SignatureSuite::from_id(pin["signatureSuiteId"].as_str().unwrap())
                .unwrap(),
            signing_public_key: decode(&pin["signingPublicKey"]),
            message_public_key: RecipientPublicKey::new(
                first["messageKeySuiteId"].as_str().unwrap(),
                decode(&first["messagePublicKey"]),
            )
            .unwrap(),
        }
    }

    fn verify(vector: &Value) -> Result<PinnedApproverTrust, SubmissionError> {
        let mut current = pin(vector);
        for manifest in vector["manifests"].as_array().unwrap() {
            current = advance_approver_pin(
                Some(&current),
                &OrganizationApproverManifest::from_value(manifest)?,
            )?;
        }
        Ok(current)
    }

    /// The submission runtime's own error vocabulary for each contract code.
    fn runtime_codes(contract_code: &str) -> &'static [&'static str] {
        match contract_code {
            "malformed-object" => &[
                "invalid-field",
                "unknown-field",
                "missing-field",
                "unsupported-version",
            ],
            "malformed-publication" => &["invalid-field"],
            "unsupported-suite" => &["manifest-unsupported-suite"],
            "suite-mismatch" => &["manifest-suite-mismatch"],
            "signer-mismatch" => &[
                "manifest-fingerprint-mismatch",
                "manifest-signature-invalid",
            ],
            "malformed-signature" | "verification-failed" => &["manifest-signature-invalid"],
            "legacy-format-rejected" => &["manifest-legacy-format-rejected"],
            "continuity-invalid" => &["manifest-continuity-invalid"],
            "continuity-missing" => &["manifest-key-version-skip"],
            "reintroduction-required" => &["manifest-reintroduction-required"],
            "rollback-revision" => &["manifest-rollback"],
            "key-reuse" => &["manifest-key-reuse"],
            other => panic!("unmapped contract code {other}"),
        }
    }

    fn vectors<'a>(fixture: &'a Value, set: &str) -> impl Iterator<Item = &'a Value> {
        fixture[set]
            .as_array()
            .unwrap()
            .iter()
            .filter(|vector| vector["kind"] == "approverChain")
    }

    #[test]
    fn positive_approver_vectors_verify_and_reproduce_the_transcript() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let mut checked = 0;
        for vector in vectors(&fixture, "vectors") {
            let name = vector["name"].as_str().unwrap();
            let last = vector["manifests"].as_array().unwrap().last().unwrap();
            let reached = verify(vector).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(reached.signing_key_suite, SignatureSuite::Ed25519MlDsa65V1);
            assert_eq!(
                URL_SAFE_NO_PAD.encode(reached.signing_key_fingerprint()),
                last["signingKeyFingerprint"].as_str().unwrap(),
                "{name}"
            );
            if let Some(expected) = vector["transcriptHex"].as_str() {
                let manifest =
                    OrganizationApproverManifest::from_value(&vector["manifests"][0]).unwrap();
                assert_eq!(
                    hex::encode(
                        SignatureProfile::ApproverManifest.transcript(&manifest.unsigned_canonical)
                    ),
                    expected,
                    "{name}"
                );
            }
            checked += 1;
        }
        assert_eq!(checked, 4);
    }

    #[test]
    fn negative_approver_vectors_fail_with_their_contract_error() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let mut checked = 0;
        for vector in vectors(&fixture, "negative") {
            let name = vector["name"].as_str().unwrap();
            let expected = vector["expectedError"].as_str().unwrap();
            let error = verify(vector).expect_err(name);
            assert!(
                runtime_codes(expected).contains(&error.code()),
                "{name}: {} is not {expected}",
                error.code()
            );
            checked += 1;
        }
        assert_eq!(checked, 17);
    }
}
