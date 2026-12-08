#![forbid(unsafe_code)]

mod envelope;
mod grant;
mod hybrid_signing;
mod identity;
mod key_wrapper;
mod local_cache;
mod manifest;
mod pairing;
mod reason;
mod runtime_totp;
mod script_execution;
mod signature_suite;
mod signing;
mod submission;
mod suite;
mod vault_signing;
mod vault_v2;
mod xwing;

pub use envelope::{
    AgentVaultKeyWrapper, AgentVaultKeyWrapperDescriptor, AgentWrappedVaultKey,
    CredentialEnvelopeContext, DecryptedCredential, EncryptedCredential,
    FullCredentialEnvelopeContext, FullScriptMemberSecretContext, GrantEnvelopeBinding,
    GrantEnvelopeDescriptor, GrantEnvelopeScope, MemberSecretBinding, MemberSecretDescriptor,
    MemberSecretEnvelope, VaultEntryKeyDescriptor, VaultEntryKeyEnvelope, VaultKeyBinding,
    WrappedGrantDek, WrappedGrantDekDescriptor, decrypt_credential, decrypt_credential_at,
    decrypt_full_credential, decrypt_full_credential_at, decrypt_full_script_member_secret,
    is_valid_grant_field_label, verify_agent_wrapped_vault_key_producer,
};
pub use grant::{
    DecryptedGrantPayload, ExpectedGrantContext, GrantEnvelopeV2, decrypt_grant_payload,
};
pub use hybrid_signing::{
    AGENT_ED25519_SIGNING_KEY_VERSION, AGENT_HYBRID_SIGNING_KEY_VERSION, AGENT_SIGNING_KEY_KIND,
    AgentSigningAuthority, AgentSigningIdentity, EncryptionKeyBinding, HybridSigningIdentity,
    encryption_key_rotation_statement_v2, signing_key_continuity_statement,
    verify_hybrid_browser_pairing_state, verify_hybrid_profile_binding,
};
pub use identity::{
    Ed25519Identity, X25519Identity, encryption_key_rotation_statement,
    verify_encryption_key_rotation, verify_profile_binding,
};
pub use key_wrapper::{
    AgentEncryptionKeys, EncryptionIdentity, RecipientKeyKind, RecipientPublicKey,
    SealedWrappedKey, WrapperContext, WrapperError, WrapperPurpose, WrapperSuite,
    compute_key_fingerprint,
};
pub use local_cache::{open_local_discovery_cache, seal_local_discovery_cache};
pub use manifest::{
    AgentIdentityBinding, AgentSigningKeyPins, MemberPairingConfirmation, PairingCandidate,
    PairingRelayStatus, PairingTranscript, PairingVault, PinnedVaultTrust, TrustedVdkSet,
    VaultManifestV2, confirm_pairing, confirm_pairing_from_relay, manifest_signing_key_pin,
    prepare_pairing, vault_manifest_transcript, verify_current_manifest, verify_manifest_update,
    verify_vault_manifest,
};
pub use pairing::{
    BrowserPairingContext, BrowserPairingEnvelope, browser_pairing_agent_key_identifier,
    open_browser_pairing_credential,
};
pub use reason::{
    EncryptedReasonBinding, EncryptedReasonContext, EncryptedReasonDescriptor,
    EncryptedReasonEnvelope, EncryptedReasonScope, ReasonWrapperDescriptor, WrappedReasonDek,
    encrypt_reason, encrypted_reason_signature_transcript,
};
pub use runtime_totp::validate_runtime_totp_source;
pub use script_execution::{
    ExpectedScriptExecutionPackageContext, OpenedScriptExecutionPackage,
    OpenedScriptExecutionReference, ScriptExecutionAuthorization, ScriptExecutionBinding,
    ScriptExecutionEncryptedPackage, ScriptExecutionManifest, ScriptExecutionMetadata,
    ScriptExecutionParameter, ScriptExecutionParameterType, ScriptExecutionParameters,
    ScriptExecutionReference, ScriptExecutionScope, ScriptExecutionTransportScope,
    encode_script_execution_parameters, open_script_execution_package,
    validate_script_execution_parameters,
};
pub use signature_suite::{
    PinnedSigningKey, SIGNATURE_SUITE_ED25519_MLDSA65_V1, SIGNATURE_SUITE_ED25519_V1,
    SIGNING_KEY_KINDS, SignatureSuite, SignatureSuiteError, SigningKeyPublication, sign_with_suite,
    signing_public_key, verify_with_suite,
};
pub use signing::{
    REQUEST_SIGNATURE_VERSION, SignatureHeaders, VersionedSignatureHeaders, body_sha256_base64,
    canonical_request, canonical_request_v2, generate_nonce_base64, sign_request, sign_request_v2,
};
pub use submission::{
    AgentEntrySubmission, OpenedSubmission, OpenedSubmissionV2, OrganizationApproverManifest,
    PinnedApproverTrust, SubmissionAuthority, SubmissionBuildContext, SubmissionContent,
    SubmissionContentV2, SubmissionCustomFieldV2, SubmissionEntryType, SubmissionError,
    SubmissionIdentity, SubmissionKind, SubmissionRecipient, SubmissionTarget,
    approver_reintroduction_candidate, build_agent_submission, build_agent_submission_v2,
    open_agent_submission, open_agent_submission_v2, reintroduce_approver_manifest,
    rewrap_agent_submission, verify_approver_manifest_chain, verify_rewrap,
};
pub use suite::{
    CryptoSuiteRegistry, EncodedSuitePayload, EnvelopeBinding, EnvelopeDescriptor, EnvelopePurpose,
    EnvelopeScope, InstantBinding, VAULT_XCHACHA_V1, XChaChaVaultSuite,
    compute_field_set_commitment,
};
pub use vault_signing::{
    ClientSigningKeyError, VAULT_SIGNING_KEY_KIND, VaultSigningKeyChainItem, pin_signing_key,
    vault_signing_key_continuity_transcript, verify_vault_producer_signature,
    walk_vault_signing_key_chain,
};
pub use vault_v2::{
    ALGORITHM_SUITE, AadField, AadProfile, AadValue, EnvelopeHeader, HkdfContext, PROTOCOL_VERSION,
    SecretBytes, SignatureProfile, decode_base64url, decrypt_envelope, derive_projection_key,
    encode_aad, key_fingerprint, open_sealed_box, verify_domain_signature,
};
pub use xwing::{
    CIPHERTEXT_BYTES as XWING_CIPHERTEXT_BYTES, PUBLIC_KEY_BYTES as XWING_PUBLIC_KEY_BYTES,
    XWingKeyPair, xwing_encapsulate, xwing_encapsulate_deterministic,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CryptoError {
    #[error("cryptographic input has an invalid length")]
    InvalidLength,
    #[error("cryptographic input has an invalid encoding")]
    InvalidEncoding,
    #[error("FULL grant binding has an invalid encoding")]
    InvalidFullGrantBindingEncoding,
    #[error("FULL grant wrapped Vault key has an invalid encoding")]
    InvalidFullGrantVaultKeyEncoding,
    #[error("FULL grant Entry key envelope has an invalid encoding")]
    InvalidFullGrantEntryKeyEncoding,
    #[error("FULL grant MemberSecret descriptor has an invalid encoding")]
    InvalidFullGrantMemberSecretDescriptorEncoding,
    #[error("FULL grant MemberSecret ciphertext has an invalid encoding")]
    InvalidFullGrantMemberSecretCiphertextEncoding,
    #[error("FULL grant MemberSecret plaintext has an invalid encoding")]
    InvalidFullGrantMemberSecretPlaintextEncoding,
    #[error("decrypted grant payload has an invalid encoding")]
    InvalidGrantPayloadEncoding,
    #[error("cryptographic authentication failed")]
    AuthenticationFailed,
    #[error("cryptographic random generation failed")]
    RandomGenerationFailed,
    #[error("request signing input is invalid")]
    InvalidSigningInput,
    #[error("cryptographic suite is not supported")]
    UnsupportedSuite,
    #[error("cryptographic envelope descriptor is invalid")]
    InvalidDescriptor,
    #[error("unsupported cryptographic protocol")]
    UnsupportedProtocol,
    #[error("cryptographic input is stale")]
    StaleInput,
    #[error("cryptographic input does not match its declared profile")]
    InvalidProfile,
    /// The recipient's published key uses a read-only suite; its owner must publish a current
    /// key before anything is sealed to it.
    #[error("key-migration-pending")]
    KeyMigrationPending,
}
