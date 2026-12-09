#![forbid(unsafe_code)]

mod client;
mod signing;
mod tls;
mod types;

pub use client::{
    AgentSubmissionList, AgentSubmissionSummary, ApiClient, ApiError, ApproverManifestsResponse,
    BrowserPairingClient, SigningContext, SubmissionAccepted, SubmissionDecision,
    SubmissionRejection, SubmissionTargetResponse,
};
pub use palladin_browser_bridge::FormDiscoveryMap;
pub use signing::{
    REQUEST_SIGNATURE_VERSION, SignatureHeaders, VersionedSignatureHeaders, body_sha256_base64,
    canonical_request, canonical_request_v2, generate_nonce_base64, sign_request, sign_request_v2,
};
pub use types::{
    AgentDiscoveryDeltaResponse, AgentDiscoveryEnvelope, AgentDiscoveryEnvelopeDescriptor,
    AgentDiscoverySnapshotResponse, AgentDiscoverySyncItem, AgentEncryptionKeyStatus,
    AgentPairingActivationResponse, AgentPairingStatus, AgentPairingStatusResponse,
    AgentRegistrationResult, AgentSigningKeyStatus, AgentVaultDiscoveryEnvelope,
    AgentVaultManifestItem, AgentVaultManifestsResponse, AgentVisibleField,
    ApprovedCredentialMethods, BrowserPairingCredentialEnvelopeResponse,
    BrowserPairingStatusResponse, CredentialAccess, CredentialCiphertext, CredentialGrantType,
    CredentialMethod, EntrySearchItem, EntrySearchResult, EnvelopeScopeContract,
    GetCredentialOptions, GrantStatus, GrantStatusResponse, GrantedCredential,
    InjectDiscoveryBinding, ReportCredentialStaleInput, ScriptExecutionDiscovery,
    ScriptExecutionPackageResponse, ScriptExecutionVaultEntry, SignInAlternative, SignInMethod,
    SignInProviderEntry, StaleReasonCode, StartBrowserPairingResponse, VaultManifest,
    X25519WrappedKey, X25519WrapperDescriptor,
};
