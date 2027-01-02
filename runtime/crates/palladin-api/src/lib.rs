#![forbid(unsafe_code)]

mod client;
mod tls;
mod types;

pub use client::{
    AgentSubmissionList, AgentSubmissionSummary, ApiClient, ApiError, ApproverManifestsResponse,
    BrowserPairingClient, McpAccessItem, McpAccessPage, McpAccessResponse, McpAuthorizationSource,
    McpCatalogChanges, McpCatalogResponse, McpConnectionState, McpEntryDeliveryPolicy,
    McpLeasePurpose, McpReconnectReason, McpRefreshLease, McpRejection, McpToolCallEvent,
    McpToolCallOutcome, McpVaultEntry, SigningContext, SubmissionAccepted, SubmissionDecision,
    SubmissionRejection, SubmissionTargetResponse,
};
pub use palladin_browser_bridge::FormDiscoveryMap;
pub use types::{
    AgentDiscoveryDeltaResponse, AgentDiscoveryEnvelope, AgentDiscoveryEnvelopeDescriptor,
    AgentDiscoverySnapshotResponse, AgentDiscoverySyncItem, AgentEncryptionKeyStatus,
    AgentRegistrationResult, AgentSigningKeyStatus, AgentVaultDiscoveryEnvelope,
    AgentVaultManifestItem, AgentVaultManifestsResponse, AgentVisibleField,
    BrowserPairingCredentialEnvelopeResponse, BrowserPairingStatusResponse, CredentialAccess,
    CredentialCiphertext, CredentialGrantType, CredentialMethod, EntrySearchItem,
    EntrySearchResult, EnvelopeScopeContract, GetCredentialOptions, GrantRequestType, GrantStatus,
    GrantStatusResponse, InjectDiscoveryBinding, ReportCredentialStaleInput,
    ScriptExecutionDiscovery, ScriptExecutionPackageResponse, ScriptExecutionVaultEntry,
    SignInAlternative, SignInMethod, SignInProviderEntry, StaleReasonCode,
    StartBrowserPairingResponse, VaultManifest, X25519WrappedKey, X25519WrapperDescriptor,
};
