#![forbid(unsafe_code)]

pub mod args;
pub mod browser;
pub mod captured_submission;
pub mod mcp_clients;
#[cfg(unix)]
pub mod native_browser;
pub mod output;

pub use palladin_core::terminal::{safe_terminal_text, shorten_identifier};
pub use palladin_runtime::{
    ConnectOutcome, CreatedProfile, CredentialDelivery, CredentialDeliveryRequest,
    CredentialExecOutcome, CredentialExecRequest, CredentialOutputPolicy, DeliveredCredential,
    EncryptionKeyMigration, InvocationSurface, LegacyCleanupOutcome, LegacyCutoverOutcome,
    OperationConnection, OperationDescriptor, OperatorOutput, RuntimeError, RuntimeService,
    RuntimeSession, StatusOutcome,
};
