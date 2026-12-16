//! The only HTTP client that sends an MCP server's credential. It is separate from the Palladin
//! API client and treats the server as hostile: HTTPS to public addresses only, no proxy or
//! cookies, redirects inside one origin, bounded sizes and times, and no retry of a tool call.
//!
//! `rmcp` is not used here: its Streamable HTTP client reconnects and re-sends on its own, logs
//! response bodies, and its client features are banned by `packaging/check_rmcp_features.py`.
#![forbid(unsafe_code)]

mod allowance;
mod client;
mod loopback;
mod network;
mod oauth;
mod param_headers;
mod resource;
mod sign_in;
mod transport;

pub use allowance::AnswerBudget;
pub use client::UpstreamClient;
pub use loopback::Loopback;
pub use network::Network;
pub use oauth::{
    OAuthClient, RefreshFailure, TokenEndpoint, TokenGrant, discover_token_endpoint, refresh,
    revoke,
};
pub use resource::{Challenge, ProtectedResource};
pub use sign_in::{
    Authorization, AuthorizationServer, ClientKind, SignInError, SignInRequest, account_name_of,
    account_of,
};

/// Whether the `x-mcp-header` annotations of a tool are valid. The MCP specification demands that
/// a client hides a tool where they are not.
#[must_use]
pub fn has_valid_param_headers(input_schema: &serde_json::Value) -> bool {
    param_headers::parse(input_schema).is_some()
}

/// Why an upstream request failed. `Debug` and `Display` never contain text the server sent.
#[derive(thiserror::Error)]
pub enum UpstreamError {
    #[error("the MCP server URL or a header value is not usable")]
    InvalidConfiguration,
    #[error("the MCP server rejected the credential")]
    Unauthorized,
    #[error("the MCP server refused access for this credential")]
    Forbidden,
    #[error("the MCP server could not be reached at a public address")]
    Unreachable,
    #[error("the MCP server did not answer in time")]
    Timeout,
    #[error("the MCP server answered with a redirect that is not allowed")]
    RedirectRejected,
    #[error("the MCP server response exceeds the size limit")]
    ResponseTooLarge,
    #[error(
        "this process handles too many large answers of MCP servers at once; try again in a moment"
    )]
    Overloaded,
    #[error("the MCP server asked for input that Palladin does not support")]
    InputRequired,
    #[error("the MCP server sent an invalid response")]
    InvalidResponse,
    /// `message` is the server's own text: scan it for secrets before showing it.
    #[error("the MCP server returned JSON-RPC error {code}")]
    Rpc { code: i64, message: String },
}

impl std::fmt::Debug for UpstreamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "UpstreamError({self})")
    }
}

impl UpstreamError {
    /// The audit code of contract section 5.6.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unauthorized | Self::Forbidden => "upstream-unauthorized",
            Self::Unreachable => "upstream-unreachable",
            Self::Timeout => "upstream-timeout",
            Self::RedirectRejected => "upstream-redirect-rejected",
            Self::ResponseTooLarge | Self::Overloaded => "upstream-response-too-large",
            Self::InputRequired => "upstream-input-required",
            Self::InvalidConfiguration | Self::InvalidResponse | Self::Rpc { .. } => {
                "upstream-error"
            }
        }
    }
}
