//! Signing in to an MCP server: the authorization code flow with PKCE for a public client
//! (contract section 6). Everything the authorization server says is untrusted.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::allowance::Allowance;
use crate::oauth::{self, MetadataError, TokenEndpoint, ask_for_tokens};
use crate::transport::{self, read_body};
use crate::{Network, OAuthClient, RefreshFailure, TokenGrant, UpstreamError};

const MAX_REGISTRATION_BYTES: usize = 64 * 1024;

/// Why a sign-in ended. `Debug` and `Display` never contain text of the server.
#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    #[error("the MCP server describes another server as itself")]
    ResourceMismatch,
    #[error("the sign-in server is not the one this MCP server is configured for")]
    IssuerMismatch,
    #[error("the sign-in server does not support PKCE with S256")]
    PkceUnsupported,
    #[error(
        "the sign-in server offers no way to register Palladin; use an API key for this MCP server"
    )]
    NotOffered,
    #[error("the sign-in was refused or cancelled at the provider")]
    Refused,
    #[error("the sign-in server did not accept the request")]
    ProviderRefused,
    #[error("the answer of the sign-in server was lost")]
    AnswerLost,
    #[error("the sign-in server could not be used ({})", .0.code())]
    Failed(#[from] UpstreamError),
}

impl SignInError {
    /// The code of `reconnect-failed` (contract section 2.5).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ResourceMismatch => "mcp-resource-mismatch",
            Self::IssuerMismatch => "mcp-issuer-mismatch",
            Self::PkceUnsupported => "mcp-pkce-unsupported",
            Self::Refused => "sign-in-failed",
            Self::NotOffered | Self::ProviderRefused | Self::AnswerLost | Self::Failed(_) => {
                "provider-error"
            }
        }
    }
}

impl From<MetadataError> for SignInError {
    fn from(error: MetadataError) -> Self {
        match error {
            MetadataError::OtherIssuer => Self::IssuerMismatch,
            MetadataError::Failed(error) => Self::Failed(error),
        }
    }
}

/// How this client introduces itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientKind {
    /// Its public document is at this address, which is also its ID.
    MetadataDocument(String),
    /// It registers anew for every sign-in.
    Registration,
}

/// One authorization server, read afresh for every sign-in.
#[derive(Clone, Debug)]
pub struct AuthorizationServer {
    issuer: String,
    authorization: Url,
    token: TokenEndpoint,
    registration: Option<Url>,
    takes_documents: bool,
    names_itself: bool,
    scopes: Vec<String>,
}

impl AuthorizationServer {
    pub async fn discover(network: &Network, issuer: &str) -> Result<Self, SignInError> {
        Self::read(network, oauth::metadata_urls(issuer)?, issuer).await
    }

    /// Only at the address of RFC 8414, for an MCP server that may be its own issuer.
    pub(crate) async fn discover_at_origin(
        network: &Network,
        origin: &str,
    ) -> Result<Self, SignInError> {
        let mut addresses = oauth::metadata_urls(origin)?;
        addresses.truncate(1);
        Self::read(network, addresses, origin).await
    }

    async fn read(
        network: &Network,
        addresses: Vec<Url>,
        issuer: &str,
    ) -> Result<Self, SignInError> {
        let metadata = oauth::fetch_metadata(network, addresses, issuer).await?;
        Self::checked(&metadata, issuer)
    }

    fn checked(metadata: &oauth::Metadata, issuer: &str) -> Result<Self, SignInError> {
        let supports_s256 = metadata
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|methods| methods.iter().any(|method| method == "S256"));
        if !supports_s256 {
            return Err(SignInError::PkceUnsupported);
        }
        let invalid = |_| SignInError::Failed(UpstreamError::InvalidResponse);
        let authorization = metadata
            .authorization_endpoint
            .as_deref()
            .unwrap_or_default();
        let authorization = transport::endpoint(authorization).map_err(invalid)?;
        let token = metadata.token_endpoint()?;
        let names_itself = metadata.authorization_response_iss_parameter_supported;
        let own = transport::endpoint(issuer)?.origin();
        // Without `iss` a hostile server could name the sign-in page of another one and its own
        // token endpoint, and would get the code of the other.
        if !names_itself && (authorization.origin() != own || token.url.origin() != own) {
            return Err(SignInError::IssuerMismatch);
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            authorization,
            token,
            registration: metadata
                .registration_endpoint
                .as_deref()
                .map(transport::endpoint)
                .transpose()
                .map_err(invalid)?,
            takes_documents: metadata.client_id_metadata_document_supported,
            names_itself,
            scopes: metadata.scopes_supported.clone().unwrap_or_default(),
        })
    }

    #[must_use]
    pub const fn token_endpoint(&self) -> &TokenEndpoint {
        &self.token
    }

    /// `None` when this server offers no sign-in for a client it does not know.
    #[must_use]
    pub fn client_kind(&self, document: Option<&str>) -> Option<ClientKind> {
        let is_usable = |document: &&str| {
            transport::endpoint(document)
                .is_ok_and(|address| address.path() != "/" && address.query().is_none())
        };
        match document.filter(is_usable) {
            // Without `iss` the public ID of the document could be used to steal a sign-in.
            Some(document) if self.takes_documents && self.names_itself => {
                Some(ClientKind::MetadataDocument(document.to_owned()))
            }
            _ => self.registration.as_ref().map(|_| ClientKind::Registration),
        }
    }

    /// `scopes` with those that tell who signed in and that keep the sign-in alive, where the
    /// server offers them.
    #[must_use]
    pub fn with_session_scopes(&self, scopes: &[String]) -> Vec<String> {
        let offered = ["offline_access", "openid"]
            .into_iter()
            .filter(|scope| self.scopes.iter().any(|offered| offered == scope));
        let all = scopes.iter().map(String::as_str).chain(offered);
        oauth::sorted_scopes(&all.collect::<Vec<_>>().join(" "))
    }

    /// The ID of a new public client with exactly this address to return to.
    pub async fn register(
        &self,
        network: &Network,
        redirect_uri: &str,
    ) -> Result<String, SignInError> {
        let url = self.registration.clone().ok_or(SignInError::NotOffered)?;
        let body = json!({
            "client_name": "Palladin",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "application_type": "native",
        });
        let http = network.http_client()?;
        let exchange = async {
            let response = http
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json")
                .body(body.to_string())
                .send()
                .await
                .map_err(|error| transport::classify(&error))?;
            if !response.status().is_success() {
                return Err(SignInError::ProviderRefused);
            }
            transport::reject_encoded(&response)?;
            let mut allowance = Allowance::of(MAX_REGISTRATION_BYTES);
            let body = Zeroizing::new(read_body(response, &mut allowance).await?);
            registered_client(&serde_json::from_slice(&body).unwrap_or_default())
        };
        tokio::time::timeout(network.token_timeout, exchange)
            .await
            .map_err(|_| UpstreamError::Timeout)?
    }
}

/// Only a public client may be used: the secret of another one would be in every Vault member's
/// and Agent's hands.
fn registered_client(answer: &Value) -> Result<String, SignInError> {
    let public = match answer["token_endpoint_auth_method"].as_str() {
        Some(method) => method == "none",
        None => answer["client_secret"].is_null(),
    };
    if !public {
        return Err(SignInError::NotOffered);
    }
    answer["client_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or(SignInError::Failed(UpstreamError::InvalidResponse))
}

pub struct SignInRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub resource: &'a str,
    pub scopes: &'a [String],
}

/// One sign-in that is under way, with a copy of everything that its answer is checked against.
pub struct Authorization {
    server: AuthorizationServer,
    client_id: String,
    redirect_uri: String,
    resource: String,
    scopes: Vec<String>,
    state: Zeroizing<String>,
    verifier: Zeroizing<String>,
}

impl Authorization {
    pub fn new(
        server: AuthorizationServer,
        request: &SignInRequest<'_>,
    ) -> Result<Self, SignInError> {
        Ok(Self {
            server,
            client_id: request.client_id.to_owned(),
            redirect_uri: request.redirect_uri.to_owned(),
            resource: request.resource.to_owned(),
            scopes: request.scopes.to_vec(),
            state: random()?,
            verifier: random()?,
        })
    }

    /// Where the user signs in.
    #[must_use]
    pub fn url(&self) -> Url {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(self.verifier.as_bytes()));
        let mut url = self.server.authorization.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("state", &self.state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("resource", &self.resource);
        if !self.scopes.is_empty() {
            url.query_pairs_mut()
                .append_pair("scope", &self.scopes.join(" "));
        }
        url
    }

    /// The code in the query of a callback. `None` when the callback is not about this sign-in.
    pub(crate) fn code_of(&self, query: &str) -> Option<Result<SecretString, SignInError>> {
        let all = |name: &str| {
            url::form_urlencoded::parse(query.as_bytes())
                .filter(|(found, _)| found == name)
                .map(|(_, value)| Zeroizing::new(value.into_owned()))
                .collect::<Vec<_>>()
        };
        let [state] = all("state").try_into().ok()?;
        if !bool::from(state.as_bytes().ct_eq(self.state.as_bytes())) {
            return None;
        }
        let one = |name: &str| {
            let mut found = all(name);
            let first = found.pop();
            // OAuth forbids a repeated parameter. Nobody knows which one counts.
            if found.is_empty() {
                Ok(first)
            } else {
                Err(SignInError::Refused)
            }
        };
        let read = || {
            match one("iss")? {
                Some(iss) if *iss != self.server.issuer => return Err(SignInError::IssuerMismatch),
                None if self.server.names_itself => return Err(SignInError::IssuerMismatch),
                _ => {}
            }
            if one("error")?.is_some() {
                return Err(SignInError::Refused);
            }
            one("code")?
                .filter(|code| !code.is_empty())
                .map(|code| SecretString::from(code.as_str()))
                .ok_or(SignInError::Refused)
        };
        Some(read())
    }

    /// Sends the code once, to the token endpoint that the sign-in started with.
    pub async fn exchange(
        &self,
        network: &Network,
        code: &SecretString,
    ) -> Result<TokenGrant, SignInError> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.expose_secret()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code_verifier", self.verifier.as_str()),
            ("resource", self.resource.as_str()),
        ];
        ask_for_tokens(network, &self.server.token, self.client(), &form)
            .await
            .map_err(|failure| match failure {
                RefreshFailure::NotSent(error) => SignInError::Failed(error),
                RefreshFailure::InvalidGrant | RefreshFailure::Refused { .. } => {
                    SignInError::ProviderRefused
                }
                RefreshFailure::Unknown => SignInError::AnswerLost,
            })
    }

    #[must_use]
    pub fn client(&self) -> OAuthClient<'_> {
        OAuthClient {
            id: &self.client_id,
            secret: None,
            auth_method: Some("none"),
        }
    }

    #[must_use]
    pub const fn server(&self) -> &AuthorizationServer {
        &self.server
    }

    /// What the server granted; without a word about it, what was asked for.
    #[must_use]
    pub fn granted_scopes(&self, grant: &TokenGrant) -> Vec<String> {
        grant.scopes.clone().unwrap_or_else(|| self.scopes.clone())
    }
}

/// Who signed in, as the provider names them. The tokens came directly from the token endpoint,
/// so their signature is not needed.
#[must_use]
pub fn account_of(grant: &TokenGrant, granted_scopes: &[String]) -> Option<String> {
    let subject = |token: &SecretString| {
        let claims = claims_of(token)?;
        let subject = claims["sub"].as_str()?;
        (!subject.is_empty()).then(|| subject.to_owned())
    };
    let id_token = grant
        .id_token
        .as_ref()
        .filter(|_| is_openid(granted_scopes));
    id_token
        .and_then(subject)
        .or_else(|| subject(&grant.access_token))
}

/// How the provider calls this user, for people to read. An address counts only when the provider
/// checked it: a user could have entered that of somebody else.
#[must_use]
pub fn account_name_of(grant: &TokenGrant, granted_scopes: &[String]) -> Option<String> {
    let claims = claims_of(
        grant
            .id_token
            .as_ref()
            .filter(|_| is_openid(granted_scopes))?,
    )?;
    let name = |claim| claims[claim].as_str().filter(|name| !name.is_empty());
    let email = (claims["email_verified"] == true).then_some("email");
    email
        .into_iter()
        .chain(["preferred_username", "name"])
        .find_map(name)
        .map(str::to_owned)
}

fn is_openid(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == "openid")
}

fn claims_of(token: &SecretString) -> Option<Value> {
    let payload = token.expose_secret().split('.').nth(1)?;
    let payload = Zeroizing::new(URL_SAFE_NO_PAD.decode(payload).ok()?);
    serde_json::from_slice(&payload).ok()
}

fn random() -> Result<Zeroizing<String>, SignInError> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| UpstreamError::InvalidConfiguration)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes)))
}

#[cfg(test)]
mod tests;
