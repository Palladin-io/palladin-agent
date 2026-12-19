//! Renewing an access token at the authorization server of an MCP server. A refresh token may
//! work only once, so every failure says whether the server can have used it.

use std::collections::BTreeSet;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION};
use reqwest::{Response, StatusCode};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::allowance::Allowance;
use crate::transport::{self, read_body};
use crate::{Network, UpstreamError};

pub(crate) const MAX_METADATA_BYTES: usize = 256 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_METADATA_REDIRECTS: usize = 3;
const REVOCATION_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const METADATA_TIMEOUT: Duration = Duration::from_secs(20);

/// Where one authorization server takes refresh tokens, and where it ends a sign-in.
#[derive(Clone, Debug)]
pub struct TokenEndpoint {
    pub(crate) url: Url,
    /// Only at the origin of the issuer; another server must not get a token.
    revocation: Option<Url>,
    secret_in_body: bool,
}

/// The client a sign-in belongs to, as the state of the connection names it.
#[derive(Clone, Copy)]
pub struct OAuthClient<'a> {
    pub id: &'a str,
    pub secret: Option<&'a str>,
    /// The `token_endpoint_auth_method` the client was registered with, where it is known.
    pub auth_method: Option<&'a str>,
}

pub struct TokenGrant {
    pub access_token: SecretString,
    pub expires_in: Option<u64>,
    /// `None` when the previous one stays valid.
    pub refresh_token: Option<SecretString>,
    pub refresh_expires_in: Option<u64>,
    /// `None` when the server granted what was asked for.
    pub scopes: Option<Vec<String>>,
    pub id_token: Option<SecretString>,
}

#[derive(Debug)]
pub enum RefreshFailure {
    /// The request never left this machine.
    NotSent(UpstreamError),
    /// The refresh token does not work any more.
    InvalidGrant,
    /// The server did not use the refresh token. A later attempt may work.
    Refused {
        /// The client itself was refused, which often only a new sign-in repairs.
        client: bool,
    },
    /// The server may have used the refresh token. It must not be sent again.
    Unknown,
}

/// The metadata of an authorization server (RFC 8414, OpenID Connect Discovery).
#[derive(Deserialize)]
pub(crate) struct Metadata {
    issuer: String,
    pub(crate) authorization_endpoint: Option<String>,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    pub(crate) registration_endpoint: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    pub(crate) code_challenge_methods_supported: Option<Vec<String>>,
    pub(crate) scopes_supported: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) client_id_metadata_document_supported: bool,
    #[serde(default)]
    pub(crate) authorization_response_iss_parameter_supported: bool,
}

pub(crate) enum MetadataError {
    /// The document is about another issuer, which would get the tokens of this one.
    OtherIssuer,
    Failed(UpstreamError),
}

impl From<UpstreamError> for MetadataError {
    fn from(error: UpstreamError) -> Self {
        Self::Failed(error)
    }
}

/// Finds the token endpoint in the metadata of `issuer`. No credential is sent.
pub async fn discover_token_endpoint(
    network: &Network,
    issuer: &str,
) -> Result<TokenEndpoint, UpstreamError> {
    match fetch_metadata(network, metadata_urls(issuer)?, issuer).await {
        Ok(metadata) => metadata.token_endpoint(),
        Err(MetadataError::OtherIssuer) => Err(UpstreamError::InvalidResponse),
        Err(MetadataError::Failed(error)) => Err(error),
    }
}

pub(crate) async fn fetch_metadata(
    network: &Network,
    addresses: Vec<Url>,
    issuer: &str,
) -> Result<Metadata, MetadataError> {
    let http = network.http_client()?;
    let find = async {
        for url in addresses {
            let response = get(&http, url).await?;
            if !response.status().is_success() {
                continue;
            }
            let mut allowance = Allowance::of(MAX_METADATA_BYTES);
            let body = read_body(response, &mut allowance).await?;
            let metadata = serde_json::from_slice::<Metadata>(&body)
                .map_err(|_| UpstreamError::InvalidResponse)?;
            return if metadata.issuer == issuer {
                Ok(metadata)
            } else {
                Err(MetadataError::OtherIssuer)
            };
        }
        Err(UpstreamError::InvalidResponse.into())
    };
    tokio::time::timeout(METADATA_TIMEOUT, find)
        .await
        .map_err(|_| UpstreamError::Timeout)?
}

impl Metadata {
    pub(crate) fn token_endpoint(&self) -> Result<TokenEndpoint, UpstreamError> {
        let own_origin = transport::endpoint(&self.issuer)?.origin();
        let revocation = self
            .revocation_endpoint
            .as_deref()
            .and_then(|url| transport::endpoint(url).ok())
            .filter(|url| url.origin() == own_origin);
        let methods = self.token_endpoint_auth_methods_supported.as_ref();
        Ok(TokenEndpoint {
            revocation,
            url: transport::endpoint(&self.token_endpoint)
                .map_err(|_| UpstreamError::InvalidResponse)?,
            // RFC 8414: without the list only HTTP Basic is sure to work.
            secret_in_body: methods.is_some_and(|methods| {
                !methods.iter().any(|method| method == "client_secret_basic")
                    && methods.iter().any(|method| method == "client_secret_post")
            }),
        })
    }
}

/// RFC 8414 first, then OpenID Connect, as the MCP specification orders them.
pub(crate) fn metadata_urls(issuer: &str) -> Result<Vec<Url>, UpstreamError> {
    let issuer = transport::endpoint(issuer)?;
    let path = issuer.path().trim_end_matches('/');
    let mut paths = vec![
        format!("/.well-known/oauth-authorization-server{path}"),
        format!("/.well-known/openid-configuration{path}"),
    ];
    if !path.is_empty() {
        paths.push(format!("{path}/.well-known/openid-configuration"));
    }
    paths
        .iter()
        .map(|path| {
            issuer
                .join(path)
                .map_err(|_| UpstreamError::InvalidConfiguration)
        })
        .collect()
}

pub(crate) async fn get(http: &reqwest::Client, mut url: Url) -> Result<Response, UpstreamError> {
    for _ in 0..=MAX_METADATA_REDIRECTS {
        let response = http
            .get(url.clone())
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|error| transport::classify(&error))?;
        if !response.status().is_redirection() {
            transport::reject_encoded(&response)?;
            return Ok(response);
        }
        let location = response.headers().get(LOCATION);
        url = location
            .and_then(|location| location.to_str().ok())
            .and_then(|location| url.join(location).ok())
            .and_then(|target| transport::endpoint(target.as_str()).ok())
            .ok_or(UpstreamError::RedirectRejected)?;
    }
    Err(UpstreamError::RedirectRejected)
}

/// Sends the refresh token exactly once. A redirect is not followed: it would send it again.
pub async fn refresh(
    network: &Network,
    endpoint: &TokenEndpoint,
    client: OAuthClient<'_>,
    refresh_token: &str,
    resource: &str,
) -> Result<TokenGrant, RefreshFailure> {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("resource", resource),
    ];
    ask_for_tokens(network, endpoint, client, &form).await
}

/// Posts the form exactly once.
pub(crate) async fn ask_for_tokens(
    network: &Network,
    endpoint: &TokenEndpoint,
    client: OAuthClient<'_>,
    form: &[(&str, &str)],
) -> Result<TokenGrant, RefreshFailure> {
    let http = network.http_client().map_err(RefreshFailure::NotSent)?;
    let (headers, body) = encode(endpoint, client, form).map_err(RefreshFailure::NotSent)?;
    let exchange = async {
        let response = http
            .post(endpoint.url.clone())
            .headers(headers)
            .body(body.as_bytes().to_vec())
            .send()
            .await
            .map_err(|error| match transport::classify(&error) {
                error @ UpstreamError::Unreachable => RefreshFailure::NotSent(error),
                _ => RefreshFailure::Unknown,
            })?;
        let status = response.status();
        let body = match transport::reject_encoded(&response) {
            Ok(()) => {
                let mut allowance = Allowance::of(MAX_TOKEN_RESPONSE_BYTES);
                read_body(response, &mut allowance).await.ok()
            }
            Err(_) => None,
        };
        answer(status, &Zeroizing::new(body.unwrap_or_default()))
    };
    tokio::time::timeout(network.token_timeout, exchange)
        .await
        .unwrap_or(Err(RefreshFailure::Unknown))
}

/// Ends the sign-in of a token (RFC 7009), as far as the server can. An `Ok` does not prove it:
/// servers answer the same for tokens they do not know.
pub async fn revoke(
    network: &Network,
    endpoint: &TokenEndpoint,
    client: OAuthClient<'_>,
    token: &str,
    hint: &str,
) -> Result<(), UpstreamError> {
    let url = endpoint
        .revocation
        .clone()
        .ok_or(UpstreamError::InvalidConfiguration)?;
    let form = [("token", token), ("token_type_hint", hint)];
    let (headers, body) = encode(endpoint, client, &form)?;
    let request = network
        .http_client()?
        .post(url)
        .headers(headers)
        .body(body.as_bytes().to_vec())
        .send();
    let response = tokio::time::timeout(REVOCATION_TIMEOUT, request)
        .await
        .map_err(|_| UpstreamError::Timeout)?
        .map_err(|error| transport::classify(&error))?;
    (response.status() == StatusCode::OK)
        .then_some(())
        .ok_or(UpstreamError::InvalidResponse)
}

/// Sorted and without repetitions, as the stored documents want them.
pub(crate) fn sorted_scopes(text: &str) -> Vec<String> {
    let scopes = text.split_ascii_whitespace().map(str::to_owned);
    scopes.collect::<BTreeSet<_>>().into_iter().collect()
}

fn encode(
    endpoint: &TokenEndpoint,
    client: OAuthClient<'_>,
    form: &[(&str, &str)],
) -> Result<(HeaderMap, Zeroizing<String>), UpstreamError> {
    let encoded = |pairs: &[(&str, &str)]| {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    let mut form = form.to_vec();
    let (secret, in_body) = match client.auth_method {
        Some("none") => (None, true),
        Some("client_secret_post") => (client.secret, true),
        Some("client_secret_basic") => (client.secret, false),
        _ => (client.secret, endpoint.secret_in_body),
    };
    match secret {
        Some(secret) if !in_body => {
            // RFC 6749 section 2.3.1: both parts are form-encoded first.
            let encode = |text: &str| {
                url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>()
            };
            let pair = Zeroizing::new(format!("{}:{}", encode(client.id), encode(secret)));
            let basic = Zeroizing::new(format!("Basic {}", STANDARD.encode(pair.as_bytes())));
            let mut value =
                HeaderValue::from_str(&basic).map_err(|_| UpstreamError::InvalidConfiguration)?;
            value.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
        secret => {
            form.push(("client_id", client.id));
            form.extend(secret.map(|secret| ("client_secret", secret)));
        }
    }
    Ok((headers, Zeroizing::new(encoded(&form))))
}

fn answer(status: StatusCode, body: &[u8]) -> Result<TokenGrant, RefreshFailure> {
    let body = serde_json::from_slice::<Value>(body).unwrap_or_default();
    // Some servers report an OAuth error with status 200.
    match body["error"].as_str() {
        Some("invalid_grant") => return Err(RefreshFailure::InvalidGrant),
        Some(error) => {
            let client = matches!(error, "invalid_client" | "unauthorized_client");
            return Err(RefreshFailure::Refused { client });
        }
        None => {}
    }
    if status.is_client_error() || status.is_redirection() {
        return Err(RefreshFailure::Refused { client: false });
    }
    let token = |field: &str| {
        body[field]
            .as_str()
            .filter(|token| !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()))
            .map(|token| SecretString::from(token.to_owned()))
    };
    let bearer = body["token_type"]
        .as_str()
        .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"));
    let usable = status.is_success()
        && bearer
        // A new refresh token that cannot be read must not be taken for "keep the old one".
        && (body["refresh_token"].is_null() || token("refresh_token").is_some());
    token("access_token")
        .filter(|_| usable)
        .map(|access_token| TokenGrant {
            access_token,
            expires_in: body["expires_in"].as_u64(),
            refresh_token: token("refresh_token"),
            refresh_expires_in: body["refresh_token_expires_in"].as_u64(),
            scopes: body["scope"].as_str().map(sorted_scopes),
            id_token: token("id_token"),
        })
        .ok_or(RefreshFailure::Unknown)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn metadata_addresses_follow_the_shared_cases() {
        for (issuer, expected) in [
            (
                "https://auth.example.com",
                vec![
                    "https://auth.example.com/.well-known/oauth-authorization-server",
                    "https://auth.example.com/.well-known/openid-configuration",
                ],
            ),
            (
                "https://auth.example.com/tenant1",
                vec![
                    "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
                    "https://auth.example.com/.well-known/openid-configuration/tenant1",
                    "https://auth.example.com/tenant1/.well-known/openid-configuration",
                ],
            ),
        ] {
            let urls = metadata_urls(issuer).expect("URLs");
            assert_eq!(urls.iter().map(Url::as_str).collect::<Vec<_>>(), expected);
        }
        assert!(metadata_urls("http://auth.example.com").is_err());
    }

    #[test]
    fn only_a_clear_refusal_lets_the_token_be_sent_again() {
        let kind = |status: u16, body: Value| {
            let status = StatusCode::from_u16(status).expect("status");
            match answer(status, body.to_string().as_bytes()) {
                Ok(_) => "granted",
                Err(RefreshFailure::InvalidGrant) => "invalid-grant",
                Err(RefreshFailure::Refused { client: false }) => "refused",
                Err(RefreshFailure::Refused { client: true }) => "client-refused",
                Err(_) => "unknown",
            }
        };
        let grant = json!({ "access_token": "a", "token_type": "bearer" });
        assert_eq!(kind(200, grant.clone()), "granted");
        assert_eq!(
            kind(400, json!({ "error": "invalid_grant" })),
            "invalid-grant"
        );
        for (status, body) in [
            (200, json!({ "error": "bad_refresh_token" })),
            (503, json!({ "error": "temporarily_unavailable" })),
            (429, Value::Null),
            (307, Value::Null),
        ] {
            assert_eq!(kind(status, body), "refused", "{status}");
        }
        let client = json!({ "error": "invalid_client" });
        assert_eq!(kind(401, client), "client-refused");
        let with = |field: &str, value: Value| {
            let mut body = grant.clone();
            body[field] = value;
            body
        };
        for (status, body) in [
            (502, Value::Null),
            (200, Value::Null),
            (200, with("access_token", json!("two words"))),
            (200, with("access_token", json!(""))),
            (200, with("token_type", json!("DPoP"))),
            (200, with("refresh_token", json!(7))),
        ] {
            assert_eq!(kind(status, body), "unknown", "{status}");
        }
    }
}
