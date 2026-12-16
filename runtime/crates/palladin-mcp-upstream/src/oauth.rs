//! Renewing an access token at the authorization server of an MCP server. A refresh token may
//! work only once, so every failure says whether the server can have used it.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue, LOCATION};
use reqwest::{Response, StatusCode};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::transport::{self, read_body};
use crate::{Network, UpstreamError};

const MAX_METADATA_BYTES: usize = 256 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_METADATA_REDIRECTS: usize = 3;
const METADATA_TIMEOUT: Duration = Duration::from_secs(20);

/// Where one authorization server takes refresh tokens.
#[derive(Clone, Debug)]
pub struct TokenEndpoint {
    url: Url,
    secret_in_body: bool,
}

/// What the state of the connection says about the client and its token.
pub struct RefreshRequest<'a> {
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    /// The `token_endpoint_auth_method` the client was registered with, where it is known.
    pub auth_method: Option<&'a str>,
    pub refresh_token: &'a str,
    pub resource: &'a str,
}

pub struct TokenGrant {
    pub access_token: SecretString,
    pub expires_in: Option<u64>,
    /// `None` when the previous one stays valid.
    pub refresh_token: Option<SecretString>,
    pub refresh_expires_in: Option<u64>,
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

/// Finds the token endpoint in the metadata of `issuer`. No credential is sent.
pub async fn discover_token_endpoint(
    network: &Network,
    issuer: &str,
) -> Result<TokenEndpoint, UpstreamError> {
    #[derive(Deserialize)]
    struct Metadata {
        issuer: String,
        token_endpoint: String,
        token_endpoint_auth_methods_supported: Option<Vec<String>>,
    }
    let http = network.http_client()?;
    let find = async {
        for url in metadata_urls(issuer)? {
            let response = get(&http, url).await?;
            if !response.status().is_success() {
                continue;
            }
            let mut budget = MAX_METADATA_BYTES;
            let body = read_body(response, &mut budget).await?;
            let metadata = serde_json::from_slice::<Metadata>(&body)
                .ok()
                // Another issuer would get the tokens of this one.
                .filter(|metadata| metadata.issuer == issuer)
                .ok_or(UpstreamError::InvalidResponse)?;
            let methods = metadata.token_endpoint_auth_methods_supported;
            return Ok(TokenEndpoint {
                url: transport::endpoint(&metadata.token_endpoint)
                    .map_err(|_| UpstreamError::InvalidResponse)?,
                // RFC 8414: without the list only HTTP Basic is sure to work.
                secret_in_body: methods.is_some_and(|methods| {
                    !methods.iter().any(|method| method == "client_secret_basic")
                        && methods.iter().any(|method| method == "client_secret_post")
                }),
            });
        }
        Err(UpstreamError::InvalidResponse)
    };
    tokio::time::timeout(METADATA_TIMEOUT, find)
        .await
        .map_err(|_| UpstreamError::Timeout)?
}

/// RFC 8414 first, then OpenID Connect, as the MCP specification orders them.
fn metadata_urls(issuer: &str) -> Result<Vec<Url>, UpstreamError> {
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

async fn get(http: &reqwest::Client, mut url: Url) -> Result<Response, UpstreamError> {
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
    request: &RefreshRequest<'_>,
) -> Result<TokenGrant, RefreshFailure> {
    let http = network.http_client().map_err(RefreshFailure::NotSent)?;
    let (headers, body) = encode(endpoint, request).map_err(RefreshFailure::NotSent)?;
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
                let mut budget = MAX_TOKEN_RESPONSE_BYTES;
                read_body(response, &mut budget).await.ok()
            }
            Err(_) => None,
        };
        answer(status, &Zeroizing::new(body.unwrap_or_default()))
    };
    tokio::time::timeout(network.token_timeout, exchange)
        .await
        .unwrap_or(Err(RefreshFailure::Unknown))
}

fn encode(
    endpoint: &TokenEndpoint,
    request: &RefreshRequest<'_>,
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
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", request.refresh_token),
        ("resource", request.resource),
    ];
    let (secret, in_body) = match request.auth_method {
        Some("none") => (None, true),
        Some("client_secret_post") => (request.client_secret, true),
        Some("client_secret_basic") => (request.client_secret, false),
        _ => (request.client_secret, endpoint.secret_in_body),
    };
    match secret {
        Some(secret) if !in_body => {
            // RFC 6749 section 2.3.1: both parts are form-encoded first.
            let encode = |text: &str| {
                url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>()
            };
            let pair = Zeroizing::new(format!("{}:{}", encode(request.client_id), encode(secret)));
            let basic = Zeroizing::new(format!("Basic {}", STANDARD.encode(pair.as_bytes())));
            let mut value =
                HeaderValue::from_str(&basic).map_err(|_| UpstreamError::InvalidConfiguration)?;
            value.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
        secret => {
            form.push(("client_id", request.client_id));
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
