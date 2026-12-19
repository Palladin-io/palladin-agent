//! Finds the authorization server of an MCP server (RFC 9728, contract section 6). Only a member
//! or a submission for the members uses it; a later sign-in uses the configured server.

use reqwest::StatusCode;
use reqwest::header::{HeaderMap, WWW_AUTHENTICATE};
use serde::Deserialize;
use url::Url;

use crate::allowance::Allowance;
use crate::oauth::{self, MAX_METADATA_BYTES, METADATA_TIMEOUT, sorted_scopes};
use crate::transport::{self, read_body};
use crate::{AuthorizationServer, Network, SignInError, UpstreamError};

const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// What a server said when it refused a request without a credential.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Challenge {
    resource_metadata: Option<String>,
    scope: Option<String>,
}

impl Challenge {
    pub(crate) fn of(headers: &HeaderMap) -> Self {
        let mut challenge = Self::default();
        for header in headers.get_all(WWW_AUTHENTICATE) {
            if let Ok(text) = header.to_str() {
                challenge.read(text);
            }
        }
        challenge
    }

    /// Takes the first value of each parameter of a `Bearer` challenge.
    fn read(&mut self, mut text: &str) {
        let mut is_bearer = false;
        loop {
            text = text.trim_start_matches([' ', '\t', ',']);
            let end = text
                .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | ',' | '"'))
                .unwrap_or(text.len());
            let (name, rest) = text.split_at(end);
            let Some(value) = rest.trim_start().strip_prefix('=') else {
                if name.is_empty() {
                    return;
                }
                is_bearer = name.eq_ignore_ascii_case("bearer");
                text = rest;
                continue;
            };
            let Some((value, rest)) = parameter_value(value.trim_start()) else {
                return;
            };
            text = rest;
            let known = match name.to_ascii_lowercase().as_str() {
                "resource_metadata" => &mut self.resource_metadata,
                "scope" => &mut self.scope,
                _ => continue,
            };
            if is_bearer && known.is_none() {
                *known = Some(value);
            }
        }
    }
}

/// A token or a quoted string, and the text after it.
fn parameter_value(text: &str) -> Option<(String, &str)> {
    let Some(quoted) = text.strip_prefix('"') else {
        let end = text.find([' ', '\t', ',']).unwrap_or(text.len());
        return Some((text[..end].to_owned(), &text[end..]));
    };
    let mut value = String::new();
    let mut characters = quoted.char_indices();
    while let Some((index, character)) = characters.next() {
        match character {
            '"' => return Some((value, &quoted[index + 1..])),
            '\\' => value.push(characters.next()?.1),
            character => value.push(character),
        }
    }
    None
}

/// Who signs users in to one MCP server, and what it wants to be called.
#[derive(Clone, Debug)]
pub struct ProtectedResource {
    pub issuer: String,
    pub resource: String,
    scopes: Vec<String>,
    /// The server has no document, as some have that follow the specification of 2025-03-26.
    assumed: bool,
}

#[derive(Deserialize)]
struct Document {
    resource: String,
    authorization_servers: Option<Vec<String>>,
    scopes_supported: Option<Vec<String>>,
}

impl ProtectedResource {
    pub async fn discover(
        network: &Network,
        server_url: &str,
        challenge: &Challenge,
    ) -> Result<Self, SignInError> {
        tokio::time::timeout(METADATA_TIMEOUT, find(network, server_url, challenge))
            .await
            .map_err(|_| UpstreamError::Timeout)?
    }

    /// Its authorization server, read once for this sign-in.
    pub async fn authorization_server(
        &self,
        network: &Network,
    ) -> Result<AuthorizationServer, SignInError> {
        if !self.assumed {
            return AuthorizationServer::discover(network, &self.issuer).await;
        }
        // Without metadata there is nothing to sign in to. The default addresses of 2025-03-26
        // are never used.
        match AuthorizationServer::discover_at_origin(network, &self.issuer).await {
            Err(SignInError::Failed(_)) => Err(SignInError::NotOffered),
            found => found,
        }
    }

    /// The scopes to ask for, sorted: those of the challenge, else those of the document.
    #[must_use]
    pub fn requested_scopes(&self, server: &AuthorizationServer) -> Vec<String> {
        server.with_session_scopes(&self.scopes)
    }
}

async fn find(
    network: &Network,
    server_url: &str,
    challenge: &Challenge,
) -> Result<ProtectedResource, SignInError> {
    let server = Server::new(server_url)?;
    let http = network.http_client()?;
    let scopes = challenge.scope.as_deref().map(sorted_scopes);
    let mut mismatch = false;
    let mut all_missing = challenge.resource_metadata.is_none();
    for url in server.metadata_urls(challenge) {
        // A named address that this client may not ask is as good as a broken one.
        let Ok(url) = transport::endpoint(&url) else {
            continue;
        };
        let response = match oauth::get(&http, url.clone()).await {
            Ok(response) => response,
            Err(_) => {
                all_missing = false;
                continue;
            }
        };
        if !response.status().is_success() {
            let here = *response.url() == url;
            all_missing &= here && response.status() == StatusCode::NOT_FOUND;
            continue;
        }
        all_missing = false;
        let mut allowance = Allowance::of(MAX_METADATA_BYTES);
        let Ok(body) = read_body(response, &mut allowance).await else {
            continue;
        };
        let Ok(document) = serde_json::from_slice::<Document>(&body) else {
            continue;
        };
        if !server.accepts(&document.resource, &url) {
            mismatch = true;
            continue;
        }
        // Without a usable server the document is broken; another one may not stand in for it.
        let issuer = document
            .authorization_servers
            .and_then(|servers| servers.into_iter().next())
            .filter(|issuer| transport::endpoint(issuer).is_ok())
            .ok_or(UpstreamError::InvalidResponse)?;
        let listed = document.scopes_supported.unwrap_or_default().join(" ");
        return Ok(ProtectedResource {
            issuer,
            resource: document.resource,
            scopes: scopes.unwrap_or_else(|| sorted_scopes(&listed)),
            assumed: false,
        });
    }
    if mismatch {
        return Err(SignInError::ResourceMismatch);
    }
    if !all_missing {
        return Err(UpstreamError::InvalidResponse.into());
    }
    Ok(ProtectedResource {
        issuer: server.url.origin().ascii_serialization(),
        resource: server.resource,
        scopes: scopes.unwrap_or_default(),
        assumed: true,
    })
}

/// The address of an MCP server as resource metadata may name it.
struct Server {
    url: Url,
    /// As the user wrote it, with a lowercase ASCII host and without the slash of an empty path.
    resource: String,
    origin: String,
}

impl Server {
    fn new(text: &str) -> Result<Self, UpstreamError> {
        let url = transport::endpoint(text)?;
        let (authority, rest) =
            authority_and_rest(text).ok_or(UpstreamError::InvalidConfiguration)?;
        let host = url.host_str().unwrap_or_default();
        let port = authority
            .rsplit_once(':')
            .map_or(String::new(), |(_, port)| format!(":{port}"));
        let origin = format!("https://{host}{port}");
        Ok(Self {
            resource: format!("{origin}{}", if rest == "/" { "" } else { rest }),
            origin,
            url,
        })
    }

    fn root_document(&self) -> String {
        format!("{}{WELL_KNOWN}", self.url.origin().ascii_serialization())
    }

    /// In the order to try them, each once.
    fn metadata_urls(&self, challenge: &Challenge) -> Vec<String> {
        let root = self.root_document();
        let path = Some(self.url.path())
            .filter(|path| *path != "/")
            .map(|path| format!("{root}{path}"));
        let mut urls = Vec::new();
        for url in [challenge.resource_metadata.clone(), path, Some(root)] {
            urls.extend(url.filter(|url| !urls.contains(url)));
        }
        urls
    }

    /// The document must be about exactly this server. Only the root document may name the whole
    /// origin: from there nobody else on the host can speak.
    fn accepts(&self, resource: &str, document: &Url) -> bool {
        let Some((authority, rest)) = authority_and_rest(resource) else {
            return false;
        };
        let rest = if rest == "/" { "" } else { rest };
        let named = format!("https://{}{rest}", authority.to_ascii_lowercase());
        named == self.resource
            || (named == self.origin && document.as_str() == self.root_document())
    }
}

/// `https://` in any case, then the authority, then everything after it.
fn authority_and_rest(text: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = text.split_at_checked(8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    Some(rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len())))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn cases(group: &str) -> Vec<Value> {
        let cases: Value = serde_json::from_str(include_str!(
            "../../../contracts/mcp-access/client/oauth-cases.json"
        ))
        .expect("cases");
        cases[group].as_array().expect(group).clone()
    }

    fn challenge(header: &Value) -> Challenge {
        let mut challenge = Challenge::default();
        challenge.read(header.as_str().unwrap_or_default());
        challenge
    }

    #[test]
    fn document_addresses_follow_the_shared_cases() {
        for case in cases("protectedResourceMetadataUrls") {
            let server = Server::new(case["serverUrl"].as_str().expect("URL")).expect("server");
            let urls = server.metadata_urls(&challenge(&case["wwwAuthenticate"]));
            assert_eq!(
                serde_json::json!(urls),
                case["expected"],
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn the_resource_rule_follows_the_shared_cases() {
        for case in cases("protectedResourceMetadata") {
            // The complete flow reports these, not the rule.
            if case["accepted"] == false && case["code"].is_null() {
                continue;
            }
            let server = Server::new(case["serverUrl"].as_str().expect("URL")).expect("server");
            let document = Url::parse(case["metadataUrl"].as_str().expect("URL")).expect("URL");
            let resource = case["metadata"]["resource"].as_str().expect("resource");
            let accepted = server.accepts(resource, &document);
            assert_eq!(accepted, case["accepted"] == true, "{}", case["name"]);
        }
    }

    #[test]
    fn challenges_are_read_whatever_surrounds_them() {
        let read = |text: &str| challenge(&Value::from(text));
        let expected = Challenge {
            resource_metadata: Some("https://a.example/x".to_owned()),
            scope: Some("read \"all\"".to_owned()),
        };
        for text in [
            r#"Bearer resource_metadata="https://a.example/x", scope="read \"all\"""#,
            r#"Basic realm="x", bearer  scope = "read \"all\"" ,resource_metadata=https://a.example/x"#,
            r#"Digest scope="no", Bearer error="e", scope="read \"all\"", resource_metadata="https://a.example/x", scope="later""#,
        ] {
            assert_eq!(read(text), expected, "{text}");
        }
        for text in [
            "",
            "Bearer",
            "Bearer scope=\"open",
            "=",
            "\"",
            "Basic scope=\"x\"",
            ",,,",
        ] {
            assert_eq!(read(text), Challenge::default(), "{text}");
        }
    }
}
