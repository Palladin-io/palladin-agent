//! `palladin mcp add`: the Agent connects a new MCP server and hands it to the members as a
//! submission (contract section 3.6). Until they approve it nobody can use it, also not this
//! Agent, and nothing of it stays on this machine.

use std::sync::Arc;

use palladin_crypto::SubmissionKind;
use palladin_crypto::mcp_json;
use palladin_crypto::mcp_objects::server_origin;
use palladin_mcp_upstream::{
    Authorization, ProtectedResource, SignInError, TokenGrant, UpstreamClient, UpstreamError,
    account_name_of, account_of,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use unicode_normalization::UnicodeNormalization;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::access::{ProtectedLiterals, protected_query_values, upstream_failure};
use super::catalog::ToolList;
use super::renewal::new_token_state;
use super::{CallError, McpFailure, McpServers, McpSignIn, Stop};
use crate::submission::{LABEL_MAX_BYTES, SensitiveJson, normalize_label, parse_uuid};
use crate::{RuntimeError, RuntimeOperation, RuntimeSession, SubmissionNotSaved, SubmissionResult};

/// The limit of the encrypted submission payload.
const MAX_PAYLOAD_BYTES: usize = 262_144;
/// The payload members around the content: schema, identity and their names.
const OTHER_MEMBERS_BYTES: usize = 1024;
/// In UTF-16 units, as every client counts.
const MAX_ACCOUNT_NAME_UNITS: usize = 256;

/// A key that a person typed for this server.
pub struct McpApiKey {
    pub header: String,
    /// Stands before the key in the header, such as `Bearer `.
    pub prefix: String,
    pub key: SecretString,
}

pub struct McpServerProposal<'a> {
    pub url: &'a str,
    /// The host of the server when there is none.
    pub label: Option<&'a str>,
    pub suggested_vault: Option<&'a str>,
    /// Without a key somebody signs in with the browser.
    pub api_key: Option<McpApiKey>,
}

#[derive(Debug)]
pub enum McpAddOutcome {
    /// The server works. What Palladin did with the submission is in the result.
    Submitted(SubmissionResult),
    Failed(McpFailure),
}

/// The host that would get a sign-in or a key, as the connection uses it. The user has to see it
/// before they type or sign in: the address may come from a model.
pub fn mcp_server_host(url: &str) -> Result<String, McpFailure> {
    let unusable = || {
        McpFailure::new(
            "invalid-input",
            "the address must be https with a public host name",
        )
    };
    server_origin(url).map_err(|_| unusable())?;
    let url = Url::parse(url).map_err(|_| unusable())?;
    url.host_str().map(str::to_owned).ok_or_else(unusable)
}

/// The checked parts of a proposal that are not secret.
struct Proposed {
    url: String,
    host: String,
    origin: String,
    label: String,
    suggested_vault: Option<Uuid>,
}

impl Proposed {
    fn new(proposal: &McpServerProposal<'_>) -> Result<Self, McpFailure> {
        let invalid = |message: &str| McpFailure::new("invalid-input", message);
        let host = mcp_server_host(proposal.url)?;
        let origin = server_origin(proposal.url)
            .map_err(|_| invalid("the address must be https with a public host name"))?;
        let label = normalize_label(proposal.label.unwrap_or(&host));
        let label = label.nfc().collect::<String>();
        if label.is_empty() || label.len() > LABEL_MAX_BYTES || label.chars().any(char::is_control)
        {
            return Err(invalid(
                "the name must have 1 to 256 bytes without control characters",
            ));
        }
        let suggested_vault = proposal.suggested_vault.map(parse_uuid).transpose();
        Ok(Self {
            url: proposal.url.to_owned(),
            host,
            origin,
            label,
            suggested_vault: suggested_vault
                .map_err(|_| invalid("the suggested Vault must be a lowercase UUID"))?,
        })
    }

    fn content(&self, auth: Value) -> Value {
        json!({
            "server": { "url": self.url, "host": self.host },
            "auth": auth,
            "extraHeaders": [],
            "signInEntryId": null,
        })
    }
}

impl RuntimeSession<'_> {
    /// `show` tells where to sign in. A sign-in that is not handed over is ended again.
    pub async fn propose_mcp_server(
        &self,
        servers: &McpServers,
        proposal: McpServerProposal<'_>,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<McpAddOutcome, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpAdd)?;
        match self.propose(servers, proposal, cancellation, show).await {
            Ok(result) => Ok(McpAddOutcome::Submitted(result)),
            Err(Stop::Runtime(error)) => Err(error),
            Err(Stop::Failed(failure)) => Ok(McpAddOutcome::Failed(failure)),
            Err(Stop::Unauthorized) => Ok(McpAddOutcome::Failed(McpFailure::new(
                "upstream-unauthorized",
                "the MCP server did not accept the credential; nothing was submitted",
            ))),
        }
    }

    async fn propose(
        &self,
        servers: &McpServers,
        proposal: McpServerProposal<'_>,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<SubmissionResult, Stop> {
        let proposed = Proposed::new(&proposal)?;
        // Before anybody types or signs in: without trusted approvers there is nobody to send to.
        let approver = match self.trusted_approver().await {
            Ok(approver) => approver,
            Err(failure) => return Ok(failure.into_result(SubmissionKind::New)?),
        };
        if let Some(api_key) = &proposal.api_key {
            let mut content = proposed.content(json!({
                "kind": "header",
                "headerName": api_key.header,
                "prefix": api_key.prefix,
            }));
            content["apiKey"] = json!({ "value": api_key.key.expose_secret() });
            let header =
                Zeroizing::new(format!("{}{}", api_key.prefix, api_key.key.expose_secret()));
            let content = self
                .with_tools(
                    &proposed,
                    SensitiveJson(content),
                    (&api_key.header, &header),
                    &[api_key.key.expose_secret()],
                )
                .await?;
            return Ok(self
                .submit_mcp_server(approver, &proposed.label, proposed.suggested_vault, content)
                .await?);
        }
        let (authorization, grant, resource) = self
            .sign_in_to_new_server(servers, &proposed, cancellation, show)
            .await?;
        let submitted = async {
            let content = self
                .signed_in_content(&proposed, &authorization, &grant, &resource)
                .await?;
            self.ensure_authorized()?;
            let (label, vault) = (&proposed.label, proposed.suggested_vault);
            Ok::<_, Stop>(
                self.submit_mcp_server(approver, label, vault, content)
                    .await?,
            )
        }
        .await;
        let handed_over = match &submitted {
            Ok(result) => {
                // After a lost answer the members may have it.
                matches!(
                    result.outcome,
                    Ok(_) | Err(SubmissionNotSaved::ServiceUnavailable)
                )
            }
            Err(_) => false,
        };
        if !handed_over {
            self.drop_sign_in(&authorization, &grant).await;
        }
        submitted
    }

    async fn sign_in_to_new_server(
        &self,
        servers: &McpServers,
        proposed: &Proposed,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<(Arc<Authorization>, TokenGrant, ProtectedResource), Stop> {
        let network = &self.mcp_network;
        let mut anonymous = UpstreamClient::new(network, &proposed.url, &[]).map_err(unreadable)?;
        let Some(challenge) = anonymous.challenge().await.map_err(unreadable)? else {
            return Err(McpFailure::new(
                "mcp-auth-not-required",
                "this MCP server needs no sign-in, so there is nothing for Palladin to protect; add it to your MCP client directly",
            )
            .into());
        };
        let resource = ProtectedResource::discover(network, &proposed.url, &challenge).await?;
        // The rule every client and the members' review apply, before anybody signs in.
        let server = json!({ "url": proposed.url, "host": proposed.host });
        if mcp_json::resource_matches(&server, &resource.resource) != Ok(true) {
            return Err(SignInError::ResourceMismatch.into());
        }
        let server = resource.authorization_server(network).await?;
        let scopes = resource.requested_scopes(&server);
        let (authorization, code) = self
            .sign_in_with_browser(
                servers,
                server,
                (&proposed.host, &resource.resource, &scopes),
                None,
                cancellation,
                show,
            )
            .await?;
        let grant = authorization.exchange(network, &code).await?;
        Ok((authorization, grant, resource))
    }

    async fn signed_in_content(
        &self,
        proposed: &Proposed,
        authorization: &Authorization,
        grant: &TokenGrant,
        resource: &ProtectedResource,
    ) -> Result<SensitiveJson, Stop> {
        let scopes = authorization.granted_scopes(grant);
        let subject = account_of(grant, &scopes);
        let mut content = proposed.content(json!({
            "kind": "oauth",
            "issuer": resource.issuer,
            "resource": resource.resource,
            "scopes": scopes,
            "preRegisteredClient": null,
            "subject": subject,
            "accountLabel": account_name_of(grant, &scopes).and_then(|name| account_label(&name)),
        }));
        content["tokenState"] = new_token_state(
            grant,
            (&resource.issuer, &proposed.origin),
            authorization.client().id,
            &scopes,
            subject.as_deref(),
            self.palladin_time(),
        );
        let access_token = grant.access_token.expose_secret();
        let header = Zeroizing::new(format!("Bearer {access_token}"));
        let refresh_token = grant
            .refresh_token
            .as_ref()
            .map(ExposeSecret::expose_secret);
        let secrets = [Some(access_token), refresh_token];
        let secrets = secrets.into_iter().flatten().collect::<Vec<_>>();
        self.with_tools(
            proposed,
            SensitiveJson(content),
            ("Authorization", &header),
            &secrets,
        )
        .await
    }

    /// Adds the tools, which also proves that the credential works.
    async fn with_tools(
        &self,
        proposed: &Proposed,
        mut content: SensitiveJson,
        header: (&str, &str),
        secrets: &[&str],
    ) -> Result<SensitiveJson, Stop> {
        let query_values = protected_query_values(&proposed.url);
        let query_values = query_values.iter().map(|value| value.as_str());
        let protected = ProtectedLiterals::new(secrets.iter().copied().chain(query_values));
        let mut client =
            UpstreamClient::new(&self.mcp_network, &proposed.url, &[header]).map_err(unreadable)?;
        let pages = client.list_tools().await;
        let pages = pages.map_err(|error| Stop::from(upstream_failure(error, &[&protected])))?;
        let list = ToolList::read(&pages)?;
        // The catalog of an approved server is open to Agents that only find it.
        if list.shows(&protected) {
            return Err(McpFailure::new(
                "protected-literal-detected",
                "the MCP server shows a secret of this connection in its tool list; nothing was submitted",
            )
            .into());
        }
        content.0["catalog"] = json!({
            "protocolVersion": client.protocol_version(),
            "tools": [],
            "skippedToolCount": 0,
        });
        let others = Zeroizing::new(content.0.to_string()).len()
            + json!(proposed.label).to_string().len()
            + OTHER_MEMBERS_BYTES;
        let (tools, skipped) = list.submitted(MAX_PAYLOAD_BYTES.saturating_sub(others))?;
        content.0["catalog"]["tools"] = tools;
        content.0["catalog"]["skippedToolCount"] = skipped;
        Ok(content)
    }
}

/// As every client stores the name a provider gave: an unusable one never stops a sign-in.
fn account_label(name: &str) -> Option<String> {
    let name = name.nfc().collect::<String>();
    (name.encode_utf16().count() <= MAX_ACCOUNT_NAME_UNITS).then_some(name)
}

/// Without a credential there is nothing to scan for, but the server's own text is not shown.
fn unreadable(error: UpstreamError) -> Stop {
    match CallError::from(error) {
        CallError::Unauthorized => Stop::Unauthorized,
        CallError::Stopped(stop) => stop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The discovery of `mcp add` accepts a resource only from the right document; the core does
    /// not know the document. Every resource that discovery accepts must pass the core as well.
    #[test]
    fn the_core_accepts_every_resource_that_discovery_accepts() {
        let cases: Value = serde_json::from_str(include_str!(
            "../../../../contracts/mcp-access/client/oauth-cases.json"
        ))
        .expect("cases");
        let groups = ["protectedResourceMetadata", "discoveryFlows"];
        let accepted = groups.iter().flat_map(|group| {
            let cases = cases[group].as_array().expect(group).clone();
            cases.into_iter().filter(|case| case["accepted"] == true)
        });
        let mut count = 0;
        for case in accepted {
            let url = case["serverUrl"].as_str().expect("URL");
            let resource = case["resource"]
                .as_str()
                .or_else(|| case["metadata"]["resource"].as_str())
                .expect("resource");
            let host = mcp_server_host(url).expect("host");
            let server = json!({ "url": url, "host": host });
            let matches = mcp_json::resource_matches(&server, resource);
            assert_eq!(matches.ok(), Some(true), "{}", case["name"]);
            count += 1;
        }
        assert!(count > 10);
    }
}
