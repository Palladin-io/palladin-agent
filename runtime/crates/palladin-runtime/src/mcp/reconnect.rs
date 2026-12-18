//! `palladin mcp reconnect`: the Agent signs in to an MCP server whose sign-in is over (contract
//! sections 6 and 7.4). The account and the scopes that the members configured decide which
//! sign-in is accepted.

use std::sync::Arc;
use std::time::{Duration, Instant};

use palladin_api::{ApiError, McpLeasePurpose, McpRefreshLease, McpRejection};
use palladin_mcp_upstream::{
    Authorization, AuthorizationServer, ClientKind, Loopback, OAuthClient, SignInError,
    SignInRequest, TokenGrant, account_of, revoke,
};
use secrecy::{ExposeSecret, SecretString};
use tokio_util::sync::CancellationToken;

use super::access::{ConfiguredAccount, revision};
use super::renewal::{Lease, StateKeys, Tokens, ids};
use super::servers::{Connection, Deadline, Opened, ServerName};
use super::{McpFailure, McpServers, Stop};
use crate::{RuntimeError, RuntimeOperation, RuntimeSession};

/// What the user, or the Agent in its browser, needs to sign in.
#[derive(Debug)]
pub struct McpSignIn {
    pub url: String,
    /// Where the user signs in.
    pub host: String,
    /// The MCP server that gets the sign-in. Nobody else tells the user: the page of the provider
    /// does not.
    pub receiver: String,
    pub time_limit: Duration,
    /// The Vault and the Credential Entry for the form, where the members chose one.
    pub credential: Option<(String, String)>,
}

#[derive(Debug)]
pub enum McpReconnectOutcome {
    Connected {
        /// The provider did not confirm that it ended the earlier sign-in.
        previous_session_may_be_active: bool,
    },
    Failed(McpFailure),
}

/// A finished sign-in under its lease. The stored state, if there is one, is the newest.
struct Leased {
    lease: Lease,
    stored: Option<Tokens>,
    revision: u64,
}

impl RuntimeSession<'_> {
    /// `show` tells where to sign in and returns whether to go on. Until the answer arrives the sign-in can be cancelled and
    /// nothing has changed.
    pub async fn reconnect_mcp_server(
        &self,
        servers: &McpServers,
        server: &str,
        vault: Option<&str>,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<McpReconnectOutcome, RuntimeError> {
        self.begin_operation(RuntimeOperation::McpReconnect)?;
        let name = ServerName::new(server, vault);
        let reconnected = self.reconnect(servers, &name, cancellation, show).await;
        match reconnected {
            Ok(previous_session_may_be_active) => Ok(McpReconnectOutcome::Connected {
                previous_session_may_be_active,
            }),
            Err(Stop::Runtime(error)) => Err(error),
            Err(Stop::Failed(failure)) => Ok(McpReconnectOutcome::Failed(failure)),
            Err(Stop::Unauthorized) => {
                Ok(McpReconnectOutcome::Failed(McpFailure::reconnect_required()))
            }
        }
    }

    async fn reconnect(
        &self,
        servers: &McpServers,
        name: &ServerName,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<bool, Stop> {
        let (connection, opened) = self.current_mcp_access(servers, name).await?;
        let Some(keys) = opened.access.state_keys.clone() else {
            return Err(McpFailure::new(
                "mcp-reconnect-required",
                "this MCP server uses an API key; a member replaces it in Palladin",
            )
            .into());
        };
        // Only a member sees the warnings of the other states and can end the old sign-in.
        if !opened.access.reconnect_required {
            return Err(McpFailure::new(
                "sign-in-failed",
                "this MCP server does not need a new sign-in from an Agent; nothing was changed",
            )
            .into());
        }
        let (vault_id, entry_id) = ids(&keys.scope);
        self.api.start_mcp_reconnect(&vault_id, &entry_id).await?;
        let reconnected = self
            .sign_in_again(servers, &connection, &opened, &keys, cancellation, show)
            .await;
        if let Err(stop) = &reconnected {
            let code = match stop {
                Stop::Failed(failure) => reported_code(failure.code),
                _ => "sign-in-failed",
            };
            // Nothing depends on it: the members see it in the audit log.
            let _ = self
                .api
                .report_mcp_reconnect_failed(&vault_id, &entry_id, code)
                .await;
        }
        reconnected
    }

    async fn sign_in_again(
        &self,
        servers: &McpServers,
        connection: &Arc<Connection>,
        opened: &Opened,
        keys: &StateKeys,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<bool, Stop> {
        let account = &opened.access.account;
        let Some(subject) = account.subject.as_deref() else {
            return Err(McpFailure::new(
                "mcp-account-unverifiable",
                "Palladin does not know which account this MCP server belongs to, so only a member can reconnect it",
            )
            .into());
        };
        let network = &self.mcp_network;
        let server = AuthorizationServer::discover(network, &keys.issuer).await?;
        if keys.registered.is_some() {
            return Err(SignInError::NotOffered.into());
        }
        let credential = account
            .sign_in_entry_id
            .clone()
            .map(|entry_id| (keys.scope.vault_id.to_string(), entry_id));
        // Nothing that the members did not configure, also when the provider offers it: such a
        // sign-in would be dropped, and by then the old one is already over.
        let scopes = account.scopes.clone();
        let (authorization, code) = self
            .sign_in_with_browser(
                servers,
                server,
                (host_of(&keys.server_origin), &keys.resource, &scopes),
                credential,
                cancellation,
                show,
            )
            .await?;
        self.ensure_authorized()?;
        let mut leased = self
            .lease_for_sign_in(servers, connection, opened, keys, cancellation)
            .await?;
        // From here on a signal stops nothing: the old sign-in ends and only the new one works.
        let may_be_active = self.end_previous_session(&authorization, &leased).await;
        self.finish_sign_in(
            servers,
            keys,
            account,
            subject,
            &authorization,
            &code,
            &mut leased,
        )
        .await?;
        Ok(may_be_active)
    }

    /// Shows where to sign in and waits for the answer. Nothing is stored yet.
    pub(super) async fn sign_in_with_browser(
        &self,
        servers: &McpServers,
        server: AuthorizationServer,
        (receiver, resource, scopes): (&str, &str, &[String]),
        credential: Option<(String, String)>,
        cancellation: &CancellationToken,
        show: impl FnOnce(&McpSignIn) -> bool,
    ) -> Result<(Arc<Authorization>, SecretString), Stop> {
        let network = &self.mcp_network;
        let document = self.api.get_mcp_client_document().await?;
        let kind = server
            .client_kind(document.as_deref())
            .ok_or(SignInError::NotOffered)?;
        let loopback = Loopback::open().await?;
        let redirect_uri = loopback.redirect_uri();
        let client_id = match kind {
            ClientKind::MetadataDocument(address) => address,
            ClientKind::Registration => server.register(network, &redirect_uri).await?,
        };
        let request = SignInRequest {
            client_id: &client_id,
            redirect_uri: &redirect_uri,
            resource,
            scopes,
        };
        let authorization = Arc::new(Authorization::new(server, &request)?);
        let url = authorization.url();
        let time_limit = if credential.is_some() {
            servers.timing.agent_sign_in_limit
        } else {
            servers.timing.sign_in_limit
        };
        let go_on = show(&McpSignIn {
            host: url.host_str().unwrap_or_default().to_owned(),
            receiver: receiver.to_owned(),
            url: url.into(),
            time_limit,
            credential,
        });
        if !go_on {
            return Err(stopped().into());
        }
        let code = tokio::select! {
            code = loopback.code(Arc::clone(&authorization)) => code?,
            () = cancellation.cancelled() => return Err(stopped().into()),
            () = tokio::time::sleep(time_limit) => {
                return Err(McpFailure::new(
                    "sign-in-timeout",
                    "nobody finished the sign-in in time; nothing was changed",
                )
                .into());
            }
        };
        Ok((authorization, code))
    }

    /// Takes the lease and checks that the members changed nothing since the sign-in started.
    async fn lease_for_sign_in(
        &self,
        servers: &McpServers,
        connection: &Arc<Connection>,
        opened: &Opened,
        keys: &StateKeys,
        cancellation: &CancellationToken,
    ) -> Result<Leased, Stop> {
        let (vault_id, entry_id) = ids(&keys.scope);
        let started = Instant::now();
        let leased = loop {
            let asked =
                self.api
                    .lease_mcp_refresh(&vault_id, &entry_id, McpLeasePurpose::Reconnect, None);
            let wait = match asked.await {
                Ok(leased) => break leased,
                Err(ApiError::McpRejected(
                    McpRejection::LeaseHeld {
                        retry_after_seconds,
                    }
                    | McpRejection::RateLimited {
                        retry_after_seconds,
                    },
                )) => Duration::from_secs(retry_after_seconds).min(Duration::from_secs(5)),
                Err(ApiError::Transport | ApiError::Http(500..=599)) => {
                    servers.timing.first_backoff
                }
                Err(error) => return Err(error.into()),
            };
            if started.elapsed() + wait > servers.timing.code_limit {
                return Err(McpFailure::new(
                    "sign-in-failed",
                    "another process uses the sign-in of this MCP server now; nothing was changed. Try again later",
                )
                .into());
            }
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = cancellation.cancelled() => return Err(stopped().into()),
            }
        };
        let McpRefreshLease {
            lease_token,
            expires_at,
            state_revision,
            state_key_version,
            token_state,
        } = leased;
        let expires = Deadline::at(&expires_at, self.palladin_time());
        let now_configured = self.fetch_mcp_access(&opened.target, false).await?;
        if state_key_version != keys.version || !opened.access.is_configured_as(&now_configured) {
            return Err(McpFailure::new(
                "sign-in-failed",
                "a member changed this MCP server during the sign-in; nothing was changed. Try again",
            )
            .into());
        }
        let stored_revision = match state_revision.as_deref() {
            Some(text) => revision(Some(text))?,
            None => 0,
        };
        if stored_revision < opened.access.revisions.state {
            return Err(McpFailure::invalid_package().into());
        }
        let stored = match &token_state {
            Some(envelope) => Some(
                keys.open(envelope, stored_revision)?
                    .ok_or_else(McpFailure::mismatched_connection)?,
            ),
            None => None,
        };
        Ok(Leased {
            lease: Lease::new(
                &self.api,
                connection,
                keys.scope,
                McpLeasePurpose::Reconnect,
                (&lease_token, stored_revision, expires),
                &servers.timing,
            ),
            stored,
            revision: stored_revision,
        })
    }

    /// Before the code is exchanged: a provider may end every session of this user and client.
    /// Returns whether the earlier one may still work.
    async fn end_previous_session(&self, authorization: &Authorization, leased: &Leased) -> bool {
        let Some(stored) = &leased.stored else {
            return false;
        };
        let (token, hint) = match stored.text("refreshToken") {
            Some(refresh_token) => (refresh_token, "refresh_token"),
            None => (stored.access_token(), "access_token"),
        };
        let client = OAuthClient {
            id: stored.text("clientId").unwrap_or_default(),
            secret: stored.text("clientSecret"),
            auth_method: None,
        };
        let endpoint = authorization.server().token_endpoint();
        revoke(&self.mcp_network, endpoint, client, token, hint)
            .await
            .is_err()
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_sign_in(
        &self,
        servers: &McpServers,
        keys: &StateKeys,
        account: &ConfiguredAccount,
        subject: &str,
        authorization: &Authorization,
        code: &SecretString,
        leased: &mut Leased,
    ) -> Result<(), Stop> {
        let grant = authorization.exchange(&self.mcp_network, code).await?;
        let scopes = authorization.granted_scopes(&grant);
        let refused = if !scopes.iter().all(|scope| account.scopes.contains(scope)) {
            Some(McpFailure::new(
                "mcp-scope-exceeded",
                "the provider granted more than the members configured; the new sign-in was dropped. A member must reconnect this MCP server",
            ))
        } else if account_of(&grant, &scopes).as_deref() != Some(subject) {
            Some(McpFailure::new(
                "mcp-account-mismatch",
                "this is not the account the members configured, or the provider does not name it; the new sign-in was dropped",
            ))
        } else {
            None
        };
        if let Some(refused) = refused {
            self.drop_sign_in(authorization, &grant).await;
            return Err(refused.into());
        }
        let sealed = keys.signed_in(
            &grant,
            authorization.client().id,
            &scopes,
            subject,
            leased.revision + 1,
            self.palladin_time(),
        );
        let Ok((envelope, _)) = sealed else {
            self.drop_sign_in(authorization, &grant).await;
            return Err(SignInError::AnswerLost.into());
        };
        if leased
            .lease
            .save(&envelope, servers.timing.first_backoff)
            .await
        {
            return Ok(());
        }
        self.drop_sign_in(authorization, &grant).await;
        Err(McpFailure::new(
            "sign-in-failed",
            "Palladin did not save the new sign-in, so it was dropped; this MCP server is still not connected",
        )
        .into())
    }

    /// As far as the provider can. Nobody keeps these tokens.
    pub(super) async fn drop_sign_in(&self, authorization: &Authorization, grant: &TokenGrant) {
        let (token, hint) = match &grant.refresh_token {
            Some(refresh_token) => (refresh_token, "refresh_token"),
            None => (&grant.access_token, "access_token"),
        };
        let endpoint = authorization.server().token_endpoint();
        let _ = revoke(
            &self.mcp_network,
            endpoint,
            authorization.client(),
            token.expose_secret(),
            hint,
        )
        .await;
    }
}

fn host_of(origin: &str) -> &str {
    origin.strip_prefix("https://").unwrap_or(origin)
}

fn stopped() -> McpFailure {
    McpFailure::new(
        "sign-in-failed",
        "the sign-in was stopped; nothing was changed",
    )
}

impl From<SignInError> for Stop {
    fn from(error: SignInError) -> Self {
        McpFailure::new(error.code(), error.to_string()).into()
    }
}

/// Palladin takes a closed list of codes.
fn reported_code(code: &'static str) -> &'static str {
    match code {
        "sign-in-timeout"
        | "provider-error"
        | "mcp-pkce-unsupported"
        | "mcp-issuer-mismatch"
        | "mcp-scope-exceeded"
        | "mcp-account-mismatch"
        | "mcp-account-unverifiable" => code,
        _ => "sign-in-failed",
    }
}
