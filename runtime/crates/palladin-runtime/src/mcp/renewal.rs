//! Renewing the OAuth tokens of one MCP server (contract sections 2.6 and 5.4).
//!
//! A refresh token may work only once, so it is sent under a lease of the Palladin server and by
//! a task that no cancelled call can stop. That task also saves the answer.

use std::sync::Arc;
use std::time::{Duration, Instant};

use palladin_api::{ApiClient, ApiError, McpReconnectReason, McpRefreshLease, McpRejection};
use palladin_crypto::CryptoError;
use palladin_crypto::mcp_objects::{
    self, ExpectedTokenState, McpDocument, McpEntryScope, McpObjectContext, McpObjectEnvelope,
};
use palladin_mcp_upstream::{
    Network, RefreshFailure, RefreshRequest, TokenGrant, discover_token_endpoint, refresh,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::watch;
use tokio_util::sync::{CancellationToken, DropGuard};
use zeroize::Zeroizing;

use super::access::{ProtectedLiterals, revision};
use super::servers::{Connection, Deadline, McpServers, Opened, Timing};
use super::{McpFailure, Stop};
use crate::{RuntimeError, RuntimeOperation, RuntimeSession};

const EARLY: time::Duration = time::Duration::minutes(5);
/// Without a known end of the refresh token. No standard names a value.
const KEEP_ALIVE_AGE: time::Duration = time::Duration::days(7);

const MAX_REFUSAL_WAIT: Duration = Duration::from_secs(10 * 60);

/// One opened token state. The document clears its memory when it is dropped.
pub(super) struct Tokens {
    document: McpDocument,
    /// Where Palladin keeps it, or would keep it once it is saved.
    pub(super) revision: u64,
    expires_at: Option<OffsetDateTime>,
    pub(super) protected: ProtectedLiterals,
}

impl Tokens {
    pub(super) fn new(document: McpDocument, revision: u64) -> Self {
        let text = |field: &str| document.as_value()[field].as_str();
        // A time that cannot be read counts as passed.
        let expires_at = text("accessTokenExpiresAt")
            .map(|at| OffsetDateTime::parse(at, &Rfc3339).unwrap_or(OffsetDateTime::UNIX_EPOCH));
        let secrets = ["accessToken", "refreshToken", "clientSecret"];
        let protected = ProtectedLiterals::new(secrets.into_iter().filter_map(text));
        Self {
            revision,
            expires_at,
            protected,
            document,
        }
    }

    fn text(&self, field: &str) -> Option<&str> {
        self.document.as_value()[field].as_str()
    }

    fn time(&self, field: &str) -> Option<OffsetDateTime> {
        OffsetDateTime::parse(self.text(field)?, &Rfc3339).ok()
    }

    pub(super) fn access_token(&self) -> &str {
        self.text("accessToken").unwrap_or_default()
    }

    pub(super) fn valid_at(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_none_or(|expires_at| expires_at > now)
    }

    /// Less than five minutes or a fifth of its life is left.
    fn ends_soon(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_some_and(|expires_at| {
            let life = self
                .time("obtainedAt")
                .map_or(EARLY, |obtained_at| (expires_at - obtained_at) / 5);
            expires_at - now < life.min(EARLY)
        })
    }

    fn keep_alive_due(&self, now: OffsetDateTime, jitter: f64) -> bool {
        let Some(obtained_at) = self.time("obtainedAt") else {
            return false;
        };
        let wait = self
            .time("refreshTokenExpiresAt")
            .map_or(KEEP_ALIVE_AGE, |expires_at| (expires_at - obtained_at) / 2);
        now >= obtained_at + wait * jitter
    }
}

/// Why a call or the process looks at the tokens.
#[derive(Clone, Copy)]
pub(super) enum Why<'a> {
    EndsSoon,
    /// The server answered 401 to this access token.
    Rejected(&'a str),
    KeepAlive,
}

impl Why<'_> {
    fn applies(self, tokens: &Tokens, now: OffsetDateTime, jitter: f64) -> bool {
        match self {
            // Without a refresh token there is nothing to do early.
            Self::EndsSoon if tokens.text("refreshToken").is_none() => !tokens.valid_at(now),
            Self::EndsSoon => tokens.ends_soon(now),
            Self::Rejected(access_token) => tokens.access_token() == access_token,
            Self::KeepAlive => {
                tokens.text("refreshToken").is_some() && tokens.keep_alive_due(now, jitter)
            }
        }
    }
}

/// Seals and opens the token states of one server.
pub(super) struct StateKeys {
    pub(super) scope: McpEntryScope,
    pub(super) key: Zeroizing<Vec<u8>>,
    pub(super) version: u32,
    pub(super) issuer: String,
    pub(super) server_origin: String,
    pub(super) resource: String,
    /// The ID of a client that a member registered, and how it authenticates.
    pub(super) registered: Option<(String, String)>,
}

impl StateKeys {
    /// `None` when the state belongs to another sign-in server, MCP server or key version.
    pub(super) fn open(
        &self,
        envelope: &McpObjectEnvelope,
        revision: u64,
    ) -> Result<Option<Tokens>, CryptoError> {
        if envelope.descriptor.key_version != self.version {
            return Ok(None);
        }
        let opened = mcp_objects::open_token_state(
            &self.key,
            &McpObjectContext::token_state(self.scope, revision, self.version),
            envelope,
            ExpectedTokenState {
                issuer: &self.issuer,
                server_origin: &self.server_origin,
            },
        );
        match opened {
            Err(CryptoError::InvalidProfile) => Ok(None),
            opened => Ok(Some(Tokens::new(opened?, revision))),
        }
    }

    /// The renewed state under the next revision. Everything that binds the tokens to their
    /// client and server is copied.
    fn renewed(
        &self,
        old: &Tokens,
        grant: &TokenGrant,
        now: OffsetDateTime,
    ) -> Result<(McpObjectEnvelope, Tokens), CryptoError> {
        let instant = |seconds: u64| {
            let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
            now.checked_add(time::Duration::seconds(seconds))
                .and_then(|at| at.replace_nanosecond(0).ok()?.format(&Rfc3339).ok())
        };
        let mut state = old.document.as_value().clone();
        state["accessToken"] = json!(grant.access_token.expose_secret());
        state["accessTokenExpiresAt"] = json!(grant.expires_in.and_then(instant));
        state["obtainedAt"] = json!(instant(0));
        if let Some(refresh_token) = &grant.refresh_token {
            state["refreshToken"] = json!(refresh_token.expose_secret());
            state["refreshTokenExpiresAt"] = Value::Null;
        }
        if let Some(expires_in) = grant.refresh_expires_in {
            state["refreshTokenExpiresAt"] = json!(instant(expires_in));
        }
        let revision = old.revision + 1;
        let context = McpObjectContext::token_state(self.scope, revision, self.version);
        let envelope = mcp_objects::seal_object(&self.key, &context, state)?;
        let tokens = self
            .open(&envelope, revision)?
            .ok_or(CryptoError::InvalidProfile)?;
        Ok((envelope, tokens))
    }
}

/// A lease and how long it is ours.
#[derive(Clone)]
struct Lease {
    token: Arc<str>,
    expires: Deadline,
}

/// What this process knows about renewing one server.
#[derive(Default)]
pub(super) struct RenewalMemory {
    /// Present while a refresh token is on its way.
    asking: Option<watch::Receiver<()>>,
    /// Renewed tokens that Palladin does not have yet.
    pub(super) unsaved: Option<Unsaved>,
    unknown: Option<Unknown>,
    /// The last lease of this process, so that it never waits for itself. Palladin ignores a
    /// token that is not current any more.
    lease_token: Option<Arc<str>>,
    /// The revision whose refresh token is used up, so that it is never sent again.
    over: Option<u64>,
    /// After a refusal of the provider: when it may be asked again, and the wait before that.
    refused: Option<(Deadline, Duration, Refusal)>,
}

#[derive(Clone)]
pub(super) struct Unsaved {
    pub(super) tokens: Arc<Tokens>,
    envelope: Arc<McpObjectEnvelope>,
}

#[derive(Clone, Copy)]
enum Refusal {
    Provider { client: bool },
    Unreachable(&'static str),
}

/// The provider may have used the refresh token of this state.
struct Unknown {
    revision: u64,
    sent_at: Instant,
    /// Ends the extension of the lease.
    _held: DropGuard,
}

/// How a look at the stored state or a request to the provider ended.
enum Asked {
    Use(Arc<Tokens>),
    /// No new tokens; the memory knows why.
    NotNow,
    MustReconnect,
}

/// Owns everything the request and the save need, so that they outlive the call.
struct Renewal {
    api: Arc<ApiClient>,
    network: Network,
    connection: Arc<Connection>,
    keys: Arc<StateKeys>,
    tokens: Arc<Tokens>,
    lease: Lease,
    leased_at: Instant,
    /// The second and last request with this refresh token.
    repeated: bool,
    timing: Timing,
    now: OffsetDateTime,
}

impl RuntimeSession<'_> {
    /// `opened` with tokens for which `why` does not apply any more. While the old access token
    /// is valid a renewal that cannot happen now is no error.
    pub(super) async fn with_fresh_tokens(
        &self,
        servers: &McpServers,
        connection: &Arc<Connection>,
        mut opened: Opened,
        why: Why<'_>,
    ) -> Result<Opened, Stop> {
        let started = Instant::now();
        let mut wait = servers.timing.first_backoff;
        loop {
            opened = connection.newest_of(opened);
            let now = self.palladin_time();
            let Some(tokens) = opened
                .tokens
                .clone()
                .filter(|tokens| why.applies(tokens, now, servers.jitter))
            else {
                return Ok(opened);
            };
            let usable = !matches!(why, Why::Rejected(_)) && tokens.valid_at(now);
            // Bound first: the memory must not stay locked during a wait.
            let asking = connection.renewal().asking.clone();
            if let Some(mut asking) = asking {
                if usable {
                    return Ok(opened);
                }
                let _ = asking.changed().await;
                continue;
            }
            if connection.renewal().unsaved.is_some() {
                // Never ask the provider again before the last answer is saved.
                return if usable {
                    Ok(opened)
                } else {
                    Err(Stop::Unauthorized)
                };
            }
            let refusal = connection.renewal().refusal();
            if let Some(stop) = refusal {
                return if usable { Ok(opened) } else { Err(stop) };
            }
            let sent_at = connection.renewal().unknown.as_ref().map(|it| it.sent_at);
            if let Some(sent_at) = sent_at {
                // The old access token is used for as long as it works.
                if usable {
                    return Ok(opened);
                }
                let pause = servers.timing.retry_unknown_after;
                tokio::time::sleep(pause.saturating_sub(sent_at.elapsed())).await;
            }
            let _leasing = connection.leasing.lock().await;
            if connection.renewal().asking.is_some()
                || connection
                    .newest_of(opened.clone())
                    .holds_other_than(&tokens)
            {
                continue;
            }
            match self.lease_and_renew(servers, connection, &opened).await {
                Ok(Asked::Use(tokens)) => opened.tokens = Some(tokens),
                Ok(Asked::NotNow) => {}
                // The sign-in is over, but its last access token works to its end.
                Ok(Asked::MustReconnect) if usable => return Ok(opened),
                Ok(Asked::MustReconnect) => {
                    connection.forget();
                    return Err(McpFailure::reconnect_required().into());
                }
                Err(Leasing::Held) if !usable && started.elapsed() < servers.timing.held_limit => {
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(5));
                }
                Err(_) if usable => return Ok(opened),
                Err(Leasing::Held) => {
                    return Err(McpFailure::renewal_failed(
                        "another process is still renewing the sign-in of this MCP server; try again",
                    )
                    .into());
                }
                Err(Leasing::Stopped(stop)) => {
                    if !stop.palladin_is_unavailable() {
                        connection.forget();
                    }
                    return Err(stop);
                }
            }
        }
    }

    async fn lease_and_renew(
        &self,
        servers: &McpServers,
        connection: &Arc<Connection>,
        opened: &Opened,
    ) -> Result<Asked, Leasing> {
        let keys = opened.access.state_keys.clone();
        let keys = keys.ok_or_else(|| Stop::from(McpFailure::invalid_package()))?;
        let own = connection.renewal().lease_token.clone();
        let leased_at = Instant::now();
        let (vault_id, entry_id) = ids(&keys.scope);
        let leased = self
            .api
            .lease_mcp_refresh(&vault_id, &entry_id, own.as_deref())
            .await;
        let now = self.palladin_time();
        let McpRefreshLease {
            lease_token,
            expires_at,
            state_revision,
            state_key_version,
            token_state,
        } = match leased {
            Ok(lease) => lease,
            Err(ApiError::McpRejected(McpRejection::LeaseHeld { .. })) => {
                return Err(Leasing::Held);
            }
            Err(ApiError::McpRejected(McpRejection::ReconnectRequired)) => {
                return Ok(Asked::MustReconnect);
            }
            Err(error) => return Err(Stop::from(error).into()),
        };
        let lease = Lease {
            token: lease_token.into(),
            expires: Deadline::at(&expires_at, now),
        };
        connection.renewal().lease_token = Some(Arc::clone(&lease.token));
        let stored_revision = match state_revision.as_deref() {
            Some(text) => revision(Some(text)).map_err(Leasing::Stopped)?,
            None => 0,
        };
        let Some(envelope) = token_state else {
            return Ok(Asked::MustReconnect);
        };
        let stored = keys
            .open(&envelope, stored_revision)
            .map_err(Stop::from)?
            .filter(|_| state_key_version == keys.version)
            .ok_or_else(|| Stop::from(McpFailure::mismatched_connection()))?;
        let stored = Arc::new(stored);
        if stored_revision < connection.newest_state() {
            return Err(Stop::from(McpFailure::invalid_package()).into());
        }
        if opened.holds_other_than(&stored) {
            // Somebody else renewed or signed in again; the caller looks at these tokens.
            connection.use_stored(&stored);
            return Ok(Asked::Use(stored));
        }
        if stored.text("refreshToken").is_none()
            || connection.renewal().over == Some(stored_revision)
        {
            let reason = McpReconnectReason::InvalidGrant {
                state_revision: &stored_revision.to_string(),
                lease_token: &lease.token,
            };
            // Without this report the next caller finds the same state and reports it.
            let _ = self
                .api
                .report_mcp_reconnect_required(&vault_id, &entry_id, &reason)
                .await;
            return Ok(Asked::MustReconnect);
        }
        let repeated = connection
            .renewal()
            .unknown
            .as_ref()
            .is_some_and(|unknown| unknown.revision == stored_revision);
        let renewal = Renewal {
            api: Arc::clone(&self.api),
            network: self.mcp_network.clone(),
            connection: Arc::clone(connection),
            keys,
            tokens: stored,
            lease,
            leased_at,
            repeated,
            timing: servers.timing,
            now,
        };
        let (done, asking) = watch::channel(());
        connection.renewal().asking = Some(asking.clone());
        let (settled, outcome) = tokio::sync::oneshot::channel();
        servers.keep_until_exit(tokio::spawn(async move {
            let (asked, unsaved) = renewal.ask_provider().await;
            renewal.connection.renewal().asking = None;
            drop(done);
            let _ = settled.send(asked);
            if let Some(unsaved) = unsaved {
                renewal.save(unsaved).await;
            }
        }));
        Ok(outcome.await.unwrap_or(Asked::NotNow))
    }

    /// Renews sign-ins of this process that would otherwise end unused.
    pub async fn keep_mcp_servers_alive(&self, servers: &McpServers) -> Result<(), RuntimeError> {
        self.begin_operation(RuntimeOperation::McpTools)?;
        self.share_clock(servers);
        for (server, vault, connection) in servers.connections_of(&self.profile.identity_id) {
            // One server that cannot be renewed now must not stop the others.
            if let Ok(opened) = self
                .current_mcp_access(&connection, &server, vault.as_deref())
                .await
            {
                let _ = self
                    .with_fresh_tokens(servers, &connection, opened, Why::KeepAlive)
                    .await;
            }
        }
        self.ensure_authorized()
    }

    /// Tells the members that an API key does not work. Nothing depends on the answer.
    pub(super) async fn report_rejected_key(&self, opened: &Opened) {
        let Some(key_revision) = opened.access.key_revision.as_deref() else {
            return;
        };
        let (vault_id, entry_id) = ids(&opened.target.scope);
        let reason = McpReconnectReason::CredentialRejected { key_revision };
        let _ = self
            .api
            .report_mcp_reconnect_required(&vault_id, &entry_id, &reason)
            .await;
    }
}

enum Leasing {
    /// Another process has the lease.
    Held,
    Stopped(Stop),
}

impl From<Stop> for Leasing {
    fn from(stop: Stop) -> Self {
        Self::Stopped(stop)
    }
}

impl McpFailure {
    fn renewal_failed(message: &str) -> Self {
        Self::new("upstream-unauthorized", message)
    }
}

impl RenewalMemory {
    fn refusal(&self) -> Option<Stop> {
        let (again, _, refusal) = self.refused.as_ref()?;
        (!again.passed()).then(|| refusal.stop())
    }

    fn refuse(&mut self, refusal: Refusal, first_wait: Duration) {
        let wait = self
            .refused
            .as_ref()
            .map_or(first_wait, |(_, wait, _)| (*wait * 2).min(MAX_REFUSAL_WAIT));
        self.refused = Some((Deadline::after(wait), wait, refusal));
    }

    /// Other tokens are stored, so what happened to the old ones does not matter any more.
    pub(super) fn start_again(&mut self) {
        self.unsaved = None;
        self.unknown = None;
        self.refused = None;
    }
}

impl Refusal {
    fn stop(self) -> Stop {
        match self {
            Self::Provider { client: false } => McpFailure::renewal_failed(
                "the sign-in of this MCP server could not be renewed now; try again later",
            ),
            Self::Provider { client: true } => McpFailure::renewal_failed(
                "the sign-in server refused Palladin as a client; if this repeats, a member should reconnect this MCP server in Palladin",
            ),
            Self::Unreachable(code) => McpFailure::new(
                code,
                "the sign-in server of this MCP server could not be used; try again later",
            ),
        }
        .into()
    }
}

impl Renewal {
    async fn ask_provider(&self) -> (Asked, Option<Unsaved>) {
        let endpoint = discover_token_endpoint(&self.network, &self.keys.issuer).await;
        let sent_at = Instant::now();
        let granted = match endpoint {
            Ok(endpoint) => {
                let request = RefreshRequest {
                    client_id: self.tokens.text("clientId").unwrap_or_default(),
                    client_secret: self.tokens.text("clientSecret"),
                    auth_method: self
                        .keys
                        .registered
                        .as_ref()
                        .filter(|(id, _)| self.tokens.text("clientId") == Some(id))
                        .map(|(_, method)| method.as_str()),
                    refresh_token: self.tokens.text("refreshToken").unwrap_or_default(),
                    resource: &self.keys.resource,
                };
                refresh(&self.network, &endpoint, &request).await
            }
            Err(error) => Err(RefreshFailure::NotSent(error)),
        };
        let failure = match granted {
            Ok(grant) => match self.keys.renewed(&self.tokens, &grant, self.now) {
                Ok((envelope, tokens)) => {
                    let unsaved = Unsaved {
                        tokens: Arc::new(tokens),
                        envelope: Arc::new(envelope),
                    };
                    self.connection.use_unsaved(unsaved.clone());
                    let tokens = Arc::clone(&unsaved.tokens);
                    return (Asked::Use(tokens), Some(unsaved));
                }
                // Tokens that no state can hold are as good as a lost answer.
                Err(_) => RefreshFailure::Unknown,
            },
            Err(failure) => failure,
        };
        let refusal = match failure {
            RefreshFailure::Unknown if !self.repeated => {
                self.hold_lease(sent_at);
                return (Asked::NotNow, None);
            }
            RefreshFailure::InvalidGrant | RefreshFailure::Unknown => {
                self.report_invalid_grant().await;
                return (Asked::MustReconnect, None);
            }
            // The provider dropped the registration. A client document at an `https:` address
            // may only have been out of reach for a moment.
            RefreshFailure::Refused { client: true } if !self.has_client_document() => {
                self.report_invalid_grant().await;
                return (Asked::MustReconnect, None);
            }
            RefreshFailure::Refused { client } => Refusal::Provider { client },
            RefreshFailure::NotSent(error) => Refusal::Unreachable(error.code()),
        };
        self.connection
            .renewal()
            .refuse(refusal, self.timing.first_refusal_wait);
        (Asked::NotNow, None)
    }

    fn has_client_document(&self) -> bool {
        self.tokens
            .text("clientId")
            .is_some_and(|id| id.starts_with("https://"))
    }

    async fn report_invalid_grant(&self) {
        let (vault_id, entry_id) = ids(&self.keys.scope);
        let reason = McpReconnectReason::InvalidGrant {
            state_revision: &self.tokens.revision.to_string(),
            lease_token: &self.lease.token,
        };
        // Without this report the next holder of the lease gets the same answer and reports it.
        let _ = self
            .api
            .report_mcp_reconnect_required(&vault_id, &entry_id, &reason)
            .await;
        let mut renewal = self.connection.renewal();
        renewal.unknown = None;
        renewal.over = Some(self.tokens.revision);
    }

    fn holder(&self) -> Holder {
        Holder {
            api: Arc::clone(&self.api),
            connection: Arc::clone(&self.connection),
            scope: self.keys.scope,
            revision: self.tokens.revision,
            lease: self.lease.clone(),
            end: self.leased_at + self.timing.save_limit,
            extend_before_expiry: self.timing.extend_before_expiry,
        }
    }

    /// The renewed tokens are lost, and the provider took the refresh token of the stored ones.
    fn abandon(&self, unsaved: &Unsaved) {
        let spent = unsaved.tokens.text("refreshToken") != self.tokens.text("refreshToken");
        self.connection.abandon();
        if spent {
            self.connection.renewal().over = Some(self.tokens.revision);
        }
    }

    /// Keeps other processes from sending a refresh token that may be used already.
    fn hold_lease(&self, sent_at: Instant) {
        let held = CancellationToken::new();
        let mut holder = self.holder();
        self.connection.renewal().unknown = Some(Unknown {
            revision: self.tokens.revision,
            sent_at,
            _held: held.clone().drop_guard(),
        });
        tokio::spawn(async move {
            tokio::select! {
                () = held.cancelled() => {}
                () = async { while holder.extend_in_time().await {} } => {}
            }
        });
    }

    /// Repeats the save until Palladin has the tokens, refuses them for good, or the lease
    /// cannot be kept any longer.
    async fn save(&self, unsaved: Unsaved) {
        let (vault_id, entry_id) = ids(&self.keys.scope);
        let expected = (self.tokens.revision > 0).then(|| self.tokens.revision.to_string());
        let end = self.leased_at + self.timing.save_limit;
        let mut holder = self.holder();
        let mut backoff = self.timing.first_backoff;
        loop {
            let saved = self
                .api
                .save_mcp_token_state(
                    &vault_id,
                    &entry_id,
                    &holder.lease.token,
                    expected.as_deref(),
                    &unsaved.envelope,
                )
                .await;
            let wait = match saved {
                Ok(()) => return self.connection.saved(&unsaved),
                Err(ApiError::McpRejected(McpRejection::RateLimited {
                    retry_after_seconds,
                })) => Duration::from_secs(retry_after_seconds),
                Err(ApiError::Transport | ApiError::Http(500..=599)) => {
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    backoff
                }
                // Somebody else has the sign-in now, or this Agent has no access any more.
                Err(_) => return self.abandon(&unsaved),
            };
            let next = Instant::now() + wait;
            if next >= end {
                return self.abandon(&unsaved);
            }
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = async { while holder.extend_in_time().await {} std::future::pending().await } => {}
            }
        }
    }
}

/// Extends one lease with its own token.
struct Holder {
    api: Arc<ApiClient>,
    connection: Arc<Connection>,
    scope: McpEntryScope,
    /// The stored state that the lease is about.
    revision: u64,
    lease: Lease,
    end: Instant,
    extend_before_expiry: Duration,
}

impl Holder {
    /// Waits until the lease ends soon and extends it. `false` when it cannot be extended.
    async fn extend_in_time(&mut self) -> bool {
        let wait = self
            .lease
            .expires
            .remaining()
            .saturating_sub(self.extend_before_expiry)
            .max(Duration::from_millis(50));
        if Instant::now() + wait >= self.end {
            return false;
        }
        tokio::time::sleep(wait).await;
        let (vault_id, entry_id) = ids(&self.scope);
        let extended = self
            .api
            .lease_mcp_refresh(&vault_id, &entry_id, Some(&self.lease.token))
            .await;
        match extended {
            Ok(lease) => {
                // Another token means that the lease had ended and is taken anew. It is of use
                // only while nobody changed the state in between.
                let now = self
                    .api
                    .palladin_time()
                    .unwrap_or_else(OffsetDateTime::now_utc);
                self.lease = Lease {
                    token: lease.lease_token.into(),
                    expires: Deadline::at(&lease.expires_at, now),
                };
                self.connection.renewal().lease_token = Some(Arc::clone(&self.lease.token));
                lease.state_revision == (self.revision > 0).then(|| self.revision.to_string())
            }
            // Palladin may be back before somebody else takes the lease.
            Err(ApiError::Transport | ApiError::Http(500..=599)) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                true
            }
            Err(ApiError::McpRejected(McpRejection::RateLimited {
                retry_after_seconds,
            })) => {
                tokio::time::sleep(Duration::from_secs(retry_after_seconds)).await;
                true
            }
            _ => false,
        }
    }
}

fn ids(scope: &McpEntryScope) -> (String, String) {
    (scope.vault_id.to_string(), scope.entry_id.to_string())
}
