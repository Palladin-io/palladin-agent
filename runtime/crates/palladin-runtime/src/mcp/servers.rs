//! What one process keeps about its MCP servers between calls. It lives in memory only, for at
//! most as long as Palladin allowed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use palladin_api::McpAccessResponse;
use palladin_crypto::mcp_objects::McpDocument;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::access::{McpAccess, McpTarget, ProtectedLiterals, Revisions};
use super::publish::Listed;
use super::renewal::{RenewalMemory, Tokens, Unsaved};
use super::{McpFailure, Stop};
use crate::RuntimeSession;

/// How soon Palladin is asked again after it could not be reached.
const UNAVAILABLE_RETRY: Duration = Duration::from_secs(30);

/// A moment after a wait that neither a suspended machine nor a changed clock can extend.
#[derive(Clone, Copy)]
pub(super) struct Deadline {
    running: Instant,
    clock: SystemTime,
}

impl Deadline {
    pub(super) fn after(wait: Duration) -> Self {
        Self {
            running: Instant::now() + wait,
            clock: SystemTime::now() + wait,
        }
    }

    /// `text` and `now` are both times of Palladin's clock.
    pub(super) fn at(text: &str, now: OffsetDateTime) -> Self {
        let wait = OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            .and_then(|at| Duration::try_from(at - now).ok())
            .unwrap_or_default();
        Self::after(wait.min(MAX_WAIT))
    }

    pub(super) fn passed(self) -> bool {
        self.remaining().is_zero()
    }

    pub(super) fn remaining(self) -> Duration {
        let running = self.running.saturating_duration_since(Instant::now());
        let clock = self.clock.duration_since(SystemTime::now());
        running.min(clock.unwrap_or_default())
    }
}

/// The longest time without Palladin that the contract knows.
const MAX_WAIT: Duration = Duration::from_secs(60 * 60);

/// Opened access to one server, shared by the calls that run at the same time.
#[derive(Clone)]
pub(super) struct Opened {
    pub(super) target: Arc<McpTarget>,
    pub(super) access: Arc<McpAccess>,
    /// `None` for a server with an API key and for one that nobody signed in to.
    pub(super) tokens: Option<Arc<Tokens>>,
    recheck_after: Deadline,
    offline_until: Deadline,
    /// Palladin could not be asked when it should have been.
    pub(super) offline: bool,
}

impl Opened {
    fn new(
        target: Arc<McpTarget>,
        (access, tokens): (McpAccess, Option<Tokens>),
        response_times: (&str, &str),
        now: OffsetDateTime,
    ) -> Self {
        Self {
            target,
            access: Arc::new(access),
            tokens: tokens.map(Arc::new),
            recheck_after: Deadline::at(response_times.0, now),
            offline_until: Deadline::at(response_times.1, now),
            offline: false,
        }
    }

    /// The revision of the tokens, zero without any.
    fn state(&self) -> u64 {
        self.tokens.as_ref().map_or(0, |tokens| tokens.revision)
    }

    fn may_be_used_offline(&self) -> bool {
        !self.offline_until.passed() && !self.access.counts_uses
    }
}

/// The newest revisions and the grant whose package they count.
type Newest = (String, Revisions);

#[derive(Default)]
struct Memory {
    opened: Option<Opened>,
    /// Outlives the material, so that Palladin cannot go back to older one in between.
    newest: Option<Newest>,
    renewal: RenewalMemory,
    /// The secrets of this and of earlier material. A server may know an old token and return it
    /// long after it was renewed.
    protected: ProtectedLiterals,
    pub(super) catalog: CatalogMemory,
}

impl Memory {
    /// Palladin still has the state before the renewal, so its answer must not bring the old
    /// tokens back.
    fn with_unsaved(&self, mut opened: Opened) -> Opened {
        if let Some(unsaved) = &self.renewal.unsaved
            && unsaved.tokens.revision == opened.state() + 1
        {
            opened.tokens = Some(Arc::clone(&unsaved.tokens));
        }
        opened
    }

    fn protect(&mut self, literals: &ProtectedLiterals) {
        self.protected.add(literals);
    }

    fn advance_to(&mut self, tokens: &Tokens) {
        if let Some((_, revisions)) = &mut self.newest {
            revisions.state = revisions.state.max(tokens.revision);
        }
    }
}

#[derive(Default)]
pub(super) struct Connection {
    memory: Mutex<Memory>,
    /// Parallel calls wait for one question to Palladin instead of asking it each.
    asking: tokio::sync::Mutex<()>,
    /// One look at the stored tokens, and one renewal, at a time.
    pub(super) leasing: tokio::sync::Mutex<()>,
}

/// What this process knows about the tools of one server.
#[derive(Default)]
pub(super) struct CatalogMemory {
    /// The catalog Palladin stores, by its revision.
    pub(super) stored: Option<(u64, Arc<McpDocument>)>,
    /// The newest list of the server that was not compared with the catalog yet.
    pub(super) listed: Option<Arc<Listed>>,
    /// Proposed or refused tool changes. Sending them again would change nothing.
    pub(super) settled_ref: Option<String>,
    pub(super) propose_after: Option<Deadline>,
}

/// The renewal part of the memory, locked for one short statement.
pub(super) struct RenewalGuard<'a>(MutexGuard<'a, Memory>);

impl std::ops::Deref for RenewalGuard<'_> {
    type Target = RenewalMemory;

    fn deref(&self) -> &RenewalMemory {
        &self.0.renewal
    }
}

impl std::ops::DerefMut for RenewalGuard<'_> {
    fn deref_mut(&mut self) -> &mut RenewalMemory {
        &mut self.0.renewal
    }
}

/// Waits that the contract names. Tests shorten them.
#[derive(Clone, Copy)]
pub(super) struct Timing {
    /// Before the one repetition after an unknown outcome.
    pub(super) retry_unknown_after: Duration,
    /// How long one lease can be extended and a save repeated.
    pub(super) save_limit: Duration,
    pub(super) extend_before_expiry: Duration,
    pub(super) first_backoff: Duration,
    pub(super) first_refusal_wait: Duration,
    /// How long a call waits for another process: its provider timeout and its lease.
    pub(super) held_limit: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            retry_unknown_after: Duration::from_secs(30),
            save_limit: Duration::from_secs(10 * 60),
            extend_before_expiry: Duration::from_secs(20),
            first_backoff: Duration::from_secs(1),
            first_refusal_wait: Duration::from_secs(30),
            held_limit: Duration::from_secs(80),
        }
    }
}

/// The Agent's identity, the server as the caller named it, and its Vault if it was named.
type ServerKey = (String, String, Option<String>);

/// The MCP servers a process works with and the secrets it released to the model itself.
pub struct McpServers {
    connections: Mutex<HashMap<ServerKey, Arc<Connection>>>,
    released: Mutex<ProtectedLiterals>,
    /// The clock of each Palladin server minus the local one. A call served from memory asks
    /// Palladin nothing and would otherwise not know it.
    clocks: Mutex<HashMap<String, i64>>,
    /// Renewals that must not end with the process.
    renewals: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub(super) timing: Timing,
    /// 0.9 to 1.1, so that Agents with the same sign-in do not all renew it at once.
    pub(super) jitter: f64,
}

impl Default for McpServers {
    fn default() -> Self {
        Self::with_timing(Timing::default())
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl McpServers {
    pub(super) fn with_timing(timing: Timing) -> Self {
        let mut random = [0_u8; 1];
        // Without randomness there is only no jitter.
        let spread = match getrandom::fill(&mut random) {
            Ok(()) => f64::from(random[0]) / 255.0,
            Err(_) => 0.5,
        };
        Self {
            connections: Mutex::default(),
            released: Mutex::default(),
            clocks: Mutex::default(),
            renewals: Mutex::default(),
            timing,
            jitter: 0.9 + 0.2 * spread,
        }
    }

    pub(super) fn keep_until_exit(&self, renewal: tokio::task::JoinHandle<()>) {
        let mut renewals = locked(&self.renewals);
        renewals.retain(|renewal| !renewal.is_finished());
        renewals.push(renewal);
    }

    /// Waits until renewed tokens are saved, at most ten minutes. A process that does not wait
    /// may lose the sign-in of a server.
    pub async fn finish_renewals(&self) {
        loop {
            let Some(renewal) = locked(&self.renewals).pop() else {
                return;
            };
            // A renewal that panicked has nothing left to save.
            let _ = renewal.await;
        }
    }

    pub(super) fn connections_of(
        &self,
        identity_id: &str,
    ) -> Vec<(String, Option<String>, Arc<Connection>)> {
        locked(&self.connections)
            .iter()
            .filter(|((identity, _, _), _)| identity == identity_id)
            .map(|((_, server, vault), connection)| {
                (server.clone(), vault.clone(), Arc::clone(connection))
            })
            .collect()
    }

    /// Remembers a secret that `get_credential` gave to the model, so that no MCP server gets it.
    pub fn protect_released_secret(&self, secret: &str) {
        locked(&self.released).add(&ProtectedLiterals::new([secret]));
    }

    pub(super) fn released(&self) -> MutexGuard<'_, ProtectedLiterals> {
        locked(&self.released)
    }

    pub(super) fn connection(
        &self,
        identity_id: &str,
        server: &str,
        vault: Option<&str>,
    ) -> Arc<Connection> {
        let key = (
            identity_id.to_owned(),
            server.to_owned(),
            vault.map(str::to_owned),
        );
        Arc::clone(locked(&self.connections).entry(key).or_default())
    }
}

impl Connection {
    pub(super) fn opened(&self) -> Option<Opened> {
        locked(&self.memory).opened.clone()
    }

    fn newest(&self) -> Option<Newest> {
        locked(&self.memory).newest.clone()
    }

    pub(super) fn newest_state(&self) -> u64 {
        self.newest().map_or(0, |(_, revisions)| revisions.state)
    }

    /// Keeps the material unless it is older than `seen`, what this process knew when it asked.
    /// `None` when a renewal of this process was saved while the answer was on its way.
    fn keep(&self, opened: Opened, seen: Option<&Newest>) -> Result<Option<Opened>, Stop> {
        let mut memory = locked(&self.memory);
        let access = &opened.access;
        let older_than = |(grant_id, revisions): &Newest| {
            access
                .revisions
                .went_back_from(revisions, *grant_id == access.grant_id)
        };
        if seen.is_some_and(older_than) {
            memory.opened = None;
            return Err(McpFailure::invalid_package().into());
        }
        if memory.newest.as_ref().is_some_and(older_than) {
            return Ok(None);
        }
        memory.newest = Some((access.grant_id.clone(), access.revisions));
        let opened = memory.with_unsaved(opened);
        for literals in opened.protected() {
            memory.protect(literals);
        }
        memory.opened = Some(opened.clone());
        Ok(Some(opened))
    }

    /// Runs one short step on what is known about the tools.
    pub(super) fn catalog<T>(&self, step: impl FnOnce(&mut CatalogMemory) -> T) -> T {
        step(&mut locked(&self.memory).catalog)
    }

    /// The next use asks Palladin again: a member changed something.
    pub(super) fn recheck(&self) {
        if let Some(opened) = &mut locked(&self.memory).opened {
            opened.recheck_after = Deadline::after(Duration::ZERO);
        }
    }

    pub(super) fn renewal(&self) -> RenewalGuard<'_> {
        RenewalGuard(locked(&self.memory))
    }

    /// What another call of this process may have learned since `opened`.
    pub(super) fn newest_of(&self, opened: Opened) -> Opened {
        let memory = locked(&self.memory);
        let newer = memory.opened.as_ref().filter(|known| {
            known.access.grant_id == opened.access.grant_id && known.state() > opened.state()
        });
        memory.with_unsaved(newer.cloned().unwrap_or(opened))
    }

    /// Tokens that somebody else saved.
    pub(super) fn use_stored(&self, stored: &Arc<Tokens>) {
        let mut memory = locked(&self.memory);
        memory.renewal.start_again();
        memory.advance_to(stored);
        memory.protect(&stored.protected);
        if let Some(opened) = &mut memory.opened {
            opened.tokens = Some(Arc::clone(stored));
        }
    }

    /// Tokens that only this process knows. They are used at once.
    pub(super) fn use_unsaved(&self, unsaved: Unsaved) {
        let mut memory = locked(&self.memory);
        memory.renewal.start_again();
        if let Some(opened) = &mut memory.opened {
            opened.tokens = Some(Arc::clone(&unsaved.tokens));
        }
        memory.protect(&unsaved.tokens.protected);
        memory.renewal.unsaved = Some(unsaved);
    }

    pub(super) fn saved(&self, unsaved: &Unsaved) {
        let mut memory = locked(&self.memory);
        memory.renewal.unsaved = None;
        memory.advance_to(&unsaved.tokens);
    }

    /// The tokens are lost. The next call reads what Palladin has.
    pub(super) fn abandon(&self) {
        let mut memory = locked(&self.memory);
        memory.renewal.unsaved = None;
        memory.opened = None;
    }

    /// The access ended, so nothing of it stays in memory.
    pub(super) fn forget(&self) {
        let mut memory = locked(&self.memory);
        memory.opened = None;
        memory.protected = ProtectedLiterals::default();
        memory.catalog = CatalogMemory::default();
    }

    /// All secrets this process had for the server, with those of `opened`.
    pub(super) fn protected(&self, opened: &Opened) -> ProtectedLiterals {
        let mut protected = locked(&self.memory).protected.clone();
        for literals in opened.protected() {
            protected.add(literals);
        }
        protected
    }
}

impl RuntimeSession<'_> {
    /// Shares Palladin's time between this session and the others of the process.
    pub(super) fn share_clock(&self, servers: &McpServers) {
        let mut clocks = locked(&servers.clocks);
        match self.api.clock_offset() {
            Some(offset) => {
                clocks.insert(self.config.host.clone(), offset);
            }
            None => {
                if let Some(offset) = clocks.get(&self.config.host) {
                    self.api.assume_clock_offset(*offset);
                }
            }
        }
    }

    /// The current access: from memory while it is fresh, otherwise from Palladin. While
    /// Palladin is away the last answer stays valid for as long as Palladin allowed.
    pub(super) async fn current_mcp_access(
        &self,
        connection: &Connection,
        server: &str,
        vault: Option<&str>,
    ) -> Result<Opened, Stop> {
        let fresh = |opened: &Opened| {
            !opened.recheck_after.passed()
                && !opened.offline_until.passed()
                && opened.has_credential(self.palladin_time())
        };
        if let Some(opened) = connection.opened().filter(fresh) {
            return Ok(opened);
        }
        let _asking = connection.asking.lock().await;
        let known = connection.opened();
        if let Some(opened) = known.clone().filter(fresh) {
            return Ok(opened);
        }
        let usable = known.filter(Opened::may_be_used_offline);
        match self
            .ask_for_mcp_access(connection, server, vault, usable.is_some())
            .await
        {
            Err(stop) if stop.palladin_is_unavailable() => {
                let Some(mut opened) = usable else {
                    return Err(stop);
                };
                opened.offline = true;
                opened.recheck_after = Deadline::after(UNAVAILABLE_RETRY);
                locked(&connection.memory).opened = Some(opened.clone());
                Ok(opened)
            }
            Err(stop) => {
                connection.forget();
                Err(stop)
            }
            opened => opened,
        }
    }

    /// After the server rejected the API key of `rejected`: newer access, or the same when
    /// Palladin has none.
    pub(super) async fn renewed_mcp_access(
        &self,
        connection: &Connection,
        rejected: &Opened,
    ) -> Result<Opened, Stop> {
        let _asking = connection.asking.lock().await;
        if let Some(opened) = connection
            .opened()
            .filter(|opened| !opened.same_credential(rejected))
        {
            return Ok(opened);
        }
        let opened = self
            .open_mcp_access(connection, Arc::clone(&rejected.target), false)
            .await;
        if opened
            .as_ref()
            .is_err_and(|stop| !stop.palladin_is_unavailable())
        {
            connection.forget();
        }
        opened
    }

    async fn ask_for_mcp_access(
        &self,
        connection: &Connection,
        server: &str,
        vault: Option<&str>,
        has_usable: bool,
    ) -> Result<Opened, Stop> {
        let target = Arc::new(self.resolve_mcp_target(server, vault).await?);
        self.open_mcp_access(connection, target, has_usable).await
    }

    /// Fetches and opens the current material. Palladin may be between two changes, so material
    /// whose parts belong to different connections is worth exactly one more read.
    async fn open_mcp_access(
        &self,
        connection: &Connection,
        target: Arc<McpTarget>,
        has_usable: bool,
    ) -> Result<Opened, Stop> {
        let mut mismatched = 0;
        while mismatched < 2 {
            let seen = connection.newest();
            let response = self.fetch_mcp_access(&target, !has_usable).await?;
            let McpAccessResponse {
                recheck_after,
                offline_until,
                ..
            } = &response;
            let times = (recheck_after.clone(), offline_until.clone());
            let Some(access) = self.open_mcp_material(&target, response).await? else {
                mismatched += 1;
                continue;
            };
            let now = self.palladin_time();
            let opened = Opened::new(Arc::clone(&target), access, (&times.0, &times.1), now);
            if let Some(opened) = connection.keep(opened, seen.as_ref())? {
                return Ok(opened);
            }
        }
        Err(McpFailure::mismatched_connection().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_passes_by_either_clock_and_is_bounded() {
        let now = OffsetDateTime::now_utc();
        let later = |seconds| {
            let at = now + time::Duration::seconds(seconds);
            Deadline::at(&at.format(&Rfc3339).expect("time"), now)
        };
        assert!(later(0).passed());
        assert!(later(-5).passed());
        assert!(Deadline::at("soon", now).passed());
        let day = later(86_400);
        assert!(!day.passed());
        assert!(day.running <= Instant::now() + MAX_WAIT);

        let slept = Deadline {
            clock: SystemTime::now() - Duration::from_secs(1),
            ..later(60)
        };
        let clock_set_back = Deadline {
            running: Instant::now(),
            ..later(60)
        };
        assert!(slept.passed() && clock_set_back.passed());
    }
}
