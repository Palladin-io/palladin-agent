//! What one process keeps about its MCP servers between calls. It lives in memory only, for at
//! most as long as Palladin allowed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use palladin_api::McpAccessResponse;
use palladin_crypto::mcp_objects::McpDocument;
use palladin_mcp_upstream::{AnswerBudget, Network};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use super::access::{McpAccess, McpTarget, ProtectedLiterals, Revisions};
use super::publish::Listed;
use super::renewal::{RenewalMemory, Tokens, Unsaved};
use super::{McpFailure, Stop};
use crate::RuntimeSession;

/// It has to be more than one complete tool list, the largest answer there is. Parsed, the densest
/// JSON takes some 40 times its size, so eight such lists or results at once stay under 400 MB.
/// Ordinary answers of a few kilobytes never wait.
const MAX_ANSWER_BYTES_TOGETHER: usize = 10 * 1024 * 1024;
/// What one server may hold of that. It is one complete tool list; the rest is for the others.
const MAX_ANSWER_BYTES_OF_ONE: usize = 8 * 1024 * 1024;
/// How soon Palladin is asked again after it could not be reached.
const UNAVAILABLE_RETRY: Duration = Duration::from_secs(30);

/// Time since an arbitrary start. It also passes while the machine sleeps, and nobody can set it.
fn continuous_now() -> Duration {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        const CLOCK: nix::time::ClockId = nix::time::ClockId::CLOCK_BOOTTIME;
        // On macOS this one counts sleep, unlike `Instant`.
        #[cfg(not(target_os = "linux"))]
        const CLOCK: nix::time::ClockId = nix::time::ClockId::CLOCK_MONOTONIC;
        // Without a clock every deadline has passed.
        nix::time::clock_gettime(CLOCK).map_or(Duration::MAX, Duration::from)
    }
    #[cfg(not(unix))]
    {
        static START: std::sync::LazyLock<std::time::Instant> =
            std::sync::LazyLock::new(std::time::Instant::now);
        START.elapsed()
    }
}

/// The end of a wait that a suspended machine or a changed clock cannot move.
#[derive(Clone, Copy)]
pub(super) struct Deadline(Duration);

impl Deadline {
    pub(super) fn after(wait: Duration) -> Self {
        Self(continuous_now().saturating_add(wait))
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
        self.0.saturating_sub(continuous_now())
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

/// The part of the answer budget that one server may take.
struct AnswerShare(AnswerBudget);

impl Default for AnswerShare {
    fn default() -> Self {
        Self(AnswerBudget::new(MAX_ANSWER_BYTES_OF_ONE))
    }
}

#[derive(Default)]
pub(super) struct Connection {
    memory: Mutex<Memory>,
    answers: AnswerShare,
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
    /// What a lease must last longer than the request to the provider.
    pub(super) lease_margin: Duration,
    pub(super) first_backoff: Duration,
    pub(super) first_refusal_wait: Duration,
    /// How long a call waits for another process: its provider timeout and its lease.
    pub(super) held_limit: Duration,
    /// How long a new sign-in waits for the lease before its code gets too old.
    pub(super) code_limit: Duration,
    /// For the user to sign in, and for an Agent that fills in the form.
    pub(super) sign_in_limit: Duration,
    pub(super) agent_sign_in_limit: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            retry_unknown_after: Duration::from_secs(30),
            save_limit: Duration::from_secs(10 * 60),
            extend_before_expiry: Duration::from_secs(20),
            lease_margin: Duration::from_secs(5),
            first_backoff: Duration::from_secs(1),
            first_refusal_wait: Duration::from_secs(30),
            held_limit: Duration::from_secs(80),
            code_limit: Duration::from_secs(60),
            sign_in_limit: Duration::from_secs(5 * 60),
            agent_sign_in_limit: Duration::from_secs(10 * 60),
        }
    }
}

/// The Agent's identity, the Vault and the Entry. One server under several names must have one
/// memory, or two names could renew its sign-in at the same time.
type ServerKey = (String, Uuid, Uuid);

/// The MCP servers a process works with and the secrets it released to the model itself.
pub struct McpServers {
    connections: Mutex<HashMap<ServerKey, Arc<Connection>>>,
    /// Which Vault and Entry a label meant when it was last resolved, for each identity.
    labels: Mutex<HashMap<(String, String), (Uuid, Uuid)>>,
    /// Held by the first question about a server, until its name is known.
    meeting: tokio::sync::Mutex<()>,
    /// What all answers of MCP servers together may take while they are processed.
    answers: AnswerBudget,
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
            labels: Mutex::default(),
            meeting: tokio::sync::Mutex::default(),
            answers: AnswerBudget::new(MAX_ANSWER_BYTES_TOGETHER),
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

    pub(super) fn connections_of(&self, identity_id: &str) -> Vec<(ServerName, Arc<Connection>)> {
        locked(&self.connections)
            .iter()
            .filter(|((identity, _, _), _)| identity == identity_id)
            .map(|((_, vault, entry), connection)| {
                let name = ServerName {
                    server: entry.to_string(),
                    vault: Some(vault.to_string()),
                };
                (name, Arc::clone(connection))
            })
            .collect()
    }

    /// A network whose answers count against the share of this server and the budget of the process.
    pub(super) fn network(&self, network: &Network, connection: &Connection) -> Network {
        let answers = connection.answers.0.as_share_of(&self.answers);
        network.clone().with_answer_budget(answers)
    }

    /// Remembers a secret that `get_credential` gave to the model, so that no MCP server gets it.
    pub fn protect_released_secret(&self, secret: &str) {
        locked(&self.released).add(&ProtectedLiterals::new([secret]));
    }

    pub(super) fn released(&self) -> MutexGuard<'_, ProtectedLiterals> {
        locked(&self.released)
    }

    /// The memory of the server that `name` means, as far as that is known without asking.
    fn known(&self, identity_id: &str, name: &ServerName) -> Option<Arc<Connection>> {
        let (vault, entry) = match &name.vault {
            Some(vault) => (
                Uuid::try_parse(vault).ok()?,
                Uuid::try_parse(&name.server).ok()?,
            ),
            None => {
                let label = (identity_id.to_owned(), name.label());
                *locked(&self.labels).get(&label)?
            }
        };
        // Only a resolved name gets a memory, so a caller cannot fill it with invented IDs.
        let key = (identity_id.to_owned(), vault, entry);
        locked(&self.connections).get(&key).cloned()
    }

    /// Remembers what `name` meant now. A label can move to another Entry.
    fn resolved(
        &self,
        identity_id: &str,
        name: &ServerName,
        target: &McpTarget,
    ) -> Arc<Connection> {
        let (vault, entry) = (target.scope.vault_id, target.scope.entry_id);
        if name.vault.is_none() {
            let label = (identity_id.to_owned(), name.label());
            locked(&self.labels).insert(label, (vault, entry));
        }
        self.connection(identity_id, vault, entry)
    }

    fn connection(&self, identity_id: &str, vault: Uuid, entry: Uuid) -> Arc<Connection> {
        let key = (identity_id.to_owned(), vault, entry);
        Arc::clone(locked(&self.connections).entry(key).or_default())
    }
}

/// A server as a caller names it.
#[derive(Clone)]
pub(super) struct ServerName {
    /// Entry ID or label.
    pub(super) server: String,
    pub(super) vault: Option<String>,
}

impl ServerName {
    pub(super) fn new(server: &str, vault: Option<&str>) -> Self {
        Self {
            server: server.to_owned(),
            vault: vault.map(str::to_owned),
        }
    }

    /// One form for every spelling of an Entry ID, so that a caller cannot fill the memory.
    fn label(&self) -> String {
        Uuid::try_parse(&self.server).map_or_else(|_| self.server.clone(), |id| id.to_string())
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
        servers: &McpServers,
        name: &ServerName,
    ) -> Result<(Arc<Connection>, Opened), Stop> {
        let identity_id = &self.profile.identity_id;
        let fresh = |opened: &Opened| {
            !opened.recheck_after.passed()
                && !opened.offline_until.passed()
                && opened.has_credential(self.palladin_time())
        };
        let mut known = servers.known(identity_id, name);
        let remembered = |known: &Option<Arc<Connection>>| {
            let connection = known.as_ref()?;
            Some((Arc::clone(connection), connection.opened()?))
        };
        if let Some(found) = remembered(&known).filter(|(_, opened)| fresh(opened)) {
            return Ok(found);
        }
        // Parallel calls wait for one question to Palladin, also while nobody knows yet which
        // Entry the name means.
        let _meeting = if known.is_none() {
            let meeting = servers.meeting.lock().await;
            known = servers.known(identity_id, name);
            Some(meeting)
        } else {
            None
        };
        let _asking = match &known {
            Some(connection) => Some(connection.asking.lock().await),
            None => None,
        };
        let usable = match remembered(&known) {
            Some(found) if fresh(&found.1) => return Ok(found),
            found => found.filter(|(_, opened)| opened.may_be_used_offline()),
        };
        let asked = async {
            let target = self.resolve_mcp_target(&name.server, name.vault.as_deref());
            let target = Arc::new(target.await?);
            let connection = servers.resolved(identity_id, name, &target);
            let opened = self
                .open_mcp_access(&connection, target, usable.is_some())
                .await;
            if opened
                .as_ref()
                .is_err_and(|stop| !stop.palladin_is_unavailable())
            {
                connection.forget();
            }
            Ok::<_, Stop>((connection, opened?))
        };
        match asked.await {
            Err(stop) if stop.palladin_is_unavailable() => {
                let Some((connection, mut opened)) = usable else {
                    return Err(stop);
                };
                opened.offline = true;
                opened.recheck_after = Deadline::after(UNAVAILABLE_RETRY);
                locked(&connection.memory).opened = Some(opened.clone());
                Ok((connection, opened))
            }
            Err(stop) => {
                if let Some(connection) = &known {
                    connection.forget();
                }
                Err(stop)
            }
            found => found,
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
    fn a_deadline_is_bounded_and_unreadable_times_have_passed() {
        let now = OffsetDateTime::now_utc();
        let later = |seconds| {
            let at = now + time::Duration::seconds(seconds);
            Deadline::at(&at.format(&Rfc3339).expect("time"), now)
        };
        assert!(later(0).passed());
        assert!(later(-5).passed());
        assert!(Deadline::at("soon", now).passed());
        assert!(!later(60).passed());
        assert!(later(86_400).remaining() <= MAX_WAIT);
        assert!(!Deadline::after(Duration::MAX).passed());
    }

    #[test]
    fn every_spelling_of_an_entry_id_is_one_name() {
        let id = "5a5e0000-0000-4000-8000-0000000000a0";
        let label = |server: &str| ServerName::new(server, None).label();
        for spelling in [id.to_uppercase(), format!("{{{id}}}"), id.replace('-', "")] {
            assert_eq!(label(&spelling), id);
        }
        assert_eq!(label("Analytics"), "Analytics");
    }
}
