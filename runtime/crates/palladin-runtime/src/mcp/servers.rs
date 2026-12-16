//! What one process keeps about its MCP servers between calls. It lives in memory only, for at
//! most as long as Palladin allowed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use palladin_api::McpAccessResponse;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::access::{McpAccess, McpTarget, ProtectedLiterals};
use super::{McpFailure, Stop};
use crate::RuntimeSession;

/// How soon Palladin is asked again after it could not be reached.
const UNAVAILABLE_RETRY: Duration = Duration::from_secs(30);

/// A moment after a wait that neither a suspended machine nor a changed clock can extend.
#[derive(Clone, Copy)]
struct Deadline {
    running: Instant,
    clock: SystemTime,
}

impl Deadline {
    fn after(wait: Duration) -> Self {
        Self {
            running: Instant::now() + wait,
            clock: SystemTime::now() + wait,
        }
    }

    /// `text` and `now` are both times of Palladin's clock.
    fn at(text: &str, now: OffsetDateTime) -> Self {
        let wait = OffsetDateTime::parse(text, &Rfc3339)
            .ok()
            .and_then(|at| Duration::try_from(at - now).ok())
            .unwrap_or_default();
        Self::after(wait.min(MAX_WAIT))
    }

    fn passed(self) -> bool {
        Instant::now() >= self.running || SystemTime::now() >= self.clock
    }
}

/// The longest time without Palladin that the contract knows.
const MAX_WAIT: Duration = Duration::from_secs(60 * 60);

/// Opened access to one server, shared by the calls that run at the same time.
#[derive(Clone)]
pub(super) struct Opened {
    pub(super) target: Arc<McpTarget>,
    pub(super) access: Arc<McpAccess>,
    recheck_after: Deadline,
    offline_until: Deadline,
    /// Palladin could not be asked when it should have been.
    pub(super) offline: bool,
}

impl Opened {
    fn new(
        target: Arc<McpTarget>,
        access: McpAccess,
        response_times: (&str, &str),
        now: OffsetDateTime,
    ) -> Self {
        Self {
            target,
            access: Arc::new(access),
            recheck_after: Deadline::at(response_times.0, now),
            offline_until: Deadline::at(response_times.1, now),
            offline: false,
        }
    }

    fn may_be_used_offline(&self) -> bool {
        !self.offline_until.passed() && !self.access.counts_uses
    }
}

#[derive(Default)]
struct Memory {
    opened: Option<Opened>,
    /// Outlives the material, so that Palladin cannot go back to older one in between.
    newest: Option<(String, super::access::Revisions)>,
}

#[derive(Default)]
pub(super) struct Connection {
    memory: Mutex<Memory>,
    /// Parallel calls wait for one question to Palladin instead of asking it each.
    asking: tokio::sync::Mutex<()>,
}

/// The Agent's identity, the server as the caller named it, and its Vault if it was named.
type ServerKey = (String, String, Option<String>);

/// The MCP servers a process works with and the secrets it released to the model itself.
#[derive(Default)]
pub struct McpServers {
    connections: Mutex<HashMap<ServerKey, Arc<Connection>>>,
    released: Mutex<ProtectedLiterals>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl McpServers {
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
    fn opened(&self) -> Option<Opened> {
        locked(&self.memory).opened.clone()
    }

    /// Keeps the material unless it is older than what this process already saw.
    fn keep(&self, opened: Opened) -> Result<Opened, Stop> {
        let mut memory = locked(&self.memory);
        let access = &opened.access;
        if let Some((grant_id, revisions)) = &memory.newest
            && access
                .revisions
                .went_back_from(revisions, *grant_id == access.grant_id)
        {
            memory.opened = None;
            return Err(McpFailure::invalid_package().into());
        }
        memory.newest = Some((access.grant_id.clone(), access.revisions));
        memory.opened = Some(opened.clone());
        Ok(opened)
    }

    pub(super) fn forget(&self) {
        locked(&self.memory).opened = None;
    }
}

impl RuntimeSession<'_> {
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
                && opened.access.has_credential(self.palladin_time())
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

    /// After the server rejected the credential of `rejected`: newer access, or the same when
    /// Palladin has none.
    pub(super) async fn renewed_mcp_access(
        &self,
        connection: &Connection,
        rejected: &Opened,
    ) -> Result<Opened, Stop> {
        let _asking = connection.asking.lock().await;
        if let Some(opened) = connection
            .opened()
            .filter(|opened| !opened.access.same_credential(&rejected.access))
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
        for _ in 0..2 {
            let response = self.fetch_mcp_access(&target, !has_usable).await?;
            let McpAccessResponse {
                recheck_after,
                offline_until,
                ..
            } = &response;
            let times = (recheck_after.clone(), offline_until.clone());
            if let Some(access) = self.open_mcp_material(&target, response).await? {
                let now = self.palladin_time();
                return connection.keep(Opened::new(target, access, (&times.0, &times.1), now));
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
