//! The queue of MCP tool calls that still have to reach the Palladin audit log. Every process
//! of a profile shares it. An intent is written before a call is sent and the final event before
//! its result is shown, so also a killed process leaves a record. A full or unusable queue stops
//! new calls instead of leaving them unaudited.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use palladin_api::{ApiError, McpRejection, McpToolCallEvent, McpToolCallOutcome};
use palladin_core::profiles::{McpAuditLock, McpCallLock, ProfileRepository};
use palladin_crypto::mcp_call_details::McpCallDetailsEnvelope;
use palladin_crypto::mcp_objects::McpEntryScope;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{RuntimeError, RuntimeOperation, RuntimeSession, generate_opaque_id};

const MAX_QUEUED_CALLS: usize = 10_000;
/// Longer than any line this runtime writes: the sealed details take at most 16384 bytes.
const MAX_LINE_BYTES: usize = 18 * 1024;
/// How long a call may wait for another process that uses the queue.
const LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const DENIED_CODES: [&str; 3] = [
    "outside-scope",
    "catalog-approval-pending",
    "secret-in-arguments",
];
const FAILED_CODES: [&str; 10] = [
    "upstream-unauthorized",
    "upstream-error",
    "upstream-timeout",
    "upstream-unreachable",
    "upstream-redirect-rejected",
    "upstream-response-too-large",
    "upstream-input-required",
    "protected-literal-detected",
    "tool-error",
    INTERRUPTED,
];
const MAX_BATCH: usize = 200;
/// Palladin refuses older calls, so keeping them would only fill the queue.
const MAX_AGE: time::Duration = time::Duration::days(30);
const SEND_INTERVAL: Duration = Duration::from_secs(2);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// A later time than this can only come from a changed local clock.
const MAX_POSTPONEMENT: time::Duration = time::Duration::minutes(10);

/// The runtime does not know the result: the server may have run the call or never received it.
pub(crate) const INTERRUPTED: &str = "interrupted";

/// One call of this process. The same event ID joins its intent and its final event.
pub(crate) struct McpCallRecord {
    vault_id: String,
    entry_id: String,
    event: McpToolCallEvent,
    /// Held from the intent until the final event is on disk.
    running: OnceLock<(String, McpCallLock)>,
}

impl McpCallRecord {
    /// Starts as interrupted, which is what the audit log gets if nothing more is written.
    pub(crate) fn new(
        server: &McpEntryScope,
        event_id: Uuid,
        grant_id: String,
        tool_ref: String,
        encrypted_details: Option<McpCallDetailsEnvelope>,
        occurred_at: OffsetDateTime,
        offline: bool,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            vault_id: server.vault_id.to_string(),
            entry_id: server.entry_id.to_string(),
            event: McpToolCallEvent {
                event_id: event_id.to_string(),
                grant_id,
                outcome: McpToolCallOutcome::Failed,
                tool_ref,
                occurred_at: occurred_at
                    .replace_millisecond(occurred_at.millisecond())
                    .map_err(|_| RuntimeError::Clock)?
                    .format(&Rfc3339)
                    .map_err(|_| RuntimeError::Clock)?,
                duration_ms: None,
                code: Some(INTERRUPTED.to_owned()),
                runtime: "cli".to_owned(),
                offline,
                encrypted_details,
            },
            running: OnceLock::new(),
        })
    }

    pub(crate) fn event_id(&self) -> &str {
        &self.event.event_id
    }

    pub(crate) fn has_intent(&self) -> bool {
        self.running.get().is_some()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QueuedCall {
    vault_id: String,
    entry_id: String,
    /// Present on an intent: the process that made the call. Without its final event and
    /// without that process the call is reported as it stands here, interrupted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    event: McpToolCallEvent,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Schedule {
    /// Unix milliseconds of the local clock.
    next_send_at: i64,
}

/// What one process may do with the queue now.
enum Claim {
    Nothing,
    Wait(Duration),
    Send {
        /// At most [`MAX_BATCH`] calls for each server, oldest server first.
        batches: Vec<(String, String, Vec<McpToolCallEvent>)>,
        /// Damaged lines and calls that are too old, all removed from the queue.
        discarded: usize,
    },
}

/// What happened to queued calls. The caller tells the user, so nothing disappears silently.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct McpAuditReport {
    /// Damaged, too old, or refused by Palladin for good.
    pub discarded: usize,
    /// Palladin refused calls that stay in the queue.
    pub refused: bool,
    /// No call of an ended or finished operation is left in the queue.
    pub complete: bool,
}

impl McpAuditReport {
    /// What the user must know, for standard error.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.discarded > 0 {
            notes.push(format!(
                "Note: {} audit record(s) of MCP tool calls were damaged, too old or refused by Palladin and were removed.",
                self.discarded
            ));
        }
        if self.refused {
            notes.push(
                "Note: Palladin refused audit records of MCP tool calls; they stay queued."
                    .to_owned(),
            );
        }
        notes
    }
}

impl QueuedCall {
    /// The format Palladin accepts. It validates a request as a whole, so one edited line would
    /// take every other call of the request with it.
    fn is_well_formed(&self) -> bool {
        let event = &self.event;
        let code_fits = match (event.outcome, event.code.as_deref()) {
            (McpToolCallOutcome::Called, code) => code.is_none(),
            (McpToolCallOutcome::Failed, Some(code)) => FAILED_CODES.contains(&code),
            (McpToolCallOutcome::Denied, Some(code)) => DENIED_CODES.contains(&code),
            (_, None) => false,
        };
        code_fits
            && [
                &self.vault_id,
                &self.entry_id,
                &event.event_id,
                &event.grant_id,
            ]
            .iter()
            .all(|id| {
                // Only the hyphenated form; the parser takes others too.
                Uuid::try_parse(id)
                    .is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string().eq_ignore_ascii_case(id))
            })
            && event.tool_ref.len() == 22
            && URL_SAFE_NO_PAD
                .decode(&event.tool_ref)
                .is_ok_and(|reference| reference.len() == 16)
            && event.runtime == "cli"
            && event
                .duration_ms
                .is_none_or(|duration| i32::try_from(duration).is_ok())
            && event.occurred_at.ends_with('Z')
            && OffsetDateTime::parse(&event.occurred_at, &Rfc3339).is_ok()
            && event.encrypted_details.as_ref().is_none_or(|details| {
                let binding = &details.descriptor.binding;
                binding.event_id == event.event_id && binding.tool_ref == event.tool_ref
            })
    }
}

pub(crate) struct McpAuditQueue {
    repository: ProfileRepository,
    identity_id: String,
}

impl McpAuditQueue {
    /// Waits without blocking the thread and gives up after [`LOCK_TIMEOUT`], so a process that
    /// keeps the lock can delay a call but not outlast its cancellation.
    async fn lock(&self) -> Result<McpAuditLock, RuntimeError> {
        let deadline = tokio::time::Instant::now() + LOCK_TIMEOUT;
        loop {
            let lock = self
                .repository
                .try_lock_mcp_audit(&self.identity_id)
                .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
            if let Some(lock) = lock {
                return Ok(lock);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(RuntimeError::McpAuditQueueUnusable);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    pub(crate) async fn ensure_capacity(&self) -> Result<(), RuntimeError> {
        let _lock = self.lock().await?;
        if self.load()?.0.len() < MAX_QUEUED_CALLS {
            Ok(())
        } else {
            Err(RuntimeError::McpAuditQueueFull)
        }
    }

    /// Must be on disk before the call is sent.
    pub(crate) async fn write_intent(&self, record: &McpCallRecord) -> Result<(), RuntimeError> {
        let instance_id = generate_opaque_id()?;
        let _lock = self.lock().await?;
        let running = self
            .repository
            .lock_mcp_call(&self.identity_id, &instance_id)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
        self.append(record, Some(instance_id.clone()), record.event.clone())?;
        record
            .running
            .set((instance_id, running))
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)
    }

    /// Replaces the intent, if the call had one.
    pub(crate) async fn finish(
        &self,
        record: &McpCallRecord,
        outcome: McpToolCallOutcome,
        code: Option<&str>,
        duration_ms: Option<u32>,
    ) -> Result<(), RuntimeError> {
        let _lock = self.lock().await?;
        let mut event = McpToolCallEvent {
            outcome,
            code: code.map(str::to_owned),
            duration_ms,
            ..record.event.clone()
        };
        // Those arguments hold a protected value; the details never carry one, not even sealed.
        if code == Some("secret-in-arguments") {
            event.encrypted_details = None;
        }
        self.append(record, None, event)
    }

    fn append(
        &self,
        record: &McpCallRecord,
        instance_id: Option<String>,
        event: McpToolCallEvent,
    ) -> Result<(), RuntimeError> {
        let line = serde_json::to_string(&QueuedCall {
            vault_id: record.vault_id.clone(),
            entry_id: record.entry_id.clone(),
            instance_id,
            event,
        })
        .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
        self.repository
            .append_mcp_audit_line(&self.identity_id, &line)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)
    }

    /// Turns the intents of ended processes into events and returns the calls that may be sent.
    /// A process is judged only by the lock it holds: process IDs are reused, and a long call
    /// is not a lost one.
    fn settle(&self, calls: &mut [QueuedCall]) -> Result<(), RuntimeError> {
        let unusable = |_| RuntimeError::McpAuditQueueUnusable;
        let (running, ended) = self
            .repository
            .mcp_call_instances(&self.identity_id)
            .map_err(unusable)?;
        let mut changed = false;
        for call in calls.iter_mut() {
            if call
                .instance_id
                .as_ref()
                .is_some_and(|instance_id| !running.contains(instance_id))
            {
                call.instance_id = None;
                changed = true;
            }
        }
        if changed {
            self.store(calls)?;
        }
        for instance_id in ended {
            // A file that cannot be removed is judged again next time.
            let _ = self
                .repository
                .remove_mcp_call_lock(&self.identity_id, &instance_id);
        }
        Ok(())
    }

    /// Takes the right to send for [`SEND_INTERVAL`], so that parallel processes combine their
    /// calls instead of spending one request each.
    async fn claim(
        &self,
        now: OffsetDateTime,
        palladin_time: Option<OffsetDateTime>,
    ) -> Result<Claim, RuntimeError> {
        let _lock = self.lock().await?;
        let (mut calls, damaged) = self.load()?;
        if calls.is_empty() && damaged == 0 {
            return Ok(Claim::Nothing);
        }
        if let Some(wait) = self.remaining_wait(now) {
            return Ok(Claim::Wait(wait));
        }
        self.settle(&mut calls)?;
        let readable = calls.len();
        // The local clock may be wrong by years, so it never decides that a call is too old.
        if let Some(palladin_time) = palladin_time {
            calls.retain(|call| {
                OffsetDateTime::parse(&call.event.occurred_at, &Rfc3339)
                    .is_ok_and(|occurred_at| palladin_time - occurred_at <= MAX_AGE)
            });
        }
        let discarded = damaged + readable - calls.len();
        if discarded > 0 {
            self.store(&calls)?;
        }
        calls.retain(|call| call.instance_id.is_none());
        if calls.is_empty() && discarded == 0 {
            return Ok(Claim::Nothing);
        }
        let mut order = BTreeMap::new();
        let mut batches: Vec<(String, String, Vec<McpToolCallEvent>)> = Vec::new();
        for call in calls {
            let server = (call.vault_id, call.entry_id);
            let index = *order.entry(server.clone()).or_insert_with(|| {
                batches.push((server.0, server.1, Vec::new()));
                batches.len() - 1
            });
            if batches[index].2.len() < MAX_BATCH {
                batches[index].2.push(call.event);
            }
        }
        self.postpone(now, SEND_INTERVAL)?;
        Ok(Claim::Send { batches, discarded })
    }

    fn remaining_wait(&self, now: OffsetDateTime) -> Option<Duration> {
        let schedule = self
            .repository
            .load_mcp_audit_schedule(&self.identity_id)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Schedule>(&bytes).ok())?;
        let wait = schedule.next_send_at - unix_milliseconds(now);
        (wait > 0 && i128::from(wait) <= MAX_POSTPONEMENT.whole_milliseconds())
            .then(|| Duration::from_millis(wait.unsigned_abs()))
    }

    /// The caller holds the audit lock.
    fn postpone(&self, now: OffsetDateTime, delay: Duration) -> Result<(), RuntimeError> {
        let delay = i64::try_from(delay.as_millis()).unwrap_or(i64::MAX);
        let schedule = serde_json::to_vec(&Schedule {
            next_send_at: unix_milliseconds(now).saturating_add(delay),
        })
        .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
        self.repository
            .save_mcp_audit_schedule(&self.identity_id, &schedule)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)
    }

    async fn postpone_for_limiter(&self, seconds: u64) -> Result<(), RuntimeError> {
        let _lock = self.lock().await?;
        self.postpone(OffsetDateTime::now_utc(), Duration::from_secs(seconds))
    }

    /// Removes reported calls and keeps what other processes added meanwhile.
    async fn remove(&self, events: &[McpToolCallEvent]) -> Result<(), RuntimeError> {
        let reported = events
            .iter()
            .map(|event| event.event_id.as_str())
            .collect::<BTreeSet<_>>();
        let _lock = self.lock().await?;
        let (mut remaining, _) = self.load()?;
        remaining.retain(|call| !reported.contains(call.event.event_id.as_str()));
        self.store(&remaining)
    }

    /// The queued calls in order, each once: a final event takes the place of its intent. Also
    /// the number of lines that were cut off or edited and cannot be reported.
    fn load(&self) -> Result<(Vec<QueuedCall>, usize), RuntimeError> {
        let mut calls = Vec::<QueuedCall>::new();
        let mut positions = BTreeMap::new();
        let mut damaged = 0;
        self.repository
            .read_mcp_audit_queue(&self.identity_id, MAX_LINE_BYTES, |line| {
                let call = serde_json::from_slice::<QueuedCall>(line)
                    .ok()
                    .filter(QueuedCall::is_well_formed);
                let Some(call) = call else {
                    damaged += 1;
                    return;
                };
                match positions.get(&call.event.event_id) {
                    Some(&position) if call.instance_id.is_none() => calls[position] = call,
                    Some(_) => {}
                    None => {
                        positions.insert(call.event.event_id.clone(), calls.len());
                        calls.push(call);
                    }
                }
            })
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
        Ok((calls, damaged))
    }

    fn store(&self, calls: &[QueuedCall]) -> Result<(), RuntimeError> {
        let mut lines = Vec::new();
        for call in calls {
            serde_json::to_writer(&mut lines, call)
                .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
            lines.push(b'\n');
        }
        self.repository
            .replace_mcp_audit_queue(&self.identity_id, &lines)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)
    }
}

fn unix_milliseconds(time: OffsetDateTime) -> i64 {
    i64::try_from(time.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

impl RuntimeSession<'_> {
    pub(crate) fn mcp_audit_queue(&self) -> Result<McpAuditQueue, RuntimeError> {
        Ok(McpAuditQueue {
            repository: ProfileRepository::new(self.profile_root.clone())?,
            identity_id: self.profile.identity_id.clone(),
        })
    }

    /// Sends queued tool calls, also those earlier commands could not send. Whatever is not sent
    /// stays queued for the next command, so a failure here never changes the outcome of a call.
    pub async fn send_mcp_audit(&self) -> Result<McpAuditReport, RuntimeError> {
        if !matches!(
            self.operation,
            RuntimeOperation::McpTools | RuntimeOperation::McpCall | RuntimeOperation::McpRequest
        ) {
            return Err(RuntimeError::OperationAuthorizationMismatch);
        }
        self.ensure_authorized()?;
        let mut report = McpAuditReport::default();
        tokio::time::timeout(SEND_TIMEOUT, self.send_claimed_mcp_audit(&mut report))
            .await
            .unwrap_or(Ok(()))?;
        Ok(report)
    }

    async fn send_claimed_mcp_audit(
        &self,
        report: &mut McpAuditReport,
    ) -> Result<(), RuntimeError> {
        let queue = self.mcp_audit_queue()?;
        let started = std::time::Instant::now();
        let batches = loop {
            let claim = queue
                .claim(OffsetDateTime::now_utc(), self.api.palladin_time())
                .await?;
            match claim {
                Claim::Nothing => {
                    report.complete = true;
                    return Ok(());
                }
                Claim::Send { batches, discarded } => {
                    report.discarded += discarded;
                    break batches;
                }
                // Another process is sending and may take these calls along.
                Claim::Wait(wait) if started.elapsed() + wait <= SEND_INTERVAL => {
                    tokio::time::sleep(wait).await;
                }
                Claim::Wait(_) => return Ok(()),
            }
        };
        let mut full = false;
        for (vault_id, entry_id, events) in batches {
            full |= events.len() == MAX_BATCH;
            if !self
                .send_mcp_audit_batch(&queue, &vault_id, &entry_id, events, report)
                .await?
            {
                return Ok(());
            }
        }
        report.complete = !full && !report.refused;
        Ok(())
    }

    /// Returns whether another batch may follow. Palladin answers 400 for a whole request, so
    /// the batch is halved until the bad call stands alone. That call is dropped only when
    /// others of the batch were accepted: if Palladin refuses all of them, they are not the
    /// problem and stay queued.
    async fn send_mcp_audit_batch(
        &self,
        queue: &McpAuditQueue,
        vault_id: &str,
        entry_id: &str,
        events: Vec<McpToolCallEvent>,
        report: &mut McpAuditReport,
    ) -> Result<bool, RuntimeError> {
        let mut open = vec![events];
        let mut unacceptable = Vec::new();
        let mut accepted = false;
        while let Some(mut events) = open.pop() {
            let reported = self
                .api
                .report_mcp_tool_calls(vault_id, entry_id, &events)
                .await;
            match reported {
                Ok(refused) => {
                    queue.remove(&events).await?;
                    report.discarded += refused.len();
                    accepted = true;
                }
                Err(ApiError::Http(400)) if events.len() > 1 => {
                    open.push(events.split_off(events.len() / 2));
                    open.push(events);
                }
                Err(ApiError::Http(400)) => unacceptable.extend(events),
                Err(ApiError::McpRejected(McpRejection::RateLimited {
                    retry_after_seconds,
                })) => {
                    report.refused |= !unacceptable.is_empty();
                    queue.postpone_for_limiter(retry_after_seconds).await?;
                    return Ok(false);
                }
                Err(ApiError::Transport) => return Ok(false),
                // A server this Agent lost for now must not hold back the others.
                Err(_) => {
                    report.refused = true;
                    return Ok(true);
                }
            }
        }
        if accepted && !unacceptable.is_empty() {
            queue.remove(&unacceptable).await?;
            report.discarded += unacceptable.len();
        } else if !unacceptable.is_empty() {
            report.refused = true;
        }
        Ok(true)
    }
}
