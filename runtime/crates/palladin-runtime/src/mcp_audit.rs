//! The queue of MCP tool calls that still have to reach the Palladin audit log. Every process
//! of a profile shares it. An intent is written before a call is sent and the final event before
//! its result is shown, so also a killed process leaves a record. A full or unusable queue stops
//! new calls instead of leaving them unaudited.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::Duration;

use palladin_api::{ApiError, McpRejection, McpToolCallEvent, McpToolCallOutcome};
use palladin_core::profiles::{McpCallLock, ProfileRepository};
use palladin_crypto::mcp_objects::McpEntryScope;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::mcp::time_ordered_uuid;
use crate::{RuntimeError, RuntimeOperation, RuntimeSession, generate_opaque_id};

const MAX_QUEUED_CALLS: usize = 10_000;
const MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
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
        grant_id: String,
        tool_ref: String,
        occurred_at: OffsetDateTime,
    ) -> Result<Self, RuntimeError> {
        Ok(Self {
            vault_id: server.vault_id.to_string(),
            entry_id: server.entry_id.to_string(),
            event: McpToolCallEvent {
                event_id: time_ordered_uuid()?.to_string(),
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
                offline: false,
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
        expired: usize,
    },
}

pub(crate) struct McpAuditQueue {
    repository: ProfileRepository,
    identity_id: String,
}

impl McpAuditQueue {
    pub(crate) fn ensure_capacity(&self) -> Result<(), RuntimeError> {
        let _lock = self.repository.acquire_transaction_lock()?;
        if self.load()?.len() < MAX_QUEUED_CALLS {
            Ok(())
        } else {
            Err(RuntimeError::McpAuditQueueFull)
        }
    }

    /// Must be on disk before the call is sent.
    pub(crate) fn write_intent(&self, record: &McpCallRecord) -> Result<(), RuntimeError> {
        let instance_id = generate_opaque_id()?;
        let _lock = self.repository.acquire_transaction_lock()?;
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
    pub(crate) fn finish(
        &self,
        record: &McpCallRecord,
        outcome: McpToolCallOutcome,
        code: Option<&str>,
        duration_ms: Option<u32>,
    ) -> Result<(), RuntimeError> {
        let _lock = self.repository.acquire_transaction_lock()?;
        let event = McpToolCallEvent {
            outcome,
            code: code.map(str::to_owned),
            duration_ms,
            ..record.event.clone()
        };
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
            self.repository
                .remove_mcp_call_lock(&self.identity_id, &instance_id)
                .map_err(unusable)?;
        }
        Ok(())
    }

    /// Takes the right to send for [`SEND_INTERVAL`], so that parallel processes combine their
    /// calls instead of spending one request each.
    fn claim(&self, now: OffsetDateTime) -> Result<Claim, RuntimeError> {
        let _lock = self.repository.acquire_transaction_lock()?;
        let mut calls = self.load()?;
        if calls.is_empty() {
            return Ok(Claim::Nothing);
        }
        if let Some(wait) = self.remaining_wait(now) {
            return Ok(Claim::Wait(wait));
        }
        self.settle(&mut calls)?;
        let total = calls.len();
        calls.retain(|call| {
            OffsetDateTime::parse(&call.event.occurred_at, &Rfc3339)
                .is_ok_and(|occurred_at| now - occurred_at <= MAX_AGE)
        });
        let expired = total - calls.len();
        if expired > 0 {
            self.store(&calls)?;
        }
        calls.retain(|call| call.instance_id.is_none());
        if calls.is_empty() && expired == 0 {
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
        Ok(Claim::Send { batches, expired })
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

    /// The caller holds the transaction lock.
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

    fn postpone_for_limiter(&self, seconds: u64) -> Result<(), RuntimeError> {
        let _lock = self.repository.acquire_transaction_lock()?;
        self.postpone(OffsetDateTime::now_utc(), Duration::from_secs(seconds))
    }

    /// Removes reported calls and keeps what other processes added meanwhile.
    fn remove(&self, events: &[McpToolCallEvent]) -> Result<(), RuntimeError> {
        let reported = events
            .iter()
            .map(|event| event.event_id.as_str())
            .collect::<BTreeSet<_>>();
        let _lock = self.repository.acquire_transaction_lock()?;
        let mut remaining = self.load()?;
        remaining.retain(|call| !reported.contains(call.event.event_id.as_str()));
        self.store(&remaining)
    }

    /// The queued calls in order, each once: a final event takes the place of its intent. A
    /// line that does not parse was cut off or edited and cannot be reported.
    fn load(&self) -> Result<Vec<QueuedCall>, RuntimeError> {
        let lines = self
            .repository
            .load_mcp_audit_queue(&self.identity_id, MAX_QUEUE_BYTES)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
        let mut calls = Vec::<QueuedCall>::new();
        let mut positions = BTreeMap::new();
        for line in lines.split(|byte| *byte == b'\n') {
            let Ok(call) = serde_json::from_slice::<QueuedCall>(line) else {
                continue;
            };
            match positions.get(&call.event.event_id) {
                Some(&position) if call.instance_id.is_none() => calls[position] = call,
                Some(_) => {}
                None => {
                    positions.insert(call.event.event_id.clone(), calls.len());
                    calls.push(call);
                }
            }
        }
        Ok(calls)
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

    /// Sends queued tool calls, also those earlier commands could not send. Returns how many
    /// Palladin will never accept. Whatever is not sent stays queued for the next command, so a
    /// failure here never changes the outcome of a call.
    pub async fn send_mcp_audit(&self) -> Result<usize, RuntimeError> {
        if !matches!(
            self.operation,
            RuntimeOperation::McpCall | RuntimeOperation::McpRequest
        ) {
            return Err(RuntimeError::OperationAuthorizationMismatch);
        }
        self.ensure_authorized()?;
        tokio::time::timeout(SEND_TIMEOUT, self.send_claimed_mcp_audit())
            .await
            .unwrap_or(Ok(0))
    }

    async fn send_claimed_mcp_audit(&self) -> Result<usize, RuntimeError> {
        let queue = self.mcp_audit_queue()?;
        let started = std::time::Instant::now();
        let (batches, mut rejected) = loop {
            match queue.claim(OffsetDateTime::now_utc())? {
                Claim::Nothing => return Ok(0),
                Claim::Send { batches, expired } => break (batches, expired),
                // Another process is sending and may take these calls along.
                Claim::Wait(wait) if started.elapsed() + wait <= SEND_INTERVAL => {
                    tokio::time::sleep(wait).await;
                }
                Claim::Wait(_) => return Ok(0),
            }
        };
        for (vault_id, entry_id, events) in batches {
            let reported = self
                .api
                .report_mcp_tool_calls(&vault_id, &entry_id, &events)
                .await;
            match reported {
                Ok(refused) => {
                    queue.remove(&events)?;
                    rejected += refused.len();
                }
                Err(ApiError::McpRejected(McpRejection::RateLimited {
                    retry_after_seconds,
                })) => {
                    queue.postpone_for_limiter(retry_after_seconds)?;
                    break;
                }
                Err(ApiError::Transport) => break,
                // A server this Agent lost for now must not hold back the others.
                Err(_) => {}
            }
        }
        Ok(rejected)
    }
}
