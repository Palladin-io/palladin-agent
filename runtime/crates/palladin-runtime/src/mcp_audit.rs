//! The queue of MCP tool calls that still have to reach the Palladin audit log. Every process
//! of a profile shares it. A call is written here before its result is shown, and a full queue
//! stops new calls instead of leaving them unaudited.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use palladin_api::{ApiError, McpRejection, McpToolCallEvent, McpToolCallOutcome};
use palladin_core::profiles::ProfileRepository;
use palladin_crypto::mcp_objects::McpEntryScope;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::mcp::time_ordered_uuid;
use crate::{RuntimeError, RuntimeOperation, RuntimeSession};

const MAX_QUEUED_CALLS: usize = 10_000;
const MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH: usize = 200;
/// Palladin refuses older calls, so keeping them would only fill the queue.
const MAX_AGE: time::Duration = time::Duration::days(30);
const SEND_INTERVAL: Duration = Duration::from_secs(2);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// A later time than this can only come from a changed local clock.
const MAX_POSTPONEMENT: time::Duration = time::Duration::minutes(10);

pub(crate) struct McpCallRecord {
    pub grant_id: String,
    pub tool_ref: String,
    pub outcome: McpToolCallOutcome,
    pub code: Option<&'static str>,
    pub duration_ms: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QueuedCall {
    vault_id: String,
    entry_id: String,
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
        let queued = self.load()?.iter().filter(|byte| **byte == b'\n').count();
        if queued < MAX_QUEUED_CALLS {
            Ok(())
        } else {
            Err(RuntimeError::McpAuditQueueFull)
        }
    }

    pub(crate) fn append(
        &self,
        server: &McpEntryScope,
        occurred_at: OffsetDateTime,
        record: McpCallRecord,
    ) -> Result<(), RuntimeError> {
        let occurred_at = occurred_at
            .replace_millisecond(occurred_at.millisecond())
            .map_err(|_| RuntimeError::Clock)?
            .format(&Rfc3339)
            .map_err(|_| RuntimeError::Clock)?;
        let line = serde_json::to_string(&QueuedCall {
            vault_id: server.vault_id.to_string(),
            entry_id: server.entry_id.to_string(),
            event: McpToolCallEvent {
                event_id: time_ordered_uuid()?.to_string(),
                grant_id: record.grant_id,
                outcome: record.outcome,
                tool_ref: record.tool_ref,
                occurred_at,
                duration_ms: record.duration_ms,
                code: record.code.map(str::to_owned),
                runtime: "cli".to_owned(),
                offline: false,
            },
        })
        .map_err(|_| RuntimeError::McpAuditQueueUnusable)?;
        let _lock = self.repository.acquire_transaction_lock()?;
        self.repository
            .append_mcp_audit_line(&self.identity_id, &line)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)
    }

    /// Takes the right to send for [`SEND_INTERVAL`], so that parallel processes combine their
    /// calls instead of spending one request each.
    fn claim(&self, now: OffsetDateTime) -> Result<Claim, RuntimeError> {
        let _lock = self.repository.acquire_transaction_lock()?;
        let queued = self.load()?;
        if queued.is_empty() {
            return Ok(Claim::Nothing);
        }
        if let Some(wait) = self.remaining_wait(now) {
            return Ok(Claim::Wait(wait));
        }
        // A line that does not parse was cut off or edited and cannot be reported.
        let calls = queued
            .split(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice::<QueuedCall>(line).ok())
            .collect::<Vec<_>>();
        let total = calls.len();
        let current = calls
            .into_iter()
            .filter(|call| {
                OffsetDateTime::parse(&call.event.occurred_at, &Rfc3339)
                    .is_ok_and(|occurred_at| now - occurred_at <= MAX_AGE)
            })
            .collect::<Vec<_>>();
        let expired = total - current.len();
        if expired > 0 {
            self.store(&current)?;
        }
        let mut order = BTreeMap::new();
        let mut batches: Vec<(String, String, Vec<McpToolCallEvent>)> = Vec::new();
        for call in current {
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
        let remaining = self
            .load()?
            .split(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice::<QueuedCall>(line).ok())
            .filter(|call| !reported.contains(call.event.event_id.as_str()))
            .collect::<Vec<_>>();
        self.store(&remaining)
    }

    fn load(&self) -> Result<Vec<u8>, RuntimeError> {
        self.repository
            .load_mcp_audit_queue(&self.identity_id, MAX_QUEUE_BYTES)
            .map_err(|_| RuntimeError::McpAuditQueueUnusable)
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
