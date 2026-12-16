//! When a long-running server sends the audit events of MCP tool calls.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use palladin_runtime::{McpAuditReport, RuntimeError};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

const INTERVAL: Duration = Duration::from_secs(30);
const MANY: usize = 50;

/// Calls per Agent profile since its queue was last sent.
/// Two minutes of the regular interval.
const STUCK_AFTER: u32 = 4;

/// Attempts in a row that left calls behind.
#[derive(Default)]
struct Trouble(u32);

impl Trouble {
    /// Speaks up once, not every 30 seconds.
    fn note(&mut self, sent: bool) -> Option<&'static str> {
        self.0 = if sent { 0 } else { self.0.saturating_add(1) };
        (self.0 == STUCK_AFTER).then_some(
            "Note: audit records of MCP tool calls cannot be sent to Palladin; they stay queued, and calls stop when the queue is full.",
        )
    }
}

#[derive(Default)]
pub(crate) struct UnsentCalls {
    calls: Mutex<BTreeMap<String, usize>>,
    many: Notify,
    /// For each profile: one that works must not hide one that does not.
    trouble: Mutex<BTreeMap<String, Trouble>>,
    /// Every profile that made a call.
    profiles: Mutex<BTreeSet<String>>,
}

impl UnsentCalls {
    fn calls(&self) -> MutexGuard<'_, BTreeMap<String, usize>> {
        self.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn profiles(&self) -> BTreeSet<String> {
        let profiles = self.profiles.lock();
        profiles.unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn add(&self, profile: &str) {
        self.profiles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(profile.to_owned());
        let many = {
            let mut calls = self.calls();
            let count = calls.entry(profile.to_owned()).or_default();
            *count += 1;
            *count >= MANY
        };
        if many {
            self.many.notify_one();
        }
    }

    /// Sends every 30 seconds, or sooner after many calls, until `stop`.
    pub(crate) async fn send_regularly<F>(
        &self,
        stop: &CancellationToken,
        send: impl Fn(String) -> F,
    ) where
        F: Future<Output = Result<McpAuditReport, RuntimeError>>,
    {
        let mut interval = tokio::time::interval(INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                _ = interval.tick() => {}
                () = self.many.notified() => {}
            }
            self.send(&send).await;
        }
    }

    /// What cannot be sent stays queued and is tried again later or by another process.
    pub(crate) async fn send<F>(&self, send: impl Fn(String) -> F)
    where
        F: Future<Output = Result<McpAuditReport, RuntimeError>>,
    {
        let waiting = self.calls().clone();
        for (profile, count) in waiting {
            let report = send(profile.clone()).await;
            let sent = report.as_ref().is_ok_and(|report| report.complete);
            let note = self
                .trouble
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(profile.clone())
                .or_default()
                .note(sent);
            if let Some(note) = note {
                eprintln!("{note}");
            }
            let Ok(report) = report else {
                continue;
            };
            for note in report.notes() {
                eprintln!("{note}");
            }
            if report.complete {
                let mut calls = self.calls();
                let left = calls.get(&profile).map_or(0, |now| now - count);
                if left == 0 {
                    calls.remove(&profile);
                } else {
                    calls.insert(profile, left);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stuck_queue_is_mentioned_once_until_it_moves_again() {
        let mut trouble = Trouble::default();
        let notes =
            |trouble: &mut Trouble, sent: [bool; 6]| sent.map(|sent| trouble.note(sent).is_some());
        let first = [false, false, false, true, false, false];
        assert_eq!(notes(&mut trouble, [false; 6]), first);
        assert!(trouble.note(true).is_none());
        assert_eq!(notes(&mut trouble, [false; 6]), first);
    }

    #[tokio::test]
    async fn a_profile_that_works_does_not_hide_a_stuck_one() {
        let unsent = UnsentCalls::default();
        for _ in 0..STUCK_AFTER {
            unsent.add("stuck");
            unsent.add("working");
            let send = |profile: String| {
                std::future::ready(Ok(McpAuditReport {
                    complete: profile == "working",
                    ..McpAuditReport::default()
                }))
            };
            unsent.send(send).await;
        }
        let trouble = unsent.trouble.lock().expect("trouble");
        assert_eq!((trouble["stuck"].0, trouble["working"].0), (STUCK_AFTER, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn calls_are_sent_every_30_seconds_or_after_50_and_kept_until_accepted() {
        let unsent = UnsentCalls::default();
        let stop = CancellationToken::new();
        let sent = Mutex::new(Vec::new());
        let complete = std::sync::atomic::AtomicBool::new(false);
        let send = |profile: String| {
            sent.lock().expect("sent").push(profile);
            std::future::ready(Ok(McpAuditReport {
                complete: complete.load(std::sync::atomic::Ordering::Relaxed),
                ..McpAuditReport::default()
            }))
        };
        let count = || sent.lock().expect("sent").len();
        let scenario = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(count(), 0);
            unsent.add("first");
            tokio::time::sleep(Duration::from_secs(28)).await;
            assert_eq!(count(), 0);
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(count(), 1);
            // Not accepted, so it is tried again.
            complete.store(true, std::sync::atomic::Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(count(), 2);
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(count(), 2);
            for _ in 0..MANY {
                unsent.add("second");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(*sent.lock().expect("sent"), ["first", "first", "second"]);
            stop.cancel();
        };
        tokio::join!(unsent.send_regularly(&stop, send), scenario);
    }
}
