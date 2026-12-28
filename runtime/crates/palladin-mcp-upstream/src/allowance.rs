//! How many bytes of MCP servers one answer, and all answers of a process together, may have.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::UpstreamError;

const UNIT_BYTES: usize = 1024;
/// Other answers are read and processed within moments, unless a server sends slowly on purpose.
const MAX_WAIT: Duration = Duration::from_secs(5);

/// The bytes that answers share while they are read and processed. An answer has to fit into every
/// limit of its budget.
#[derive(Clone)]
pub struct AnswerBudget(Vec<Arc<Semaphore>>);

impl AnswerBudget {
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self(vec![Arc::new(Semaphore::new(bytes / UNIT_BYTES))])
    }

    /// For the answers of one server: they first need room in `self`, its own share, and only then
    /// take some of `all`. A server that sends slowly thus cannot hold all of it.
    #[must_use]
    pub fn as_share_of(&self, all: &Self) -> Self {
        Self(self.0.iter().chain(&all.0).map(Arc::clone).collect())
    }
}

/// What one client may still read, and what it holds of the shared budget.
pub(crate) struct Allowance {
    left: usize,
    used: usize,
    shared: Option<AnswerBudget>,
    /// One for each limit of the budget.
    held: Vec<OwnedSemaphorePermit>,
}

impl Allowance {
    pub(crate) fn new(shared: Option<AnswerBudget>) -> Self {
        Self {
            left: 0,
            used: 0,
            shared,
            held: Vec::new(),
        }
    }

    /// For small answers that are used up at once.
    pub(crate) fn of(limit: usize) -> Self {
        let mut allowance = Self::new(None);
        allowance.start(limit);
        allowance
    }

    /// Sets the limit of the next answer. One answer may have several responses.
    pub(crate) fn start(&mut self, limit: usize) {
        self.left = limit;
    }

    pub(crate) async fn take(&mut self, bytes: usize) -> Result<(), UpstreamError> {
        self.left = self
            .left
            .checked_sub(bytes)
            .ok_or(UpstreamError::ResponseTooLarge)?;
        self.used += bytes;
        let Some(shared) = &self.shared else {
            return Ok(());
        };
        let needed = self.used.div_ceil(UNIT_BYTES);
        for (index, limit) in shared.0.iter().enumerate() {
            let held = self
                .held
                .get(index)
                .map_or(0, OwnedSemaphorePermit::num_permits);
            let missing = needed.saturating_sub(held);
            if missing == 0 {
                continue;
            }
            let missing = u32::try_from(missing).map_err(|_| UpstreamError::ResponseTooLarge)?;
            let more = Arc::clone(limit).acquire_many_owned(missing);
            let more = tokio::time::timeout(MAX_WAIT, more)
                .await
                .map_err(|_| UpstreamError::Overloaded)?
                .map_err(|_| UpstreamError::Overloaded)?;
            match self.held.get_mut(index) {
                Some(held) => held.merge(more),
                None => self.held.push(more),
            }
        }
        Ok(())
    }

    pub(crate) const fn used(&self) -> usize {
        self.used
    }

    /// The answer was processed.
    pub(crate) fn release(&mut self) {
        self.used = 0;
        self.held.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn answers_share_one_budget_and_wait_for_each_other_only_briefly() {
        let budget = AnswerBudget::new(8 * UNIT_BYTES);
        let mut large = Allowance::new(Some(budget.clone()));
        large.start(usize::MAX);
        large.take(6 * UNIT_BYTES).await.expect("fits");
        let mut small = Allowance::new(Some(budget.clone()));
        small.start(usize::MAX);
        small.take(UNIT_BYTES + 1).await.expect("fits next to it");

        let mut third = Allowance::new(Some(budget.clone()));
        third.start(usize::MAX);
        let refused = third.take(UNIT_BYTES).await;
        assert!(matches!(refused, Err(UpstreamError::Overloaded)));
        let mut fourth = Allowance::new(Some(budget));
        fourth.start(usize::MAX);
        let (taken, ()) = tokio::join!(fourth.take(5 * UNIT_BYTES), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            large.release();
        });
        taken.expect("room after the release");
    }

    #[tokio::test(start_paused = true)]
    async fn one_server_cannot_hold_the_room_of_the_others() {
        let all = AnswerBudget::new(10 * UNIT_BYTES);
        let slow = AnswerBudget::new(8 * UNIT_BYTES).as_share_of(&all);
        let answer = |budget: &AnswerBudget| {
            let mut answer = Allowance::new(Some(budget.clone()));
            answer.start(usize::MAX);
            answer
        };
        let (mut list, mut result) = (answer(&slow), answer(&slow));
        list.take(6 * UNIT_BYTES).await.expect("fits");
        let refused = result.take(4 * UNIT_BYTES).await;
        assert!(matches!(refused, Err(UpstreamError::Overloaded)));

        let other = AnswerBudget::new(8 * UNIT_BYTES).as_share_of(&all);
        let mut other = answer(&other);
        other
            .take(4 * UNIT_BYTES)
            .await
            .expect("room for another server");
        list.release();
        drop(result);
        assert_eq!(all.0[0].available_permits(), 6);
    }
}
