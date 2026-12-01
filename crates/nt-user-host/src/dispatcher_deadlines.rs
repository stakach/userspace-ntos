//! Deadline values copied from canonical stores without consuming timer or wait state.

use nt_delay_execution::{Queue, TimeSnapshot};
use nt_provider_wait::ProviderTimerTable;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatcherDeadlines {
    pub delay: Option<u64>,
    pub provider_timer: Option<u64>,
}

impl DispatcherDeadlines {
    pub fn collect<E: Copy + Eq>(
        queue: &Queue<E>, timers: Option<&ProviderTimerTable>, now: TimeSnapshot,
    ) -> Self {
        Self {
            delay: queue.next_deadline(now),
            provider_timer: timers.and_then(|timers| timers.next_deadline(now)),
        }
    }

    /// Include a separately owned executor delay queue without changing provider timer order.
    pub fn with_executor_delay(mut self, executor_delay: Option<u64>) -> Self {
        self.delay = match (self.delay, executor_delay) {
            (Some(root), Some(executor)) => Some(root.min(executor)),
            (root, executor) => root.or(executor),
        };
        self
    }
}

#[cfg(test)]
#[path = "dispatcher_deadlines_tests.rs"]
mod tests;
