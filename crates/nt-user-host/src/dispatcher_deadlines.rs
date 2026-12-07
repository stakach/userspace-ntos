//! Deadline values copied from canonical stores without consuming timer or wait state.

use nt_delay_execution::TimeSnapshot;
use nt_provider_wait::ProviderTimerTable;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatcherDeadlines {
    pub delay: Option<u64>,
    pub provider_timer: Option<u64>,
}

impl DispatcherDeadlines {
    /// `delay` is copied from the CALLS timer queue that owns every delay wait.
    pub fn collect(
        delay: Option<u64>, timers: Option<&ProviderTimerTable>, now: TimeSnapshot,
    ) -> Self {
        Self {
            delay,
            provider_timer: timers.and_then(|timers| timers.next_deadline(now)),
        }
    }
}

#[cfg(test)]
#[path = "dispatcher_deadlines_tests.rs"]
mod tests;
