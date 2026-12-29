//! The boost of a thread whose wait ended, as in `KiDeferredReadyThread`.
//!
//! A boost puts a thread that waited ahead of the ones that run all the time. It lasts until the
//! thread has used its quantum: each quantum's end takes one level, and the foreground part at
//! once (`KiComputeNewPriority`).

use super::*;

/// A base priority from here on is time critical and keeps its full quantum.
const TIME_CRITICAL_PRIORITY: i32 = LOW_REALTIME_PRIORITY - 2;
/// `NtSetEventBoostPriority` lifts a thread at most this far.
const EVENT_PAIR_CEILING: i32 = LOW_REALTIME_PRIORITY - 3;

impl ThreadSchedulingState {
    fn refill_quantum(&mut self) {
        self.quantum = thread_quantum::full_quantum(self.quantum_reset);
    }

    /// The quantum ended: a full one again, one level down.
    pub(crate) fn end_quantum(&mut self) {
        self.refill_quantum();
        if self.priority < LOW_REALTIME_PRIORITY {
            self.priority = self.decayed_priority(1);
            self.priority_decrement = 0;
        }
    }

    /// A wait ended with `increment`. `foreground` is `PsPrioritySeparation` for a thread of a
    /// foreground process and 0 for others.
    fn after_wait(mut self, increment: i32, foreground: i32, boosts: bool) -> Self {
        if self.priority >= LOW_REALTIME_PRIORITY {
            self.refill_quantum();
            return self;
        }
        if self.base_priority >= TIME_CRITICAL_PRIORITY {
            self.refill_quantum();
        } else {
            if self.priority_decrement == 0 && increment != 0 {
                self.refill_quantum();
            }
            self.quantum -= 1;
            if self.quantum <= 0 {
                self.end_quantum();
            }
        }
        let lasting = self.base_priority + increment;
        let boosted = (lasting + foreground).min(LOW_REALTIME_PRIORITY - 1);
        if boosts && self.priority_decrement == 0 && boosted > self.priority {
            self.priority_decrement = (boosted - lasting).max(0) as i8;
            self.priority = boosted;
        }
        self
    }

    /// `NtSetEventBoostPriority` woke this thread for one that runs at `setter`.
    fn after_event_pair(mut self, setter: i32, boosts: bool) -> Self {
        if boosts && self.priority <= setter && self.priority < EVENT_PAIR_CEILING {
            let boosted = (setter + 1).min(EVENT_PAIR_CEILING);
            self.priority_decrement += (boosted - self.priority) as i8;
            self.priority = boosted;
        }
        self.quantum = self.quantum.max(4) - 1;
        self
    }
}

/// What woke a thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeBoost {
    /// The increment that the signal carried.
    Increment(u8),
    /// `NtSetEventBoostPriority` by this thread.
    EventPair(ThreadId),
}

impl ProcessManager {
    /// Apply the wake of `tid`. Returns the new priority when it changed.
    pub fn boost_woken_thread(
        &mut self,
        tid: ThreadId,
        boost: WakeBoost,
    ) -> Result<Option<i32>, u32> {
        let thread = self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?;
        let boosts = !thread.disable_boost;
        let foreground = self.process(thread.process_id).is_some_and(NtProcess::foreground);
        let state = self.thread_scheduling_state(tid)?;
        let next = match boost {
            WakeBoost::Increment(increment) => {
                let separation = self.quantum_policy
                    .filter(|_| foreground)
                    .map_or(0, |policy| i32::from(policy.priority_separation));
                state.after_wait(i32::from(increment), separation, boosts)
            }
            WakeBoost::EventPair(setter) => {
                let setter = self.thread_scheduling_state(setter)?.decayed_priority(0);
                state.after_event_pair(setter, boosts)
            }
        };
        self.threads.get_mut(&tid).unwrap().set_scheduling_state(next);
        Ok((next.priority != state.priority).then_some(next.priority))
    }

    /// Whether the thread runs above the priority it returns to.
    pub fn thread_is_boosted(&self, tid: ThreadId) -> bool {
        self.thread(tid).is_some_and(|thread| {
            thread.priority < LOW_REALTIME_PRIORITY && thread.priority > thread.base_priority
        })
    }
}

#[cfg(test)]
#[path = "thread_boost_tests.rs"]
mod tests;
