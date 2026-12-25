//! When a retained work list should next run.
//!
//! The list runs at most once in a set delay. Work that appears after an idle spell is due from
//! when it is first seen, not from the time the last pass left behind: that time can be minutes
//! old, and the timer census would report the difference as lateness.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Debug)]
pub struct WorkDeadline {
    next: AtomicU64,
    idle: AtomicBool,
}

impl WorkDeadline {
    pub const fn new() -> Self {
        Self { next: AtomicU64::new(0), idle: AtomicBool::new(true) }
    }

    /// The deadline of the work outstanding at `now`, or `None` while there is none.
    pub fn observe(&self, outstanding: bool, now: u64) -> Option<u64> {
        if !outstanding {
            self.idle.store(true, Ordering::Release);
            return None;
        }
        if self.idle.swap(false, Ordering::AcqRel) {
            self.next.fetch_max(now, Ordering::AcqRel);
        }
        Some(self.next.load(Ordering::Acquire))
    }

    /// Run at `time` even if the last pass asked for a later one.
    pub fn run_at(&self, time: u64) {
        self.next.store(time, Ordering::Release);
    }
}

impl Default for WorkDeadline {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_after_an_idle_spell_is_due_from_when_it_is_seen() {
        let work = WorkDeadline::new();
        work.run_at(100);
        assert_eq!(work.observe(false, 200), None);
        assert_eq!(work.observe(true, 9_000), Some(9_000));
        assert_eq!(work.observe(true, 9_500), Some(9_000), "real lateness still counts");
    }

    #[test]
    fn work_that_comes_back_at_once_still_waits_for_the_delay() {
        let work = WorkDeadline::new();
        work.run_at(1_000);
        assert_eq!(work.observe(false, 500), None);
        assert_eq!(work.observe(true, 600), Some(1_000));
    }

    #[test]
    fn a_new_request_does_not_wait_for_the_delay() {
        let work = WorkDeadline::new();
        assert_eq!(work.observe(true, 10), Some(10));
        work.run_at(1_000);
        work.run_at(50);
        assert_eq!(work.observe(true, 60), Some(50));
    }
}
