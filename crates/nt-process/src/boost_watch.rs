//! Boosted threads whose own processor time has to be looked at.
//!
//! A boost ends with the thread's quantum. The time spent on a thread's calls is charged when they
//! are answered, but a thread that only computes makes none, and would keep its boost. While a
//! boost is outstanding, its owner samples the thread's run time.

use super::ThreadId;
use alloc::vec::Vec;

/// The time between two samples of a thread that runs.
pub const BOOST_SAMPLE_100NS: u64 = 100_000;
/// A thread that got no processor time is sampled less and less often, up to this interval.
pub const BOOST_SAMPLE_MAX_100NS: u64 = 10_000_000;

#[derive(Clone, Copy)]
struct Row {
    tid: ThreadId,
    runtime_100ns: Option<u64>,
    interval_100ns: u64,
    due_100ns: u64,
}

pub struct BoostWatch {
    rows: Vec<Row>,
}

impl BoostWatch {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    pub fn watches(&self, tid: ThreadId) -> bool {
        self.rows.iter().any(|row| row.tid == tid)
    }

    /// Watch a boosted thread. Without memory it keeps the boost until one of its calls ends it.
    pub fn watch(&mut self, tid: ThreadId, now_100ns: u64) {
        if self.watches(tid) || self.rows.try_reserve(1).is_err() {
            return;
        }
        self.rows.push(Row {
            tid,
            runtime_100ns: None,
            interval_100ns: BOOST_SAMPLE_100NS,
            due_100ns: now_100ns.saturating_add(BOOST_SAMPLE_100NS),
        });
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.rows.iter().map(|row| row.due_100ns).min()
    }

    /// A thread to sample now. Each one that is due must be answered with `observe` or `forget`.
    pub fn due(&self, now_100ns: u64) -> Option<ThreadId> {
        self.rows.iter().find(|row| row.due_100ns <= now_100ns).map(|row| row.tid)
    }

    /// The thread has run for `runtime_100ns` in all. Returns the time since the last sample.
    pub fn observe(&mut self, tid: ThreadId, runtime_100ns: u64, now_100ns: u64) -> u64 {
        let Some(row) = self.rows.iter_mut().find(|row| row.tid == tid) else { return 0 };
        let ran = row.runtime_100ns.map_or(0, |last| runtime_100ns.saturating_sub(last));
        row.interval_100ns = if ran == 0 && row.runtime_100ns.is_some() {
            row.interval_100ns.saturating_mul(2).min(BOOST_SAMPLE_MAX_100NS)
        } else {
            BOOST_SAMPLE_100NS
        };
        row.runtime_100ns = Some(runtime_100ns);
        row.due_100ns = now_100ns.saturating_add(row.interval_100ns);
        ran
    }

    /// The boost is over, or the thread waits: its next wake brings it back.
    pub fn forget(&mut self, tid: ThreadId) {
        self.rows.retain(|row| row.tid != tid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_thread_is_charged_with_the_time_between_two_samples() {
        let mut watch = BoostWatch::new();
        assert_eq!(watch.next_deadline(), None);
        watch.watch(7, 1_000);
        watch.watch(7, 90_000);
        assert_eq!(watch.next_deadline(), Some(101_000));
        assert_eq!(watch.due(100_999), None);
        assert_eq!(watch.due(101_000), Some(7));
        assert_eq!(watch.observe(7, 500_000, 101_000), 0, "the first sample has nothing before it");
        assert_eq!(watch.due(101_000), None);
        assert_eq!(watch.observe(7, 560_000, 201_000), 60_000);
        assert_eq!(watch.next_deadline(), Some(301_000));
    }

    #[test]
    fn a_thread_without_processor_time_is_sampled_less_often() {
        let mut watch = BoostWatch::new();
        watch.watch(7, 0);
        watch.observe(7, 10, 0);
        assert_eq!(watch.next_deadline(), Some(BOOST_SAMPLE_100NS));
        watch.observe(7, 10, 0);
        assert_eq!(watch.next_deadline(), Some(2 * BOOST_SAMPLE_100NS));
        for _ in 0..10 { watch.observe(7, 10, 0); }
        assert_eq!(watch.next_deadline(), Some(BOOST_SAMPLE_MAX_100NS));
        watch.observe(7, 20, 0);
        assert_eq!(watch.next_deadline(), Some(BOOST_SAMPLE_100NS));
    }

    #[test]
    fn a_forgotten_thread_arms_nothing() {
        let mut watch = BoostWatch::new();
        watch.watch(7, 0);
        watch.watch(8, 50);
        watch.forget(7);
        assert!(!watch.watches(7) && watch.watches(8));
        assert_eq!(watch.next_deadline(), Some(50 + BOOST_SAMPLE_100NS));
        assert_eq!(watch.observe(7, 1, 1), 0);
    }
}
