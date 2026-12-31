//! When an owner that waits for another component's answer takes its next pass.

use core::sync::atomic::{AtomicU64, Ordering};

/// The next pass is due at once after a pass that moved the work, after the retry delay when
/// nothing moved, and as soon as an answer is known to have arrived.
pub(crate) struct RetryGate(AtomicU64);

impl RetryGate {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(crate) fn deadline(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn due(&self, now: u64) -> bool {
        now >= self.deadline()
    }

    pub(crate) fn wake(&self, now: u64) {
        self.0.fetch_min(now, Ordering::AcqRel);
    }

    /// A request joined the queue. An idle owner still has the deadline of its last pass, so its
    /// first request starts the gate again.
    pub(crate) fn request_added(&self, now: u64, idle: bool) {
        if idle {
            self.0.store(now, Ordering::Release);
        } else {
            self.wake(now);
        }
    }

    pub(crate) fn after_pass(&self, now: u64, moved: bool, delay: u64) {
        self.0.store(if moved { now } else { now.saturating_add(delay) }, Ordering::Release);
    }
}
