//! Which frames keep the root's service loop from running (#1163).
//!
//! Only the service loop admits a hosted thread's Call. A root frame that waits in place (a
//! kept pump's root wait, a kernel job's runner) sits above that loop. A component resumed
//! under such a frame may not park for a hosted thread: the thread could only run after the
//! frame returns, and the frame may itself be waiting for a lane the parked component blocks.

use core::sync::atomic::{AtomicU64, Ordering};

/// The number of root frames now waiting above the service loop.
pub struct ServiceLoopHolds(AtomicU64);

impl ServiceLoopHolds {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }

    /// Hold the service loop until the returned scope ends.
    #[must_use = "the service loop is held only while this scope lives"]
    pub fn enter(&self) -> ServiceLoopHold<'_> {
        self.0.fetch_add(1, Ordering::AcqRel);
        ServiceLoopHold(self)
    }

    /// Whether a component may hand the root a hosted thread to run now.
    pub fn hosted_thread_admissible(&self) -> bool { self.0.load(Ordering::Acquire) == 0 }
}

/// One waiting frame.
pub struct ServiceLoopHold<'a>(&'a ServiceLoopHolds);

impl Drop for ServiceLoopHold<'_> {
    fn drop(&mut self) { self.0.0.fetch_sub(1, Ordering::AcqRel); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hosted_thread_is_admissible_only_outside_every_waiting_frame() {
        let holds = ServiceLoopHolds::new();
        assert!(holds.hosted_thread_admissible());
        let outer = holds.enter();
        {
            let _inner = holds.enter();
            assert!(!holds.hosted_thread_admissible());
        }
        assert!(!holds.hosted_thread_admissible(), "the outer frame still waits");
        drop(outer);
        assert!(holds.hosted_thread_admissible());
    }
}
