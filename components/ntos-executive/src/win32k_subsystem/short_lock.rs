//! The locks that a win32k lane holds only for a moment.
//!
//! Root can stop the running lane between any two instructions to serve another thread's call,
//! and may then enter a newer lane of win32k, which must finish before the stopped one goes on.
//! Root therefore asks [`any_held`] before it stops a lane (#1282). Every such lock is of this
//! type, so that the question covers all of them (#1573).
//!
//! A holder makes no call to root. A waiter gives up the processor until the holder has run.

use super::LockPoll;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Lanes that hold a short lock or are trying to take one at this moment.
static HELD: AtomicU32 = AtomicU32::new(0);

pub(super) struct ShortLock {
    name: &'static [u8],
    taken: AtomicBool,
}

impl ShortLock {
    pub(super) const fn new(name: &'static [u8]) -> Self {
        Self { name, taken: AtomicBool::new(false) }
    }

    pub(super) fn acquire(&'static self) -> ShortLockGuard {
        let mut poll = LockPoll::new(self.name);
        loop {
            // Counted first, so that no instant exists at which the lock is taken and not counted.
            HELD.fetch_add(1, Ordering::AcqRel);
            if !self.taken.swap(true, Ordering::Acquire) {
                return ShortLockGuard(self);
            }
            HELD.fetch_sub(1, Ordering::AcqRel);
            poll.yield_once();
        }
    }
}

#[must_use = "the lock is held while this lives"]
pub(super) struct ShortLockGuard(&'static ShortLock);

impl Drop for ShortLockGuard {
    fn drop(&mut self) {
        self.0.taken.store(false, Ordering::Release);
        HELD.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn any_held() -> bool {
    HELD.load(Ordering::Acquire) != 0
}
