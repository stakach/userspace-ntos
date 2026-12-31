//! The cache's lock and those who wait for a change under it.
//!
//! File systems ask `CcIsThereDirtyData` from a timer's DPC, so this is a spin lock as on NT.
//! Every copy, transfer and callback runs without it.

use super::*;
use core::sync::atomic::AtomicU8;

/// A thread that waits, on its own stack.
struct Waiter {
    event: [u64; 3],
    next: *mut Waiter,
}

pub(super) struct CacheLock {
    word: AtomicU64,
    /// The IRQL of the holder before it took the lock.
    old_irql: AtomicU8,
    waiters: AtomicU64,
}

impl CacheLock {
    pub(super) const fn new() -> Self {
        Self { word: AtomicU64::new(0), old_irql: AtomicU8::new(0), waiters: AtomicU64::new(0) }
    }

    fn word(&self) -> u64 {
        self.word.as_ptr() as u64
    }

    pub(super) fn acquire(&self) {
        let old_irql = hosted_driver_spin_lock::acquire_raise_to_dpc(self.word());
        self.old_irql.store(old_irql, Ordering::Relaxed);
    }

    pub(super) fn release(&self) {
        let old_irql = self.old_irql.load(Ordering::Relaxed);
        hosted_driver_spin_lock::release_restore_irql(self.word(), old_irql);
    }

    /// Give up the lock, sleep until [`Self::notify`], and take the lock again.
    pub(super) fn wait(&self) {
        let mut waiter = Waiter {
            event: [0; 3],
            next: self.waiters.load(Ordering::Relaxed) as *mut Waiter,
        };
        let event = waiter.event.as_mut_ptr() as u64;
        s_ke_initialize_event(event, 0, 0);
        self.waiters.store(&raw mut waiter as u64, Ordering::Relaxed);
        self.release();
        let status = s_ke_wait_for_single_object(event, 0, 0, 0, 0);
        if status != STATUS_SUCCESS {
            // The event is still on the list, so this frame cannot be left.
            unsafe { crate::provider_bugcheck::report(0x34, [event, status as u32 as u64, 0, 0]) };
        }
        self.acquire();
    }

    /// Wake everybody who waits. The caller holds the lock.
    pub(super) fn notify(&self) {
        let mut waiter = self.waiters.swap(0, Ordering::Relaxed) as *mut Waiter;
        while !waiter.is_null() {
            // SAFETY: the lock is held, and a waiter needs it to leave its frame.
            unsafe {
                let next = (*waiter).next;
                s_ke_set_event((*waiter).event.as_mut_ptr() as u64, 0, 0);
                waiter = next;
            }
        }
    }
}
