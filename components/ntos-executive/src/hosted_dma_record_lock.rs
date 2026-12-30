//! The lock of one driver's DMA allocation records.
//!
//! It lies beside those records in the driver's own shared pages, and it is an ordinary hosted
//! spin lock: a lane that finds it held parks, so root can run a holder that waits for it, and no
//! DPC starts over a held one.

use super::{hosted_driver_spin_lock, hosted_driver_spin_wait, SH_DMA_RECORD_LOCK};
use core::sync::atomic::AtomicU64;

/// Holds the lock at this address of the current address space.
pub(super) struct HostedDmaAllocationGuard(u64);

impl HostedDmaAllocationGuard {
    /// For a lane of the driver whose shared pages are at `shared`.
    pub(super) fn acquire_in(shared: u64) -> Self {
        let lock = shared + SH_DMA_RECORD_LOCK;
        hosted_driver_spin_lock::acquire_word(lock);
        Self(lock)
    }

    /// For root, which cannot wait for a lane.
    pub(super) fn try_acquire_in(shared: u64) -> Option<RootDmaAllocationGuard> {
        let lock = shared + SH_DMA_RECORD_LOCK;
        let word = unsafe { &*(lock as *const AtomicU64) };
        nt_kernel_exec::hosted_spin_wait::try_acquire(word, hosted_driver_spin_wait::lane_token())
            .is_ok_and(|acquired| acquired)
            .then_some(RootDmaAllocationGuard(word))
    }
}

impl Drop for HostedDmaAllocationGuard {
    fn drop(&mut self) {
        hosted_driver_spin_lock::release_word(self.0);
    }
}

/// Root's hold. A lane that finds it calls root to park, and root answers only after the release,
/// when the lock's changed value sends the lane to try again: nobody has to be woken.
pub(super) struct RootDmaAllocationGuard(&'static AtomicU64);

impl Drop for RootDmaAllocationGuard {
    fn drop(&mut self) {
        self.0.store(0, core::sync::atomic::Ordering::Release);
    }
}
