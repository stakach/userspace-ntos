//! Bounce buffers that a device fills, on the driver's side.
//!
//! [`nt_dma_manager::bounce`] tells what the device wrote. Its pattern is secret, so that nothing
//! read from a medium can pass for a buffer the device left alone.

use core::sync::atomic::{AtomicU64, Ordering};
use nt_dma_manager::bounce::Pattern;

static SEED: AtomicU64 = AtomicU64::new(0);

/// The pattern of this boot. It has to be the same when a buffer is prepared and collected.
fn pattern() -> Pattern {
    let seed = SEED.load(Ordering::Acquire);
    if seed != 0 {
        return Pattern::new(seed);
    }
    let drawn = unsafe { core::arch::x86_64::_rdtsc() } | 1;
    let seed = match SEED.compare_exchange(0, drawn, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => drawn,
        Err(first) => first,
    };
    Pattern::new(seed)
}

/// # Safety
/// The caller owns a mapping of `length` bytes from `bounce` to `source` that no device uses yet.
pub(super) unsafe fn prepare(bounce: u64, source: u64, length: u64) {
    pattern().prepare(bounce as *mut u8, source as *const u8, length as usize);
}

/// # Safety
/// The mapping was prepared for at least `length` bytes, and the device is done with it.
pub(super) unsafe fn collect(source: u64, bounce: u64, length: u64) {
    pattern().collect(source as *mut u8, bounce as *const u8, length as usize);
}
