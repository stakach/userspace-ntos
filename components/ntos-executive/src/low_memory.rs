//! Keeping memory available once it runs low (NT5 `MmWorkingSetManager` and the standby list).
//!
//! Runs only at the pager's own turn: nothing else holds the page store or a working set then.

use super::*;
use core::sync::atomic::{AtomicU64, Ordering};
use service_sec_image::pagefile_work;

/// Memory is low below this, well before an allocation can fail.
const LOW_BYTES: u64 = 64 * 1024 * 1024;
const TRIM_PAGES: u64 = 64;
/// Processes whose working set could not shrink are passed over up to this many times a turn.
const TRIM_ATTEMPTS: usize = 8;

/// The process trimmed last; they take turns.
static LAST_TRIMMED: AtomicU64 = AtomicU64::new(u64::MAX);

/// Bytes that can become a page: never used, or used and returned.
pub(crate) fn available_bytes() -> u64 {
    // SAFETY: only the root service thread uses the free frames.
    let free = unsafe { (&*core::ptr::addr_of!(VM_FREE_FRAMES)).available() } as u64;
    root_untyped_free_bytes().saturating_add(free * nt_address_space::PAGE_SIZE)
}

pub(crate) fn is_low() -> bool {
    available_bytes() < LOW_BYTES
}

/// Take back the frames of pages that are safely in a paging file. When no written page is left
/// and none is on its way, take pages from a working set.
pub(crate) unsafe fn balance(handler: &mut ExecNtHandler) {
    while is_low() {
        if !matches!(pagefile_work::reuse_standby(), Ok(true)) {
            break;
        }
    }
    if is_low() && pagefile_work::has_room() && !pagefile_work::is_writing() {
        trim(handler);
    }
}

unsafe fn trim(handler: &mut ExecNtHandler) {
    for _ in 0..TRIM_ATTEMPTS {
        let last = LAST_TRIMMED.load(Ordering::Relaxed);
        let sets = &*core::ptr::addr_of!(PROCESS_WORKING_SETS);
        let Some(owner) = sets.owner_after(last) else { return };
        LAST_TRIMMED.store(owner, Ordering::Relaxed);
        if handler.trim_process_working_set(owner as usize, TRIM_PAGES) == Ok(true) {
            return;
        }
    }
}
