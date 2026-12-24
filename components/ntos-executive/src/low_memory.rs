//! How much memory is left.

use super::*;

/// Memory is low below this, well before an allocation can fail.
const LOW_BYTES: u64 = 64 * 1024 * 1024;

/// Bytes that can become a page: never used, or used and returned.
pub(crate) fn available_bytes() -> u64 {
    // SAFETY: only the root service thread uses the free frames.
    let free = unsafe { (&*core::ptr::addr_of!(VM_FREE_FRAMES)).available() } as u64;
    root_untyped_free_bytes().saturating_add(free * nt_address_space::PAGE_SIZE)
}

pub(crate) fn is_low() -> bool {
    available_bytes() < LOW_BYTES
}
