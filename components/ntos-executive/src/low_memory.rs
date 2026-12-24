//! How much memory is left.

use super::*;

/// Memory is low below this, well before an allocation can fail.
const LOW_BYTES: u64 = 64 * 1024 * 1024;

/// Untyped memory no page may take. Page tables and other kernel objects can only come from
/// there, and a page can also come from a trimmed one.
const KERNEL_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

const HELD_CHUNK_BITS: u32 = 24;
/// 16 MiB chunks kept from the system for a test, like the NT loader's /BURNMEMORY. The kernel
/// hands out memory in powers of two, so a guest with a little less RAM does not run low.
const HELD_CHUNKS: u32 = parse_mib(option_env!("NTOS_HELD_MEMORY_MIB")) >> (HELD_CHUNK_BITS - 20);

const fn parse_mib(text: Option<&str>) -> u32 {
    let Some(text) = text else { return 0 };
    let mut mib = 0;
    let mut index = 0;
    while index < text.len() {
        let digit = text.as_bytes()[index];
        assert!(digit.is_ascii_digit(), "NTOS_HELD_MEMORY_MIB is a decimal number");
        mib = mib * 10 + (digit - b'0') as u32;
        index += 1;
    }
    mib
}

/// Take the held memory at start-up and never use it.
pub(crate) unsafe fn hold_memory() {
    if HELD_CHUNKS == 0 {
        return;
    }
    let status = match try_alloc_slot_run(u64::from(HELD_CHUNKS)) {
        Some(first) => {
            untyped_retype_r(CAP_INIT_UNTYPED, OBJ_UNTYPED, HELD_CHUNK_BITS, HELD_CHUNKS, first)
        }
        None => u64::MAX,
    };
    print_str(b"[low-memory] held-MiB=");
    print_u64(u64::from(HELD_CHUNKS) << (HELD_CHUNK_BITS - 20));
    print_str(b" status=");
    print_u64(status);
    print_str(b"\n");
}

/// Bytes that can become a page: never used, or used and returned.
pub(crate) fn available_bytes() -> u64 {
    // SAFETY: only the root service thread uses the free frames.
    let free = unsafe { (&*core::ptr::addr_of!(VM_FREE_FRAMES)).available() } as u64;
    root_untyped_free_bytes()
        .saturating_sub(KERNEL_OBJECT_BYTES)
        .saturating_add(free * nt_address_space::PAGE_SIZE)
}

pub(crate) fn pages_may_use_untyped() -> bool {
    root_untyped_free_bytes() > KERNEL_OBJECT_BYTES
}

pub(crate) fn is_low() -> bool {
    available_bytes() < LOW_BYTES
}
