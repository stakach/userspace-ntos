//! Keeping memory available once it runs low (NT5 `MmWorkingSetManager` and the standby list).
//!
//! Runs only at the pager's own turn: nothing else holds the page store or a working set then.

use super::*;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_memory_manager::memory_balance::Reclaim;
use service_sec_image::pagefile_work;

/// Memory is low below this, well before an allocation can fail. It is kept small: every page in
/// it is one a process does without, and a process that is short of pages faults all the time.
const LOW_BYTES: u64 = 16 * 1024 * 1024;
const TRIM_PAGES: u64 = 64;
/// Processes whose working set could not shrink are passed over up to this many times a turn.
const TRIM_ATTEMPTS: usize = 8;

static mut RECLAIM: Reclaim = Reclaim::new();

static TRIMMED: AtomicU64 = AtomicU64::new(0);

/// Untyped memory no page may take. Page tables and other kernel objects can only come from
/// there, and a page can also come from a trimmed one.
const KERNEL_OBJECT_BYTES: u64 = 16 * 1024 * 1024;

const HELD_CHUNK_BITS: u32 = 24;
/// 16 MiB chunks kept from the system for a test, like the NT loader's /BURNMEMORY. Such a test
/// has only the first block of RAM, less these.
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

/// Whether the system has all of the machine's RAM.
pub(crate) const fn may_use_more_blocks() -> bool {
    HELD_CHUNKS == 0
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

unsafe fn reclaim() -> &'static mut Reclaim {
    // SAFETY: only the root service thread looks for memory.
    &mut *core::ptr::addr_of_mut!(RECLAIM)
}

/// Whether a user fault should repeat later because the pager has yet to free the page it needs.
pub(crate) unsafe fn fault_must_wait() -> bool {
    let available = available_bytes() / nt_address_space::PAGE_SIZE;
    reclaim().fault_must_wait(available, pagefile_work::pager_work())
}

/// A page write or a paging file's growth ended.
pub(crate) unsafe fn note_write(succeeded: bool) {
    reclaim().wrote(succeeded);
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

/// Log each time the total doubles.
fn note_trimmed(taken: u64) {
    let before = TRIMMED.fetch_add(taken, Ordering::Relaxed);
    if (before + taken).ilog2() != before.max(1).ilog2() {
        print_str(b"[low-memory] pages trimmed=");
        print_u64(before + taken);
        print_str(b" available=");
        print_u64(available_bytes());
        print_str(b"\n");
    }
}

unsafe fn trim(handler: &mut ExecNtHandler) {
    for _ in 0..TRIM_ATTEMPTS {
        let last = reclaim().last_trimmed();
        let frames = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
        let Some(owner) = frames.process_after(last) else { return };
        let taken = handler.trim_process_working_set(owner as usize, TRIM_PAGES).unwrap_or(0);
        reclaim().trimmed(owner, taken);
        if taken != 0 {
            note_trimmed(taken);
            return;
        }
    }
}
