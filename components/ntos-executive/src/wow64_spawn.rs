//! The 32-bit half of a new WOW64 process: the main thread's TEB32, and the page with PEB32.

use super::*;
use nt_ntdll_layout::{ClientId, Peb};
use nt_wow64::peb::{fill_page, PEB32_PAGE_BYTES};
use nt_wow64::teb::{teb64_links, Stack32, Teb32};
use nt_wow64::Plain;

/// Free pages of the environment scratch window `scr`.
const TEB32_SCRATCH: u64 = 0x7000;
const PEB32_SCRATCH: u64 = 0x9000;
/// Where the window has the first and second page of the 64-bit TEB, and the PEB.
const TEB_SCRATCH: u64 = 0;
const TEB_TAIL_SCRATCH: u64 = 0x5000;
const PEB_SCRATCH: u64 = 0x1000;

/// Add both pages if the process is a WOW64 one. Its 64-bit PEB must be complete.
///
/// The creator still has to write the 32-bit process parameters, and the first thread gets its
/// stacks when it is created.
pub(super) unsafe fn install(
    pi: u64,
    lifetime: nt_memory_manager::MemoryLifetime,
    pml4: u64,
    scr: u64,
    environment: ClientEnvironment,
    process_id: u64,
    thread_id: u64,
) {
    let (Some(peb32), Some(teb32_va)) = (environment.peb32, environment.main_teb32()) else {
        return;
    };
    let client = ClientId { unique_process: process_id, unique_thread: thread_id };
    let teb32 = Teb32::new(environment.main_teb, &client, peb32, Stack32::default())
        .expect("a WOW64 environment is below 4 GB");
    let page = map_page(pi, lifetime, pml4, teb32_va, scr + TEB32_SCRATCH, b"teb32");
    page.copy_from_slice(teb32.as_bytes());
    let ((list_offset, list), (offset_offset, offset)) = teb64_links(environment.main_teb);
    core::ptr::write_volatile((scr + TEB_SCRATCH + list_offset as u64) as *mut u64, list);
    core::ptr::write_volatile(
        (scr + TEB_TAIL_SCRATCH + offset_offset as u64 - 0x1000) as *mut i32,
        offset,
    );

    let page = map_page(pi, lifetime, pml4, u64::from(peb32), scr + PEB32_SCRATCH, b"peb32");
    fill_page(page, peb32, &*((scr + PEB_SCRATCH) as *const Peb))
        .expect("the image and tables of a WOW64 process are below 4 GB");
}

/// A new zeroed page at `address` of the process, also at `scratch` of the executive.
unsafe fn map_page<'a>(
    pi: u64,
    lifetime: nt_memory_manager::MemoryLifetime,
    pml4: u64,
    address: u64,
    scratch: u64,
    stage: &'static [u8],
) -> &'a mut [u8; PEB32_PAGE_BYTES] {
    let frame = alloc_frame();
    let _ = checked_spawn_page_map(frame, scratch, RW_NX, CAP_INIT_THREAD_VSPACE, stage);
    zero_scratch_page(scratch);
    let target = checked_spawn_copy_cap(frame, stage);
    let _ = checked_spawn_page_map(target, address, RW_NX, pml4, stage);
    checked_spawn_frame_put_at(pi, lifetime, address, target, scratch, frame, frame, stage);
    checked_register_spawn_private_mapping(
        pi,
        address,
        nt_address_space::PAGE_SIZE,
        nt_address_space::PAGE_READWRITE,
        stage,
    );
    &mut *(scratch as *mut [u8; PEB32_PAGE_BYTES])
}
