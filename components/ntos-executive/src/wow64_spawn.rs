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

/// Where a later WOW64 thread has its 64-bit activation context stack: behind its 64-bit TEB and
/// the CONTEXT it starts from, as the page after them is its 32-bit TEB.
pub(crate) const ACTIVATION_STACK_TEB_OFFSET: u64 = 0x1e00;
const _: () = assert!(
    nt_thread_start::START_CONTEXT_TEB_OFFSET + nt_thread_start::AMD64_CONTEXT_SIZE as u64
        <= ACTIVATION_STACK_TEB_OFFSET
        && ACTIVATION_STACK_TEB_OFFSET + 0x28 <= 0x1000 + TEB_TAIL_CANARY_OFFSET
);

/// Complete the TEBs of a WOW64 thread after the first one. The executive has the 64-bit TEB's two
/// pages at `teb64_alias`, with the common fields in place, and an empty page at `teb32_alias`.
pub(crate) unsafe fn complete_thread_tebs(
    teb64_alias: u64,
    teb32_alias: u64,
    teb64: u64,
    client: &ClientId,
    peb32: u32,
    thread: &Wow64Thread,
) -> Result<(), nt_wow64::AboveFourGigabytes> {
    let teb32 = Teb32::new(teb64, client, peb32, thread.stack32)?;
    core::ptr::copy_nonoverlapping(
        teb32.as_bytes().as_ptr(), teb32_alias as *mut u8, PEB32_PAGE_BYTES,
    );
    let ((list_offset, list), (offset_offset, offset)) = teb64_links(teb64);
    let field = |offset: usize| teb64_alias + offset as u64;
    core::ptr::write_volatile(field(list_offset) as *mut u64, list);
    core::ptr::write_volatile(field(offset_offset) as *mut i32, offset);
    core::ptr::write_volatile(field(nt_wow64::teb::CPU_AREA_SLOT) as *mut u64, thread.cpu_area);
    // The kernel made the 64-bit stack, so it also frees it when the thread ends.
    let free = core::mem::offset_of!(nt_ntdll_layout::Teb, free_stack_on_termination);
    core::ptr::write_volatile(field(free) as *mut u8, 1);
    Ok(())
}
