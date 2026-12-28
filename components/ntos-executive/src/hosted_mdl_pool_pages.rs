//! `MmBuildMdlForNonPagedPool` over the driver's own pool, without root.
//!
//! A pool page keeps its frame for as long as the driver lives. Root names the frame when it
//! first builds an MDL over the page, and the driver remembers it. The PFNs in a driver's MDL are
//! never authority: root reads its own records before it uses an MDL.

use super::{pool_alloc, pool_free, pool_private_capacity, FSD_POOL_FRAMES, FSD_POOL_VADDR};
use core::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed};
use nt_mdl::{MDL_OFF_BYTE_COUNT, MDL_OFF_BYTE_OFFSET, MDL_OFF_SIZE, MDL_OFF_START_VA, MDL_SIZE};

/// The physical address of each pool page, or 0 while it is unknown. No pool page is page 0.
type Pages = [AtomicU64; FSD_POOL_FRAMES as usize];

unsafe fn pages(cell: &AtomicU64) -> Option<&'static Pages> {
    (cell.load(Acquire) as *const Pages).as_ref()
}

fn slot(pages: &Pages, page: u64) -> Option<&AtomicU64> {
    pages.get(usize::try_from(page.checked_sub(FSD_POOL_VADDR)? / 0x1000).ok()?)
}

unsafe fn field<T: Copy>(mdl: u64, offset: u64) -> T {
    core::ptr::read_unaligned((mdl + offset) as *const T)
}

/// Write the PFNs of the MDL at `mdl`. False when only root can: it has a record of the MDL, or
/// the driver does not know every page yet.
pub(super) unsafe fn build(cell: &AtomicU64, mdl: u64) -> bool {
    let Some(pages) = pages(cell) else { return false };
    let size: i16 = field(mdl, MDL_OFF_SIZE);
    let Some(slots) = nt_mdl::pfn::pfn_capacity(size) else { return false };
    if pool_private_capacity(mdl).is_none_or(|capacity| capacity < size as u64) {
        return false;
    }
    let pfns = mdl + MDL_SIZE as u64;
    nt_mdl::pfn::populate(
        field(mdl, MDL_OFF_START_VA),
        field(mdl, MDL_OFF_BYTE_OFFSET),
        field(mdl, MDL_OFF_BYTE_COUNT),
        slots,
        |page| slot(pages, page).map(|slot| slot.load(Relaxed)).filter(|physical| *physical != 0),
        |index, pfn| core::ptr::write_unaligned((pfns + index * 8) as *mut u64, pfn),
    )
    .is_ok()
}

/// Remember the frames that root just wrote into the MDL at `mdl`.
pub(super) unsafe fn learn(cell: &AtomicU64, mdl: u64) {
    let start: u64 = field(mdl, MDL_OFF_START_VA);
    let address = start + u64::from(field::<u32>(mdl, MDL_OFF_BYTE_OFFSET));
    let Some(count) = nt_mdl::pfn::span_pages(address, field(mdl, MDL_OFF_BYTE_COUNT)) else {
        return;
    };
    let Some(pages) = pages(cell).or_else(|| unsafe { create(cell) }) else { return };
    for index in 0..count {
        if let Some(slot) = slot(pages, start + index * 0x1000) {
            slot.store(field::<u64>(mdl, MDL_SIZE as u64 + index * 8) << 12, Relaxed);
        }
    }
}

/// The table lives in the pool until the driver's address space goes away.
unsafe fn create(cell: &AtomicU64) -> Option<&'static Pages> {
    let table = pool_alloc(core::mem::size_of::<Pages>() as u64);
    if table == 0 {
        return None;
    }
    core::ptr::write_bytes(table as *mut u8, 0, core::mem::size_of::<Pages>());
    if cell.compare_exchange(0, table, AcqRel, Acquire).is_err() {
        // Another thread of the driver was first.
        pool_free(table);
    }
    pages(cell)
}
