//! Checked retirement of a hosted generic section view.

use nt_address_space::shared_list::TableMemory;
use nt_address_space::view_space::UnmappedSpace;
use nt_address_space::{
    VmCommittedRangeTable, VmRegionMap, MEM_MAPPED, PAGE_SIZE, STATUS_CONFLICTING_ADDRESSES,
};
use nt_memory_manager::{GenericSectionTable, GenericSectionView, STATUS_NOT_MAPPED_VIEW};

/// Validate one exact view and prepare the tables without it.
/// Physical page detachment happens after this returns, without borrows of the live tables.
pub fn prepare_generic_section_view_retirement<M: TableMemory>(
    view: GenericSectionView,
    space: UnmappedSpace,
    sections: &GenericSectionTable,
    vad: &VmRegionMap<M>,
    committed: &VmCommittedRangeTable<M>,
) -> Result<(VmRegionMap<M>, VmCommittedRangeTable<M>), u32> {
    if sections.view_for_page(view.pi, view.base) != Some((view.section_index, view)) {
        return Err(STATUS_NOT_MAPPED_VIEW);
    }

    let mut vad = vad.clone();
    let plan = vad.retire_mapped(view.base, space)?;
    if plan.base != view.base || plan.size != view.size {
        return Err(STATUS_CONFLICTING_ADDRESSES);
    }

    let end = view
        .base
        .checked_add(view.size)
        .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
    let mut page = view.base;
    while page < end {
        let info = committed.query_basic(page).ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        if info.type_ != MEM_MAPPED || info.allocation_base != view.base {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        page = page.checked_add(PAGE_SIZE).ok_or(STATUS_CONFLICTING_ADDRESSES)?;
    }

    let mut committed = committed.clone();
    if committed.unregister_range(view.base, view.size)? == 0 {
        return Err(STATUS_CONFLICTING_ADDRESSES);
    }
    Ok((vad, committed))
}

/// Revalidate after physical cleanup, then publish both tables and retire the exact view.
/// The caller must have detached every page and must keep its process identity pinned across the
/// prepare/detach/commit interval. A failed revalidation leaves canonical metadata unchanged.
pub fn commit_generic_section_view_retirement<M: TableMemory>(
    view: GenericSectionView,
    space: UnmappedSpace,
    sections: &mut GenericSectionTable,
    vad: &mut VmRegionMap<M>,
    committed: &mut VmCommittedRangeTable<M>,
) -> Result<(), u32> {
    let prepared = prepare_generic_section_view_retirement(view, space, sections, vad, committed)?;
    if sections.unmap_view_identity(view) != Some(view) {
        return Err(STATUS_NOT_MAPPED_VIEW);
    }
    (*vad, *committed) = prepared;
    Ok(())
}
