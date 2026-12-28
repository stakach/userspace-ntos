//! Real PFNs for hosted MDLs, read from frame capabilities the executive owns for the instance.
//!
//! A driver's VSpace is assembled from executive-owned frame runs (image, pool, data, shared, arg
//! and the primary stack), contiguous RAM published by the broker, root-owned resource leaves (the
//! PCI DMA window and device memory), and worker and IRQ-lane stacks and banks. Each PFN comes from
//! the exact frame behind that component page in this domain generation, never from
//! driver-writable metadata. A page that maps none of these is not a valid kernel buffer.

use super::*;

/// The physical address of one page of this instance's pool.
unsafe fn pool_page_physical(inst: DriverInstance, page: u64) -> Option<u64> {
    let index = page.checked_sub(FSD_POOL_VADDR)? / 0x1000;
    if index >= FSD_POOL_FRAMES || inst.pool_frame_base == 0 {
        return None;
    }
    get_frame_paddr_checked(inst.pool_frame_base.checked_add(index)?).ok()
}

/// The physical address of one page-aligned component VA of this live instance.
unsafe fn owned_page_physical(instance: usize, inst: DriverInstance, page: u64) -> Option<u64> {
    if page & 0xfff != 0 {
        return None;
    }
    if (FSD_POOL_VADDR..FSD_POOL_VADDR + FSD_POOL_FRAMES * 0x1000).contains(&page) {
        return pool_page_physical(inst, page);
    }
    let image_frames = if inst.image_frames == 0 { FSD_IMAGE_FRAMES } else { inst.image_frames };
    for (base, cap_base, frames) in [
        (FSD_CODE_VA, inst.image_frame_base, image_frames),
        (FSD_DATA_VADDR, inst.data_frame_base, FSD_DATA_FRAMES),
        (FSD_SHARED_VADDR, inst.shared_frame_base, FSD_SHARED_FRAMES),
        (FSD_ARG_VADDR, inst.arg_frame_base, FSD_ARG_FRAMES),
        (FSD_STACK_VADDR, inst.stack_frame_base, inst.stack_frame_count),
    ] {
        let Some(index) = page.checked_sub(base).map(|offset| offset / 0x1000) else {
            continue;
        };
        if index >= frames {
            continue;
        }
        if cap_base == 0 {
            return None;
        }
        return get_frame_paddr_checked(cap_base.checked_add(index)?).ok();
    }
    if let Some(physical) = hosted_contiguous_ram_broker::instance_physical_address(instance, inst, page) {
        return Some(physical);
    }
    let domain = instance_domain_identity(inst)?;
    // Resource leaves (the PCI DMA window a port driver's SRB DataBuffer points into, device
    // memory) are mapped through the root table under this exact domain generation and VSpace.
    hosted_resource_mapping::table()
        .mapped_physical_page(
            nt_pnp_context::resource_mapping::MappingDomain {
                id: domain.domain_id.raw(),
                cookie: domain.cookie,
            },
            inst.pml4,
            page,
        )
        .or_else(|| hosted_thread_resources::stack_page_physical(instance, domain, inst.pml4, page))
        .or_else(|| hosted_irq_lane_page_physical(instance, domain, inst.pml4, page))
}

static REFUSALS: AtomicU64 = AtomicU64::new(0);

/// A refused MDL bugchecks its driver; name the exact page that had no owned frame.
pub(super) fn note_refusal(instance: usize, mdl: u64, address: u64, length: u32, error: nt_mdl::pfn::PfnError) {
    if REFUSALS.fetch_add(1, Ordering::Relaxed) >= 8 {
        return;
    }
    print_str(b"[mdl-pfn-refused] instance=");
    print_u64(instance as u64);
    print_str(b" mdl=0x");
    print_hex64(mdl);
    print_str(b" va=0x");
    print_hex64(address);
    print_str(b" bytes=");
    print_u64(u64::from(length));
    let page = match error {
        nt_mdl::pfn::PfnError::Untranslated { page }
        | nt_mdl::pfn::PfnError::Unaligned { page }
        | nt_mdl::pfn::PfnError::Changed { page } => page,
        _ => 0,
    };
    print_str(b" page=0x");
    print_hex64(page);
    print_str(b"\n");
}

static ALLOCATION_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// `IoAllocateMdl` can only return NULL to its driver; name the reason. Runs in the driver's
/// domain, so the bound is per driver.
pub(super) fn note_allocation_refusal(mdl: u64, address: u64, length: u32, status: i32) {
    if ALLOCATION_REFUSALS.fetch_add(1, Ordering::Relaxed) >= 8 {
        return;
    }
    print_str(b"[mdl-allocate-refused] mdl=0x");
    print_hex64(mdl);
    print_str(b" va=0x");
    print_hex64(address);
    print_str(b" bytes=");
    print_u64(u64::from(length));
    print_str(b" status=0x");
    print_hex64(u64::from(status as u32));
    print_str(b"\n");
}

/// Write the PFN array of the MDL at `mdl_exec` (the executive alias of a live pool allocation of
/// `allocated` bytes) from its validated header, translating every page before writing any PFN.
pub(super) unsafe fn populate(
    instance: usize,
    inst: DriverInstance,
    mdl_exec: u64,
    allocated: u16,
) -> Result<u64, nt_mdl::pfn::PfnError> {
    populate_from(mdl_exec, allocated, |page| unsafe { owned_page_physical(instance, inst, page) })
}

/// As `populate`, for an MDL that may only describe the instance's own pool.
pub(super) unsafe fn populate_pool(
    inst: DriverInstance,
    mdl_exec: u64,
    allocated: u16,
) -> Result<u64, nt_mdl::pfn::PfnError> {
    populate_from(mdl_exec, allocated, |page| unsafe { pool_page_physical(inst, page) })
}

unsafe fn populate_from(
    mdl_exec: u64,
    allocated: u16,
    physical: impl Fn(u64) -> Option<u64>,
) -> Result<u64, nt_mdl::pfn::PfnError> {
    let size = read_unaligned((mdl_exec + nt_mdl::MDL_OFF_SIZE) as *const i16);
    if size as i32 != i32::from(allocated) {
        return Err(nt_mdl::pfn::PfnError::Capacity);
    }
    let capacity = nt_mdl::pfn::pfn_capacity(size).ok_or(nt_mdl::pfn::PfnError::Capacity)?;
    let pfns = mdl_exec + nt_mdl::MDL_SIZE as u64;
    nt_mdl::pfn::populate(
        read_unaligned((mdl_exec + nt_mdl::MDL_OFF_START_VA) as *const u64),
        read_unaligned((mdl_exec + nt_mdl::MDL_OFF_BYTE_OFFSET) as *const u32),
        read_unaligned((mdl_exec + nt_mdl::MDL_OFF_BYTE_COUNT) as *const u32),
        capacity,
        physical,
        |index, pfn| unsafe { write_unaligned((pfns + index * 8) as *mut u64, pfn) },
    )
}

/// `IoBuildPartialMdl`'s PFN copy: the source pages spanned by the target's subrange.
pub(super) unsafe fn copy_partial(
    source_exec: u64,
    source_allocated: u16,
    target_exec: u64,
    target_allocated: u16,
) -> Result<(), nt_mdl::pfn::PfnError> {
    let field = |mdl: u64, offset: u64| unsafe { read_unaligned((mdl + offset) as *const u32) };
    let start = |mdl: u64| unsafe { read_unaligned((mdl + nt_mdl::MDL_OFF_START_VA) as *const u64) };
    let source_start = start(source_exec);
    let target_address = start(target_exec)
        .checked_add(u64::from(field(target_exec, nt_mdl::MDL_OFF_BYTE_OFFSET)))
        .ok_or(nt_mdl::pfn::PfnError::InvalidRange)?;
    let (offset, count) = nt_mdl::pfn::partial_window(
        source_start,
        field(source_exec, nt_mdl::MDL_OFF_BYTE_OFFSET),
        field(source_exec, nt_mdl::MDL_OFF_BYTE_COUNT),
        target_address,
        field(target_exec, nt_mdl::MDL_OFF_BYTE_COUNT),
    )?;
    let capacity = |allocated: u16| {
        nt_mdl::pfn::pfn_capacity(allocated as i16).ok_or(nt_mdl::pfn::PfnError::Capacity)
    };
    if offset.checked_add(count).ok_or(nt_mdl::pfn::PfnError::Capacity)?
        > capacity(source_allocated)?
        || count > capacity(target_allocated)?
    {
        return Err(nt_mdl::pfn::PfnError::Capacity);
    }
    core::ptr::copy(
        (source_exec + nt_mdl::MDL_SIZE as u64 + offset * 8) as *const u8,
        (target_exec + nt_mdl::MDL_SIZE as u64) as *mut u8,
        (count * 8) as usize,
    );
    Ok(())
}
