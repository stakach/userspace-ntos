//! The memory behind a PCI device's DMA window (#1444).
//!
//! The IOMMU translates what a device puts on the bus, so its window may have any address. A
//! virtio device is not behind the IOMMU: its window has to be where the memory really is, and
//! below 4 GiB, because `ndis.sys` promises 32-bit addresses for every shared buffer.

use super::*;
use crate::hosted_pnp_context::HostedPnpContextOwner;
use nt_status::NtStatus;

/// The RAM Untyped below 4 GiB that is kept for devices, if the machine had one to give.
static LOW_RAM_UNTYPED: AtomicU64 = AtomicU64::new(0);

const LOW_MEMORY_END: u64 = 1 << 32;
/// One leaf of an IO page table. A window inside one needs no second leaf.
const WINDOW_BLOCK_BITS: u32 = 21;
const _: () = assert!(HOSTED_PCI_DMA_WINDOW_LEN <= 1 << WINDOW_BLOCK_BITS);

/// Room for 16 windows, which is more than a machine has such devices.
const ENOUGH_BITS: u32 = WINDOW_BLOCK_BITS + 4;

/// Choose the RAM Untyped for these windows among `(capability, address, size in bits)`: the
/// smallest with room for enough of them, or else the largest.
pub(super) fn choose_low_ram(blocks: impl Iterator<Item = (u64, u64, u32)>) -> Option<u64> {
    let (cap, _) = blocks
        .filter(|&(cap, paddr, size_bits)| {
            cap != CAP_INIT_UNTYPED
                && (WINDOW_BLOCK_BITS..32).contains(&size_bits)
                && paddr.checked_add(1 << size_bits).is_some_and(|end| end <= LOW_MEMORY_END)
        })
        .map(|(cap, _, size_bits)| (cap, size_bits))
        .min_by_key(|&(_, size_bits)| (size_bits < ENOUGH_BITS, size_bits.abs_diff(ENOUGH_BITS)))?;
    LOW_RAM_UNTYPED.store(cap, Ordering::Relaxed);
    Some(cap)
}

/// The first frame of `pages` new ones, which `owner` keeps, and the address of the window that
/// they form for the device: `translated` when the IOMMU maps it there, or else their own.
pub(super) unsafe fn allocate(
    owner: &mut HostedPnpContextOwner,
    device: &nt_pnp::PciDevice,
    pages: u64,
    translated: u64,
) -> Result<(u64, u64), NtStatus> {
    if !device.addresses_memory_directly() {
        return Ok((frames(owner, CAP_INIT_UNTYPED, pages)?, translated));
    }
    let low = LOW_RAM_UNTYPED.load(Ordering::Relaxed);
    if low == 0 || !owner.reserve_alias_caps(1) {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    let block = try_alloc_slot().ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
    if untyped_retype_from_r(low, OBJ_UNTYPED, WINDOW_BLOCK_BITS, 1, block) != 0 {
        recycle_deleted_root_slot(block);
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    owner.adopt_alias_cap(block, false);
    let base = frames(owner, block, pages)?;
    let address = |page: u64| get_frame_paddr_checked(base + page).map_err(|_| NtStatus::UNSUCCESSFUL);
    let physical = address(0)?;
    // The device sees one run of memory. Nothing may be somewhere else.
    for page in 1..pages {
        if address(page)? != physical + page * 0x1000 {
            return Err(NtStatus::UNSUCCESSFUL);
        }
    }
    print_str(b"[pci-dma-memory] window at its physical address rid=");
    print_u64(hosted_pci_request_id(device));
    print_str(b" address=");
    print_hex_u64(physical);
    print_str(b"\n");
    Ok((base, physical))
}

unsafe fn frames(
    owner: &mut HostedPnpContextOwner,
    untyped: u64,
    pages: u64,
) -> Result<u64, NtStatus> {
    let count = usize::try_from(pages).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if !owner.reserve_root_frames(count) {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    let base = try_alloc_slot_run(pages).ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
    for frame in base..base + pages {
        if untyped_retype_from_r(untyped, OBJ_X86_4K_PAGE, PAGING_BITS, 1, frame) != 0 {
            for unused in frame..base + pages {
                recycle_deleted_root_slot(unused);
            }
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        owner.adopt_root_frame(frame, false);
    }
    Ok(base)
}
