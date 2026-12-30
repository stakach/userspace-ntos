//! The NDIS memory calls, run by the driver that makes them.
//!
//! `ndis.sys` implements them with pool calls and keeps nothing about the block, so the memory
//! belongs to the driver alone. A driver may also mix the two families: NDIS 6 miniports free
//! memory from `ExAllocatePoolWithTag` with `NdisFreeMemory`.

use super::*;

const NON_PAGED_POOL: u64 = 0;
const NDIS_MEMORY_CONTIGUOUS: u32 = 1;
const NDIS_MEMORY_NONCACHED: u32 = 2;
const NDIS_STATUS_SUCCESS: i32 = 0;
const NDIS_STATUS_FAILURE: i32 = 0xC000_0001u32 as i32;

/// Where a driver's import of `name` from the shared `ndis.sys` goes, if it is one of these.
pub(super) fn export(dll: &str, name: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("ndis.sys") {
        return None;
    }
    Some(match name {
        "NdisAllocateMemory" => allocate as *const () as u64,
        "NdisAllocateMemoryWithTag" => allocate_with_tag as *const () as u64,
        "NdisAllocateMemoryWithTagPriority" => allocate_with_tag_priority as *const () as u64,
        "NdisFreeMemory" => free as *const () as u64,
        "NdisFreeMemoryWithTag" => free_with_tag as *const () as u64,
        "NdisFreeMemoryWithTagPriority" => free_with_tag_priority as *const () as u64,
        _ => return None,
    })
}

unsafe fn give(address: *mut u64, block: u64) -> i32 {
    core::ptr::write_unaligned(address, block);
    if block == 0 { NDIS_STATUS_FAILURE } else { NDIS_STATUS_SUCCESS }
}

/// `MEMORY_CACHING_TYPE`: `MmNonCached` or `MmCached`.
fn cache_type(flags: u32) -> u32 {
    u32::from(flags & NDIS_MEMORY_NONCACHED == 0)
}

pub(super) extern "win64" fn allocate(
    address: *mut u64, length: u32, flags: u32, highest: u64,
) -> i32 {
    let length = u64::from(length);
    let block = if flags & NDIS_MEMORY_CONTIGUOUS != 0 {
        hosted_driver_contiguous_memory::mm_allocate_contiguous_memory_specify_cache(
            length, 0, highest, 0, cache_type(flags))
    } else if flags & NDIS_MEMORY_NONCACHED != 0 {
        s_mm_allocate_non_cached_memory(length)
    } else {
        s_ex_alloc_pool(NON_PAGED_POOL, length)
    };
    unsafe { give(address, block) }
}

pub(super) extern "win64" fn allocate_with_tag(address: *mut u64, length: u32, tag: u32) -> i32 {
    unsafe { give(address, s_ex_alloc_pool_tag(NON_PAGED_POOL, length.into(), tag.into())) }
}

pub(super) extern "win64" fn allocate_with_tag_priority(
    _ndis_handle: u64, length: u32, tag: u32, priority: u32,
) -> u64 {
    s_ex_alloc_pool_tag_priority(NON_PAGED_POOL, length.into(), tag.into(), priority.into())
}

pub(super) extern "win64" fn free(address: u64, length: u32, flags: u32) {
    let length = u64::from(length);
    if flags & NDIS_MEMORY_CONTIGUOUS != 0 {
        hosted_driver_contiguous_memory::mm_free_contiguous_memory_specify_cache(
            address, length, cache_type(flags));
    } else if flags & NDIS_MEMORY_NONCACHED != 0 {
        s_mm_free_non_cached_memory(address, length);
    } else {
        s_ex_free_pool(address);
    }
}

pub(super) extern "win64" fn free_with_tag(address: u64, tag: u32) {
    s_ex_free_pool_tag(address, tag.into());
}

pub(super) extern "win64" fn free_with_tag_priority(_ndis_handle: u64, address: u64, tag: u32) {
    s_ex_free_pool_tag(address, tag.into());
}
