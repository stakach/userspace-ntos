//! The NDIS net-buffer calls, run by the driver that makes them.
//!
//! `nt-netbuffer` does the work on the driver's own pool and MDLs. A driver that shares the one
//! `ndis.sys` gets this whole family from here; one with a private `ndis.sys` gets it from there.

use super::*;
use nt_netbuffer::{DriverMemory, ListPoolParameters, Mdl, NetBuffer, NetBufferList};

/// `PMDL NET_BUFFER_ALLOCATE_MDL(PULONG BufferSize)`.
type AllocateMdl = extern "win64" fn(*mut u32) -> *mut Mdl;
/// `VOID NET_BUFFER_FREE_MDL(PMDL Mdl)`.
type FreeMdl = extern "win64" fn(*mut Mdl);

/// The calling driver's nonpaged pool and its MDL calls.
struct Caller;

// SAFETY: pool blocks are 16-byte aligned, and the MDL calls describe exactly what they are given.
unsafe impl DriverMemory for Caller {
    unsafe fn allocate(&self, bytes: usize) -> *mut u8 {
        pool_alloc(bytes as u64) as *mut u8
    }
    unsafe fn free(&self, allocation: *mut u8) {
        pool_free(allocation as u64);
    }
    unsafe fn allocate_mdl(&self, buffer: *mut u8, length: u32) -> *mut Mdl {
        let mdl = s_io_allocate_mdl(buffer as u64, length, 0, 0, 0);
        s_mm_build_mdl_for_nonpaged_pool(mdl);
        mdl as *mut Mdl
    }
    unsafe fn partial_mdl(&self, source: *mut Mdl, offset: u32, length: u32) -> *mut Mdl {
        // MmGetMdlVirtualAddress, not the mapping: a partial MDL names its source's pages.
        let start = (*source).start_va as u64 + u64::from((*source).byte_offset);
        let address = start + u64::from(offset);
        let mdl = s_io_allocate_mdl(address, length, 0, 0, 0);
        if mdl != 0 {
            s_io_build_partial_mdl(source as u64, mdl, address, length);
        }
        mdl as *mut Mdl
    }
    unsafe fn free_mdl(&self, mdl: *mut Mdl) {
        s_io_free_mdl(mdl as u64);
    }
    unsafe fn system_address(&self, mdl: *mut Mdl) -> *mut u8 {
        s_mm_map_locked_pages_specify_cache(mdl as u64, 0, 1, 0, 0, 16) as *mut u8
    }
}

/// Where a driver's import of `name` from the shared `ndis.sys` goes, if it is one of these.
pub(super) fn export(dll: &str, name: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("ndis.sys") {
        return None;
    }
    Some(match name {
        "NdisAllocateNetBufferListPool" => allocate_list_pool as *const () as u64,
        "NdisFreeNetBufferListPool" => free_list_pool as *const () as u64,
        "NdisAllocateNetBufferAndNetBufferList" => allocate_buffer_and_list as *const () as u64,
        "NdisFreeNetBufferList" => free_list as *const () as u64,
        "NdisAllocateCloneNetBufferList" => allocate_clone as *const () as u64,
        "NdisFreeCloneNetBufferList" => free_clone as *const () as u64,
        "NdisGetDataBuffer" => data_buffer as *const () as u64,
        "NdisAdvanceNetBufferDataStart" => advance as *const () as u64,
        "NdisRetreatNetBufferDataStart" => retreat as *const () as u64,
        _ => return None,
    })
}

extern "win64" fn allocate_list_pool(
    _ndis_handle: u64,
    parameters: *const ListPoolParameters,
) -> *mut u8 {
    unsafe { nt_netbuffer::allocate_list_pool(&Caller, parameters) }
}

extern "win64" fn free_list_pool(pool: *mut u8) {
    unsafe { nt_netbuffer::free_list_pool(&Caller, pool) }
}

extern "win64" fn allocate_buffer_and_list(
    pool: *mut u8,
    context_size: u16,
    context_back_fill: u16,
    mdl_chain: *mut Mdl,
    data_offset: u32,
    data_length: u64,
) -> *mut NetBufferList {
    unsafe {
        nt_netbuffer::allocate_buffer_and_list(
            &Caller, pool, context_size, context_back_fill, mdl_chain, data_offset, data_length,
        )
    }
}

extern "win64" fn free_list(list: *mut NetBufferList) {
    unsafe { nt_netbuffer::free_list(&Caller, list) }
}

extern "win64" fn allocate_clone(
    original: *mut NetBufferList,
    list_pool: *mut u8,
    buffer_pool: *mut u8,
    flags: u32,
) -> *mut NetBufferList {
    unsafe { nt_netbuffer::allocate_clone(&Caller, original, list_pool, buffer_pool, flags) }
}

extern "win64" fn free_clone(clone: *mut NetBufferList, _flags: u32) {
    unsafe { nt_netbuffer::free_clone(&Caller, clone) }
}

extern "win64" fn data_buffer(
    buffer: *mut NetBuffer,
    needed: u32,
    storage: *mut u8,
    align_multiple: u32,
    align_offset: u32,
) -> *mut u8 {
    unsafe {
        nt_netbuffer::data_buffer(&Caller, buffer, needed, storage, align_multiple, align_offset)
    }
}

extern "win64" fn advance(
    buffer: *mut NetBuffer,
    delta: u32,
    free_mdls: u8,
    free: Option<FreeMdl>,
) {
    unsafe {
        match free {
            Some(free) => {
                nt_netbuffer::advance(&Caller, buffer, delta, free_mdls != 0, Some(&|mdl| free(mdl)))
            }
            None => nt_netbuffer::advance(&Caller, buffer, delta, free_mdls != 0, None),
        }
    }
}

extern "win64" fn retreat(
    buffer: *mut NetBuffer,
    delta: u32,
    back_fill: u32,
    allocate: Option<AllocateMdl>,
) -> i32 {
    unsafe {
        match allocate {
            Some(allocate) => nt_netbuffer::retreat(
                &Caller, buffer, delta, back_fill, Some(&|size: &mut u32| allocate(size)),
            ),
            None => nt_netbuffer::retreat(&Caller, buffer, delta, back_fill, None),
        }
    }
}
