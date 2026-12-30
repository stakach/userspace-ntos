//! The NDIS 6 calls that only build, trim and read `NET_BUFFER` structures.
//!
//! They take no adapter and no protocol and touch only memory their caller owns, so they run in
//! the calling driver. Sending them to the domain that runs `ndis.sys` would mean copying every
//! list, buffer and MDL chain both ways.
//!
//! Each driver uses one provider for this whole family: a list made here is freed here.
#![cfg_attr(not(test), no_std)]

mod clone;
mod data;
mod layout;

pub use clone::{allocate_clone, free_clone, CLONE_USE_ORIGINAL_MDLS};
pub use data::{advance, data_buffer, retreat};
pub use layout::{ListPoolParameters, Mdl, NetBuffer, NetBufferList, NetBufferListContext};

use core::mem::size_of;
use core::ptr;

pub const NDIS_STATUS_SUCCESS: i32 = 0;
pub const NDIS_STATUS_FAILURE: i32 = 0xC000_0001u32 as i32;
pub const NDIS_STATUS_RESOURCES: i32 = 0xC000_009Au32 as i32;

/// `MEMORY_ALLOCATION_ALIGNMENT` on AMD64, which every pool allocation has.
const ALIGNMENT: usize = 16;
const NDIS_OBJECT_TYPE_DEFAULT: u8 = 0x80;

/// The nonpaged pool and MDL routines of the driver these calls run in.
///
/// # Safety
/// `allocate` returns null or `bytes` writable bytes aligned to 16. `allocate_mdl` returns null or
/// an unchained MDL that describes exactly `length` nonpaged bytes at `buffer`; `partial_mdl` does
/// the same for a part of `source` that lies inside it.
pub unsafe trait DriverMemory {
    unsafe fn allocate(&self, bytes: usize) -> *mut u8;
    unsafe fn free(&self, allocation: *mut u8);
    unsafe fn allocate_mdl(&self, buffer: *mut u8, length: u32) -> *mut Mdl;
    unsafe fn partial_mdl(&self, source: *mut Mdl, offset: u32, length: u32) -> *mut Mdl;
    unsafe fn free_mdl(&self, mdl: *mut Mdl);
    /// `MmGetSystemAddressForMdlSafe`.
    unsafe fn system_address(&self, mdl: *mut Mdl) -> *mut u8;

    unsafe fn allocate_zeroed(&self, bytes: usize) -> *mut u8 {
        let allocation = self.allocate(bytes);
        if !allocation.is_null() {
            ptr::write_bytes(allocation, 0, bytes);
        }
        allocation
    }
}

const POOL_MAGIC: u32 = 0x4c42_4e50;

/// What a `NET_BUFFER_LIST` pool handle points at.
#[repr(C, align(16))]
struct ListPool {
    magic: u32,
    context_size: u16,
    protocol_id: u8,
    allocate_net_buffer: bool,
    data_size: u32,
}

/// [`ListHeader::kind`]: which call must free the list. Zero once it is freed.
const KIND_ALLOCATED: u32 = 0x4c42_4e41;
const KIND_CLONE: u32 = 0x4c42_4e43;

/// Sits in front of every list this crate makes, out of the driver's sight.
#[repr(C, align(16))]
struct ListHeader {
    kind: u32,
    /// The MDL and data of a pool with a `DataSize`.
    mdl: *mut Mdl,
    data: *mut u8,
    /// A context that did not fit the pool's.
    context: *mut NetBufferListContext,
    clone_buffers: *mut clone::CloneBuffer,
}

unsafe fn header(list: *mut NetBufferList) -> *mut ListHeader {
    list.cast::<ListHeader>().sub(1)
}

/// `NdisAllocateNetBufferListPool`. Null when the parameters are not valid.
///
/// # Safety
/// `parameters` is null or readable for the size its header states.
pub unsafe fn allocate_list_pool<M: DriverMemory>(
    memory: &M,
    parameters: *const ListPoolParameters,
) -> *mut u8 {
    if parameters.is_null() {
        return ptr::null_mut();
    }
    let parameters = parameters.read_unaligned();
    // Revision 2 adds only a flag that asks for checking.
    if parameters.header_type != NDIS_OBJECT_TYPE_DEFAULT
        || !matches!(parameters.header_revision, 1 | 2)
        || usize::from(parameters.header_size) < size_of::<ListPoolParameters>()
        || usize::from(parameters.context_size) % ALIGNMENT != 0
        || parameters.data_size != 0 && parameters.allocate_net_buffer == 0
    {
        return ptr::null_mut();
    }
    let pool = memory.allocate(size_of::<ListPool>()).cast::<ListPool>();
    if !pool.is_null() {
        pool.write(ListPool {
            magic: POOL_MAGIC,
            context_size: parameters.context_size,
            protocol_id: parameters.protocol_id,
            allocate_net_buffer: parameters.allocate_net_buffer != 0,
            data_size: parameters.data_size,
        });
    }
    pool.cast()
}

/// `NdisFreeNetBufferListPool`. Lists of the pool that are still out free themselves without it.
///
/// # Safety
/// `handle` is null or a pool of this crate that is not used again.
pub unsafe fn free_list_pool<M: DriverMemory>(memory: &M, handle: *mut u8) {
    if list_pool(handle).is_some() {
        (*handle.cast::<ListPool>()).magic = 0;
        memory.free(handle);
    }
}

unsafe fn list_pool<'a>(handle: *mut u8) -> Option<&'a ListPool> {
    handle
        .cast::<ListPool>()
        .as_ref()
        .filter(|pool| pool.magic == POOL_MAGIC)
}

/// `NdisAllocateNetBufferList`: the list, the pool's context space and its `NET_BUFFER`, in one
/// allocation.
unsafe fn allocate_list<M: DriverMemory>(
    memory: &M,
    pool_handle: *mut u8,
    pool: &ListPool,
    context_size: u16,
    context_back_fill: u16,
) -> *mut NetBufferList {
    let used = usize::from(context_size);
    let requested = used + usize::from(context_back_fill);
    if used % ALIGNMENT != 0
        || usize::from(context_back_fill) % ALIGNMENT != 0
        || requested > usize::from(u16::MAX)
    {
        return ptr::null_mut();
    }
    let context_bytes = match usize::from(pool.context_size) {
        0 => 0,
        capacity => size_of::<NetBufferListContext>() + capacity,
    };
    let buffer_bytes = if pool.allocate_net_buffer {
        size_of::<NetBuffer>()
    } else {
        0
    };
    let list_bytes = size_of::<ListHeader>() + size_of::<NetBufferList>();
    let allocation = memory.allocate_zeroed(list_bytes + context_bytes + buffer_bytes);
    if allocation.is_null() {
        return ptr::null_mut();
    }
    let list = allocation
        .add(size_of::<ListHeader>())
        .cast::<NetBufferList>();
    (*header(list)).kind = KIND_ALLOCATED;
    (*list).ndis_pool_handle = pool_handle;
    set_protocol_id(list, pool.protocol_id);

    let mut context = ptr::null_mut();
    if context_bytes != 0 {
        context = allocation.add(list_bytes).cast::<NetBufferListContext>();
        write_context(context, pool.context_size, pool.context_size);
    }
    if used > usize::from(pool.context_size) {
        let separate = memory
            .allocate_zeroed(size_of::<NetBufferListContext>() + requested)
            .cast::<NetBufferListContext>();
        if separate.is_null() {
            free_list(memory, list);
            return ptr::null_mut();
        }
        write_context(separate, requested as u16, context_back_fill);
        (*separate).next = context;
        (*header(list)).context = separate;
        context = separate;
    } else if used != 0 {
        (*context).offset -= context_size;
    }
    (*list).context = context;

    if pool.allocate_net_buffer {
        let buffer = allocation
            .add(list_bytes + context_bytes)
            .cast::<NetBuffer>();
        (*list).first_net_buffer = buffer;
        if pool.data_size != 0 && !attach_data(memory, list, buffer, pool.data_size) {
            free_list(memory, list);
            return ptr::null_mut();
        }
    }
    list
}

unsafe fn write_context(context: *mut NetBufferListContext, size: u16, offset: u16) {
    (*context).size = size;
    (*context).offset = offset;
}

/// The protocol ID is the low byte of its slot.
unsafe fn set_protocol_id(list: *mut NetBufferList, protocol_id: u8) {
    ptr::addr_of_mut!((*list).info[layout::INFO_PROTOCOL_ID])
        .cast::<u8>()
        .write(protocol_id);
}

unsafe fn attach_data<M: DriverMemory>(
    memory: &M,
    list: *mut NetBufferList,
    buffer: *mut NetBuffer,
    length: u32,
) -> bool {
    let header = &mut *header(list);
    header.data = memory.allocate(length as usize);
    if header.data.is_null() {
        return false;
    }
    header.mdl = memory.allocate_mdl(header.data, length);
    if header.mdl.is_null() {
        return false;
    }
    (*buffer).mdl_chain = header.mdl;
    (*buffer).data_length = u64::from(length);
    data::set_data_offset(buffer, 0)
}

/// `NdisAllocateNetBufferAndNetBufferList`: a list whose one buffer describes the caller's MDLs.
///
/// # Safety
/// `pool_handle` is null or a live pool of this crate, and `mdl_chain` is a valid chain.
pub unsafe fn allocate_buffer_and_list<M: DriverMemory>(
    memory: &M,
    pool_handle: *mut u8,
    context_size: u16,
    context_back_fill: u16,
    mdl_chain: *mut Mdl,
    data_offset: u32,
    data_length: u64,
) -> *mut NetBufferList {
    let Some(pool) =
        list_pool(pool_handle).filter(|pool| pool.allocate_net_buffer && pool.data_size == 0)
    else {
        return ptr::null_mut();
    };
    let Ok(length) = u32::try_from(data_length) else {
        return ptr::null_mut();
    };
    if !data::range_fits(mdl_chain, data_offset, length) {
        return ptr::null_mut();
    }
    let list = allocate_list(memory, pool_handle, pool, context_size, context_back_fill);
    if !list.is_null() {
        let buffer = (*list).first_net_buffer;
        (*buffer).mdl_chain = mdl_chain;
        (*buffer).data_length = data_length;
        data::set_data_offset(buffer, data_offset);
    }
    list
}

/// `NdisFreeNetBufferList`. The caller's MDLs and contexts it pushed itself stay its own. A clone
/// is left alone: only [`free_clone`] knows what it holds.
///
/// # Safety
/// `list` is null or came from this crate and is not used again.
pub unsafe fn free_list<M: DriverMemory>(memory: &M, list: *mut NetBufferList) {
    if !list.is_null() && (*header(list)).kind == KIND_ALLOCATED {
        release(memory, list);
    }
}

unsafe fn release<M: DriverMemory>(memory: &M, list: *mut NetBufferList) {
    let owned = header(list);
    (*owned).kind = 0;
    if !(*owned).mdl.is_null() {
        memory.free_mdl((*owned).mdl);
    }
    for allocation in [(*owned).data, (*owned).context.cast()] {
        if !allocation.is_null() {
            memory.free(allocation);
        }
    }
    memory.free(owned.cast());
}

#[cfg(test)]
mod tests;
