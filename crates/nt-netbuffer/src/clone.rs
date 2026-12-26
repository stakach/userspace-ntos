//! Clones: a second list over the same data, with its own buffers and usually its own MDLs.

use core::mem::size_of;
use core::ptr;

use crate::{
    allocate_list, data, header, layout, list_pool, release, DriverMemory, ListPool, Mdl,
    NetBuffer, NetBufferList, KIND_CLONE, POOL_MAGIC,
};

/// The clone borrows the original's MDLs instead of building partial ones.
pub const CLONE_USE_ORIGINAL_MDLS: u32 = 2;
/// `NDIS_CLONE_FLAGS_RESERVED`, which callers may set.
const CLONE_RESERVED: u32 = 1;

/// A clone's `NET_BUFFER` and what it owns. The list keeps its own chain of these, because its
/// holder may change the public one.
#[repr(C, align(16))]
pub(crate) struct CloneBuffer {
    buffer: NetBuffer,
    next: *mut CloneBuffer,
    mdls: *mut Mdl,
}

unsafe fn free_mdls<M: DriverMemory>(memory: &M, mut mdl: *mut Mdl) {
    while !mdl.is_null() {
        let next = (*mdl).next;
        memory.free_mdl(mdl);
        mdl = next;
    }
}

/// New MDLs over `length` bytes of `chain` from `offset` on. `None` when memory ran out; the
/// range was checked before.
unsafe fn partial_chain<M: DriverMemory>(
    memory: &M,
    mut chain: *mut Mdl,
    mut offset: u32,
    mut length: u32,
) -> Option<*mut Mdl> {
    let mut first: *mut Mdl = ptr::null_mut();
    let mut link = ptr::addr_of_mut!(first);
    while length != 0 {
        let available = (*chain).byte_count;
        if offset < available {
            let piece = length.min(available - offset);
            let mdl = memory.partial_mdl(chain, offset, piece);
            if mdl.is_null() {
                free_mdls(memory, first);
                return None;
            }
            (*mdl).next = ptr::null_mut();
            link.write(mdl);
            link = ptr::addr_of_mut!((*mdl).next);
            length -= piece;
            offset = 0;
        } else {
            offset -= available;
        }
        chain = (*chain).next;
    }
    Some(first)
}

/// `NdisAllocateCloneNetBufferList`. A list without buffers gets a clone with one empty buffer,
/// as Windows gives it. No `NET_BUFFER` pool can exist here, so naming one is refused.
///
/// # Safety
/// `original` is a valid list, and `list_pool_handle` is null or a live pool of this crate.
pub unsafe fn allocate_clone<M: DriverMemory>(
    memory: &M,
    original: *mut NetBufferList,
    list_pool_handle: *mut u8,
    buffer_pool_handle: *mut u8,
    flags: u32,
) -> *mut NetBufferList {
    if original.is_null()
        || !buffer_pool_handle.is_null()
        || flags & !(CLONE_RESERVED | CLONE_USE_ORIGINAL_MDLS) != 0
        || !list_pool_handle.is_null() && list_pool(list_pool_handle).is_none()
    {
        return ptr::null_mut();
    }
    // A clone has no context and brings its own buffers, whatever its pool would have given it.
    let shape = ListPool {
        magic: POOL_MAGIC,
        context_size: 0,
        protocol_id: list_pool(list_pool_handle).map_or(0, |pool| pool.protocol_id),
        allocate_net_buffer: false,
        data_size: 0,
    };
    let clone = allocate_list(memory, list_pool_handle, &shape, 0, 0);
    if clone.is_null() {
        return clone;
    }
    (*header(clone)).kind = KIND_CLONE;
    let mut link = ptr::addr_of_mut!((*clone).first_net_buffer);
    let mut source = (*original).first_net_buffer;
    loop {
        let Some(buffer) = add_buffer(memory, clone, source, flags) else {
            free_clone(memory, clone);
            return ptr::null_mut();
        };
        link.write(buffer);
        link = ptr::addr_of_mut!((*buffer).next);
        source = source
            .as_ref()
            .map_or(ptr::null_mut(), |source| source.next);
        if source.is_null() {
            break;
        }
    }
    (*clone).source_handle = (*original).source_handle;
    for slot in [layout::INFO_CORRELATION_ID, layout::INFO_ORIGINAL_INTERFACE] {
        (*clone).info[slot] = (*original).info[slot];
    }
    clone
}

/// Give `clone` one more buffer over the data of `source`, or an empty one.
unsafe fn add_buffer<M: DriverMemory>(
    memory: &M,
    clone: *mut NetBufferList,
    source: *mut NetBuffer,
    flags: u32,
) -> Option<*mut NetBuffer> {
    let (chain, offset, length) = match source.as_ref() {
        Some(source) => (
            source.mdl_chain,
            source.data_offset,
            u32::try_from(source.data_length).ok()?,
        ),
        None => (ptr::null_mut(), 0, 0),
    };
    if !data::range_fits(chain, offset, length) {
        return None;
    }
    let owned = memory
        .allocate_zeroed(size_of::<CloneBuffer>())
        .cast::<CloneBuffer>();
    if owned.is_null() {
        return None;
    }
    // From here on the clone frees it.
    (*owned).next = (*header(clone)).clone_buffers;
    (*header(clone)).clone_buffers = owned;
    let buffer = ptr::addr_of_mut!((*owned).buffer);
    (*buffer).data_length = u64::from(length);
    if flags & CLONE_USE_ORIGINAL_MDLS != 0 {
        (*buffer).mdl_chain = chain;
        data::set_data_offset(buffer, offset);
    } else {
        (*owned).mdls = partial_chain(memory, chain, offset, length)?;
        (*buffer).mdl_chain = (*owned).mdls;
        data::set_data_offset(buffer, 0);
    }
    Some(buffer)
}

/// `NdisFreeCloneNetBufferList`. Anything that is not a clone is left alone.
///
/// # Safety
/// `clone` is null or came from this crate and is not used again.
pub unsafe fn free_clone<M: DriverMemory>(memory: &M, clone: *mut NetBufferList) {
    if clone.is_null() || (*header(clone)).kind != KIND_CLONE {
        return;
    }
    let mut owned = (*header(clone)).clone_buffers;
    while !owned.is_null() {
        let next = (*owned).next;
        free_mdls(memory, (*owned).mdls);
        memory.free(owned.cast());
        owned = next;
    }
    release(memory, clone);
}
