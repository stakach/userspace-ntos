//! Moving the start of a buffer's data, and reading it as one piece.

use core::mem::size_of;
use core::ptr;

use crate::{
    DriverMemory, Mdl, NetBuffer, NDIS_STATUS_FAILURE, NDIS_STATUS_RESOURCES, NDIS_STATUS_SUCCESS,
};

/// The MDL that holds byte `offset` of the chain, and the offset inside it. An offset at the very
/// end has no MDL.
unsafe fn locate(mut mdl: *mut Mdl, mut offset: u32) -> Option<(*mut Mdl, u32)> {
    while let Some(current) = mdl.as_ref() {
        if offset < current.byte_count {
            return Some((mdl, offset));
        }
        offset -= current.byte_count;
        mdl = current.next;
    }
    (offset == 0).then_some((ptr::null_mut(), 0))
}

/// Whether the chain has `length` bytes from `offset` on.
pub(crate) unsafe fn range_fits(chain: *mut Mdl, offset: u32, length: u32) -> bool {
    let mut wanted = u64::from(offset) + u64::from(length);
    let mut mdl = chain;
    while let Some(current) = mdl.as_ref() {
        wanted = wanted.saturating_sub(u64::from(current.byte_count));
        mdl = current.next;
    }
    wanted == 0
}

/// Set `DataOffset` and the `CurrentMdl` that goes with it. Nothing changes when the chain is
/// too short.
pub(crate) unsafe fn set_data_offset(buffer: *mut NetBuffer, offset: u32) -> bool {
    let Some((mdl, mdl_offset)) = locate((*buffer).mdl_chain, offset) else {
        return false;
    };
    (*buffer).current_mdl = mdl;
    (*buffer).current_mdl_offset = mdl_offset;
    (*buffer).data_offset = offset;
    true
}

const RETREAT_MARK: usize = 0x5254_4e42;

/// One MDL that [`retreat`] put in front of a chain, newest first from `NdisReserved[0]`.
struct Retreat {
    next: *mut Retreat,
    mdl: *mut Mdl,
    /// Null when the caller's own allocator made the MDL.
    data: *mut u8,
}

unsafe fn newest_retreat(buffer: *mut NetBuffer) -> *mut Retreat {
    if (*buffer).ndis_reserved[1] as usize == RETREAT_MARK {
        (*buffer).ndis_reserved[0].cast()
    } else {
        ptr::null_mut()
    }
}

unsafe fn set_newest_retreat(buffer: *mut NetBuffer, retreat: *mut Retreat) {
    let mark = if retreat.is_null() { 0 } else { RETREAT_MARK };
    (*buffer).ndis_reserved = [retreat.cast(), mark as *mut u8];
}

/// `NdisRetreatNetBufferDataStart`: make room for `delta` more bytes in front of the data, from
/// the space before it if that is enough, or from a new MDL with `back_fill` bytes to spare.
/// `allocate` is the caller's `AllocateMdlHandler`; it may raise the size it is given.
///
/// # Safety
/// `buffer` is a valid `NET_BUFFER` over a valid chain.
pub unsafe fn retreat<M: DriverMemory>(
    memory: &M,
    buffer: *mut NetBuffer,
    delta: u32,
    back_fill: u32,
    allocate: Option<&dyn Fn(&mut u32) -> *mut Mdl>,
) -> i32 {
    let before = (*buffer).data_offset;
    let length = (*buffer).data_length + u64::from(delta);
    if length > u64::from(u32::MAX) {
        return NDIS_STATUS_FAILURE;
    }
    if let Some(offset) = before.checked_sub(delta) {
        if !(*buffer).mdl_chain.is_null() && !set_data_offset(buffer, offset) {
            return NDIS_STATUS_FAILURE;
        }
        (*buffer).data_length = length;
        return NDIS_STATUS_SUCCESS;
    }

    let missing = delta - before;
    let Some(mut size) = missing.checked_add(back_fill) else {
        return NDIS_STATUS_FAILURE;
    };
    let record = memory.allocate(size_of::<Retreat>()).cast::<Retreat>();
    if record.is_null() {
        return NDIS_STATUS_RESOURCES;
    }
    let mut data = ptr::null_mut();
    let mdl = match allocate {
        Some(allocate) => allocate(&mut size),
        None => {
            data = memory.allocate(size as usize);
            if data.is_null() {
                ptr::null_mut()
            } else {
                memory.allocate_mdl(data, size)
            }
        }
    };
    if mdl.is_null() {
        for allocation in [data, record.cast()] {
            if !allocation.is_null() {
                memory.free(allocation);
            }
        }
        return NDIS_STATUS_RESOURCES;
    }
    if size < missing || (*mdl).byte_count < size {
        // Only a caller's allocator can do this, and it owns what it made.
        memory.free(record.cast());
        return NDIS_STATUS_FAILURE;
    }
    record.write(Retreat {
        next: newest_retreat(buffer),
        mdl,
        data,
    });
    set_newest_retreat(buffer, record);
    (*mdl).next = (*buffer).mdl_chain;
    (*buffer).mdl_chain = mdl;
    (*buffer).current_mdl = mdl;
    (*buffer).current_mdl_offset = size - missing;
    (*buffer).data_offset = size - missing;
    (*buffer).data_length = length;
    NDIS_STATUS_SUCCESS
}

/// `NdisAdvanceNetBufferDataStart`: drop `delta` bytes from the front of the data. With
/// `free_mdls`, the MDLs that [`retreat`] added and that no longer hold data are released; the
/// chain's original MDLs always stay. `free` is the caller's `FreeMdlHandler`, for MDLs from its
/// own allocator.
///
/// # Safety
/// As for [`retreat`].
pub unsafe fn advance<M: DriverMemory>(
    memory: &M,
    buffer: *mut NetBuffer,
    delta: u32,
    free_mdls: bool,
    free: Option<&dyn Fn(*mut Mdl)>,
) {
    let Some(offset) = (*buffer).data_offset.checked_add(delta) else {
        return;
    };
    if u64::from(delta) > (*buffer).data_length || !set_data_offset(buffer, offset) {
        return;
    }
    (*buffer).data_length -= u64::from(delta);
    while free_mdls && (*buffer).mdl_chain != (*buffer).current_mdl {
        let record = newest_retreat(buffer);
        let mdl = (*buffer).mdl_chain;
        if record.is_null() || (*record).mdl != mdl || (*record).data.is_null() && free.is_none() {
            break;
        }
        (*buffer).mdl_chain = (*mdl).next;
        (*buffer).data_offset -= (*mdl).byte_count;
        set_newest_retreat(buffer, (*record).next);
        match free {
            Some(free) if (*record).data.is_null() => free(mdl),
            _ => {
                memory.free_mdl(mdl);
                memory.free((*record).data);
            }
        }
        memory.free(record.cast());
    }
}

/// `NdisGetDataBuffer`: the first `needed` bytes as one aligned piece, in place if they already
/// are one and copied to `storage` if not. Null when that takes storage and there is none.
///
/// # Safety
/// `buffer` is a valid `NET_BUFFER` and `storage` is null or `needed` writable bytes.
pub unsafe fn data_buffer<M: DriverMemory>(
    memory: &M,
    buffer: *mut NetBuffer,
    needed: u32,
    storage: *mut u8,
    align_multiple: u32,
    align_offset: u32,
) -> *mut u8 {
    if needed == 0 || u64::from(needed) > (*buffer).data_length || !align_multiple.is_power_of_two()
    {
        return ptr::null_mut();
    }
    let mut at = locate((*buffer).current_mdl, (*buffer).current_mdl_offset);
    let mut copied = 0;
    while copied < needed {
        let Some((mdl, offset)) = at.filter(|(mdl, _)| !mdl.is_null()) else {
            return ptr::null_mut();
        };
        let base = memory.system_address(mdl);
        if base.is_null() {
            return ptr::null_mut();
        }
        let source = base.add(offset as usize);
        let piece = ((*mdl).byte_count - offset).min(needed - copied);
        if piece == needed
            && source as usize & (align_multiple as usize - 1) == align_offset as usize
        {
            return source;
        }
        if storage.is_null() {
            return ptr::null_mut();
        }
        ptr::copy_nonoverlapping(source, storage.add(copied as usize), piece as usize);
        copied += piece;
        at = locate((*mdl).next, 0);
    }
    storage
}
