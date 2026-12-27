//! Extra create parameters: typed blocks a caller attaches to the open of a file.
//!
//! `ECP_LIST` and the header in front of each context are private to the kernel. A driver only
//! holds the list and the context pointers.

use crate::list::ListEntry;
use crate::{STATUS_INVALID_PARAMETER, STATUS_NOT_FOUND};

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Guid(pub [u32; 4]);

const LIST_SIGNATURE: u32 = u32::from_le_bytes(*b"EcpL");
const ECP_SIGNATURE: u32 = u32::from_le_bytes(*b"EcpH");

const FLAG_ACKNOWLEDGED: u32 = 1;
const FLAG_FROM_USER_MODE: u32 = 2;

#[repr(C)]
pub struct EcpList {
    signature: u32,
    reserved: u32,
    entries: ListEntry,
}

#[repr(C, align(16))]
struct EcpHeader {
    links: ListEntry,
    signature: u32,
    flags: u32,
    /// Of the context alone.
    size: u32,
    reserved: u32,
    kind: Guid,
    /// `PFSRTL_EXTRA_CREATE_PARAMETER_CLEANUP_CALLBACK`, or zero.
    cleanup: u64,
    /// The lookaside list the block returns to, or zero for pool.
    lookaside: u64,
}

pub const LIST_BYTES: usize = core::mem::size_of::<EcpList>();
pub const HEADER_BYTES: usize = core::mem::size_of::<EcpHeader>();
const _: () = assert!(
    HEADER_BYTES % 16 == 0,
    "a context has the alignment of a pool block"
);

/// The size of the block for a context, or `None` when no ULONG can hold it.
pub const fn block_bytes(context_size: u32) -> Option<u32> {
    context_size.checked_add(HEADER_BYTES as u32)
}

/// What has to be done with a block that leaves its owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Release {
    pub block: *mut u8,
    pub context: *mut u8,
    pub kind: Guid,
    pub cleanup: u64,
    pub lookaside: u64,
}

pub unsafe fn initialize_list(list: *mut EcpList) {
    (&raw mut (*list).signature).write(LIST_SIGNATURE);
    (&raw mut (*list).reserved).write(0);
    ListEntry::initialize_head(&raw mut (*list).entries);
}

pub unsafe fn is_list(list: *const EcpList) -> bool {
    !list.is_null() && list.is_aligned() && (*list).signature == LIST_SIGNATURE
}

/// Turn a new block into an extra create parameter. Returns its context, which is zeroed.
pub unsafe fn initialize(
    block: *mut u8,
    kind: Guid,
    context_size: u32,
    cleanup: u64,
    lookaside: u64,
) -> *mut u8 {
    block.cast::<EcpHeader>().write(EcpHeader {
        links: ListEntry::UNLINKED,
        signature: ECP_SIGNATURE,
        flags: 0,
        size: context_size,
        reserved: 0,
        kind,
        cleanup,
        lookaside,
    });
    let context = block.add(HEADER_BYTES);
    context.write_bytes(0, context_size as usize);
    context
}

unsafe fn header(context: *mut u8) -> Option<*mut EcpHeader> {
    if (context as usize) < HEADER_BYTES || !(context as usize).is_multiple_of(16) {
        return None;
    }
    let header = context.sub(HEADER_BYTES).cast::<EcpHeader>();
    ((*header).signature == ECP_SIGNATURE).then_some(header)
}

unsafe fn context_of(entry: *mut ListEntry) -> *mut u8 {
    entry.cast::<u8>().add(HEADER_BYTES)
}

unsafe fn find_entry(list: *const EcpList, kind: &Guid) -> Option<*mut EcpHeader> {
    ListEntry::find(&raw const (*list).entries, |entry| {
        (*entry.cast::<EcpHeader>()).kind == *kind
    })
    .map(|entry| entry.cast())
}

/// A context is in at most one list, and a list has at most one of each type.
pub unsafe fn insert(list: *mut EcpList, context: *mut u8) -> Result<(), i32> {
    let header = header(context).ok_or(STATUS_INVALID_PARAMETER)?;
    if !is_list(list)
        || !(*header).links.flink.is_null()
        || find_entry(list, &(*header).kind).is_some()
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    ListEntry::insert_tail(&raw mut (*list).entries, &raw mut (*header).links);
    Ok(())
}

/// The context of this type and its size.
pub unsafe fn find(list: *const EcpList, kind: &Guid) -> Result<(*mut u8, u32), i32> {
    if !is_list(list) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let header = find_entry(list, kind).ok_or(STATUS_NOT_FOUND)?;
    Ok((context_of(header.cast()), (*header).size))
}

/// The same as [`find`], and the caller owns the context afterwards.
pub unsafe fn remove(list: *mut EcpList, kind: &Guid) -> Result<(*mut u8, u32), i32> {
    let found = find(list, kind)?;
    ListEntry::remove(found.0.sub(HEADER_BYTES).cast());
    Ok(found)
}

/// The context after `current`, or the first one for a null `current`.
pub unsafe fn next(list: *const EcpList, current: *mut u8) -> Result<(*mut u8, u32, Guid), i32> {
    if !is_list(list) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let head = &raw const (*list).entries;
    let entry = if current.is_null() {
        (*head).flink
    } else {
        let wanted = header(current)
            .ok_or(STATUS_INVALID_PARAMETER)?
            .cast::<ListEntry>();
        let member = ListEntry::find(head, |entry| entry == wanted);
        (*member.ok_or(STATUS_INVALID_PARAMETER)?).flink
    };
    if core::ptr::eq(entry, head) {
        return Err(STATUS_NOT_FOUND);
    }
    let header = entry.cast::<EcpHeader>();
    Ok((context_of(entry), (*header).size, (*header).kind))
}

/// The first context of a list that is being freed. The list no longer names it.
pub unsafe fn detach_first(list: *mut EcpList) -> Option<*mut u8> {
    if !is_list(list) || ListEntry::is_empty(&raw const (*list).entries) {
        return None;
    }
    let entry = (*list).entries.flink;
    ListEntry::remove(entry);
    Some(context_of(entry))
}

/// End a list whose contexts are all gone. Its memory is not a list any more.
pub unsafe fn retire_list(list: *mut EcpList) -> bool {
    let empty = is_list(list) && ListEntry::is_empty(&raw const (*list).entries);
    if empty {
        (*list).signature = 0;
    }
    empty
}

/// End a context that is in no list. The caller runs the cleanup first and then frees the block.
pub unsafe fn release(context: *mut u8) -> Option<Release> {
    let header = header(context)?;
    if !(*header).links.flink.is_null() {
        return None;
    }
    (*header).signature = 0;
    Some(Release {
        block: header.cast(),
        context,
        kind: (*header).kind,
        cleanup: (*header).cleanup,
        lookaside: (*header).lookaside,
    })
}

unsafe fn set_flag(context: *mut u8, flag: u32, set: bool) {
    if let Some(header) = header(context) {
        if set {
            (*header).flags |= flag
        } else {
            (*header).flags &= !flag
        }
    }
}

unsafe fn flag(context: *mut u8, flag: u32) -> bool {
    header(context).is_some_and(|header| (*header).flags & flag != 0)
}

/// The file system or a filter has understood this parameter.
pub unsafe fn acknowledge(context: *mut u8) {
    set_flag(context, FLAG_ACKNOWLEDGED, true);
}

pub unsafe fn is_acknowledged(context: *mut u8) -> bool {
    flag(context, FLAG_ACKNOWLEDGED)
}

/// The same parameter is about to go with another open.
pub unsafe fn prepare_to_reuse(context: *mut u8) {
    set_flag(context, FLAG_ACKNOWLEDGED, false);
}

pub unsafe fn mark_from_user_mode(context: *mut u8) {
    set_flag(context, FLAG_FROM_USER_MODE, true);
}

pub unsafe fn is_from_user_mode(context: *mut u8) -> bool {
    flag(context, FLAG_FROM_USER_MODE)
}

#[cfg(test)]
#[path = "ecp_tests.rs"]
mod tests;
