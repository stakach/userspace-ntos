//! Contexts that file system filters keep with a stream, a file or an open file.
//!
//! The three documented structures start alike: the links, the owner and the instance. The
//! first two end with the callback that frees them.

use crate::list::ListEntry;
use crate::STATUS_INVALID_DEVICE_REQUEST;

/// `FSRTL_PER_STREAM_CONTEXT` and `FSRTL_PER_FILE_CONTEXT`.
/// `FSRTL_PER_FILEOBJECT_CONTEXT` has no `free`.
#[repr(C)]
pub struct FilterContext {
    links: ListEntry,
    owner: u64,
    instance: u64,
    free: u64,
}

/// `FSRTL_ADVANCED_FCB_HEADER` up to its filter contexts.
#[repr(C)]
pub struct AdvancedFcbHeader {
    node: [u16; 2],
    flags: u8,
    fast_io: u8,
    flags2: u8,
    version: u8,
    resources: [u64; 2],
    sizes: [i64; 3],
    fast_mutex: u64,
    contexts: ListEntry,
}

const SUPPORTS_FILTER_CONTEXTS: u8 = 2;

const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(AdvancedFcbHeader, flags2) == 6);
    assert!(offset_of!(AdvancedFcbHeader, fast_mutex) == 0x30);
    assert!(offset_of!(AdvancedFcbHeader, contexts) == 0x38);
    assert!(offset_of!(FilterContext, owner) == 0x10);
    assert!(offset_of!(FilterContext, free) == 0x20);
};

/// The lock and the list of a stream whose file system supports filter contexts.
pub unsafe fn stream(header: *mut AdvancedFcbHeader) -> Result<(u64, *mut ListEntry), i32> {
    if header.is_null() || (*header).flags2 & SUPPORTS_FILTER_CONTEXTS == 0 {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    Ok(((*header).fast_mutex, &raw mut (*header).contexts))
}

/// The newest context is found first.
pub unsafe fn insert(contexts: *mut ListEntry, context: *mut FilterContext) {
    ListEntry::insert_head(contexts, &raw mut (*context).links);
}

/// A zero owner or instance matches every one.
pub unsafe fn lookup(
    contexts: *const ListEntry,
    owner: u64,
    instance: u64,
) -> Option<*mut FilterContext> {
    ListEntry::find(contexts, |entry| {
        let context = entry.cast::<FilterContext>();
        (owner == 0 || (*context).owner == owner)
            && (instance == 0 || (*context).instance == instance)
    })
    .map(|entry| entry.cast())
}

pub unsafe fn remove(
    contexts: *mut ListEntry,
    owner: u64,
    instance: u64,
) -> Option<*mut FilterContext> {
    let context = lookup(contexts, owner, instance)?;
    ListEntry::remove(context.cast());
    Some(context)
}

/// The callback that frees this stream or file context, or zero.
pub unsafe fn free_callback(context: *const FilterContext) -> u64 {
    (*context).free
}

/// The head of the contexts of one file or one open file. It exists while it has members.
#[repr(C)]
pub struct ContextHead {
    contexts: ListEntry,
}

impl ContextHead {
    pub unsafe fn initialize(head: *mut Self) {
        ListEntry::initialize_head(&raw mut (*head).contexts);
    }

    pub unsafe fn contexts(head: *mut Self) -> *mut ListEntry {
        &raw mut (*head).contexts
    }

    pub unsafe fn is_empty(head: *const Self) -> bool {
        ListEntry::is_empty(&raw const (*head).contexts)
    }
}

#[cfg(test)]
#[path = "filter_context_tests.rs"]
mod tests;
