//! What a file system asks of its cache besides moving data: deferred writes, a flush with a
//! purge, how a file is cached, and reading ahead.

use super::hosted_driver_cache::{complete, existing, offset_at, purge_range, stream_of};
use super::*;
use nt_cache_manager::driver_cache::{CacheAttributes, DeferredWrite, PAGE_BYTES};

const CC_FLUSH_AND_PURGE_NO_PURGE: u32 = 1;
const CC_DISABLE_READ_AHEAD: u32 = 2;
const CC_DISABLE_WRITE_BEHIND: u32 = 4;
/// A success: the data is written, but somebody holds it.
const STATUS_CACHE_PAGE_LOCKED: i32 = 0x115;

const LIST_ENTRIES: u64 = 0x08;
const LIST_IS_IMAGE: u64 = 0x0c;
const LIST_FIRST: u64 = 0x10;

/// `VOID CcDeferWrite(PFILE_OBJECT, PCC_POST_DEFERRED_WRITE, PVOID Context1, PVOID Context2,
/// ULONG BytesToWrite, BOOLEAN Retrying)`.
unsafe extern "win64" fn defer_write(
    _file: u64, routine: u64, first: u64, second: u64, bytes: u32, retrying: u8,
) {
    let write = DeferredWrite { routine, contexts: [first, second], bytes: u64::from(bytes) };
    match existing() {
        Some(cache) => cache.defer(write, retrying != 0),
        None => post(write),
    }
}

/// Call the owner of a deferred write.
pub(super) fn post(write: DeferredWrite) {
    unsafe { call_hosted_pe(write.routine, &write.contexts) };
}

/// `VOID CcCoherencyFlushAndPurgeCache(PSECTION_OBJECT_POINTERS, PLARGE_INTEGER, ULONG Length,
/// PIO_STATUS_BLOCK, ULONG Flags)`. Data that could not be written is not forgotten.
unsafe extern "win64" fn flush_and_purge(stream: u64, offset: u64, length: u32, iosb: u64, flags: u32) {
    let range = if offset == 0 { Ok(None) } else { offset_at(offset).map(|at| Some((at, u64::from(length)))) };
    let (status, bytes) = match (range, existing()) {
        (Err(status), _) => (status, 0),
        (Ok(_), None) => (STATUS_SUCCESS, 0),
        (Ok(range), Some(cache)) => {
            let (flushed, bytes) = cache.flush(stream, range);
            let status = match flushed {
                Err(status) => status,
                Ok(()) if flags & CC_FLUSH_AND_PURGE_NO_PURGE != 0 => STATUS_SUCCESS,
                Ok(()) if purge_range(cache, stream, range, false) => STATUS_SUCCESS,
                Ok(()) => STATUS_CACHE_PAGE_LOCKED,
            };
            (status, bytes)
        }
    };
    complete(iosb, status, bytes);
}

/// `VOID CcSetAdditionalCacheAttributes(PFILE_OBJECT, BOOLEAN DisableReadAhead,
/// BOOLEAN DisableWriteBehind)`.
unsafe extern "win64" fn set_attributes(file: u64, no_read_ahead: u8, no_write_behind: u8) {
    if let Some(cache) = existing() {
        let attributes = CacheAttributes {
            no_read_ahead: no_read_ahead != 0,
            no_write_behind: no_write_behind != 0,
        };
        cache.set_attributes(stream_of(file), attributes);
    }
}

/// `VOID CcSetAdditionalCacheAttributesEx(PFILE_OBJECT, ULONG Flags)`. The other flags are about
/// views being unmapped, which happens when their memory is needed, and about counting transfers.
unsafe extern "win64" fn set_attributes_ex(file: u64, flags: u32) {
    let is_set = |flag: u32| u8::from(flags & flag != 0);
    set_attributes(file, is_set(CC_DISABLE_READ_AHEAD), is_set(CC_DISABLE_WRITE_BEHIND));
}

/// `NTSTATUS MmPrefetchPages(ULONG NumberOfLists, PREAD_LIST *ReadLists)`. The low bits of an
/// entry are priorities. The cache is where the pages would be found again, so a file that has no
/// cache map cannot be read ahead.
unsafe extern "win64" fn prefetch_pages(count: u32, lists: u64) -> i32 {
    let mut result = STATUS_SUCCESS;
    for index in 0..u64::from(count) {
        let list = read_unaligned((lists + index * 8) as *const u64);
        let stream = stream_of(read_unaligned(list as *const u64));
        let entries = u64::from(read_unaligned((list + LIST_ENTRIES) as *const u32));
        let is_image = read_unaligned((list + LIST_IS_IMAGE) as *const u32) != 0;
        let cache = existing().filter(|_| !is_image);
        for entry in 0..entries {
            let page = read_unaligned((list + LIST_FIRST + entry * 8) as *const u64);
            let read = cache.and_then(|cache| {
                cache.prefetch(stream, page & !(PAGE_BYTES - 1), PAGE_BYTES)
            });
            if let Err(status) = read.unwrap_or(Err(STATUS_NOT_SUPPORTED)) {
                result = status;
                break;
            }
        }
    }
    result
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("CcCoherencyFlushAndPurgeCache", flush_and_purge as *const () as usize as u64);
    reg.bind("CcDeferWrite", defer_write as *const () as usize as u64);
    reg.bind("CcSetAdditionalCacheAttributes", set_attributes as *const () as usize as u64);
    reg.bind("CcSetAdditionalCacheAttributesEx", set_attributes_ex as *const () as usize as u64);
    reg.bind("MmPrefetchPages", prefetch_pages as *const () as usize as u64);
}
