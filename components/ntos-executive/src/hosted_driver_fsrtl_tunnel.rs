//! The tunnel cache of a file system (`FsRtl*TunnelCache`), over [`nt_fsrtl::tunnel`].

use super::*;
use nt_fsrtl::tunnel::{Entry, Remembered, Tunnel};
use nt_ntdll_layout::UnicodeString;

unsafe fn units<'a>(string: *const UnicodeString) -> &'a [u16] {
    let string = string.read_unaligned();
    if string.length == 0 { return &[]; }
    core::slice::from_raw_parts(string.buffer as *const u16, usize::from(string.length) / 2)
}

fn equal(left: u16, right: u16) -> bool {
    use crate::ntoskrnl_shared::s_rtl_upcase_unicode_char as upcase;
    left == right || upcase(left) == upcase(right)
}

unsafe fn owned<T>(cache: *mut Tunnel, work: impl FnOnce() -> T) -> T {
    hosted_driver_fast_mutex::acquire(cache as u64);
    let result = work();
    hosted_driver_fast_mutex::release(cache as u64);
    result
}

/// Free every entry that `take` hands out.
unsafe fn free_all(cache: *mut Tunnel, mut take: impl FnMut() -> Option<*mut Entry>) {
    while let Some(entry) = owned(cache, &mut take) {
        s_ex_free_pool(entry as u64);
    }
}

unsafe fn expire(cache: *mut Tunnel) {
    let now = nt_system_time_100ns() as i64;
    free_all(cache, || Tunnel::take_expired(cache, now));
}

unsafe extern "win64" fn initialize(cache: *mut Tunnel) {
    hosted_driver_fast_mutex::initialize(cache as u64);
    Tunnel::initialize(cache);
}

/// `VOID FsRtlAddToTunnelCache(TUNNEL *, ULONGLONG, UNICODE_STRING *Short, UNICODE_STRING *Long,
/// BOOLEAN KeyByShortName, ULONG, VOID *)`. Without memory the name is just not remembered.
unsafe extern "win64" fn add(
    cache: *mut Tunnel,
    directory: u64,
    short: *const UnicodeString,
    long: *const UnicodeString,
    keyed_by_short: u8,
    data_length: u32,
    data: *const u8,
) {
    let data = if data_length == 0 {
        &[][..]
    } else {
        core::slice::from_raw_parts(data, data_length as usize)
    };
    let from = Remembered {
        directory,
        short: units(short),
        long: units(long),
        keyed_by_short: keyed_by_short != 0,
        data,
    };
    let entry = pool_alloc(from.block_size() as u64) as *mut Entry;
    if entry.is_null() { return; }
    Entry::initialize(entry, &from, nt_system_time_100ns() as i64);
    if let Some(replaced) = owned(cache, || Tunnel::add(cache, entry, equal)) {
        s_ex_free_pool(replaced as u64);
    }
    expire(cache);
}

/// Copy a name into the caller's string. False when its buffer is too small.
unsafe fn fill(string: *mut UnicodeString, name: &[u16]) -> bool {
    let bytes = name.len() * 2;
    if bytes > usize::from((*string).maximum_length) { return false; }
    core::ptr::copy_nonoverlapping(name.as_ptr(), (*string).buffer as *mut u16, name.len());
    (*string).length = bytes as u16;
    true
}

/// `BOOLEAN FsRtlFindInTunnelCache(TUNNEL *, ULONGLONG, UNICODE_STRING *Name,
/// UNICODE_STRING *Short, UNICODE_STRING *Long, ULONG *DataLength, VOID *Data)`. A long name that
/// does not fit gets a buffer from the pool, which the caller frees.
unsafe extern "win64" fn find(
    cache: *mut Tunnel,
    directory: u64,
    name: *const UnicodeString,
    short: *mut UnicodeString,
    long: *mut UnicodeString,
    data_length: *mut u32,
    data: *mut u8,
) -> u8 {
    expire(cache);
    let name = units(name);
    let found = owned(cache, || {
        let Some(entry) = Tunnel::find(cache, directory, name, equal) else { return false; };
        let entry = Entry::remembered(entry);
        if entry.data.len() > *data_length as usize || !fill(short, entry.short) { return false; }
        if !fill(long, entry.long) {
            let bytes = (entry.long.len() * 2) as u16;
            let buffer = pool_alloc(u64::from(bytes));
            if buffer == 0 { return false; }
            (*long).buffer = buffer;
            (*long).maximum_length = bytes;
            fill(long, entry.long);
        }
        core::ptr::copy_nonoverlapping(entry.data.as_ptr(), data, entry.data.len());
        *data_length = entry.data.len() as u32;
        true
    });
    u8::from(found)
}

/// `VOID FsRtlDeleteKeyFromTunnelCache(TUNNEL *, ULONGLONG)`.
unsafe extern "win64" fn delete_directory(cache: *mut Tunnel, directory: u64) {
    free_all(cache, || Tunnel::take(cache, Some(directory)));
}

/// `VOID FsRtlDeleteTunnelCache(TUNNEL *)`.
unsafe extern "win64" fn delete(cache: *mut Tunnel) {
    free_all(cache, || Tunnel::take(cache, None));
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 5] = [
        ("FsRtlInitializeTunnelCache", initialize as *const () as u64),
        ("FsRtlAddToTunnelCache", add as *const () as u64),
        ("FsRtlFindInTunnelCache", find as *const () as u64),
        ("FsRtlDeleteKeyFromTunnelCache", delete_directory as *const () as u64),
        ("FsRtlDeleteTunnelCache", delete as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
