//! OEM strings for hosted drivers: names on FAT and CD volumes. The conversions are in
//! `nt_nls::oem`; `hosted_driver_nls_exports` publishes the page they use.

use super::*;
use crate::hosted_driver_nls_exports::oem_page;
use nt_nls::oem::{Destination, StringRoom, STATUS_UNMAPPABLE_CHARACTER};

const STATUS_NO_MEMORY: i32 = 0xc000_0017u32 as i32;
const MB_CODE_PAGE_TAG_OFF: u64 = 0xA80;
const MB_OEM_CODE_PAGE_TAG_OFF: u64 = 0xA81;
const OEM_LEAD_BYTE_INFO_OFF: u64 = 0xA88;
const _: () = assert!(FSD_DATA_POOL_PAGES_OFF + 8 <= MB_CODE_PAGE_TAG_OFF
    && OEM_LEAD_BYTE_INFO_OFF + 8 <= FSD_DATA_HAL_PRIVATE_DISPATCH_OFF);

/// `UNICODE_STRING` and `OEM_STRING`.
#[repr(C)]
#[derive(Clone, Copy)]
struct CountedString {
    length: u16,
    maximum: u16,
    buffer: u64,
}

/// Both installed pages are single-byte, so neither tag is set and there is no lead-byte table.
pub(super) unsafe fn initialize_data_cells(data_va: u64) {
    write_unaligned((data_va + MB_CODE_PAGE_TAG_OFF) as *mut u8, 0);
    write_unaligned((data_va + MB_OEM_CODE_PAGE_TAG_OFF) as *mut u8, 0);
    write_unaligned((data_va + OEM_LEAD_BYTE_INFO_OFF) as *mut u64, 0);
}

pub(super) fn data_export(name: &str) -> Option<u64> {
    Some(FSD_DATA_VADDR + match name {
        "NlsMbCodePageTag" => MB_CODE_PAGE_TAG_OFF,
        "NlsMbOemCodePageTag" => MB_OEM_CODE_PAGE_TAG_OFF,
        "NlsOemLeadByteInfo" => OEM_LEAD_BYTE_INFO_OFF,
        _ => return None,
    })
}

/// Give `destination` its room and let `convert` fill the buffer. A buffer that was allocated
/// for a conversion that fails is freed again.
unsafe fn store(
    destination: *mut CountedString,
    allocate: bool,
    room: impl FnOnce(Destination) -> Result<StringRoom, u32>,
    convert: impl FnOnce(u64, StringRoom) -> i32,
) -> i32 {
    let mut value = read_unaligned(destination);
    let target = if allocate { Destination::Allocated } else { Destination::Given(value.maximum) };
    let room = match room(target) {
        Ok(room) => room,
        Err(status) => return status as i32,
    };
    (value.length, value.maximum) = (room.length, room.maximum);
    if allocate {
        value.buffer = pool_alloc(u64::from(room.maximum));
    }
    let status = if value.buffer == 0 { STATUS_NO_MEMORY } else { convert(value.buffer, room) };
    if status < 0 && allocate && value.buffer != 0 {
        s_ex_free_pool(value.buffer);
        value.buffer = 0;
    }
    write_unaligned(destination, value);
    status
}

/// A counted conversion of an empty string leaves an empty string without a buffer.
unsafe fn cleared(destination: *mut CountedString, length: u16) -> bool {
    if length == 0 {
        write_unaligned(destination, CountedString { length: 0, maximum: 0, buffer: 0 });
    }
    length == 0
}

extern "win64" fn rtl_oem_to_unicode_n(
    destination: *mut u16,
    capacity: u32,
    written: *mut u32,
    source: *const u8,
    count: u32,
) -> i32 {
    unsafe {
        let bytes = oem_page().to_unicode(destination, capacity, source, count);
        if !written.is_null() {
            write_unaligned(written, bytes);
        }
    }
    0
}

extern "win64" fn rtl_oem_string_to_counted_unicode_string(
    destination: *mut CountedString,
    source: *const CountedString,
    allocate: u8,
) -> i32 {
    unsafe {
        let source = read_unaligned(source);
        if cleared(destination, source.length) {
            return 0;
        }
        store(destination, allocate != 0, |to| to.counted_unicode(source.length), |buffer, room| {
            oem_page().to_unicode(buffer as *mut u16, u32::from(room.length),
                source.buffer as *const u8, u32::from(source.length));
            0
        })
    }
}

extern "win64" fn rtl_unicode_string_to_oem_string(
    destination: *mut CountedString,
    source: *const CountedString,
    allocate: u8,
) -> i32 {
    unsafe {
        let source = read_unaligned(source);
        store(destination, allocate != 0, |to| to.oem(source.length), |buffer, room| {
            let end = usize::from(room.length);
            let _ = oem_page().from_unicode(buffer as *mut u8, source.buffer as *const u16, end);
            (buffer as *mut u8).add(end).write(0);
            0
        })
    }
}

/// `NTSTATUS RtlOemStringToUnicodeString(PUNICODE_STRING, POEM_STRING, BOOLEAN Allocate)`.
extern "win64" fn rtl_oem_string_to_unicode_string(
    destination: *mut CountedString,
    source: *const CountedString,
    allocate: u8,
) -> i32 {
    unsafe {
        let source = read_unaligned(source);
        store(destination, allocate != 0, |to| to.unicode(source.length), |buffer, room| {
            oem_page().to_unicode(buffer as *mut u16, u32::from(room.length),
                source.buffer as *const u8, u32::from(source.length));
            write_unaligned((buffer + u64::from(room.length)) as *mut u16, 0);
            0
        })
    }
}

extern "win64" fn rtl_unicode_string_to_counted_oem_string(
    destination: *mut CountedString,
    source: *const CountedString,
    allocate: u8,
) -> i32 {
    unsafe { to_counted_oem(destination, source, allocate, |unit| unit) }
}

/// `NTSTATUS RtlUpcaseUnicodeStringToCountedOemString(POEM_STRING, PCUNICODE_STRING, BOOLEAN)`.
extern "win64" fn rtl_upcase_unicode_string_to_counted_oem_string(
    destination: *mut CountedString,
    source: *const CountedString,
    allocate: u8,
) -> i32 {
    unsafe { to_counted_oem(destination, source, allocate, nt_compat_exports::rtl::upcase_char) }
}

unsafe fn to_counted_oem(
    destination: *mut CountedString,
    source: *const CountedString,
    allocate: u8,
    change: impl Fn(u16) -> u16,
) -> i32 {
    unsafe {
        let source = read_unaligned(source);
        if cleared(destination, source.length / 2) {
            return 0;
        }
        store(destination, allocate != 0, |to| to.counted_oem(source.length), |buffer, room| {
            let mapped = oem_page().from_unicode_with(
                buffer as *mut u8, source.buffer as *const u16, usize::from(room.length), change);
            if mapped { 0 } else { STATUS_UNMAPPABLE_CHARACTER as i32 }
        })
    }
}

extern "win64" fn rtl_free_oem_string(string: *const CountedString) {
    let buffer = unsafe { read_unaligned(string) }.buffer;
    if buffer != 0 {
        s_ex_free_pool(buffer);
    }
}

/// `ULONG RtlxOemStringToUnicodeSize(PCOEM_STRING)`: with the terminator.
extern "win64" fn oem_string_to_unicode_size(string: *const CountedString) -> u32 {
    (u32::from(unsafe { read_unaligned(string) }.length) + 1) * 2
}

/// `ULONG RtlxUnicodeStringToOemSize(PCUNICODE_STRING)`: with the terminator.
extern "win64" fn unicode_string_to_oem_size(string: *const CountedString) -> u32 {
    u32::from(unsafe { read_unaligned(string) }.length) / 2 + 1
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("RtlOemStringToUnicodeString", rtl_oem_string_to_unicode_string as *const () as usize as u64);
    reg.bind("RtlUpcaseUnicodeStringToCountedOemString", rtl_upcase_unicode_string_to_counted_oem_string as *const () as usize as u64);
    reg.bind("RtlxOemStringToUnicodeSize", oem_string_to_unicode_size as *const () as usize as u64);
    reg.bind("RtlxUnicodeStringToOemSize", unicode_string_to_oem_size as *const () as usize as u64);
    reg.bind("RtlOemToUnicodeN", rtl_oem_to_unicode_n as *const () as usize as u64);
    reg.bind("RtlOemStringToCountedUnicodeString", rtl_oem_string_to_counted_unicode_string as *const () as usize as u64);
    reg.bind("RtlUnicodeStringToOemString", rtl_unicode_string_to_oem_string as *const () as usize as u64);
    reg.bind("RtlUnicodeStringToCountedOemString", rtl_unicode_string_to_counted_oem_string as *const () as usize as u64);
    reg.bind("RtlFreeOemString", rtl_free_oem_string as *const () as usize as u64);
}
