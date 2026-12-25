//! Locale names and LCIDs, looked up in the mapped `locale.nls`. The decisions are in
//! [`nt_ntdll::rtl::locale_name`].

use nt_nls::locale::LocaleTable;
use nt_ntdll::rtl::locale_name::{
    lcid_to_locale_name, locale_name_to_lcid, Locales, ALLOW_NEUTRAL_NAMES,
};
use nt_ntdll_layout::UnicodeString;

use crate::locale_exports::locale_mapping;

const STATUS_SUCCESS: u32 = 0;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

/// The process's view of `locale.nls` and the native default locales.
pub(crate) struct NativeLocales;

impl Locales for NativeLocales {
    fn table(&self) -> Result<LocaleTable<'static>, u32> {
        Ok(locale_mapping()?.0)
    }

    fn system_default(&self) -> Result<u32, u32> {
        Ok(locale_mapping()?.1)
    }

    fn user_default(&self) -> Result<u32, u32> {
        let mut lcid = 0u32;
        // SAFETY: the output is a live local.
        let status = unsafe {
            nt_ntdll::trap_stubs::nt_query_default_locale(1, (&mut lcid as *mut u32) as u64)
        } as u32;
        if (status as i32) < 0 {
            Err(status)
        } else {
            Ok(lcid)
        }
    }
}

/// The units of a NUL-terminated string.
///
/// # Safety
/// `string` is readable up to its terminator for as long as the iterator lives.
pub(crate) unsafe fn terminated_units(string: *const u16) -> impl Iterator<Item = u16> + Clone {
    // SAFETY: caller contract; reading stops at the terminator.
    (0..)
        .map(move |index| unsafe { core::ptr::read_unaligned(string.add(index)) })
        .take_while(|unit| *unit != 0)
}

/// `RtlLcidToLocaleName(LCID, PUNICODE_STRING LocaleName, ULONG Flags, BOOLEAN Allocate)`.
///
/// # Safety
/// `locale_name` is null or a writable `UNICODE_STRING`. Unless `allocate`, its buffer is null or
/// holds `MaximumLength` bytes.
#[export_name = "RtlLcidToLocaleName"]
pub unsafe extern "system" fn rtl_lcid_to_locale_name(
    lcid: u32,
    locale_name: *mut UnicodeString,
    flags: u32,
    allocate: u8,
) -> u32 {
    let allocate = allocate != 0;
    // SAFETY: caller contract.
    unsafe {
        let has_output = !locale_name.is_null() && (allocate || (*locale_name).buffer != 0);
        let name = match lcid_to_locale_name(&NativeLocales, lcid, has_output, flags) {
            Ok(name) => name,
            Err(status) => return status,
        };
        let size = (name.len() + 1) * 2;
        if allocate {
            let buffer = crate::process_heap_alloc(size);
            if buffer.is_null() {
                return STATUS_NO_MEMORY;
            }
            (*locale_name).buffer = buffer as u64;
            (*locale_name).maximum_length = size as u16;
        } else if usize::from((*locale_name).maximum_length) < size {
            return STATUS_BUFFER_TOO_SMALL;
        }
        let buffer = (*locale_name).buffer as *mut u16;
        for (index, unit) in name.units().chain([0]).enumerate() {
            core::ptr::write_unaligned(buffer.add(index), unit);
        }
        (*locale_name).length = (size - 2) as u16;
    }
    STATUS_SUCCESS
}

/// `RtlLocaleNameToLcid(PCWSTR LocaleName, PLCID, ULONG Flags)`.
///
/// # Safety
/// `locale_name` is null or NUL-terminated; `lcid` is null or writable.
#[export_name = "RtlLocaleNameToLcid"]
pub unsafe extern "system" fn rtl_locale_name_to_lcid(
    locale_name: *const u16,
    lcid: *mut u32,
    flags: u32,
) -> u32 {
    // SAFETY: caller contract.
    unsafe {
        let name = (!locale_name.is_null()).then(|| terminated_units(locale_name));
        match locale_name_to_lcid(&NativeLocales, name, !lcid.is_null(), flags) {
            Ok(found) => {
                *lcid = found;
                STATUS_SUCCESS
            }
            Err(status) => status,
        }
    }
}

/// `RtlIsValidLocaleName(PCWSTR LocaleName, ULONG Flags) -> BOOLEAN`. As in Wine, flags other than
/// `RTL_LOCALE_ALLOW_NEUTRAL_NAMES` do not matter.
///
/// # Safety
/// `name` is null or NUL-terminated.
#[export_name = "RtlIsValidLocaleName"]
pub unsafe extern "system" fn rtl_is_valid_locale_name(name: *const u16, flags: u32) -> u8 {
    // SAFETY: caller contract.
    let name = (!name.is_null()).then(|| unsafe { terminated_units(name) });
    u8::from(locale_name_to_lcid(&NativeLocales, name, true, flags & ALLOW_NEUTRAL_NAMES).is_ok())
}

/// `RtlLCIDToCultureName(LCID, PUNICODE_STRING) -> BOOLEAN`.
///
/// # Safety
/// As [`rtl_lcid_to_locale_name`] without allocation.
#[export_name = "RtlLCIDToCultureName"]
pub unsafe extern "system" fn rtl_lcid_to_culture_name(
    lcid: u32,
    string: *mut UnicodeString,
) -> u8 {
    // SAFETY: caller contract.
    let status = unsafe { rtl_lcid_to_locale_name(lcid, string, ALLOW_NEUTRAL_NAMES, 0) };
    u8::from(status == STATUS_SUCCESS)
}

/// `RtlCultureNameToLCID(PCUNICODE_STRING, PLCID) -> BOOLEAN`. The string's length counts, not a
/// terminator. An empty name fails, though it is the invariant locale's.
///
/// # Safety
/// `string` is null or a readable `UNICODE_STRING`; `lcid` is null or writable.
#[export_name = "RtlCultureNameToLCID"]
pub unsafe extern "system" fn rtl_culture_name_to_lcid(
    string: *const UnicodeString,
    lcid: *mut u32,
) -> u8 {
    // SAFETY: caller contract.
    unsafe {
        if string.is_null() || (*string).buffer == 0 || (*string).length < 2 {
            return 0;
        }
        let units = core::slice::from_raw_parts(
            (*string).buffer as *const u16,
            usize::from((*string).length / 2),
        );
        if units[0] == 0 {
            return 0;
        }
        let name = Some(units.iter().copied());
        match locale_name_to_lcid(&NativeLocales, name, !lcid.is_null(), ALLOW_NEUTRAL_NAMES) {
            Ok(found) => {
                *lcid = found;
                1
            }
            Err(_) => 0,
        }
    }
}

/// Linker retention anchor; never called.
pub unsafe extern "C" fn locale_name_export_anchor() {
    core::hint::black_box([
        rtl_lcid_to_locale_name as *const () as usize,
        rtl_locale_name_to_lcid as *const () as usize,
        rtl_is_valid_locale_name as *const () as usize,
        rtl_lcid_to_culture_name as *const () as usize,
        rtl_culture_name_to_lcid as *const () as usize,
    ]);
}
