//! UTF-16 normalization and international domain names, as kernelbase calls them.
//!
//! The work is in `nt_ntdll::rtl::{normalization, domain_name}`. Here are the tables, which each
//! process maps when it first needs one, and the pointers of the callers.

extern crate alloc;

use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use nt_nls::normalization::NormalizationTable;
use nt_ntdll::rtl::domain_name;
use nt_ntdll::rtl::normalization::{self, Refusal, FORM_IDNA};

type NtStatus = u32;
const STATUS_SUCCESS: NtStatus = 0;
const STATUS_INVALID_PARAMETER: NtStatus = 0xc000_000d;
const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xc000_0023;
const STATUS_NO_UNICODE_TRANSLATION: NtStatus = 0xc000_0717;

const NLS_SECTION_NORMALIZE: u64 = 12;
const FORMS: usize = FORM_IDNA as usize + 1;

/// The mapped table of each form and its size. A table stays mapped until the process ends.
static TABLES: [(AtomicPtr<c_void>, AtomicUsize); FORMS] =
    [const { (AtomicPtr::new(core::ptr::null_mut()), AtomicUsize::new(0)) }; FORMS];

/// The table of `form`, mapped on first use.
fn table(form: u32) -> Result<NormalizationTable<'static>, NtStatus> {
    let form = normalization::check_form(form)?;
    let (address, size) = &TABLES[form as usize];
    if address.load(Ordering::Acquire).is_null() {
        let (mapped, length) = map(form)?;
        // Every mapping of the file has this size, whichever thread publishes its own.
        size.store(length, Ordering::Relaxed);
        if address
            .compare_exchange(core::ptr::null_mut(), mapped, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            unmap(mapped);
        }
    }
    let bytes = (address.load(Ordering::Acquire) as *const u8, size.load(Ordering::Relaxed));
    // SAFETY: a published table is a read-only view of that size that nobody unmaps.
    let bytes = unsafe { core::slice::from_raw_parts(bytes.0, bytes.1) };
    NormalizationTable::new(bytes, form as u16).ok_or(STATUS_INVALID_PARAMETER)
}

/// Map the table file of `form` and check that it is one.
fn map(form: u32) -> Result<(*mut c_void, usize), NtStatus> {
    let (mut address, mut size) = (core::ptr::null_mut::<c_void>(), 0usize);
    // SAFETY: both results are writable locals.
    let status = unsafe {
        nt_ntdll::trap_stubs::nt_get_nls_section_ptr(
            NLS_SECTION_NORMALIZE,
            u64::from(form),
            0,
            &raw mut address as u64,
            &raw mut size as u64,
        )
    } as u32;
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    // SAFETY: the service returned a readable view of `size` bytes.
    let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, size) };
    if NormalizationTable::new(bytes, form as u16).is_none() {
        unmap(address);
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok((address, size))
}

fn unmap(view: *mut c_void) {
    // SAFETY: the caller gives up a view that it mapped and did not publish.
    let _ = unsafe { nt_ntdll::trap_stubs::nt_unmap_view_of_section(u64::MAX, view as u64) };
}

/// The text of a caller. A length of -1 stands for everything up to the terminator, which
/// belongs to the text if `with_terminator` says so.
///
/// # Safety
/// `text` is readable for its length, or up to its terminator.
unsafe fn source<'a>(
    text: *const u16,
    length: i32,
    with_terminator: bool,
) -> Result<&'a [u16], NtStatus> {
    if text.is_null() || length < -1 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let length = if length == -1 {
        // SAFETY: caller contract.
        let end = (0..).find(|at| unsafe { *text.add(*at) } == 0).unwrap_or(0);
        end + usize::from(with_terminator)
    } else {
        length as usize
    };
    // SAFETY: caller contract.
    Ok(unsafe { core::slice::from_raw_parts(text, length) })
}

/// The units that the caller's buffer holds.
///
/// # Safety
/// `length` is null or readable.
unsafe fn capacity(buffer: *mut u16, length: *mut i32) -> Result<usize, NtStatus> {
    if length.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    // SAFETY: caller contract.
    let capacity = usize::try_from(unsafe { *length }).map_err(|_| STATUS_INVALID_PARAMETER)?;
    if capacity != 0 && buffer.is_null() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(capacity)
}

/// Give `result` and its length to the caller. Without a buffer only the length is asked for.
///
/// # Safety
/// `buffer` is writable for `capacity` units, and `length` is writable.
unsafe fn give(result: &[u16], buffer: *mut u16, capacity: usize, length: *mut i32) -> NtStatus {
    // SAFETY: caller contract.
    unsafe { *length = result.len() as i32 };
    if capacity == 0 {
        return STATUS_SUCCESS;
    }
    if capacity < result.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: caller contract; the result is a buffer of its own.
    unsafe { core::ptr::copy_nonoverlapping(result.as_ptr(), buffer, result.len()) };
    STATUS_SUCCESS
}

/// `RtlNormalizeString(NORM_FORM, PCWSTR, INT, PWSTR, PINT)`.
///
/// # Safety
/// Pointers follow the NT caller contract; `dst_len` is writable and `dst` has its stated count.
#[export_name = "RtlNormalizeString"]
pub unsafe extern "system" fn rtl_normalize_string(
    form: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u16,
    dst_len: *mut i32,
) -> NtStatus {
    let normalize = || -> Result<NtStatus, NtStatus> {
        let table = table(form)?;
        // SAFETY: caller contract.
        let (text, capacity) =
            unsafe { (source(src, src_len, true)?, capacity(dst, dst_len)?) };
        if capacity == 0 {
            // SAFETY: `capacity` refused a null pointer.
            unsafe { *dst_len = normalization::estimated_length(&table, text.len()) as i32 };
            return Ok(STATUS_SUCCESS);
        }
        match normalization::normalize(&table, text, capacity) {
            // SAFETY: caller contract.
            Ok(result) => Ok(unsafe { give(&result, dst, capacity, dst_len) }),
            Err(Refusal::TooSmall { needed }) => {
                // SAFETY: as above.
                unsafe { *dst_len = needed as i32 };
                Err(STATUS_BUFFER_TOO_SMALL)
            }
            Err(Refusal::NoText { at }) => {
                // The position counts the first half of a pair as read.
                let read = at + usize::from((0xd800..0xdc00).contains(&text[at]));
                // SAFETY: as above.
                unsafe { *dst_len = read as i32 };
                Err(STATUS_NO_UNICODE_TRANSLATION)
            }
        }
    };
    normalize().unwrap_or_else(|status| status)
}

/// `RtlIsNormalizedString(NORM_FORM, PCWSTR, INT, PBOOLEAN)`.
///
/// # Safety
/// `src` is readable for the indicated length, and `result` is writable.
#[export_name = "RtlIsNormalizedString"]
pub unsafe extern "system" fn rtl_is_normalized_string(
    form: u32,
    src: *const u16,
    src_len: i32,
    result: *mut u8,
) -> NtStatus {
    let check = || {
        let table = table(form)?;
        if result.is_null() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // SAFETY: caller contract.
        let text = unsafe { source(src, src_len, false)? };
        normalization::is_normalized(&table, text).map_err(|_| STATUS_NO_UNICODE_TRANSLATION)
    };
    match check() {
        Ok(normalized) => {
            // SAFETY: caller contract; null was refused.
            unsafe { *result = u8::from(normalized) };
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

type Convert = fn(&NormalizationTable, u32, &[u16]) -> Result<alloc::vec::Vec<u16>, NtStatus>;

/// # Safety
/// Pointers follow the NT caller contract.
unsafe fn convert_name(
    convert: Convert,
    flags: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u16,
    dst_len: *mut i32,
) -> NtStatus {
    let run = || {
        // SAFETY: caller contract.
        let (name, capacity) =
            unsafe { (source(src, src_len, true)?, capacity(dst, dst_len)?) };
        let result = convert(&table(FORM_IDNA)?, flags, name)?;
        // SAFETY: caller contract.
        Ok(unsafe { give(&result, dst, capacity, dst_len) })
    };
    run().unwrap_or_else(|status: NtStatus| status)
}

/// `RtlIdnToNameprepUnicode(DWORD, PCWSTR, INT, PWSTR, PINT)`.
///
/// # Safety
/// Pointers follow the NT caller contract.
#[export_name = "RtlIdnToNameprepUnicode"]
pub unsafe extern "system" fn rtl_idn_to_nameprep_unicode(
    flags: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u16,
    dst_len: *mut i32,
) -> NtStatus {
    if let Err(status) = domain_name::check_flags(flags) {
        return status;
    }
    // SAFETY: caller contract.
    unsafe { convert_name(domain_name::prepare, flags, src, src_len, dst, dst_len) }
}

/// `RtlIdnToAscii(DWORD, PCWSTR, INT, PWSTR, PINT)`.
///
/// # Safety
/// Pointers follow the NT caller contract.
#[export_name = "RtlIdnToAscii"]
pub unsafe extern "system" fn rtl_idn_to_ascii(
    flags: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u16,
    dst_len: *mut i32,
) -> NtStatus {
    if let Err(status) = domain_name::check_flags(flags) {
        return status;
    }
    // SAFETY: caller contract.
    unsafe { convert_name(domain_name::to_ascii, flags, src, src_len, dst, dst_len) }
}

/// `RtlIdnToUnicode(DWORD, PCWSTR, INT, PWSTR, PINT)`.
///
/// # Safety
/// Pointers follow the NT caller contract.
#[export_name = "RtlIdnToUnicode"]
pub unsafe extern "system" fn rtl_idn_to_unicode(
    flags: u32,
    src: *const u16,
    src_len: i32,
    dst: *mut u16,
    dst_len: *mut i32,
) -> NtStatus {
    // SAFETY: caller contract.
    unsafe { convert_name(domain_name::to_unicode, flags, src, src_len, dst, dst_len) }
}

#[used]
pub static UNICODE_NORMALIZATION_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// This routine is only stored in a `#[used]` static.
pub unsafe extern "C" fn export_anchor() {
    core::hint::black_box([
        rtl_normalize_string as *const () as usize,
        rtl_is_normalized_string as *const () as usize,
        rtl_idn_to_nameprep_unicode as *const () as usize,
        rtl_idn_to_ascii as *const () as usize,
        rtl_idn_to_unicode as *const () as usize,
    ]);
}
