//! The native NLS locale-file mapping.

use nt_nls::locale::LocaleTable;

use crate::process_lock::ProcessLock;

const STATUS_SUCCESS: u32 = 0;
const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;
#[cfg(not(target_arch = "x86_64"))]
const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy)]
struct LocaleMapping {
    address: *mut u8,
    lcid: u32,
    size: i64,
}

#[cfg(target_arch = "x86_64")]
// SAFETY: the address names a process-wide mapping, not anything a thread owns.
unsafe impl Send for LocaleMapping {}

#[cfg(target_arch = "x86_64")]
static LOCALE_MAPPING: ProcessLock<LocaleMapping> = ProcessLock::new(LocaleMapping {
    address: core::ptr::null_mut(),
    lcid: 0,
    size: 0,
});

/// The process's one mapping of the installed locale file, made on first use.
#[cfg(target_arch = "x86_64")]
fn mapping() -> Result<LocaleMapping, u32> {
    let mut mapping = LOCALE_MAPPING.lock();
    if mapping.address.is_null() {
        let mut candidate = LocaleMapping {
            address: core::ptr::null_mut(),
            lcid: 0,
            size: 0,
        };
        // SAFETY: the outputs are live locals.
        let status = unsafe {
            nt_ntdll::trap_stubs::nt_initialize_nls_files(
                (&mut candidate.address as *mut *mut u8) as u64,
                (&mut candidate.lcid as *mut u32) as u64,
                (&mut candidate.size as *mut i64) as u64,
            ) as u32
        };
        if status != STATUS_SUCCESS {
            return Err(status);
        }
        if candidate.address.is_null() {
            return Err(STATUS_UNSUCCESSFUL);
        }
        *mapping = candidate;
    }
    Ok(*mapping)
}

/// The locale table and the system's default LCID.
#[cfg(target_arch = "x86_64")]
pub(crate) fn locale_mapping() -> Result<(LocaleTable<'static>, u32), u32> {
    let mapping = mapping()?;
    let size = usize::try_from(mapping.size).map_err(|_| STATUS_UNSUCCESSFUL)?;
    // SAFETY: the view is `size` bytes, read-only, and is never unmapped.
    let file = unsafe { core::slice::from_raw_parts(mapping.address, size) };
    let table = LocaleTable::new(file).ok_or(STATUS_UNSUCCESSFUL)?;
    Ok((table, mapping.lcid))
}

#[cfg(not(target_arch = "x86_64"))]
pub(crate) fn locale_mapping() -> Result<(LocaleTable<'static>, u32), u32> {
    Err(STATUS_NOT_IMPLEMENTED)
}

/// `RtlGetLocaleFileMappingAddress(void **, LCID *, LARGE_INTEGER *) -> NTSTATUS`. The exact
/// native status is the answer; callers index the returned table.
///
/// # Safety
/// All three output pointers are writable.
#[export_name = "RtlGetLocaleFileMappingAddress"]
pub unsafe extern "system" fn rtl_get_locale_file_mapping_address(
    address: *mut *mut u8,
    lcid: *mut u32,
    size: *mut i64,
) -> u32 {
    if address.is_null() || lcid.is_null() || size.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    #[cfg(target_arch = "x86_64")]
    match mapping() {
        Ok(mapping) => {
            // SAFETY: caller contract.
            unsafe {
                *address = mapping.address;
                *lcid = mapping.lcid;
                *size = mapping.size;
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
    #[cfg(not(target_arch = "x86_64"))]
    STATUS_NOT_IMPLEMENTED
}

#[used]
pub static LOCALE_EXPORT_ANCHOR_FN: unsafe extern "C" fn() = locale_export_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Only stored in a `#[used]` static.
pub unsafe extern "C" fn locale_export_anchor() {
    core::hint::black_box(rtl_get_locale_file_mapping_address as *const () as usize);
}
