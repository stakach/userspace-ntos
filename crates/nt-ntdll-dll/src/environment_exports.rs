//! The `Rtl*Environment*` exports. The block rules live in `nt_ntdll::rtl::environment_block`;
//! these exports find the block, hold the PEB lock while they use the process's own, and give
//! every block they make to the process heap.

extern crate alloc;

use alloc::vec::Vec;

use nt_ntdll::rtl::{environment_block, process_params::environment_units};
use nt_ntdll_layout::{RtlUserProcessParameters, UnicodeString};

use crate::exports::{
    current_peb, nls_upcase_unit, rtl_acquire_peb_lock, rtl_release_peb_lock, us_slice,
};

const STATUS_SUCCESS: u32 = 0;
const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_VARIABLE_NOT_FOUND: u32 = 0xc000_0100;

/// `UNICODE_STRING_MAX_CHARS`.
const MOST_COUNTED_UNITS: usize = 0x7fff;

/// `PEB->ProcessParameters`.
unsafe fn process_parameters() -> *mut RtlUserProcessParameters {
    // SAFETY: the PEB is mapped for the life of the process.
    unsafe { ((current_peb() + 0x20) as *const *mut RtlUserProcessParameters).read() }
}

/// Run `work` under the PEB lock.
unsafe fn with_peb_lock<R>(work: impl FnOnce() -> R) -> R {
    // SAFETY: on-target; the lock is the process's own.
    unsafe { rtl_acquire_peb_lock() };
    let result = work();
    // SAFETY: taken above.
    unsafe { rtl_release_peb_lock() };
    result
}

/// Run `work` on the caller's block, or under the PEB lock on the process's when it gives none.
unsafe fn with_block<R>(environment: *const u16, work: impl FnOnce(&[u16]) -> R) -> R {
    // SAFETY: caller contract; `process_parameters` is null only before the loader has run.
    unsafe {
        if !environment.is_null() {
            return work(environment_units(environment));
        }
        with_peb_lock(|| {
            let parameters = process_parameters().as_ref();
            work(environment_units(parameters.map_or(0, |p| p.environment) as *const u16))
        })
    }
}

/// A copy of `block` in the process heap, or null.
unsafe fn heap_copy(block: &[u16]) -> *mut u16 {
    // SAFETY: the allocation has the block's size.
    unsafe {
        let copy = crate::process_heap_alloc(core::mem::size_of_val(block)).cast::<u16>();
        if !copy.is_null() {
            core::ptr::copy_nonoverlapping(block.as_ptr(), copy, block.len());
        }
        copy
    }
}

/// Make `environment` the process's, and return the one it had. The PEB lock is held.
unsafe fn exchange(environment: *mut u16) -> *mut u16 {
    // SAFETY: caller contract.
    unsafe {
        let Some(parameters) = process_parameters().as_mut() else {
            return core::ptr::null_mut();
        };
        parameters.environment_size = core::mem::size_of_val(environment_units(environment)) as u64;
        core::mem::replace(&mut parameters.environment, environment as u64) as *mut u16
    }
}

/// `%NAME%` expansion with the process's variables, with its terminator.
pub(crate) fn expand_env_units(source: &[u16]) -> Vec<u16> {
    // SAFETY: on-target.
    unsafe {
        with_block(core::ptr::null(), |block| {
            environment_block::expanded(block, source, nls_upcase_unit)
        })
    }
}

/// `RtlCreateEnvironment(BOOLEAN Inherit, PWSTR *Environment) -> NTSTATUS`: a copy of the
/// process's block, or a block without variables.
///
/// # Safety
/// `environment` is null or writable.
#[export_name = "RtlCreateEnvironment"]
pub unsafe extern "system" fn rtl_create_environment(inherit: u8, environment: *mut *mut u16) -> u32 {
    if environment.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let copy = if inherit == 0 {
            heap_copy(&[0, 0])
        } else {
            with_block(core::ptr::null(), |block| {
                heap_copy(if block.len() < 2 { &[0, 0] } else { block })
            })
        };
        if copy.is_null() {
            return STATUS_NO_MEMORY;
        }
        *environment = copy;
    }
    STATUS_SUCCESS
}

/// `RtlDestroyEnvironment(PWSTR Environment) -> NTSTATUS`. A block the heap does not hold, such as
/// the one a process starts with, is left alone.
///
/// # Safety
/// `environment` is null or a block nothing uses any more.
#[export_name = "RtlDestroyEnvironment"]
pub unsafe extern "system" fn rtl_destroy_environment(environment: *mut u16) -> u32 {
    if !environment.is_null() {
        // SAFETY: the heap refuses an address that is no live allocation.
        unsafe { crate::process_heap_free(environment.cast()) };
    }
    STATUS_SUCCESS
}

/// `RtlSetEnvironmentVariable(PWSTR *Environment, PUNICODE_STRING Name, PUNICODE_STRING Value)`.
/// The variable is removed when `Value` or its buffer is null. The changed block replaces the one
/// in `*Environment`, or the process's when `Environment` is null, which is then freed.
///
/// # Safety
/// `name` and `value` are null or valid strings; `environment` is null or points at a block from
/// the process heap, or at null.
#[export_name = "RtlSetEnvironmentVariable"]
pub unsafe extern "system" fn rtl_set_environment_variable(
    environment: *mut *mut u16,
    name: *const UnicodeString,
    value: *const UnicodeString,
) -> u32 {
    if name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let name = us_slice(name);
        let value = value
            .as_ref()
            .filter(|value| value.buffer != 0)
            .map(|value| us_slice(value));
        let edit = |block: &[u16]| {
            match environment_block::set(block, name, value, nls_upcase_unit) {
                Err(environment_block::InvalidName) => Err(STATUS_INVALID_PARAMETER),
                Ok(None) => Ok(None),
                Ok(Some(changed)) => match heap_copy(&changed) {
                    copy if copy.is_null() => Err(STATUS_NO_MEMORY),
                    copy => Ok(Some(copy)),
                },
            }
        };
        let replaced = if environment.is_null() {
            with_peb_lock(|| {
                let Some(parameters) = process_parameters().as_ref() else {
                    return Err(STATUS_UNSUCCESSFUL);
                };
                let changed = edit(environment_units(parameters.environment as *const u16))?;
                Ok(changed.map(|changed| exchange(changed)))
            })
        } else {
            edit(environment_units(*environment))
                .map(|changed| changed.map(|changed| core::mem::replace(&mut *environment, changed)))
        };
        match replaced {
            Err(status) => status,
            Ok(None) => STATUS_SUCCESS,
            Ok(Some(previous)) => rtl_destroy_environment(previous),
        }
    }
}

/// `RtlQueryEnvironmentVariable(PWSTR Environment, PCWSTR Name, SIZE_T NameLength, PWSTR Value,
/// SIZE_T ValueLength, PSIZE_T ReturnLength) -> NTSTATUS`, in units. `ReturnLength` is the value's
/// length, or the size with its terminator when it does not fit.
///
/// # Safety
/// `name` is readable for `name_length` units, `value` writable for `value_length` units and
/// `return_length` writable.
#[export_name = "RtlQueryEnvironmentVariable"]
pub unsafe extern "system" fn rtl_query_environment_variable(
    environment: *const u16,
    name: *const u16,
    name_length: usize,
    value: *mut u16,
    value_length: usize,
    return_length: *mut usize,
) -> u32 {
    if return_length.is_null()
        || (name.is_null() && name_length != 0)
        || (value.is_null() && value_length != 0)
    {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        *return_length = 0;
        if name_length == 0 {
            return STATUS_VARIABLE_NOT_FOUND;
        }
        let name = core::slice::from_raw_parts(name, name_length);
        with_block(environment, |block| {
            let Some(found) = environment_block::find(block, name, nls_upcase_unit) else {
                return STATUS_VARIABLE_NOT_FOUND;
            };
            if found.len() < value_length {
                // The value may be read into its own block.
                core::ptr::copy(found.as_ptr(), value, found.len());
                value.add(found.len()).write(0);
                *return_length = found.len();
                return STATUS_SUCCESS;
            }
            *return_length = found.len() + 1;
            if value_length != 0 {
                value.write(0);
            }
            STATUS_BUFFER_TOO_SMALL
        })
    }
}

/// `RtlQueryEnvironmentVariable_U(PWSTR Environment, PCUNICODE_STRING Name, PUNICODE_STRING Value)
/// -> NTSTATUS`. `Value->Length` is the value's length in bytes, whether it fits or not.
///
/// # Safety
/// `name` and `value` are null or valid strings; `value` has a writable buffer.
#[export_name = "RtlQueryEnvironmentVariable_U"]
pub unsafe extern "system" fn rtl_query_environment_variable_u(
    environment: *const u16,
    name: *const UnicodeString,
    value: *mut UnicodeString,
) -> u32 {
    if name.is_null() || value.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let (name, value) = (us_slice(name), &mut *value);
        let mut units = 0;
        let status = rtl_query_environment_variable(
            environment,
            name.as_ptr(),
            name.len(),
            value.buffer as *mut u16,
            usize::from(value.maximum_length) / 2,
            &mut units,
        );
        if units > MOST_COUNTED_UNITS {
            return STATUS_UNSUCCESSFUL;
        }
        if status == STATUS_BUFFER_TOO_SMALL {
            units -= 1;
        }
        value.length = (units * 2) as u16;
        status
    }
}

/// `RtlExpandEnvironmentStrings(PWSTR Environment, PCWSTR Source, SIZE_T SourceLength,
/// PWSTR Destination, SIZE_T DestinationLength, PSIZE_T ReturnLength) -> NTSTATUS`, in units.
/// `ReturnLength` counts the whole expansion and its terminator.
///
/// # Safety
/// `source` is readable for `source_length` units, `destination` writable for
/// `destination_length`, and `return_length` is null or writable.
#[export_name = "RtlExpandEnvironmentStrings"]
pub unsafe extern "system" fn rtl_expand_environment_strings(
    environment: *const u16,
    source: *const u16,
    source_length: usize,
    destination: *mut u16,
    destination_length: usize,
    return_length: *mut usize,
) -> u32 {
    if source.is_null() && source_length != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let source = if source_length == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(source, source_length)
        };
        let destination = if destination.is_null() || destination_length == 0 {
            &mut []
        } else {
            core::slice::from_raw_parts_mut(destination, destination_length)
        };
        let (units, complete) = with_block(environment, |block| {
            environment_block::expand(block, source, destination, nls_upcase_unit)
        });
        if !return_length.is_null() {
            *return_length = units;
        }
        if complete { STATUS_SUCCESS } else { STATUS_BUFFER_TOO_SMALL }
    }
}

/// `RtlExpandEnvironmentStrings_U(PWSTR Environment, PCUNICODE_STRING Source,
/// PUNICODE_STRING Destination, PULONG ReturnLength) -> NTSTATUS`, in bytes.
///
/// # Safety
/// `source` and `destination` are null or valid strings; `return_length` is null or writable.
#[export_name = "RtlExpandEnvironmentStrings_U"]
pub unsafe extern "system" fn rtl_expand_environment_strings_u(
    environment: *const u16,
    source: *const UnicodeString,
    destination: *mut UnicodeString,
    return_length: *mut u32,
) -> u32 {
    if source.is_null() || destination.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let (source, destination) = (us_slice(source), &mut *destination);
        let mut units = 0;
        let mut status = rtl_expand_environment_strings(
            environment,
            source.as_ptr(),
            source.len(),
            destination.buffer as *mut u16,
            usize::from(destination.maximum_length) / 2,
            &mut units,
        );
        if units > MOST_COUNTED_UNITS {
            (status, units) = (STATUS_UNSUCCESSFUL, 0);
        }
        if status == STATUS_SUCCESS {
            destination.length = ((units - 1) * 2) as u16;
        }
        if !return_length.is_null() {
            *return_length = (units * 2) as u32;
        }
        status
    }
}

/// `RtlSetCurrentEnvironment(PWSTR NewEnvironment, PWSTR *OldEnvironment) -> VOID`. Without
/// `OldEnvironment` the replaced block is freed.
///
/// # Safety
/// `new_environment` is null or a block that stays allocated while it is the process's;
/// `old_environment` is null or writable.
#[export_name = "RtlSetCurrentEnvironment"]
pub unsafe extern "system" fn rtl_set_current_environment(
    new_environment: *mut u16,
    old_environment: *mut *mut u16,
) {
    // SAFETY: caller contract.
    unsafe {
        let previous = with_peb_lock(|| exchange(new_environment));
        if old_environment.is_null() {
            rtl_destroy_environment(previous);
        } else {
            *old_environment = previous;
        }
    }
}

/// `RtlSetEnvironmentStrings(PWCHAR NewEnvironment, ULONG NewEnvironmentSize) -> NTSTATUS`: make a
/// copy of the block the process's.
///
/// # Safety
/// `new_environment` is readable for `new_environment_size` bytes and holds an environment block.
#[export_name = "RtlSetEnvironmentStrings"]
pub unsafe extern "system" fn rtl_set_environment_strings(
    new_environment: *const u16,
    new_environment_size: u32,
) -> u32 {
    let size = new_environment_size as usize;
    if new_environment.is_null() || size < 2 || size % 2 != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: caller contract.
    unsafe {
        let copy = heap_copy(core::slice::from_raw_parts(new_environment, size / 2));
        if copy.is_null() {
            return STATUS_NO_MEMORY;
        }
        rtl_set_current_environment(copy, core::ptr::null_mut());
    }
    STATUS_SUCCESS
}
