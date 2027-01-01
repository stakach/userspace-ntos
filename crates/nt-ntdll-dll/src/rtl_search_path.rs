//! `RtlGetFullPathName_U[Ex]`, `RtlGetSearchPath`, `RtlGetExePath`, `RtlReleasePath` and
//! `RtlSetSearchPathMode`. The path rules live in `nt_ntdll::rtl::{full_path, search_path}`;
//! these exports read the live process state (current directory, image path, environment, system
//! root) and own the caller-visible buffers.

extern crate alloc;

use alloc::vec::Vec;

use nt_ntdll::rtl::full_path;
use nt_ntdll::rtl::path::{
    determine_dos_path_name_type, dos_search_path_candidates, DosPathType,
};
use nt_ntdll::rtl::search_path::{self, CurrentDirectoryEntry, SearchPathMode};
use nt_ntdll_layout::UnicodeString;

use crate::environment_exports::rtl_query_environment_variable_u;
use crate::exports::{
    isolation_system_root, peb_current_directory, process_image_path_name, rtl_acquire_peb_lock,
    rtl_determine_dos_path_name_type_u_slice, rtl_does_file_exists_u,
    rtl_release_peb_lock, wcslen_raw,
};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;

static SEARCH_PATH_MODE: SearchPathMode = SearchPathMode::new();

/// The value of a process environment variable, through `RtlQueryEnvironmentVariable_U`.
pub(crate) unsafe fn environment_variable(name: &str) -> Option<Vec<u16>> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let mut name_string = UnicodeString::default();
    name_string.length = (name.len() * 2) as u16;
    name_string.maximum_length = name_string.length;
    name_string.buffer = name.as_ptr() as u64;
    let mut value = Vec::<u16>::new();
    loop {
        let mut value_string = UnicodeString::default();
        value_string.maximum_length = (value.len() * 2).min(u16::MAX as usize) as u16;
        value_string.buffer = value.as_mut_ptr() as u64;
        match unsafe {
            rtl_query_environment_variable_u(core::ptr::null(), &name_string, &mut value_string)
        } {
            STATUS_SUCCESS => {
                value.truncate(usize::from(value_string.length) / 2);
                return Some(value);
            }
            STATUS_BUFFER_TOO_SMALL if usize::from(value_string.length) / 2 + 1 > value.len() => {
                value.resize(usize::from(value_string.length) / 2 + 1, 0);
            }
            _ => return None,
        }
    }
}

/// The directory of a drive that is not the current one, which the variable `=X:` holds.
pub(crate) fn drive_directory(drive: u16) -> Option<Vec<u16>> {
    let variable = alloc::format!("={}:", char::from_u32(drive.into())?);
    // SAFETY: on-target.
    unsafe { environment_variable(&variable) }
}

/// The full DOS path of `name` from the process's current directories.
pub(crate) unsafe fn live_full_path(name: &[u16]) -> Option<full_path::FullPath> {
    // SAFETY: on-target; the lock keeps the current directory in place.
    unsafe { rtl_acquire_peb_lock() };
    let full = full_path::full_path_name(name, &peb_current_directory(), drive_directory);
    // SAFETY: taken above.
    unsafe { rtl_release_peb_lock() };
    full
}

/// The shared `RtlGetFullPathName_U[Ex]` body: bytes written without the terminator, the bytes
/// required with it when `size` is too small, or zero for a name with no full path.
unsafe fn get_full_path_name(
    name: *const u16,
    size: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
    path_type: *mut u32,
) -> u32 {
    if name.is_null() {
        return 0;
    }
    let name = unsafe { core::slice::from_raw_parts(name, wcslen_raw(name)) };
    if name.is_empty() {
        return 0;
    }
    if !file_part.is_null() {
        unsafe { *file_part = core::ptr::null_mut() };
    }
    if !path_type.is_null() {
        unsafe { *path_type = rtl_determine_dos_path_name_type_u_slice(name) };
    }
    let Some(full) = (unsafe { live_full_path(name) }) else {
        return 0;
    };
    let bytes = full.path.len() * 2;
    if buffer.is_null() || bytes + 2 > size as usize {
        return u32::try_from(bytes + 2).unwrap_or(u32::MAX);
    }
    unsafe {
        core::ptr::copy_nonoverlapping(full.path.as_ptr(), buffer, full.path.len());
        *buffer.add(full.path.len()) = 0;
        if let (false, Some(offset)) = (file_part.is_null(), full.file_part) {
            *file_part = buffer.add(offset);
        }
    }
    bytes as u32
}

/// `RtlGetFullPathName_U(PCWSTR FileName, ULONG Size, PWSTR Buffer, PWSTR* FilePart) -> ULONG`.
///
/// # Safety
/// `file_name` is null or NUL-terminated; `buffer` is writable for `size` bytes; `file_part` is
/// null or writable.
#[export_name = "RtlGetFullPathName_U"]
pub unsafe extern "system" fn rtl_get_full_path_name_u(
    file_name: *const u16,
    size: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    unsafe { get_full_path_name(file_name, size, buffer, file_part, core::ptr::null_mut()) }
}

/// `RtlGetFullPathName_UEx(PCWSTR FileName, ULONG Size, PWSTR Buffer, PWSTR* FilePart,
/// RTL_PATH_TYPE* PathType) -> ULONG`: `RtlGetFullPathName_U` that also reports the input's path
/// type.
///
/// # Safety
/// As [`rtl_get_full_path_name_u`]; `path_type` is null or writable.
#[export_name = "RtlGetFullPathName_UEx"]
pub unsafe extern "system" fn rtl_get_full_path_name_uex(
    file_name: *const u16,
    size: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
    path_type: *mut u32,
) -> u32 {
    unsafe { get_full_path_name(file_name, size, buffer, file_part, path_type) }
}

/// `RtlDosSearchPath_U(PCWSTR Path, PCWSTR FileName, PCWSTR Extension, ULONG Size, PWSTR Buffer,
/// PWSTR* PartName) -> ULONG`: the full path of the first file found, as `RtlGetFullPathName_U`
/// reports it, or zero. A relative name is looked for in each directory of `Path`, with
/// `Extension` added when it has no `.` at all; any other name only where it says.
///
/// # Safety
/// The strings are null or NUL-terminated; `buffer` is writable for `size` bytes; `part_name` is
/// null or writable.
#[export_name = "RtlDosSearchPath_U"]
pub unsafe extern "system" fn rtl_dos_search_path_u(
    path: *const u16,
    file_name: *const u16,
    extension: *const u16,
    size: u32,
    buffer: *mut u16,
    part_name: *mut *mut u16,
) -> u32 {
    if path.is_null() || file_name.is_null() {
        return 0;
    }
    // SAFETY: caller contract; every candidate is terminated before it is used.
    unsafe {
        let text = |text: *const u16| core::slice::from_raw_parts(text, wcslen_raw(text));
        let name = text(file_name);
        let extension = (!extension.is_null()
            && determine_dos_path_name_type(name) == DosPathType::Relative
            && !name.contains(&u16::from(b'.')))
        .then(|| text(extension));
        let candidates =
            dos_search_path_candidates(0, text(path), name, extension).unwrap_or_default();
        for mut candidate in candidates {
            candidate.push(0);
            if rtl_does_file_exists_u(candidate.as_ptr()) != 0 {
                return rtl_get_full_path_name_u(candidate.as_ptr(), size, buffer, part_name);
            }
        }
    }
    0
}

/// Build a search path from the live process state into a process-heap string the caller
/// releases with `RtlReleasePath`.
unsafe fn publish_search_path(
    current_directory: CurrentDirectoryEntry<'_>,
    out: *mut *mut u16,
) -> u32 {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let image = match unsafe { process_image_path_name() } {
        Ok((image, _)) => image,
        Err(status) => return status,
    };
    let path_variable = unsafe { environment_variable("PATH") }.unwrap_or_default();
    let system_root = unsafe { isolation_system_root() };
    let path = search_path::search_path(&image, current_directory, &system_root, &path_variable);
    unsafe { publish_path(&path, out) }
}

/// Copy `path` into a NUL-terminated process-heap string the caller releases with
/// `RtlReleasePath`.
///
/// # Safety
/// `out` is writable.
pub(crate) unsafe fn publish_path(path: &[u16], out: *mut *mut u16) -> u32 {
    let buffer = unsafe { crate::process_heap_alloc((path.len() + 1) * 2) }.cast::<u16>();
    if buffer.is_null() {
        return STATUS_NO_MEMORY;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), buffer, path.len());
        *buffer.add(path.len()) = 0;
        *out = buffer;
    }
    STATUS_SUCCESS
}

/// `RtlGetSearchPath(PWSTR* Path) -> NTSTATUS`: the `SearchPath` order, honouring the process
/// search-path mode.
///
/// # Safety
/// `path` is writable.
#[export_name = "RtlGetSearchPath"]
pub unsafe extern "system" fn rtl_get_search_path(path: *mut *mut u16) -> u32 {
    let current = if SEARCH_PATH_MODE.is_safe() {
        CurrentDirectoryEntry::AfterSystem
    } else {
        CurrentDirectoryEntry::First
    };
    unsafe { publish_search_path(current, path) }
}

/// `RtlGetExePath(PCWSTR Name, PWSTR* Path) -> NTSTATUS`: the executable search order for `name`,
/// honouring `NoDefaultCurrentDirectoryInExePath`.
///
/// # Safety
/// `name` is NUL-terminated; `path` is writable.
#[export_name = "RtlGetExePath"]
pub unsafe extern "system" fn rtl_get_exe_path(name: *const u16, path: *mut *mut u16) -> u32 {
    if name.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let name = unsafe { core::slice::from_raw_parts(name, wcslen_raw(name)) };
    let no_default =
        unsafe { environment_variable("NoDefaultCurrentDirectoryInExePath") }.is_some();
    let current = search_path::exe_path_current_directory(name, no_default);
    unsafe { publish_search_path(current, path) }
}

/// `RtlReleasePath(PWSTR Path)`: free a path from `RtlGetSearchPath`/`RtlGetExePath`.
///
/// # Safety
/// `path` is null or came from one of those routines and is not yet released.
#[export_name = "RtlReleasePath"]
pub unsafe extern "system" fn rtl_release_path(path: *mut u16) {
    if !path.is_null() {
        let _ = unsafe { crate::process_heap_free(path.cast()) };
    }
}

/// `RtlSetSearchPathMode(ULONG Flags) -> NTSTATUS`.
#[export_name = "RtlSetSearchPathMode"]
pub extern "system" fn rtl_set_search_path_mode(flags: u32) -> u32 {
    SEARCH_PATH_MODE.set(flags)
}
