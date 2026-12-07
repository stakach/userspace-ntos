//! The loader's DLL search: the process DLL-directory state, the search plan each load resolves
//! relative names through, and the `LdrSetDllDirectory`, `LdrGetDllDirectory`,
//! `LdrAddDllDirectory`, `LdrRemoveDllDirectory`, `LdrSetDefaultDllDirectories` and
//! `LdrGetDllPath` exports. The rules live in `nt_ntdll::loader::dll_search`; this module reads
//! the live process inputs and keeps the state under the loader lock, the lock every load runs
//! under, so a directory change is seen by the next load and never by one in progress.

extern crate alloc;

use alloc::vec::Vec;
use core::ffi::c_void;

use nt_ntdll::loader::dll_search::{
    DllSearchState, ProcessSearchContext, SearchPlan, LOAD_WITH_ALTERED_SEARCH_PATH, SEARCH_FLAGS,
};
use nt_ntdll_layout::UnicodeString;

use crate::exports::{
    acquire_loader_lock, isolation_system_root, peb_current_directory, process_image_path_name,
    wcslen_raw,
};

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;

/// The process DLL-directory state. Touched only under the loader lock.
static mut STATE: DllSearchState = DllSearchState::new();
/// The plan of the load transaction in progress. Touched only under the loader lock.
static mut ACTIVE_PLAN: Option<SearchPlan> = None;

/// The live process inputs of a search path.
struct ProcessInputs {
    image_path: Vec<u16>,
    current_directory: Vec<u16>,
    system_root: Vec<u16>,
    path_variable: Vec<u16>,
}

impl ProcessInputs {
    unsafe fn read() -> Result<Self, u32> {
        let (image_path, _) = unsafe { process_image_path_name() }?;
        Ok(Self {
            image_path,
            current_directory: peb_current_directory(),
            system_root: unsafe { isolation_system_root() },
            path_variable: unsafe { crate::rtl_search_path::environment_variable("PATH") }
                .unwrap_or_default(),
        })
    }

    fn context(&self) -> ProcessSearchContext<'_> {
        ProcessSearchContext {
            image_path: &self.image_path,
            current_directory: &self.current_directory,
            system_root: &self.system_root,
            path_variable: &self.path_variable,
        }
    }

    fn plan(&self, dll_path: &[u16]) -> SearchPlan {
        SearchPlan::from_dll_path(dll_path, &self.current_directory, &self.system_root)
    }
}

/// # Safety
/// The caller holds the loader lock (or is the single-threaded process initialisation).
unsafe fn state() -> &'static mut DllSearchState {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

unsafe fn unicode_units<'a>(string: *const UnicodeString) -> &'a [u16] {
    let string = unsafe { &*string };
    if string.buffer == 0 || string.length == 0 {
        return &[];
    }
    unsafe {
        core::slice::from_raw_parts(string.buffer as *const u16, usize::from(string.length) / 2)
    }
}

/// The plan `LdrLoadDll(search_path, ..., module)` searches: `search_path` as given, or, when it
/// is null or carries `LOAD_LIBRARY_SEARCH_*` flags tagged by its low bit, `LdrGetDllPath`.
///
/// # Safety
/// The caller holds the loader lock; a non-null untagged `search_path` is NUL-terminated and
/// `module` is a valid `UNICODE_STRING`.
pub(crate) unsafe fn load_plan(
    search_path: *const u16,
    module: *const UnicodeString,
) -> Result<SearchPlan, u32> {
    let module = unsafe { unicode_units(module) };
    let inputs = unsafe { ProcessInputs::read() }?;
    let tag = search_path as usize;
    if search_path.is_null() || tag & 1 != 0 {
        let flags = tag as u32 & (SEARCH_FLAGS | LOAD_WITH_ALTERED_SEARCH_PATH);
        let path = unsafe { state() }.dll_path(Some(module), flags, &inputs.context())?;
        return Ok(inputs.plan(&path));
    }
    let path = unsafe { core::slice::from_raw_parts(search_path, wcslen_raw(search_path)) };
    Ok(inputs.plan(path))
}

/// Run `load` with `plan` as the search plan of every DLL it maps, then restore the plan of any
/// load it is nested in.
///
/// # Safety
/// The caller holds the loader lock.
pub(crate) unsafe fn with_plan<R>(plan: SearchPlan, load: impl FnOnce() -> R) -> R {
    let active = core::ptr::addr_of_mut!(ACTIVE_PLAN);
    let enclosing = unsafe { (*active).replace(plan) };
    let result = load();
    unsafe { *active = enclosing };
    result
}

/// The plan of the load in progress, or the default plan for a load outside `LdrLoadDll` (the
/// process's static imports). `None` when the process inputs cannot be read.
///
/// # Safety
/// The caller holds the loader lock or is the single-threaded process initialisation.
pub(crate) unsafe fn current_plan() -> Option<SearchPlan> {
    if let Some(plan) = unsafe { &*core::ptr::addr_of!(ACTIVE_PLAN) } {
        return Some(plan.clone());
    }
    let inputs = unsafe { ProcessInputs::read() }.ok()?;
    let path = unsafe { state() }
        .dll_path(None, 0, &inputs.context())
        .ok()?;
    Some(inputs.plan(&path))
}

/// Run `body` on the search state under the loader lock.
unsafe fn locked<R>(body: impl FnOnce(&mut DllSearchState) -> Result<R, u32>) -> Result<R, u32> {
    let _guard = unsafe { acquire_loader_lock() }?;
    body(unsafe { state() })
}

fn status<T>(result: Result<T, u32>) -> u32 {
    result.map_or_else(|status| status, |_| STATUS_SUCCESS)
}

/// `LdrSetDllDirectory(PCUNICODE_STRING Directory) -> NTSTATUS`: a null `Buffer` clears it.
///
/// # Safety
/// `directory` is a valid `UNICODE_STRING`.
#[export_name = "LdrSetDllDirectory"]
pub unsafe extern "system" fn ldr_set_dll_directory(directory: *const UnicodeString) -> u32 {
    if directory.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let value = (unsafe { (*directory).buffer } != 0).then(|| unsafe { unicode_units(directory) });
    status(unsafe {
        locked(|state| {
            state.set_dll_directory(value);
            Ok(())
        })
    })
}

/// `LdrGetDllDirectory(PUNICODE_STRING Directory) -> NTSTATUS`: `Length` always reports the bytes
/// the directory needs with its terminator; a buffer too small receives an empty string.
///
/// # Safety
/// `directory` is a valid, writable `UNICODE_STRING`.
#[export_name = "LdrGetDllDirectory"]
pub unsafe extern "system" fn ldr_get_dll_directory(directory: *mut UnicodeString) -> u32 {
    if directory.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    status(unsafe {
        locked(|state| {
            let value = state.dll_directory();
            let out = &mut *directory;
            let needed = (value.len() + 1) * 2;
            let Ok(needed) = u16::try_from(needed) else {
                return Err(STATUS_BUFFER_TOO_SMALL);
            };
            out.length = needed;
            let buffer = out.buffer as *mut u16;
            if usize::from(out.maximum_length) < usize::from(needed) {
                if out.maximum_length != 0 && !buffer.is_null() {
                    *buffer = 0;
                }
                return Err(STATUS_BUFFER_TOO_SMALL);
            }
            core::ptr::copy_nonoverlapping(value.as_ptr(), buffer, value.len());
            *buffer.add(value.len()) = 0;
            out.length = (value.len() * 2) as u16;
            Ok(())
        })
    })
}

/// `LdrAddDllDirectory(PCUNICODE_STRING Directory, PDLL_DIRECTORY_COOKIE Cookie) -> NTSTATUS`.
///
/// # Safety
/// `directory` is a valid `UNICODE_STRING`; `cookie` is writable.
#[export_name = "LdrAddDllDirectory"]
pub unsafe extern "system" fn ldr_add_dll_directory(
    directory: *const UnicodeString,
    cookie: *mut *mut c_void,
) -> u32 {
    if directory.is_null() || cookie.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let value = unsafe { unicode_units(directory) };
    let current_directory = peb_current_directory();
    status(unsafe {
        locked(|state| {
            let added = state.add_directory(value, &current_directory, |nt_path| {
                crate::on_target::query_attributes_status(nt_path)
            })?;
            *cookie = added as *mut c_void;
            Ok(())
        })
    })
}

/// `LdrRemoveDllDirectory(DLL_DIRECTORY_COOKIE Cookie) -> NTSTATUS`.
///
/// # Safety
/// Loader-lock discipline only.
#[export_name = "LdrRemoveDllDirectory"]
pub unsafe extern "system" fn ldr_remove_dll_directory(cookie: *mut c_void) -> u32 {
    status(unsafe {
        locked(|state| match state.remove_directory(cookie as u64) {
            STATUS_SUCCESS => Ok(()),
            failure => Err(failure),
        })
    })
}

/// `LdrSetDefaultDllDirectories(ULONG Flags) -> NTSTATUS`.
///
/// # Safety
/// Loader-lock discipline only.
#[export_name = "LdrSetDefaultDllDirectories"]
pub unsafe extern "system" fn ldr_set_default_dll_directories(flags: u32) -> u32 {
    status(unsafe {
        locked(|state| match state.set_default_flags(flags) {
            STATUS_SUCCESS => Ok(()),
            failure => Err(failure),
        })
    })
}

/// `LdrGetDllPath(PCWSTR Module, ULONG Flags, PWSTR* Path, PWSTR* Unknown) -> NTSTATUS`: a
/// process-heap search path released with `RtlReleasePath`.
///
/// # Safety
/// `module` is null or NUL-terminated; `path` and `unknown` are writable.
#[export_name = "LdrGetDllPath"]
pub unsafe extern "system" fn ldr_get_dll_path(
    module: *const u16,
    flags: u32,
    path: *mut *mut u16,
    unknown: *mut *mut u16,
) -> u32 {
    if path.is_null() || unknown.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let module = (!module.is_null())
        .then(|| unsafe { core::slice::from_raw_parts(module, wcslen_raw(module)) });
    let inputs = match unsafe { ProcessInputs::read() } {
        Ok(inputs) => inputs,
        Err(status) => return status,
    };
    let search_path = unsafe { locked(|state| state.dll_path(module, flags, &inputs.context())) };
    match search_path {
        Ok(search_path) => unsafe {
            *unknown = core::ptr::null_mut();
            crate::rtl_search_path::publish_path(&search_path, path)
        },
        Err(status) => status,
    }
}
