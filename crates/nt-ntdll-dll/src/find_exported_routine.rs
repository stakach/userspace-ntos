//! Lookup of a named export in a mapped image.

use core::ffi::{c_char, c_void, CStr};

/// `RtlFindExportedRoutineByName(ImageBase, ExportName) -> PVOID`. The image need not be one that
/// the loader knows, so an export that it forwards to another module has no address here.
///
/// # Safety
/// `image_base` must name a mapped image and `export_name` a terminated ANSI string.
#[export_name = "RtlFindExportedRoutineByName"]
pub unsafe extern "system" fn rtl_find_exported_routine_by_name(
    image_base: *mut c_void,
    export_name: *const c_char,
) -> *mut c_void {
    if image_base.is_null() || export_name.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let name = unsafe { CStr::from_ptr(export_name) }.to_bytes();
    // SAFETY: caller contract.
    unsafe { crate::on_target::own_export_address(image_base as u64, name) }
        .map_or(core::ptr::null_mut(), |address| address as *mut c_void)
}

#[used]
pub static FIND_EXPORTED_ROUTINE_ANCHOR_FN: unsafe extern "C" fn() =
    find_exported_routine_anchor;

/// Linker retention anchor; never called.
///
/// # Safety
/// Only stored in a `#[used]` static.
pub unsafe extern "C" fn find_exported_routine_anchor() {
    core::hint::black_box(rtl_find_exported_routine_by_name as *const () as usize);
}
