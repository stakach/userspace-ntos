//! `DllInitialize` for the DLLs a hosted driver image brings with it.
//!
//! The component calls the routine of every image that exports one, in load order, before
//! `DriverEntry`. A DLL's own `DriverEntry` belongs to its service and is never called here.

use super::*;
use hosted_private_images::PrivateImage;

/// The first failure stops the load.
pub(super) unsafe fn run(shared_va: u64) -> i32 {
    let mut status = STATUS_SUCCESS;
    for image in hosted_private_images::images(shared_va).filter(|image| image.dll_initialize != 0) {
        status = call(image);
        if status < 0 {
            break;
        }
    }
    write_volatile((shared_va + SH_DLL_INITIALIZE_STATUS) as *mut i32, status);
    status.min(STATUS_SUCCESS)
}

unsafe fn call(image: &PrivateImage) -> i32 {
    let path = image.path.as_str();
    let name = &path[usize::from(crate::system_modules::module_file_name_offset(path.as_bytes()))..];
    // The path lives only for the call, as in `MmCallDllInitialize`.
    let string = pool_unicode_string(nt_hosted_runtime::dll_initialize_registry_path(name));
    if string == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let status = call_hosted_pe(image.dll_initialize, &[string]) as u32 as i32;
    pool_free(string);
    status
}

/// A terminated UNICODE_STRING with its text, in one allocation.
pub(super) unsafe fn pool_unicode_string(text: impl Iterator<Item = u16> + Clone) -> u64 {
    let bytes = text.clone().count() as u64 * 2;
    let string = pool_alloc(0x10 + bytes + 2);
    if string == 0 {
        return 0;
    }
    let buffer = string + 0x10;
    for (index, unit) in text.chain(core::iter::once(0)).enumerate() {
        write_unaligned((buffer + index as u64 * 2) as *mut u16, unit);
    }
    write_unaligned(string as *mut u16, bytes as u16);
    write_unaligned((string + 2) as *mut u16, bytes as u16 + 2);
    write_unaligned((string + 8) as *mut u64, buffer);
    string
}

/// The `RegistryPath` of the driver's own `DriverEntry`. Zero without memory for it.
pub(super) unsafe fn registry_path() -> u64 {
    match hosted_private_images::primary() {
        Some(image) => {
            pool_unicode_string(nt_hosted_runtime::driver_registry_path(image.service.as_str()))
        }
        None => 0,
    }
}
