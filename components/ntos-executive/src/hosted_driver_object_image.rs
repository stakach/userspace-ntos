//! What a DRIVER_OBJECT says about its image, its name and its service, as `IopLoadDriver` fills
//! it in before `DriverEntry`.

use super::*;
use hosted_dependency_initialize::pool_unicode_string;
use hosted_private_images::PrivateImage;

const DRIVER_START: u64 = 0x18;
const DRIVER_SIZE: u64 = 0x20;
const DRIVER_NAME: u64 = 0x38;
const DRIVER_INIT: u64 = 0x58;
// DRIVER_EXTENSION
const EXTENSION_DRIVER_OBJECT: u64 = 0x00;
const EXTENSION_SERVICE_KEY_NAME: u64 = 0x18;
/// Where [`pool_unicode_string`] has the text of its string.
const STRING_TEXT: u64 = 0x10;

/// Completes the driver object of the image this address space was made for, and tells the root.
pub(super) unsafe fn before_entry(shared_va: u64, driver: u64) -> i32 {
    match hosted_private_images::primary() {
        Some(image) if describe(driver, image) => {
            hosted_driver_object_claim::claim_before_entry(shared_va, driver)
        }
        _ => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// False without memory for the names. The driver object can be freed either way.
pub(super) unsafe fn describe(driver: u64, image: &PrivateImage) -> bool {
    write_unaligned((driver + DRIVER_START) as *mut u64, image.base);
    write_unaligned((driver + DRIVER_SIZE) as *mut u32, image.size);
    write_unaligned((driver + DRIVER_INIT) as *mut u64, image.entry);
    let extension = extension(driver);
    write_unaligned((extension + EXTENSION_DRIVER_OBJECT) as *mut u64, driver);
    put_name(driver + DRIVER_NAME, image.object_name.as_str())
        && put_name(extension + EXTENSION_SERVICE_KEY_NAME, image.service.as_str())
}

pub(super) unsafe fn free(driver: u64) {
    let extension = extension(driver);
    free_name(driver + DRIVER_NAME);
    free_name(extension + EXTENSION_SERVICE_KEY_NAME);
    pool_free(extension);
    pool_free(driver);
}

unsafe fn extension(driver: u64) -> u64 {
    read_unaligned((driver + WDM_X64_DRIVER_EXTENSION_OFFSET as u64) as *const u64)
}

unsafe fn put_name(field: u64, name: &str) -> bool {
    let string = pool_unicode_string(name.encode_utf16());
    if string == 0 {
        return false;
    }
    write_unaligned(field as *mut [u64; 2], read_unaligned(string as *const [u64; 2]));
    true
}

unsafe fn free_name(field: u64) {
    let text = read_unaligned((field + 8) as *const u64);
    if text != 0 {
        pool_free(text - STRING_TEXT);
    }
}
