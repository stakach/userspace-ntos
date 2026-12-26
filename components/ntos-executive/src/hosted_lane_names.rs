//! The names a driver export hands to root, in the window of the lane that runs the export.
//!
//! Root reads them from the window of the lane that called it. Two lanes of a driver can be in
//! such an export at the same time.

/// Say that there is no name, or no longer one.
pub(super) unsafe fn clear(length_offset: u64) {
    clear_at(super::hosted_component_resource_shared_va(), length_offset);
}

pub(super) unsafe fn clear_at(window: u64, length_offset: u64) {
    core::ptr::write_volatile((window + length_offset) as *mut u16, 0);
}

/// Copy the `length` bytes of a counted string at `source`.
pub(super) unsafe fn stage(source: u64, length: u16, length_offset: u64, buffer_offset: u64) {
    let window = super::hosted_component_resource_shared_va();
    for offset in 0..u64::from(length) {
        let byte = core::ptr::read_volatile((source + offset) as *const u8);
        core::ptr::write_volatile((window + buffer_offset + offset) as *mut u8, byte);
    }
    core::ptr::write_volatile((window + length_offset) as *mut u16, length);
}
