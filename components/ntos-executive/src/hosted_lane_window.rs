//! The memory through which a driver export and root hand each other names and arguments.
//!
//! Each lane that can run an export has its own, because two lanes of a driver can be in such
//! exports at the same time. The driver finds it by the thread that runs, root by the channel
//! the call arrived on. A lane without one uses the main lane's.

use super::*;

/// The window of the lane that runs a request, for the driver: root dispatches only to the main
/// lane and to request workers.
pub(super) fn component_window() -> u64 {
    hosted_class_irp_lane::current_component_bank().unwrap_or(FSD_SHARED_VADDR)
}

/// The running lane's argument page, for the driver.
pub(super) fn component_arg() -> u64 {
    hosted_provider_export_lane::current_component_arg()
        .or_else(hosted_class_irp_lane::current_component_arg)
        .unwrap_or(FSD_ARG_VADDR)
}

/// The same page for root: `shared` is the calling channel's window, `main_arg` the main lane's
/// page.
pub(super) unsafe fn executive_arg(shared: u64, main_arg: u64) -> u64 {
    hosted_provider_export_lane::executive_arg_for_shared(shared)
        .or_else(|| hosted_class_irp_lane::executive_arg_for_shared(shared))
        .unwrap_or(main_arg)
}

/// Say that there is no name, or no longer one.
pub(super) unsafe fn clear_name(length_offset: u64) {
    clear_name_at(hosted_component_resource_shared_va(), length_offset);
}

pub(super) unsafe fn clear_name_at(window: u64, length_offset: u64) {
    core::ptr::write_volatile((window + length_offset) as *mut u16, 0);
}

/// Hand over the `length` bytes of a counted string at `source`.
pub(super) unsafe fn stage_name(source: u64, length: u16, length_offset: u64, buffer_offset: u64) {
    let window = hosted_component_resource_shared_va();
    for offset in 0..u64::from(length) {
        let byte = core::ptr::read_volatile((source + offset) as *const u8);
        core::ptr::write_volatile((window + buffer_offset + offset) as *mut u8, byte);
    }
    core::ptr::write_volatile((window + length_offset) as *mut u16, length);
}
