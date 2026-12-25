//! `IoValidateDeviceIoControlAccess` over the request the driver was given.

use super::*;

/// `NTSTATUS IoValidateDeviceIoControlAccess(PIRP, ULONG RequiredAccess)`.
pub(super) unsafe extern "win64" fn io_validate_device_io_control_access(
    irp: u64,
    required: u32,
) -> i32 {
    let requestor_mode = read_unaligned(
        (irp + nt_io_manager::WDM_X64_IRP_REQUESTOR_MODE_OFFSET as u64) as *const u8,
    );
    let stack = irp_current_stack_location(irp);
    let (major, flags) = (
        read_unaligned(stack as *const u8),
        read_unaligned((stack + 2) as *const u8),
    );
    match nt_io_abi::ioctl::validate_access(major, requestor_mode == 0, flags, required) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status as i32,
    }
}
