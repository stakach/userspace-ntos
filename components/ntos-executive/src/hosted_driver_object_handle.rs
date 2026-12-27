//! `ObCloseHandle`: a close with the caller's own access mode.

use super::*;

/// `NTSTATUS ObCloseHandle(HANDLE, KPROCESSOR_MODE)`. User mode cannot close a kernel handle.
extern "win64" fn ob_close_handle(handle: u64, mode: u8) -> i32 {
    const KERNEL: u64 = nt_process::native_handle::KERNEL_HANDLE_TAG;
    if mode != 0 && handle & KERNEL == KERNEL {
        return STATUS_INVALID_HANDLE;
    }
    s_zw_close(handle)
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ObCloseHandle", ob_close_handle as *const () as usize as u64);
}
