//! What a driver can ask about debugging: whether a kernel debugger or the driver verifier is
//! there, and the last bug check. There is no debugger and no verifier, and a bug check ends the
//! system before a driver could look at its codes.

use super::*;

const KD_DEBUGGER_ENABLED_OFF: u64 = 0xA90;
/// `ULONG_PTR KiBugCheckData[5]`.
const BUG_CHECK_DATA_OFF: u64 = 0xA98;
const BUG_CHECK_DATA_BYTES: u64 = 5 * 8;
const _: () = assert!(BUG_CHECK_DATA_OFF + BUG_CHECK_DATA_BYTES <= FSD_DATA_HAL_PRIVATE_DISPATCH_OFF);

pub(super) unsafe fn initialize_data_cells(data_va: u64) {
    write_unaligned((data_va + KD_DEBUGGER_ENABLED_OFF) as *mut u8, 0);
    core::ptr::write_bytes(
        (data_va + BUG_CHECK_DATA_OFF) as *mut u8, 0, BUG_CHECK_DATA_BYTES as usize);
}

pub(super) fn data_export(name: &str) -> Option<u64> {
    Some(FSD_DATA_VADDR + match name {
        "KdDebuggerEnabled" => KD_DEBUGGER_ENABLED_OFF,
        "KiBugCheckData" => BUG_CHECK_DATA_OFF,
        _ => return None,
    })
}

/// `BOOLEAN KdRefreshDebuggerNotPresent(VOID)`.
extern "win64" fn kd_refresh_debugger_not_present() -> u8 {
    1
}

/// `LOGICAL MmIsDriverVerifying(PDRIVER_OBJECT)`.
extern "win64" fn mm_is_driver_verifying(_driver: u64) -> u32 {
    0
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("KdRefreshDebuggerNotPresent", kd_refresh_debugger_not_present as *const () as usize as u64);
    reg.bind("MmIsDriverVerifying", mm_is_driver_verifying as *const () as usize as u64);
}
