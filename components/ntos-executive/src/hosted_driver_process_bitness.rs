//! `IoIs32bitProcess`, for a hosted driver.
//!
//! The process body says it, as in NT: `EPROCESS.WoW64Process` is NULL for a native process. Root
//! maps the body of a process into the driver's address space together with its thread's.

use super::hosted_driver_current_identity::current_process;
use super::hosted_driver_requestor_process::requestor_process;
use nt_io_manager::WDM_X64_IRP_REQUESTOR_MODE_OFFSET;
use nt_kernel_abi::ps_hosted_x64::EPROCESS_WOW64_PROCESS;

const KERNEL_MODE: u8 = 0;

/// An IRP answers for the process that issued it, which need not be the current one. A NULL IRP,
/// and one without a thread, ask about the current process.
pub(super) fn is_32bit_process(irp: u64) -> bool {
    let requestor = if irp == 0 {
        0
    } else {
        let mode = irp + WDM_X64_IRP_REQUESTOR_MODE_OFFSET as u64;
        if unsafe { (mode as *const u8).read() } == KERNEL_MODE {
            return false;
        }
        requestor_process(irp)
    };
    let process = if requestor == 0 { current_process() } else { requestor };
    let wow64 = (process + EPROCESS_WOW64_PROCESS as u64) as *const u64;
    unsafe { core::ptr::read_volatile(wow64) != 0 }
}
