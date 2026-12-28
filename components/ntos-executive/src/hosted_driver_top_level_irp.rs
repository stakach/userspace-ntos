//! The I/O request a thread entered the file systems with: `TopLevelIrp` of its ETHREAD, which
//! every driver domain shares with the executive.
//!
//! The value is an IRP pointer or one of the small `FSRTL_*_TOP_LEVEL_IRP` numbers. A pointer
//! means something only in the domain that set it; a driver compares it and does not follow it.

use super::*;
use nt_kernel_abi::ps_hosted_x64::ETHREAD_TOP_LEVEL_IRP;

fn slot() -> *mut u64 {
    (s_current_thread() + ETHREAD_TOP_LEVEL_IRP as u64) as *mut u64
}

/// `PIRP IoGetTopLevelIrp(VOID)`.
pub(super) extern "win64" fn get() -> u64 {
    unsafe { read_volatile(slot()) }
}

/// `VOID IoSetTopLevelIrp(PIRP)`.
pub(super) extern "win64" fn set(irp: u64) {
    unsafe { write_volatile(slot(), irp) }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoGetTopLevelIrp", get as *const () as usize as u64);
    reg.bind("IoSetTopLevelIrp", set as *const () as usize as u64);
}
