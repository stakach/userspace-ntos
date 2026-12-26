//! `IoIs32bitProcess` from the exact process architecture admitted by the process manager.

use super::*;

/// `BOOLEAN IoIs32bitProcess(PIRP OPTIONAL)`. An IRP answers for the process that issued it, which
/// need not be the current one; only the NULL form asks about the current process.
pub(super) extern "win64" fn io_is_32bit_process(irp: u64) -> u8 {
    if irp == 0 {
        return (current_ps_value(6) != 0) as u8;
    }
    let mode = irp + nt_io_manager::WDM_X64_IRP_REQUESTOR_MODE_OFFSET as u64;
    if unsafe { read_unaligned(mode as *const u8) } == 0 {
        return 0;
    }
    query_requestor(irp, IrpRequestorQuery::Is32Bit) as u8
}
