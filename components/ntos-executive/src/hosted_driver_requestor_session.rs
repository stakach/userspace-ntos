//! `IoGetRequestorSessionId` from the retained requestor of the IRP.

use super::*;

/// `NTSTATUS IoGetRequestorSessionId(PIRP, PULONG SessionId)`.
unsafe extern "win64" fn io_get_requestor_session_id(irp: u64, session: *mut u32) -> i32 {
    let answer = query_requestor(irp, IrpRequestorQuery::SessionId);
    session.write_unaligned(answer as u32);
    if answer == nt_process::NO_REQUESTOR_SESSION { STATUS_UNSUCCESSFUL } else { STATUS_SUCCESS }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind(
        "IoGetRequestorSessionId",
        io_get_requestor_session_id as *const () as usize as u64,
    );
}
