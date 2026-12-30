//! `FilePositionInformation` on a synchronous File that a driver holds: no request is sent, and
//! the File's event keeps its state (`NtQueryInformationFile`, `NtSetInformationFile`).

use super::*;
use driver_launch::hosted_file_position as position;

impl ExecNtHandler {
    /// Whether this query or set is answered from the FILE_OBJECT.
    pub(super) unsafe fn file_position_is_local(
        &self,
        file_id: u64,
        synchronous: bool,
        information_class: u32,
    ) -> bool {
        synchronous
            && information_class == nt_fs::FILE_POSITION_INFORMATION
            && position::is_held(file_id)
    }

    pub(super) unsafe fn query_file_position(
        &mut self,
        handle: u64,
        iosb: u64,
        output: u64,
        capture: &file_capture::HostedFileCapture,
    ) -> u32 {
        self.with_file_position(handle, iosb, 8, capture, |handler, file_id| {
            let bytes = position::read(file_id)?.to_le_bytes();
            if handler.xas_try_write_buf(output, &bytes) {
                Ok(())
            } else {
                Err(STATUS_ACCESS_VIOLATION)
            }
        })
    }

    pub(super) unsafe fn set_file_position(
        &mut self,
        handle: u64,
        iosb: u64,
        input: u64,
        capture: &file_capture::HostedFileCapture,
    ) -> u32 {
        self.with_file_position(handle, iosb, 0, capture, |handler, file_id| {
            let mut bytes = [0; 8];
            handler.capture_user_into(input, &mut bytes)?;
            position::write(file_id, i64::from_le_bytes(bytes))
        })
    }

    /// Run `work` with the File's I/O lock. Only success reaches the status block.
    unsafe fn with_file_position(
        &mut self,
        handle: u64,
        iosb: u64,
        information: u64,
        capture: &file_capture::HostedFileCapture,
        work: impl FnOnce(&mut Self, u64) -> Result<(), u32>,
    ) -> u32 {
        let route = capture.route;
        match self.prepare_hosted_file_io(route, handle, capture.granted_access) {
            Ok(true) => {}
            Ok(false) => return STATUS_PENDING,
            Err(status) => return status,
        }
        let status = match work(self, route.file_id) {
            Err(status) => status,
            Ok(()) if self.write_current_iosb(iosb, nt_fs::STATUS_SUCCESS, information) => {
                nt_fs::STATUS_SUCCESS
            }
            Ok(()) => STATUS_ACCESS_VIOLATION,
        };
        self.release_file_reference(route.file_id);
        status
    }
}
