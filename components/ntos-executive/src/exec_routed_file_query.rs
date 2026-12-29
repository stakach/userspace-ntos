//! IRP_MJ_QUERY_INFORMATION that a service sends for itself: the caller of the service gets an
//! answer made from the file's, not the file's own.

use super::file_capture::HostedFileCapture;
use super::*;

/// What the driver answered. [`ExecNtHandler::finish_routed_file_query`] takes it back.
#[must_use]
pub(super) struct RoutedFileAnswer {
    file_id: u64,
    synchronous: bool,
    pub(super) status: u32,
    pub(super) information: u64,
}

impl ExecNtHandler {
    /// Send the query on the file's own route. A request that the driver pends is kept by the
    /// pending File I/O owner, which carries out `operation` when it completes; the error is then
    /// `STATUS_PENDING`.
    pub(super) unsafe fn query_routed_file(
        &mut self,
        handle: u64,
        capture: &HostedFileCapture,
        information_class: u64,
        output: &mut [u8],
        operation: nt_io_manager::PendingFileIoOperation,
    ) -> Result<RoutedFileAnswer, u32> {
        let route = capture.route;
        let file_id = route.file_id;
        let synchronous = self.file_completion.is_synchronous(file_id)?;
        if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
            || !wait_reply_pool_has_free()
            || !self.reserve_pending_file_io_owner()
        {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        if !self.prepare_hosted_file_io(route, handle, capture.granted_access)? {
            return Err(STATUS_PENDING);
        }
        if let Err(status) = self.file_completion.set_signaled(file_id, false) {
            self.release_file_reference(file_id);
            return Err(status);
        }
        let major = major::IRP_MJ_QUERY_INFORMATION;
        let (status, information, irp_id) = self
            .dispatch_hosted_file_irp_for(route, major as u64, information_class, &[], output, 0)
            .map_or_else(
                |status| (status, 0, 0),
                |(status, information, irp_id)| (status as u32, information, irp_id),
            );
        if status == STATUS_PENDING && irp_id != 0 {
            self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
                route: PendingFileRoute::Hosted(file_id),
                irp_id,
                major,
                operation,
                pi: self.pi as u32,
                tid: self.current_tid,
                badge: self.current_badge,
                completion_port_suppressed: true,
                signal_file: synchronous,
                event_obj_idx: u64::MAX,
                native_call_transport: self.current_native_call_transport,
                ..nt_io_manager::PendingFileIo::default()
            });
            self.pending_file_io_wait = true;
            return Err(STATUS_PENDING);
        }
        // A pending answer without a request to wait for is no answer.
        let status = if status == STATUS_PENDING { STATUS_INSUFFICIENT_RESOURCES } else { status };
        Ok(RoutedFileAnswer { file_id, synchronous, status, information })
    }

    pub(super) fn finish_routed_file_query(&mut self, answer: RoutedFileAnswer, status: u32) {
        if answer.synchronous {
            let _ = self.signal_file_completion(answer.file_id, status);
        }
        self.release_file_reference(answer.file_id);
    }
}
