//! `NtQuerySecurityObject` / `NtSetSecurityObject` on a file object.
//!
//! NT sends these to the file's device as `IRP_MJ_QUERY_SECURITY` /
//! `IRP_MJ_SET_SECURITY`. `nt_security` owns what the I/O manager makes of the
//! driver's answer, including a driver that has no such dispatch.
use super::*;
use nt_io_manager::{PendingFileIoOperation, PendingSecurityRequest};

/// No self-relative descriptor is longer: a header, two SIDs and two ACLs. A larger caller
/// buffer therefore asks nothing more of the driver.
const MAX_DESCRIPTOR_BYTES: usize = 0x14 + 2 * 68 + 2 * 0x1_0000;

/// The output buffer a request gives its driver.
pub(crate) fn file_security_output_bytes(request: PendingSecurityRequest) -> usize {
    match request {
        PendingSecurityRequest::Query { length, .. } => (length as usize).min(MAX_DESCRIPTOR_BYTES),
        PendingSecurityRequest::Set => 0,
    }
}

/// Who answers a security request on a file handle.
pub(super) enum FileSecurityOwner {
    /// The file is a device itself: the I/O Manager holds its security.
    Device(u64),
    /// The file's driver, which the request must be sent to.
    Driver,
    /// The driver has no dispatch for the request, or the handle does not allow it.
    Status(u32),
}

impl ExecNtHandler {
    /// `None`: the handle is not a file object. The handle's own access is checked first.
    pub(super) fn file_security_owner(
        &self,
        handle: u64,
        required_access: u32,
        major: u8,
    ) -> Option<FileSecurityOwner> {
        let process_handle = nt_process::Handle::try_from(handle).ok()?;
        let pid = self.pm_pid_for_pi(self.pi)?;
        let object = self.pm.lookup_handle(pid, process_handle)?;
        let routed = match object {
            nt_process::HandleObject::RoutedFile { file_id, device_id } => Some((file_id, device_id)),
            // Files of the executive's own volume backends have no device stack.
            nt_process::HandleObject::File(_)
            | nt_process::HandleObject::DiskFile { .. }
            | nt_process::HandleObject::OverlayFile(_) => None,
            _ => return None,
        };
        let Some(granted) = self.pm.handle_access(pid, process_handle) else {
            return Some(FileSecurityOwner::Status(STATUS_INVALID_HANDLE));
        };
        if granted & required_access != required_access {
            return Some(FileSecurityOwner::Status(STATUS_ACCESS_DENIED));
        }
        let Some((file_id, device_id)) = routed else {
            return Some(FileSecurityOwner::Status(STATUS_INVALID_DEVICE_REQUEST));
        };
        Some(match driver_launch::device_opened_directly(file_id) {
            Ok(Some(device_id)) => FileSecurityOwner::Device(device_id),
            Ok(None) => match driver_launch::registered_file_target(device_id, major) {
                Ok(_) => FileSecurityOwner::Driver,
                Err(status) => FileSecurityOwner::Status(status),
            },
            Err(status) => FileSecurityOwner::Status(status),
        })
    }

    /// The answer to a query that `status` settled before any driver saw it.
    pub(super) unsafe fn answer_file_security_query(
        &mut self,
        status: u32,
        security_information: u32,
        descriptor_va: u64,
        length: u32,
        return_length_va: u64,
    ) -> u32 {
        if status != STATUS_INVALID_DEVICE_REQUEST {
            return status;
        }
        let output = match try_zeroed_transfer_buffer((length as usize).min(MAX_DESCRIPTOR_BYTES)) {
            Ok(output) => output,
            Err(status) => return status,
        };
        self.publish_file_security_answer(
            PendingSecurityRequest::Query {
                security_information, descriptor_va, length, return_length_va,
            },
            status, 0, output,
        )
    }

    /// Ask the file's driver for its descriptor and give the caller the answer.
    pub(super) unsafe fn query_file_driver_security(
        &mut self,
        handle: u64,
        security_information: u32,
        descriptor_va: u64,
        length: u32,
        return_length_va: u64,
    ) -> u32 {
        let request = PendingSecurityRequest::Query {
            security_information, descriptor_va, length, return_length_va,
        };
        let length = length as usize;
        if return_length_va == 0
            || (length != 0 && !self.probe_user_output(descriptor_va, length))
        {
            return STATUS_ACCESS_VIOLATION;
        }
        let output = match try_zeroed_transfer_buffer(file_security_output_bytes(request)) {
            Ok(output) => output,
            Err(status) => return status,
        };
        self.send_file_security_request(handle, request, security_information, &[], output)
    }

    /// Give the file's driver a new descriptor.
    pub(super) unsafe fn set_file_driver_security(
        &mut self,
        handle: u64,
        security_information: u32,
        descriptor: &[u8],
    ) -> u32 {
        self.send_file_security_request(
            handle, PendingSecurityRequest::Set, security_information, descriptor,
            alloc::vec::Vec::new(),
        )
    }

    unsafe fn send_file_security_request(
        &mut self,
        handle: u64,
        request: PendingSecurityRequest,
        security_information: u32,
        input: &[u8],
        mut output: alloc::vec::Vec<u8>,
    ) -> u32 {
        let capture = match self.capture_hosted_file(handle) {
            Ok(capture) => capture,
            Err(status) => return status,
        };
        let route = capture.route;
        let file_id = route.file_id;
        let synchronous_file = match self.file_completion.is_synchronous(file_id) {
            Ok(synchronous) => synchronous,
            Err(status) => return status,
        };
        if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
            || !wait_reply_pool_has_free()
            || !self.reserve_pending_file_io_owner()
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        match self.prepare_hosted_file_io(route, handle, capture.granted_access) {
            Ok(true) => {}
            Ok(false) => return STATUS_PENDING,
            Err(status) => return status,
        }
        if let Err(status) = self.file_completion.set_signaled(file_id, false) {
            self.release_file_reference(file_id);
            return status;
        }
        let major = request.major();
        let (driver_status, information, irp_id) = match self.dispatch_hosted_file_irp_for(
            route, u64::from(major), u64::from(security_information), input, &mut output, 0,
        ) {
            Ok((status, information, irp_id)) => (status as u32, information, irp_id),
            Err(status) => (status, 0, 0),
        };
        if driver_status == STATUS_PENDING && irp_id != 0 {
            self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
                route: PendingFileRoute::Hosted(file_id),
                irp_id,
                major,
                operation: PendingFileIoOperation::Security(request),
                pi: self.pi as u32,
                tid: self.current_tid,
                badge: self.current_badge,
                completion_port_suppressed: true,
                signal_file: synchronous_file,
                event_obj_idx: u64::MAX,
                native_call_transport: self.current_native_call_transport,
                ..nt_io_manager::PendingFileIo::default()
            });
            self.pending_file_io_wait = true;
            return STATUS_PENDING;
        }
        let status = if driver_status == STATUS_PENDING {
            STATUS_INSUFFICIENT_RESOURCES
        } else {
            self.publish_file_security_answer(request, driver_status, information, output)
        };
        if synchronous_file {
            let _ = self.signal_file_completion(file_id, status);
        }
        self.release_file_reference(file_id);
        status
    }

    /// The caller's result for a driver's terminal answer, with a query's output written to the
    /// current process.
    pub(crate) unsafe fn publish_file_security_answer(
        &mut self,
        request: PendingSecurityRequest,
        driver_status: u32,
        information: u64,
        output: alloc::vec::Vec<u8>,
    ) -> u32 {
        let PendingSecurityRequest::Query {
            security_information, descriptor_va, return_length_va, ..
        } = request else {
            return nt_security::file_set_security_status(driver_status);
        };
        let answer = nt_security::file_query_security_answer(
            driver_status, information, security_information, output,
        );
        if answer.length_needed.is_some_and(|length| !self.xas_write_u32(return_length_va, length))
            || (!answer.descriptor.is_empty()
                && !self.xas_try_write_buf(descriptor_va, &answer.descriptor))
        {
            return STATUS_ACCESS_VIOLATION;
        }
        answer.status
    }
}
