//! Native local-file flush ownership and checked completion; hosted IRPs remain in their router.
use super::*;

impl ExecNtHandler {
    /// The routed stream NtFlushBuffersFile on `handle` flushes, when its grant permits a flush:
    /// the File's device and FCB (`FsContext`), the identity NT's SectionObjectPointers belong to.
    pub(crate) fn routed_flush_stream(&self, handle: u64) -> Option<(u64, u64)> {
        if handle > u32::MAX as u64 || self.active_synchronous_file_retry.is_some() {
            return None;
        }
        let capture = self.capture_hosted_file(handle).ok()?;
        nt_fs::file_flush_access_allowed(capture.granted_access, true)
            .then_some((capture.route.device_id, capture.route.fs_context))
    }

    /// The caller probes IOSB before routing. None means a non-overlay handle owns the operation.
    pub(super) unsafe fn try_flush_overlay_file(&mut self, handle: u64, iosb: u64) -> Option<u32> {
        let process_handle = nt_process::Handle::try_from(handle).ok()?;
        let pid = self.pm_pid_for_pi(self.pi)?;
        let nt_process::HandleObject::OverlayFile(file_id) =
            self.pm.lookup_handle(pid, process_handle)?
        else {
            return None;
        };
        let file_object = LocalFileObject::Overlay(file_id);
        let Some(access) = self.pm.handle_access(pid, process_handle) else {
            return Some(STATUS_INVALID_HANDLE);
        };
        if !nt_fs::file_flush_access_allowed(access, false) {
            return Some(STATUS_ACCESS_DENIED);
        }
        let information = match crate::writable_fs::file_object_information(file_id) {
            Ok(information) => information,
            Err(status) => return Some(status),
        };
        let mode = if information.mode
            & (nt_fs::FILE_SYNCHRONOUS_IO_ALERT | nt_fs::FILE_SYNCHRONOUS_IO_NONALERT)
            != 0
        {
            nt_io_manager::LocalFlushMode::SynchronousFile
        } else {
            nt_io_manager::LocalFlushMode::SynchronousApi
        };
        let Some(context) = self.loop_ctx else {
            return Some(STATUS_DEVICE_NOT_READY);
        };
        let request_id = match self.begin_retained_local_file_io(file_object) {
            Ok(request_id) => request_id,
            Err(status) => return Some(status),
        };
        let status = crate::service_sec_image::service_generic_section_writeback_file(
            &mut *context.generic_sections,
            file_id,
            context.scratch_base,
            Some(context),
        )
        .status;
        let completion = nt_io_manager::PendingLocalFlush::new(status, mode)
            .expect("local writeback unexpectedly returned a pending operation");
        // The backend has completed inline. This retained result is the kernel IOSB for the
        // synchronous-API mode; it needs no pending-driver event or user-visible File signal.
        assert!(self.pending_file_io_transfer.is_none());
        self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
            route: PendingFileRoute::Local(file_object),
            irp_id: request_id,
            major: major::IRP_MJ_FLUSH_BUFFERS,
            operation: nt_io_manager::PendingFileIoOperation::LocalFlush(completion),
            pi: self.pi as u32,
            tid: self.current_tid,
            badge: self.current_badge,
            iosb_va: if completion.publishes_iosb() { iosb } else { 0 },
            signal_file: completion.signals_file(),
            completion_port_suppressed: true,
            event_obj_idx: u64::MAX,
            ..nt_io_manager::PendingFileIo::default()
        });
        self.pending_file_io_wait = true;
        Some(STATUS_PENDING)
    }

    /// NtFlushBuffersFile flushes local mapped data and the filesystem checkpoint, or routes a typed
    /// pipe handle through isolated npfs's real IRP_MJ_FLUSH_BUFFERS. NPFS may pend the flush behind
    /// queued write data; driver_launch retains that IRP graph until the peer drains the queue and
    /// IoCompleteRequest reclaims it. This syscall has no event argument.
    pub(super) unsafe fn nt_flush_buffers_file(&mut self, handle: u64, iosb: u64) -> u32 {
        let iosb_ok = iosb != 0 && self.probe_user_output(iosb, 16);
        // A promoted hosted grant remains authoritative even if its numeric handle
        // was reused for an overlay File while this syscall was parked.
        if iosb_ok && handle <= u32::MAX as u64
            && self.active_synchronous_file_retry.is_none()
        {
            if let Some(status) = self.try_flush_overlay_file(handle, iosb) {
                return status;
            }
        }
        let mut information = 0u64;
        let mut file_id = 0u64;
        let mut pending_irp_id = 0u64;
        let mut file_retained = false;
        let mut synchronous_file = false;
        let mut routed = false;
        let mut npfs_route_status = 0xFFFF_FFFEu32;
        let mut status = if !iosb_ok {
            0xC000_0005 // STATUS_ACCESS_VIOLATION
        } else if handle > u32::MAX as u64 {
            STATUS_INVALID_HANDLE
        } else {
            match self.capture_hosted_file(handle) {
                Err(handle_status) => {
                    npfs_route_status = handle_status;
                    handle_status
                }
                Ok(capture) => {
                    if !nt_fs::file_flush_access_allowed(capture.granted_access, true) {
                        self.write_current_iosb(iosb, STATUS_ACCESS_DENIED, 0);
                        return STATUS_ACCESS_DENIED;
                    }
                    let route = capture.route;
                    npfs_route_status = nt_fs::STATUS_SUCCESS;
                    file_id = route.file_id;
                    synchronous_file = match self.file_completion.is_synchronous(file_id) {
                        Ok(synchronous) => synchronous,
                        Err(status) => {
                            self.write_current_iosb(iosb, status, 0);
                            return status;
                        }
                    };
                    let prepared = if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
                        || !wait_reply_pool_has_free()
                        || !self.reserve_pending_file_io_owner()
                    {
                        Err(nt_io_completion::STATUS_INSUFFICIENT_RESOURCES)
                    } else {
                        match self.prepare_hosted_file_io(
                            route, handle, capture.granted_access,
                        ) {
                            Err(status) => Err(status),
                            Ok(false) => return STATUS_PENDING,
                            Ok(true) => {
                                file_retained = true;
                                Ok(())
                            }
                        }
                    };
                    match prepared {
                        Err(status) => status,
                        Ok(()) => {
                            if let Err(status) = self.file_completion.set_signaled(file_id, false) {
                                self.release_file_reference(file_id);
                                self.write_current_iosb(iosb, status, 0);
                                return status;
                            }
                            let mut output = [];
                            match self.dispatch_hosted_file_irp_for(
                                route,
                                major::IRP_MJ_FLUSH_BUFFERS as u64,
                                0,
                                &[],
                                &mut output,
                                0,
                            ) {
                                Ok((driver_status, completed, irp_id)) => {
                                    routed = true;
                                    information = completed;
                                    pending_irp_id = irp_id;
                                    driver_status as u32
                                }
                                Err(route_status) => route_status,
                            }
                        }
                    }
                }
            }
        };
        if status == STATUS_PENDING {
            if !file_retained || pending_irp_id == 0 {
                if pending_irp_id != 0 {
                    let _ = driver_launch::abandon_pending_irp(pending_irp_id);
                }
                if file_retained {
                    self.release_file_reference(file_id);
                    file_retained = false;
                }
                status = nt_io_completion::STATUS_INSUFFICIENT_RESOURCES;
                information = 0;
            } else {
                self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
                    route: PendingFileRoute::Hosted(file_id),
                    irp_id: pending_irp_id,
                    major: major::IRP_MJ_FLUSH_BUFFERS,
                    control_code: 0,
                    operation: nt_io_manager::PendingFileIoOperation::Transfer,
                    delivery_state: 0,
                    pi: self.pi as u32,
                    tid: self.current_tid,
                    busy: None,
                    badge: self.current_badge,
                    consumer_abandoned: false,
                    output_va: 0,
                    output_len: 0,
                    output_offset: 0,
                    iosb_va: iosb,
                    apc_routine: 0,
                    apc_context: 0,
                    completion_port_suppressed: true,
                    signal_file: synchronous_file,
                    publish_iocp: false,
                    event_obj_idx: u64::MAX,
                    transfer_event: None,
                    reply_cap: 0,
                    reply_required: false,
                    native_call_transport: self.current_native_call_transport,
                    resume_ip: 0,
                    resume_sp: 0,
                    resume_flags: 0,
                });
                self.pending_file_io_wait = true;
            }
        }
        if iosb_ok && status != STATUS_PENDING && self.current_apc_handoff.is_none()
            && !self.write_current_iosb(iosb, status, information)
        {
            status = STATUS_ACCESS_VIOLATION;
        }
        if routed && status == 0x0000_0103 {
            NT_FLUSH_BUFFERS_FILE_PENDING_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        if file_retained && status != STATUS_PENDING {
            if synchronous_file {
                let _ = self.signal_file_completion(file_id, status);
            }
            self.release_file_reference(file_id);
        }
        if let Some(slot) = scm_worker_slot_for(self) {
            let seq = SCM_WORKER_FLUSH_IO_TRACE_N[slot].fetch_add(1, Ordering::Relaxed);
            trace_scm_worker_flush_io(
                self,
                slot,
                seq,
                handle,
                iosb,
                iosb_ok,
                file_id,
                npfs_route_status,
                routed,
                status,
                information,
            );
        }
        if NT_FLUSH_BUFFERS_FILE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) < 4 {
            print_str(b"[nt-flush-file] pi=");
            print_u64(self.pi as u64);
            print_str(b" handle=0x");
            print_hex(handle as u32);
            print_str(b" iosb_ok=");
            print_u64(iosb_ok as u64);
            print_str(b" file_id=0x");
            print_hex(file_id as u32);
            print_str(b" routed=");
            print_u64(routed as u64);
            print_str(b" status=0x");
            print_hex(status);
            print_str(b" info=");
            print_u64(information);
            print_str(b"\n");
        }
        status
    }
}
