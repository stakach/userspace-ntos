//! Native directory query admission and completion for a canonical hosted File.

use super::*;
use nt_address_space::status_block::StatusBlock;

impl ExecNtHandler {
    /// `NtQueryDirectoryFile` and `NtQueryDirectoryFileEx`, whose arguments differ only in how
    /// they give `flags`.
    pub(super) unsafe fn query_directory_file(
        &mut self,
        args: &[u64],
        flags: nt_io_manager::StackFlags,
    ) -> u32 {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
        const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xC000_0024;
        const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
        const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
        const GENERIC_READ: u32 = 0x8000_0000;
        const GENERIC_ALL: u32 = 0x1000_0000;

        let iosb = args[4];
        let output = args[5];
        let raw_length = nt_ulong_arg(args[6]) as u64;
        let information_class = nt_ulong_arg(args[7]);
        let pattern_trace = crate::mounted_query_directory_trace::sample_patterned(
            self.pi, self.hosted_process_generation(self.pi), information_class,
            args[9] != 0,
        );
        if pattern_trace {
            crate::mounted_query_directory_trace::patterned_stage(
                b"call", self.pi, self.hosted_process_generation(self.pi),
                args[0], None, None, 0, 0,
            );
        }
        crate::writable_fs::trace_dir_refusal(
            b"call",
            self.pi,
            args[0],
            iosb,
            output,
            raw_length as usize,
            args[7],
        );
        let length = match usize::try_from(raw_length) {
            Ok(length) => length,
            _ => return STATUS_INSUFFICIENT_RESOURCES,
        };
        if iosb == 0 || output == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        // ★ NT requires the FileInformation buffer to be **ULONG**-aligned, not ULONGLONG:
        // `IopQueryDirectoryFile` checks `(ULONG_PTR)FileInformation & (sizeof(ULONG)-1)`.
        // kernel32's `FindFirstFileExW` relies on exactly that — its 16 KiB scratch buffer
        // is declared `DECLSPEC_ALIGN(4) BYTE DirectoryInfo[FIND_DATA_SIZE]`
        // (`kernel32/client/file/find.c:694`, with the comment "NtQueryDirectoryFile
        // requires the buffer to be ULONG-aligned"). Our 8-byte gate was stricter than the
        // kernel it models, so a legitimately 4-aligned buffer was rejected with
        // STATUS_DATATYPE_MISALIGNMENT ⇒ `GetLastError() == 998`. The IO_STATUS_BLOCK is
        // still ULONGLONG-aligned (a pointer-sized field pair), as NT requires.
        if !StatusBlock::from_word(iosb).is_aligned() || output & 3 != 0 {
            crate::writable_fs::QUERY_DIR_MISALIGNED.fetch_add(1, Ordering::Relaxed);
            crate::writable_fs::trace_dir_refusal(
                b"REFUSED misaligned",
                self.pi,
                args[0],
                iosb,
                output,
                length,
                args[7],
            );
            return STATUS_DATATYPE_MISALIGNMENT;
        }
        if self.probe_file_io_output(iosb, None).is_err() {
            crate::writable_fs::QUERY_DIR_IOSB_UNREACHABLE.fetch_add(1, Ordering::Relaxed);
            crate::writable_fs::trace_dir_refusal(
                b"REFUSED iosb-unreachable",
                self.pi,
                args[0],
                iosb,
                output,
                length,
                args[7],
            );
            return STATUS_ACCESS_VIOLATION;
        }
        if !self.probe_user_output(output, length) {
            crate::writable_fs::QUERY_DIR_BUFFER_UNREACHABLE
                .fetch_add(1, Ordering::Relaxed);
            crate::writable_fs::trace_dir_refusal(
                b"REFUSED buffer-unreachable",
                self.pi,
                args[0],
                iosb,
                output,
                length,
                args[7],
            );
            return STATUS_ACCESS_VIOLATION;
        }

        let Some(minimum) = nt_fs::directory_query_minimum_length(information_class) else {
            return nt_fs::STATUS_INVALID_INFO_CLASS;
        };
        if length < minimum {
            return nt_fs::STATUS_INFO_LENGTH_MISMATCH;
        }
        let capture = match self.capture_hosted_file_unless_local_with_access(
            args[0],
            nt_io_manager::directory_notify_access_granted,
        ) {
            Ok(capture) => capture,
            Err(status) => return status,
        };
        if let Some(capture) = capture {
            return self.query_hosted_file_directory(
                args,
                length,
                information_class,
                flags,
                &capture,
                pattern_trace,
            );
        }

        let pid = match self.pm_pid_for_pi(self.pi) {
            Some(pid) => pid,
            None => return nt_fs::STATUS_INVALID_HANDLE,
        };
        let handle = args[0] as nt_process::Handle;
        match self.pm.lookup_handle(pid, handle) {
            // ★ THE WRITABLE FILESYSTEM OVERLAY: enumerate what is really on the volume.
            // The cursor lives in the volume's own FILE_OBJECT, so a resumed scan and a
            // RestartScan resume from that File's own position.
            Some(nt_process::HandleObject::OverlayFile(file_id)) => {
                let granted = self.pm.handle_access(pid, handle).unwrap_or(0);
                if granted & (FILE_LIST_DIRECTORY | GENERIC_READ | GENERIC_ALL) == 0 {
                    crate::writable_fs::trace_dir_refusal(
                        b"REFUSED access-denied",
                        self.pi,
                        args[0],
                        iosb,
                        output,
                        length,
                        granted as u64,
                    );
                    return nt_fs::STATUS_ACCESS_DENIED;
                }
                let mut pattern = [0u16; nt_fs::MAX_DIRECTORY_NAME];
                let pattern_len = match self.read_directory_pattern(args[9], &mut pattern) {
                    Ok(length) => length,
                    Err(status) => {
                        crate::writable_fs::trace_dir_refusal(
                            b"REFUSED pattern-unreadable",
                            self.pi,
                            args[9],
                            iosb,
                            output,
                            length,
                            status as u64,
                        );
                        return status;
                    }
                };
                let pattern = (args[9] != 0).then_some(&pattern[..pattern_len]);
                if pattern_trace {
                    crate::mounted_query_directory_trace::patterned_stage(
                        b"local", self.pi, self.hosted_process_generation(self.pi),
                        args[0], pattern, None, 0, 0,
                    );
                }
                let event_index = match self.prepare_io_event_for_request(args[0], args[1]) {
                    Ok(index) => index,
                    Err(status) => return status,
                };
                let mode = match crate::writable_fs::file_object_information(file_id) {
                    Ok(info) => info.mode,
                    Err(status) => return status,
                };
                let synchronous = mode
                    & (nt_fs::FILE_SYNCHRONOUS_IO_ALERT
                        | nt_fs::FILE_SYNCHRONOUS_IO_NONALERT)
                    != 0;
                let file_object = LocalFileObject::Overlay(file_id);
                if self.local_apc_conflicts_with_port(file_object, args[2]) {
                    return STATUS_INVALID_PARAMETER;
                }
                let request_id = match self.begin_retained_local_buffered_io(file_object, length) {
                    Ok(request_id) => request_id,
                    Err(status) => return status,
                };
                let encoded = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                    .reserved_local_output_mut(self.pending_file_io_reservation
                        .expect("directory query lost its output reservation"))
                    .expect("directory query lost its reserved output");
                let result = crate::writable_fs::query_directory(
                    file_id,
                    information_class,
                    flags,
                    pattern,
                    encoded,
                );
                if pattern_trace {
                    crate::mounted_query_directory_trace::patterned_stage(
                        b"local-result", self.pi,
                        self.hosted_process_generation(self.pi), args[0], pattern,
                        Some(result.status), result.information as u64, 0,
                    );
                }
                return self.complete_local_directory_query(
                    args,
                    request_id,
                    file_object,
                    synchronous,
                    event_index.map_or(u64::MAX, |index| index as u64),
                    result,
                );
            }
            Some(_) => {
                crate::writable_fs::trace_dir_refusal(
                    b"REFUSED type-mismatch",
                    self.pi,
                    args[0],
                    iosb,
                    output,
                    length,
                    args[7],
                );
                return STATUS_OBJECT_TYPE_MISMATCH;
            }
            None => {
                crate::writable_fs::trace_dir_refusal(
                    b"REFUSED no-handle",
                    self.pi,
                    args[0],
                    iosb,
                    output,
                    length,
                    args[7],
                );
                return nt_fs::STATUS_INVALID_HANDLE;
            }
        }
    }

    pub(super) unsafe fn query_hosted_file_directory(
        &mut self,
        args: &[u64],
        length: usize,
        information_class: u32,
        flags: nt_io_manager::StackFlags,
        capture: &file_capture::HostedFileCapture,
        pattern_trace: bool,
    ) -> u32 {
        let route = capture.route;
        let file_id = route.file_id;
        let iosb = args[4];
        let output = args[5];
        let apc_routine = args[2];
        let apc_context = args[3];
        if apc_routine != 0 && self.file_completion.binding(file_id).is_some() {
            return STATUS_INVALID_PARAMETER;
        }
        let mut units = [0u16; nt_fs::MAX_DIRECTORY_NAME];
        let pattern_len = match self.read_directory_pattern(args[9], &mut units) {
            Ok(length) => length,
            Err(status) => return status,
        };
        let pattern = if args[9] == 0 {
            None
        } else {
            let mut owned = Vec::new();
            if owned.try_reserve_exact(pattern_len).is_err() {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            owned.extend_from_slice(&units[..pattern_len]);
            Some(nt_types::UnicodeString::from_owned_units(owned))
        };
        if pattern_trace {
            crate::mounted_query_directory_trace::patterned_stage(
                b"hosted", self.pi, self.hosted_process_generation(self.pi),
                args[0], pattern.as_ref().map(|name| name.as_units()),
                None, 0, 0,
            );
        }
        let mut routed_output = match try_zeroed_transfer_buffer(length) {
            Ok(output) => output,
            Err(status) => return status,
        };
        let synchronous = match self.file_completion.is_synchronous(file_id) {
            Ok(synchronous) => synchronous,
            Err(status) => return status,
        };
        let completion_port_suppressed =
            nt_io_completion::io_event_suppresses_completion_port(args[1]);
        let event_obj_idx = match self.prepare_io_event_for_request(args[0], args[1]) {
            Ok(Some(index)) => index as u64,
            Ok(None) => u64::MAX,
            Err(status) => return status,
        };
        if !self.reserve_pending_file_io_owner()
            || (synchronous
                && (REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0 || !wait_reply_pool_has_free()))
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        match self.prepare_hosted_file_io(route, args[0], capture.granted_access) {
            Ok(true) => {}
            Ok(false) => return STATUS_PENDING,
            Err(status) => return status,
        }
        if let Err(status) = self.file_completion.set_signaled(file_id, false) {
            self.release_file_reference(file_id);
            return status;
        }
        let parameters = nt_io_manager::DirectoryQueryParameters {
            length: length as u32,
            information_class,
            file_index: 0,
            pattern,
        };
        let caller = match self.hosted_file_native_caller() {
            Ok(caller) => caller,
            Err(status) => {
                self.release_file_reference(file_id);
                return status;
            }
        };
        let mut information = 0u64;
        let mut pending_irp = None;
        let mut status = match driver_launch::dispatch_hosted_file_directory_query_result_exact(
            file_id,
            caller,
            parameters,
            flags,
            &mut routed_output,
        ) {
            Ok((driver_status, completed, irp_id)) => {
                information = completed;
                pending_irp = irp_id;
                driver_status as u32
            }
            Err(status) => status,
        };
        if pattern_trace {
            crate::mounted_query_directory_trace::patterned_stage(
                b"hosted-dispatch", self.pi, self.hosted_process_generation(self.pi),
                args[0], None, Some(status), information,
                pending_irp.map_or(0, |irp| irp.raw()),
            );
        }
        if status == STATUS_PENDING {
            let Some(irp_id) = pending_irp else {
                self.release_file_reference(file_id);
                return STATUS_INVALID_DEVICE_REQUEST;
            };
            self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
                route: PendingFileRoute::Hosted(file_id),
                irp_id: irp_id.raw(),
                major: major::IRP_MJ_DIRECTORY_CONTROL,
                control_code: 0,
                operation: nt_io_manager::PendingFileIoOperation::Transfer,
                delivery_state: 0,
                pi: self.pi as u32,
                tid: self.current_tid,
                busy: None,
                badge: self.current_badge,
                consumer_abandoned: false,
                output_va: output,
                output_len: length as u32,
                output_offset: 0,
                output_segments: None,
                iosb_va: iosb,
                apc_routine,
                apc_context,
                completion_port_suppressed,
                signal_file: synchronous || event_obj_idx == u64::MAX,
                publish_iocp: apc_routine == 0,
                event_obj_idx,
                transfer_event: None,
                reply_cap: 0,
                reply_required: false,
                native_call_transport: self.current_native_call_transport,
                resume_ip: 0,
                resume_sp: 0,
                resume_flags: 0,
            });
            self.pending_file_io_wait = synchronous;
            crate::mounted_query_directory_trace::pending(
                file_id, irp_id.raw(), information_class, pattern_trace,
            );
            return STATUS_PENDING;
        }
        if nt_io_completion::file_io_status_copies_output(status) {
            if information > routed_output.len() as u64 {
                status = STATUS_INVALID_BUFFER_SIZE;
                information = 0;
            } else if information != 0
                && !self.xas_try_write_buf(output, &routed_output[..information as usize])
            {
                status = STATUS_ACCESS_VIOLATION;
                information = 0;
            }
        }
        let delivered = if nt_io_completion::file_io_status_copies_output(status) {
            &routed_output[..information as usize]
        } else {
            &[][..]
        };
        crate::mounted_query_directory_trace::complete_inline(
            file_id, self.pi as u32, information_class, delivered, status, information,
            pattern_trace,
        );
        self.complete_terminal_file_io(
            file_id,
            event_obj_idx,
            self.current_tid,
            apc_routine,
            apc_context,
            iosb,
            status,
            information,
            true,
            completion_port_suppressed,
        );
        self.release_file_reference(file_id);
        status
    }
}
