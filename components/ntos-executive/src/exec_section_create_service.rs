//! `NtCreateSection` and `NtCreateSectionEx`: route a create to its image, data or registry-image owner.

use super::*;

impl ExecNtHandler {
    /// NtCreateSection(*SectionHandle, DesiredAccess, *ObjectAttributes, *MaximumSize,
    /// PageProtection, AllocationAttributes, FileHandle).
    pub(super) unsafe fn nt_create_section(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        const SEC_IMAGE: u32 = 0x0100_0000;
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_INVALID_FILE_FOR_SECTION: u32 = 0xC000_0020;
        let ctx = self.loop_ctx.unwrap();
        let out = args[0];
        let desired_access = nt_ulong_arg(args[1]);
        let page_protection = nt_ulong_arg(args[4]);
        let allocation_attrs = nt_ulong_arg(args[5]);
        if let Err(status) = nt_memory_manager::validate_section_creation_parameters(
            allocation_attrs, page_protection,
        ) {
            return status;
        }
        if previous_mode != nt_syscall::ProcessorMode::KernelMode {
            if let Err(status) = self.probe_copy_scalar::<8>(out) {
                return status;
            }
        }
        let maxsize_ptr = args[3];
        let mut maxsize = 0u64;
        if maxsize_ptr != 0 {
            if previous_mode != nt_syscall::ProcessorMode::KernelMode && maxsize_ptr & 7 != 0 {
                return STATUS_DATATYPE_MISALIGNMENT;
            }
            let mut bytes = [0u8; 8];
            if let Err(status) = self.process_memory_read_status(self.pi, maxsize_ptr, &mut bytes) {
                return status;
            }
            maxsize = u64::from_le_bytes(bytes);
        }
        if let Err(status) = nt_memory_manager::data_section::data_section_file_access(page_protection) {
            return status;
        }
        let sec_file = args[6];
        let reg = &mut *ctx.reg;
        let registry_slot = reg.index_for_file(self.pi, sec_file);

        if allocation_attrs & SEC_IMAGE != 0 {
            let image_attributes = if args[2] == 0 {
                None
            } else {
                let captured = match self.capture_named_object_attributes(args[2]) {
                    Ok(captured) => captured,
                    Err(status) => return status,
                };
                if let Err(status) = self.admit_created_object_attributes(&captured, previous_mode) {
                    return status;
                }
                Some(captured)
            };
            let caller = match self.native_handle_caller(previous_mode) {
                Ok(caller) => caller,
                Err(status) => return status,
            };
            if let Ok(source) = self.pm.lookup_native_section_file_source(caller, sec_file) {
                if matches!(source.object(), nt_process::HandleObject::RoutedFile { .. }
                    | nt_process::HandleObject::DiskFile { .. }
                    | nt_process::HandleObject::OverlayFile(_)) {
                    let mut image_object_attributes = 0;
                    let named = if let Some(captured) = image_attributes.as_ref() {
                        image_object_attributes = captured.attributes;
                        match self.admit_image_section_name(caller, captured) {
                            Ok(Some(named_sections::ImageSectionName::New(name))) => Some(name),
                            Ok(Some(named_sections::ImageSectionName::Existing(index))) =>
                                return self.open_existing_section(
                                    caller, index, captured, desired_access, out),
                            Ok(None) => None,
                            Err(status) => return status,
                        }
                    } else {
                        None
                    };
                    match source.object() {
                        nt_process::HandleObject::DiskFile { .. }
                        | nt_process::HandleObject::OverlayFile(_) => {
                            return crate::file_image_section::submit_local_image_section(
                                self, caller, source, out, desired_access,
                                image_object_attributes, maxsize, page_protection,
                                allocation_attrs, sec_file, named,
                            );
                        }
                        nt_process::HandleObject::RoutedFile { .. } => return match crate::section_metadata_work::submit_hosted(
                            self, caller, source, out, desired_access,
                            image_object_attributes,
                            maxsize, page_protection, allocation_attrs, sec_file, named,
                        ) {
                            Ok(()) => 0x0000_0103,
                            Err(status) => status,
                        },
                        _ => unreachable!("validated image File source"),
                    }
                }
            }
            if let Some(i) = registry_slot {
                let h = self.mint_handle();
                // A registry DLL (csrsrv/basesrv/winsrv): record its section handle by file handle.
                reg.set_section_handle(self.pi, i, h);
                if !self.current_process_is_winlogon() {
                    print_str(b"[ntos-exec] NtCreateSection(SEC_IMAGE) for ");
                    print_str(reg.name(i));
                    print_str(b" -> handle 0x");
                    print_hex(h as u32);
                    print_str(b"\n");
                }
                if !self.user_memory_write(
                    SyscallUserMemory::CurrentProcess,
                    out,
                    &h.to_le_bytes(),
                ) {
                    return STATUS_ACCESS_VIOLATION;
                }
                loader_trace_record(
                    self.pi,
                    LoaderOp::CreateSection,
                    0,
                    registry_slot,
                    sec_file,
                    h,
                    b"",
                );
                return 0;
            }
            loader_trace_record(
                self.pi,
                LoaderOp::CreateSection,
                STATUS_INVALID_FILE_FOR_SECTION,
                None,
                sec_file,
                0,
                b"",
            );
            return STATUS_INVALID_FILE_FOR_SECTION;
        }

        if let Err(status) = nt_memory_manager::data_section::data_section_file_access(page_protection) {
            return status;
        }
        if !self.probe_user_output(out, core::mem::size_of::<u64>()) {
            return STATUS_ACCESS_VIOLATION;
        }
        let _durable = allocator::enter_durable();
        let captured = if args[2] == 0 {
            CapturedNamedObjectAttributes { root: 0, attributes: 0, security_descriptor: 0,
                path_len: None, path: [0; NAMED_OBJECT_PATH_CAP],
                original_path: [0; NAMED_OBJECT_PATH_CAP] }
        } else {
            match self.capture_named_object_attributes(args[2]) {
                Ok(captured) => captured,
                Err(status) => return status,
            }
        };
        let Some(caller_pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_fs::STATUS_INVALID_HANDLE;
        };
        let caller = match self.native_handle_caller(previous_mode) {
            Ok(caller) => caller,
            Err(status) => return status,
        };
        if caller.effective_process() != caller_pid {
            return nt_fs::STATUS_INVALID_HANDLE;
        }
        let admission = match self.prepare_data_section_name(&captured, caller, desired_access, true) {
            Ok(admission) => admission,
            Err(status) => return status,
        };
        self.create_admitted_data_section(caller, out, maxsize, page_protection, allocation_attrs, sec_file, admission)
    }

    /// NtCreateSectionEx: the arguments of NtCreateSection, then ExtendedParameters and Count.
    pub(super) unsafe fn nt_create_section_ex(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        use nt_address_space::section_extended_parameters::SectionExtendedParameters;
        let (entries, count) = (args[7], nt_ulong_arg(args[8]));
        if count != 0 && entries == 0 {
            return nt_address_space::STATUS_INVALID_PARAMETER;
        }
        let mut parameters = SectionExtendedParameters::default();
        // A type is valid once, so a long list ends at its first repeat.
        for index in 0..u64::from(count) {
            let entry = entries
                .checked_add(index * SectionExtendedParameters::ENTRY_BYTES as u64)
                .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)
                .and_then(|address| self.capture_user(address));
            if let Err(status) = entry.and_then(|entry| parameters.admit(&entry)) {
                return status;
            }
        }
        self.nt_create_section(&args[..7], previous_mode)
    }
}
