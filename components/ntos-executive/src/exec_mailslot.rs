//! NtCreateMailslotFile: a CREATE of the server end of a mailslot, sent to whichever driver owns
//! the named device.

use super::*;
use nt_io_manager::{CreateEndpoint, MailslotParameters};

/// Fixed by the service: `IoCreateFile(..., FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE, ...)`.
const SHARE_ACCESS: u32 = 0x3;

impl ExecNtHandler {
    pub(super) unsafe fn nt_create_mailslot_file_service(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let read_timeout = match self.capture_optional_large_integer(args[7]) {
            Ok(timeout) => timeout,
            Err(status) => return status,
        };
        let parameters = MailslotParameters {
            quota: nt_ulong_arg(args[5]),
            maximum_message_size: nt_ulong_arg(args[6]),
            read_timeout,
        };
        if previous_mode != nt_syscall::ProcessorMode::KernelMode {
            if let Err(status) = CreateEndpoint::Mailslot(parameters).validate(
                SHARE_ACCESS,
                nt_fs::FILE_CREATE,
                nt_ulong_arg(args[4]),
            ) {
                return status.raw() as u32;
            }
        }
        if let Err(status) = self.probe_copy_output(self.pi, args[0], 8) {
            return status;
        }
        if let Err(status) = self.probe_file_io_output(args[3], None) {
            return status;
        }
        let captured = match self.capture_file_object_attributes(args[2]) {
            Ok(captured) => captured,
            Err(status) => return status,
        };
        if let Err(status) =
            self.admit_created_object_attribute_bits(captured.attributes, previous_mode)
        {
            return status;
        }
        let parse_root = match self.resolve_file_parse_root(&captured) {
            Ok(root) => root,
            Err(status) => return status,
        };
        let mut namespace_path = [0u8; NAMED_OBJECT_PATH_CAP];
        let mut absolute_name = [0u16; FILE_OBJECT_NAME_CAP];
        let (parse_root, name16) = match self.normalize_object_directory_file_name(
            parse_root,
            captured.name(),
            &mut namespace_path,
            &mut absolute_name,
        ) {
            Ok(resolved) => resolved,
            Err(status) => return status,
        };
        match parse_root {
            FileParseRoot::Absolute => {}
            FileParseRoot::HostedFile { file_id, device_id } => {
                if name16.first() == Some(&(b'\\' as u16)) {
                    return STATUS_OBJECT_NAME_INVALID;
                }
                return self.create_mailslot_from_target(
                    args,
                    parameters,
                    &captured,
                    nt_ulong_arg(args[1]),
                    name16,
                    Ok((device_id, Some(file_id), None)),
                );
            }
            FileParseRoot::OverlayFile(_)
            | FileParseRoot::ObjectDirectory { .. }
            | FileParseRoot::NonDirectoryFile => return STATUS_INVALID_HANDLE,
        }
        let resolved = driver_launch::resolve_hosted_device_file_name(
            name16,
            captured.attributes & 0x40 != 0, // OBJ_CASE_INSENSITIVE
                driver_launch::DeviceNameUse::Open { desired_access: nt_ulong_arg(args[1]) }
        );
        if resolved == Err(nt_status::NtStatus::DEVICE_BUSY.raw() as u32) {
            return match crate::native_file_target_open_work::capture(
                self,
                crate::native_file_target_open_work::Kind::Mailslot(parameters),
                args,
                captured.clone(),
                name16,
                alloc::vec::Vec::new(),
                previous_mode,
            ) {
                Ok(()) => STATUS_PENDING,
                Err(status) => status,
            };
        }
        self.nt_create_mailslot_file_captured(
            args, parameters, &captured, name16, &resolved, previous_mode,
        )
    }

    /// Continue from validated, copied inputs once the name is resolved to a device.
    pub(crate) unsafe fn nt_create_mailslot_file_captured(
        &mut self,
        args: &[u64],
        parameters: MailslotParameters,
        captured: &CapturedFileObjectAttributes,
        name16: &[u16],
        resolved: &Result<(u64, alloc::vec::Vec<u16>), u32>,
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let desired_access = match self.authorize_absolute_file_open(
            Some(resolved), name16, nt_ulong_arg(args[1]), previous_mode,
        ) {
            Ok(access) => access,
            Err(status) => return status,
        };
        let target = match resolved {
            Ok((device_id, leaf)) => Ok((*device_id, None, Some(leaf.as_slice()))),
            Err(status) => Err(*status),
        };
        self.create_mailslot_from_target(
            args, parameters, captured, desired_access, name16, target,
        )
    }

    unsafe fn create_mailslot_from_target(
        &mut self,
        args: &[u64],
        parameters: MailslotParameters,
        captured: &CapturedFileObjectAttributes,
        desired_access: u32,
        name16: &[u16],
        target: Result<(u64, Option<u64>, Option<&[u16]>), u32>,
    ) -> u32 {
        self.create_registered_file_from_target(
            target,
            CreateEndpoint::Mailslot(parameters),
            name16,
            captured.attributes,
            &captured.creator_security,
            desired_access,
            SHARE_ACCESS,
            nt_fs::FILE_CREATE,
            0,
            nt_ulong_arg(args[4]),
            &[],
            args[0],
            args[3],
        )
    }
}
