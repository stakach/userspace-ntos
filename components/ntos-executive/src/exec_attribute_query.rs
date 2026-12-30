//! `NtQueryAttributesFile` and `NtQueryFullAttributesFile`.
//!
//! The file system on the volume a name leads to answers, also when the volume has to be mounted
//! first. Until the boot volume's own driver owns the installed names, the boot reader answers
//! for them.
//!
//! The temporary File is never made process-visible. Its CREATE and QUERY_INFORMATION retain
//! the same native caller, File identity and pending syscall owner through exact completion.

use super::*;
use crate::native_file_target_open_work as parked_lookup;
use nt_io_manager::create_remount::{asks_for_remount, given_up, OPEN_AGAIN};

const ATTRIBUTE_READ_ACCESS: u32 = 0x0000_0080; // FILE_READ_ATTRIBUTES
const ATTRIBUTE_SHARE_ALL: u32 = 0x0000_0007;

struct ReleaseOwner { token: u64, file_id: Option<u64> }
static mut RELEASE_OWNERS: alloc::vec::Vec<ReleaseOwner> = alloc::vec::Vec::new();
static NEXT_RELEASE_TOKEN: AtomicU64 = AtomicU64::new(1);

fn reserve_release_owner() -> Option<u64> {
    let owners = unsafe { &mut *core::ptr::addr_of_mut!(RELEASE_OWNERS) };
    owners.try_reserve(1).ok()?;
    let token = NEXT_RELEASE_TOKEN.fetch_add(1, Ordering::Relaxed);
    if token == 0 { return None; }
    owners.push(ReleaseOwner { token, file_id: None });
    Some(token)
}

fn finish_release_owner(token: u64) {
    let owners = unsafe { &mut *core::ptr::addr_of_mut!(RELEASE_OWNERS) };
    let index = owners.iter().position(|owner| owner.token == token)
        .expect("attribute File release reservation disappeared");
    owners.swap_remove(index);
}

fn release_or_retain(token: u64, file_id: u64) {
    if driver_launch::abandon_unpublished_hosted_file(file_id).is_ok() {
        finish_release_owner(token);
    } else {
        let owners = unsafe { &mut *core::ptr::addr_of_mut!(RELEASE_OWNERS) };
        let owner = owners.iter_mut().find(|owner| owner.token == token)
            .expect("attribute File release owner disappeared");
        assert!(owner.file_id.is_none());
        owner.file_id = Some(file_id);
    }
}

/// Retry only a known zero-effect queue refusal; the generational File remains owned until
/// the I/O Manager accepts its CLEANUP/CLOSE intent. Never replay a provider operation.
pub(crate) fn retry_attribute_releases() -> usize {
    let mut released = 0;
    let mut index = 0;
    loop {
        let candidate = unsafe { (&*core::ptr::addr_of!(RELEASE_OWNERS))
            .get(index).map(|owner| (owner.token, owner.file_id)) };
        let Some((token, file_id)) = candidate else { break; };
        let Some(file_id) = file_id else { index += 1; continue; };
        // queue_external_file_release validates and reserves before it mutates File/IRP state;
        // its Err is a known no-effect refusal. Never retry a provider invocation here.
        if driver_launch::abandon_unpublished_hosted_file(file_id).is_ok() {
            let owners = unsafe { &mut *core::ptr::addr_of_mut!(RELEASE_OWNERS) };
            if let Some(position) = owners.iter().position(|owner|
                owner.token == token && owner.file_id == Some(file_id)) {
                owners.swap_remove(position);
                released += 1;
                if position < index { index -= 1; }
            }
        } else { index += 1; }
    }
    released
}

fn installed_volume_route() -> (Option<nt_fs::BlockSourceKind>, bool) {
    let route = unsafe { crate::fs_loader::exec_fs_mount_identity() }
        .and_then(crate::fs_loader::exec_block_route_kind);
    (route, crate::writable_fs::volume_owner::owns_volume())
}

/// The device of another driver that a name leads to. Pipe names stay out: an open connects a
/// client to the pipe, and only the pipe services know how to end that.
fn other_driver_target<'a>(
    resolved: &'a Result<(u64, alloc::vec::Vec<u16>), u32>,
    name: &[u16],
) -> Option<(u64, &'a [u16])> {
    let (device, relative) = resolved.as_ref().ok()?;
    if nt_fs::named_pipe_root_name(name).is_some() || nt_fs::is_named_pipe_path(name) {
        return None;
    }
    let target = driver_launch::registered_file_target(*device, major::IRP_MJ_CREATE);
    (target == Ok(driver_launch::RegisteredFileTarget::DriverPeer))
        .then_some((*device, relative.as_slice()))
}

/// What a class of these services writes.
fn attribute_output_length(information_class: u32) -> Option<usize> {
    match information_class {
        nt_fs::FILE_BASIC_INFORMATION => Some(40),
        nt_fs::FILE_NETWORK_OPEN_INFORMATION => Some(56),
        _ => None,
    }
}

impl ExecNtHandler {
    #[inline(never)]
    pub(super) unsafe fn nt_query_attributes_file_service(&mut self, args: &[u64]) -> u32 {
        self.query_attributes_by_name(args, nt_fs::FILE_BASIC_INFORMATION)
    }

    #[inline(never)]
    pub(super) unsafe fn nt_query_full_attributes_file_service(&mut self, args: &[u64]) -> u32 {
        self.query_attributes_by_name(args, nt_fs::FILE_NETWORK_OPEN_INFORMATION)
    }

    unsafe fn query_attributes_by_name(&mut self, args: &[u64], information_class: u32) -> u32 {
        let output_va = args[1];
        let captured = match self.capture_file_object_attributes(args[0]) {
            Ok(captured) => captured,
            Err(status) => return status,
        };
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
        smss_attribute_probe_trace::trace_smss_attribute_candidate(
            self.pi, self.current_tid, name16, matches!(parse_root, FileParseRoot::Absolute),
        );
        let found = match parse_root {
            FileParseRoot::Absolute => {
                // Once a mounted Device owns the name, its CREATE/QUERY is the only implementation.
                if let Some(status) = self.query_native_mounted_attributes(
                    &captured, name16, information_class, output_va,
                ) {
                    return status;
                }
                self.boot_reader_attributes(name16)
            }
            FileParseRoot::HostedFile { file_id, device_id } => {
                return given_up(self.query_mounted_attributes_on_target(
                    device_id, Some(file_id), name16, captured.attributes, information_class,
                    output_va,
                ));
            }
            _ => self.query_local_file_relative(parse_root, name16).map(Some),
        };
        match found {
            Ok(Some(info)) => self.write_file_attributes(output_va, information_class, info),
            Ok(None) => {
                self.report_attributes_not_found(name16);
                nt_fs::STATUS_OBJECT_NAME_NOT_FOUND
            }
            Err(status) => status,
        }
    }

    unsafe fn write_file_attributes(
        &mut self,
        output_va: u64,
        information_class: u32,
        info: nt_fs::FileMetadata,
    ) -> u32 {
        let mut output = [0u8; 56];
        let length = attribute_output_length(information_class).expect("a class of these services");
        let encoded = nt_fs::encode_query_information(
            information_class, info.query_metadata(), &mut output[..length],
        );
        if encoded.is_ok() && self.xas_try_write_buf(output_va, &output[..length]) {
            nt_fs::STATUS_SUCCESS
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }

    /// The boot reader: the writable overlay wins for paths it owns. A miss there does not hide
    /// an installed file that has not been modified yet, so the FAT lookup follows.
    unsafe fn boot_reader_attributes(
        &mut self,
        name16: &[u16],
    ) -> Result<Option<nt_fs::FileMetadata>, u32> {
        let folded = &mut *core::ptr::addr_of_mut!(NT_QUERY_ATTR_FOLDED_SCRATCH);
        let relative = &mut *core::ptr::addr_of_mut!(NT_QUERY_ATTR_RELATIVE_SCRATCH);
        if let Some(length) = crate::writable_fs::writable_path_into(name16, folded, relative) {
            if let Some(info) = crate::writable_fs::query_metadata_relative(&relative[..length])? {
                return Ok(Some(info));
            }
        }
        if let Some(length) = crate::writable_fs::volume_path_into(name16, folded, relative) {
            if let Some(info) =
                crate::writable_fs::query_metadata_relative_if_mounted(&relative[..length])?
            {
                return Ok(Some(info));
            }
        }
        Ok(crate::fs_loader::query_nt_path_metadata_into(name16, folded, relative))
    }

    unsafe fn report_attributes_not_found(&self, name16: &[u16]) {
        let ctx = self.loop_ctx.unwrap();
        let reg = &*ctx.reg;
        let mut name = [0u8; 96];
        let length = name16.len().min(name.len());
        for (byte, &unit) in name.iter_mut().zip(name16) {
            *byte = (unit as u8).to_ascii_lowercase();
        }
        let name = &name[..length];
        if self.pi >= 1 && self.pi != 2 {
            print_str(b"[ntos-exec] attributes not-found: \"");
            for &unit in name16.iter().take(96) {
                debug_put_char(if (0x20..0x7f).contains(&unit) { unit as u8 } else { b'?' });
            }
            print_str(b"\"\n");
        }
        loader_trace_record(
            self.pi,
            LoaderOp::QueryAttributesFile,
            nt_fs::STATUS_OBJECT_NAME_NOT_FOUND,
            reg.resolve_name(name),
            0,
            0,
            name,
        );
    }

    /// The first owner of every absolute attribute query. `None` keeps the boot loader's own
    /// reader (writable overlay, then synchronous FAT) for a name the mounted Device does not own.
    pub(super) unsafe fn query_native_mounted_attributes(
        &mut self,
        captured: &CapturedFileObjectAttributes,
        name: &[u16],
        information_class: u32,
        output_va: u64,
    ) -> Option<u32> {
        let (route, volume_owned) = installed_volume_route();
        if nt_fs::nt_path_to_volume_relative(name, crate::installed_layout::ROOT).is_some()
            && !nt_fs::mounted_volume_owns_installed_names(route, volume_owned)
        {
            return None;
        }
        let resolved = driver_launch::resolve_hosted_device_file_name(
            name, captured.attributes & 0x40 != 0, driver_launch::DeviceNameUse::QueryAttributes,
        );
        // The lookup is busy or the volume has to be mounted first: an owner that can wait goes on.
        let wait = matches!(&resolved,
            Err(status) if *status == nt_status::NtStatus::DEVICE_BUSY.raw() as u32);
        if !wait {
            let answer = self.query_attributes_on_resolved(
                &resolved, name, captured.attributes, information_class, output_va,
            );
            if answer != Some(OPEN_AGAIN) {
                return answer;
            }
        }
        Some(match parked_lookup::capture(
            self, parked_lookup::Kind::Attributes { information_class }, &[0, output_va],
            captured.clone(), name, alloc::vec::Vec::new(), self.current_previous_mode,
        ) {
            Ok(()) => STATUS_PENDING,
            Err(status) => status,
        })
    }

    /// Ask the file system that a resolved name leads to. `None` leaves the name to the boot
    /// reader; `OPEN_AGAIN` says that another volume is on the device now.
    pub(crate) unsafe fn query_attributes_on_resolved(
        &mut self,
        resolved: &Result<(u64, alloc::vec::Vec<u16>), u32>,
        name: &[u16],
        object_attributes: u32,
        information_class: u32,
        output_va: u64,
    ) -> Option<u32> {
        if let Err(status) = self.authorize_absolute_file_open(
            Some(resolved), name, ATTRIBUTE_READ_ACCESS, self.current_previous_mode,
        ) {
            return Some(status);
        }
        let (route, volume_owned) = installed_volume_route();
        if !nt_fs::absolute_file_routes_to_mounted_volume(
            false, Self::absolute_file_name(name, Some(resolved)), route, volume_owned,
        ) {
            if let Some((device, relative)) = other_driver_target(resolved, name) {
                return Some(self.query_mounted_attributes_on_target(
                    device, None, relative, object_attributes, information_class, output_va,
                ));
            }
            if !nt_fs::mounted_volume_owns_installed_names(route, volume_owned) { return None; }
            let status = resolved.as_ref().err().copied()
                .unwrap_or(nt_fs::STATUS_OBJECT_NAME_NOT_FOUND);
            smss_attribute_probe_trace::trace_smss_attribute_resolution(
                self.pi, self.current_tid, name, None, status,
            );
            return Some(status);
        }
        let device_id = match crate::mounted_volume::exec_volume_device() {
            Some(device) => device,
            None => {
                smss_attribute_probe_trace::trace_smss_attribute_resolution(
                    self.pi, self.current_tid, name, None, STATUS_DEVICE_NOT_READY,
                );
                return Some(STATUS_DEVICE_NOT_READY);
            }
        };
        let registered = resolved.as_ref().map_err(|status| *status).and_then(|(device, relative)| {
            driver_launch::require_registered_kernel_filesystem_device(*device)?;
            Ok((*device, relative.as_slice()))
        });
        let (resolved_device, relative) = match registered {
            Ok(target) => target,
            Err(status) => {
                smss_attribute_probe_trace::trace_smss_attribute_resolution(
                    self.pi, self.current_tid, name, None, status,
                );
                return Some(status);
            }
        };
        if resolved_device != device_id {
            smss_attribute_probe_trace::trace_smss_attribute_resolution(
                self.pi, self.current_tid, name,
                Some((resolved_device, relative)), nt_fs::STATUS_NOT_SAME_DEVICE,
            );
            return Some(nt_fs::STATUS_NOT_SAME_DEVICE);
        }
        smss_attribute_probe_trace::trace_smss_attribute_resolution(
            self.pi, self.current_tid, name, Some((device_id, relative)), nt_fs::STATUS_SUCCESS,
        );
        Some(self.query_mounted_attributes_on_target(
            device_id, None, relative, object_attributes, information_class, output_va,
        ))
    }

    /// Query a validated target on the exact mounted File device. The caller owns the
    /// namespace identity proof before entering this retained IRP path.
    pub(super) unsafe fn query_mounted_attributes_on_target(
        &mut self,
        device_id: u64,
        related_file: Option<u64>,
        relative: &[u16],
        object_attributes: u32,
        information_class: u32,
        output_va: u64,
    ) -> u32 {
        let trace_pi = self.pi;
        let trace_tid = self.current_tid;
        let report_failure = |stage: &[u8], status: u32, file_id: u64| {
            if (status as i32) < 0 {
                smss_attribute_probe_trace::trace_smss_attribute_target(
                    trace_pi, trace_tid, device_id, relative, file_id, None, stage, status,
                );
            }
        };
        let Some(output_len) = attribute_output_length(information_class) else {
            report_failure(b"class", nt_fs::STATUS_INVALID_PARAMETER, 0);
            return nt_fs::STATUS_INVALID_PARAMETER;
        };
        if !self.probe_user_output(output_va, output_len) {
            report_failure(b"output", STATUS_ACCESS_VIOLATION, 0);
            return STATUS_ACCESS_VIOLATION;
        }
        if !self.reserve_pending_file_io_owner()
            || REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
            || !wait_reply_pool_has_free()
        {
            report_failure(b"owner-capacity", STATUS_INSUFFICIENT_RESOURCES, 0);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        let Some(release_token) = reserve_release_owner() else {
            report_failure(b"release-capacity", STATUS_INSUFFICIENT_RESOURCES, 0);
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        let allocated = match related_file {
            None => driver_launch::allocate_hosted_file(
                device_id, ATTRIBUTE_READ_ACCESS, ATTRIBUTE_SHARE_ALL, 0, relative),
            Some(parent) => driver_launch::allocate_hosted_relative_file(
                parent, ATTRIBUTE_READ_ACCESS, ATTRIBUTE_SHARE_ALL, 0, relative),
        };
        let file_id = match allocated {
            Ok(file) => file,
            Err(status) => {
                smss_attribute_probe_trace::trace_smss_attribute_resolution(
                    self.pi, self.current_tid, relative, Some((device_id, relative)), status,
                );
                finish_release_owner(release_token);
                return status;
            }
        };
        // A driver's own File is closed through the requestor recorded here.
        let closer = match driver_launch::registered_file_target(device_id, major::IRP_MJ_CREATE) {
            Ok(driver_launch::RegisteredFileTarget::DriverPeer) =>
                self.reserve_unpublished_hosted_file_lifecycle(file_id),
            Ok(driver_launch::RegisteredFileTarget::Kernel) => Ok(()),
            Err(status) => Err(status),
        };
        if let Err(status) = closer {
            report_failure(b"closer", status, file_id);
            release_or_retain(release_token, file_id);
            return status;
        }
        // The open is the user's; the query that follows it is the I/O manager's own.
        let callers = self.hosted_file_native_caller()
            .and_then(|open| Ok((open, self.hosted_file_kernel_caller()?)));
        let (caller, query_caller) = match callers {
            Ok(callers) => callers,
            Err(status) => {
                report_failure(b"caller", status, file_id);
                release_or_retain(release_token, file_id);
                return status;
            }
        };
        let mut name_bytes = alloc::vec::Vec::new();
        if name_bytes.try_reserve_exact(relative.len() * 2).is_err() {
            report_failure(b"name-capacity", STATUS_INSUFFICIENT_RESOURCES, file_id);
            release_or_retain(release_token, file_id);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        for &unit in relative { name_bytes.extend_from_slice(&unit.to_le_bytes()); }
        let created = driver_launch::dispatch_hosted_file_create_irp_result_exact(
            file_id,
            caller,
            nt_io_manager::CreateParameters {
                opened_case_sensitive: object_attributes & 0x40 == 0,
                desired_access: nt_types::AccessMask::from_bits_retain(ATTRIBUTE_READ_ACCESS),
                share_access: nt_io_manager::ShareAccess::from_bits_retain(ATTRIBUTE_SHARE_ALL),
                create_options: nt_io_manager::CreateOptions::empty(),
                create_disposition: nt_fs::FILE_OPEN,
                file_attributes: 0,
                ea_length: 0,
                security_length: 0,
                client_qos: 0,
                related_file: related_file.map(nt_io_manager::FileId),
                endpoint: Default::default(),
            },
            &name_bytes,
        );
        let (status, information, pending_irp, _) = match created {
            Ok(result) => result,
            Err(status) => {
                smss_attribute_probe_trace::trace_smss_attribute_target(
                    self.pi, self.current_tid, device_id, relative, file_id, None,
                    b"create", status,
                );
                release_or_retain(release_token, file_id);
                return status;
            }
        };
        smss_attribute_probe_trace::trace_smss_attribute_target(
            self.pi, self.current_tid, device_id, relative, file_id,
            pending_irp.as_ref().map(|irp| irp.raw()), b"create", status as u32,
        );
        if status == STATUS_PENDING as i32 && pending_irp.is_none() {
            report_failure(b"create-pending-owner", STATUS_INSUFFICIENT_RESOURCES, file_id);
            release_or_retain(release_token, file_id);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        if let Some(irp) = pending_irp {
            finish_release_owner(release_token);
            self.park_native_attribute_query(file_id, irp.raw(), major::IRP_MJ_CREATE,
                information_class, output_va, output_len as u32);
            return STATUS_PENDING;
        }
        if status < 0 || asks_for_remount(status as u32, information) {
            release_or_retain(release_token, file_id);
            return if status < 0 { status as u32 } else { OPEN_AGAIN };
        }
        let mut output = [0u8; 56];
        let queried = driver_launch::dispatch_hosted_file_irp_result_exact(
            file_id, major::IRP_MJ_QUERY_INFORMATION as u64, information_class as u64,
            query_caller, &[], &mut output[..output_len], 0,
        );
        let (status, information, pending_irp, _) = match queried {
            Ok(result) => result,
            Err(status) => {
                smss_attribute_probe_trace::trace_smss_attribute_target(
                    self.pi, self.current_tid, device_id, relative, file_id, None,
                    b"query", status,
                );
                release_or_retain(release_token, file_id);
                return status;
            }
        };
        smss_attribute_probe_trace::trace_smss_attribute_target(
            self.pi, self.current_tid, device_id, relative, file_id,
            pending_irp.as_ref().map(|irp| irp.raw()), b"query", status as u32,
        );
        if status == STATUS_PENDING as i32 && pending_irp.is_none() {
            report_failure(b"query-pending-owner", STATUS_INSUFFICIENT_RESOURCES, file_id);
            release_or_retain(release_token, file_id);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        if let Some(irp) = pending_irp {
            finish_release_owner(release_token);
            self.park_native_attribute_query(file_id, irp.raw(), major::IRP_MJ_QUERY_INFORMATION,
                information_class, output_va, output_len as u32);
            return STATUS_PENDING;
        }
        let terminal = if status >= 0 && information != output_len as u64 {
            nt_fs::STATUS_DATA_ERROR
        } else if status >= 0 {
            if self.xas_try_write_buf(output_va, &output[..output_len]) {
                status as u32
            } else {
                STATUS_ACCESS_VIOLATION
            }
        } else { status as u32 };
        report_failure(b"inline-terminal", terminal, file_id);
        release_or_retain(release_token, file_id);
        terminal
    }

    fn park_native_attribute_query(&mut self, file_id: u64, irp_id: u64, major: u8,
        information_class: u32, output_va: u64, output_len: u32) {
        self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
            route: PendingFileRoute::Hosted(file_id),
            irp_id,
            major,
            operation: nt_io_manager::PendingFileIoOperation::AttributeQuery(
                nt_io_manager::PendingFileAttributeQuery { information_class, inline_terminal: None }),
            pi: self.pi as u32,
            tid: self.current_tid,
            badge: self.current_badge,
            output_va,
            output_len,
            event_obj_idx: u64::MAX,
            completion_port_suppressed: true,
            native_call_transport: self.current_native_call_transport,
            ..Default::default()
        });
        self.pending_file_io_wait = true;
    }
}
