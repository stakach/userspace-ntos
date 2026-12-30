//! Native symbolic-link creation and opening (`ob/oblink.c`), with the create's failure receipt.
use super::named_objects::NamedObjectCreate;
use super::*;
use nt_security::NamedObjectType;
use nt_user_host::ps_object_security::assign_named_object_security;

/// The type's only invalid attribute (`ob/obinit.c:281`).
const OBJ_OPENLINK: u32 = 0x0000_0100;

impl ExecNtHandler {
    /// NtCreateSymbolicLinkObject(*Handle[R10]=args[0], access, *OA[R8]=args[2],
    /// *LinkTarget[R9]=args[3]). SmpInit creates the \?? drive-letter and device links.
    pub(super) unsafe fn nt_create_symbolic_link_object(
        &mut self, args: &[u64], previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let out = args[0];
        let desired_access = nt_ulong_arg(args[1]);
        let oa = args[2];
        let tgt = args[3]; // R9 = PUNICODE_STRING target
        if out == 0 {
            return 0xC000_0005;
        }
        if out & 7 != 0 {
            return 0x8000_0002;
        }
        if !self.probe_event_output(out, 8) {
            return 0xC000_0005;
        }
        let captured = match self.capture_named_object_attributes(oa) {
            Ok(captured) => captured,
            Err(status) => return status,
        };
        if let Err(status) = self.admit_created_object_attributes(&captured, previous_mode) {
            return status;
        }
        let pi = self.pi;
        let root = captured.root;
        // Every refusal from here names its site (#731).
        macro_rules! refuse {
            ($site:literal, $status:expr) => { refuse!($site, $status, 0, u64::MAX) };
            ($site:literal, $status:expr, $target:expr, $bad:expr) => {
                return named_object_refusal::symlink_create_refused(named_object_refusal::Refusal {
                    root, target_length: $target as u64, bad_unit: $bad,
                    name_length: captured.path_len.unwrap_or(0) as u64,
                    ..named_object_refusal::Refusal::new($site, $status, pi)
                })
            };
        }
        // Capture each caller buffer once, through the prepared reader, before any other work
        // (#656): a stale read of SMSS's target failed its DosDevices links.
        let transient_scope = allocator::enter_transient();
        let target16 = match self.capture_user_unicode_string16(self.pi, tgt) {
            Ok(target) => target,
            Err(status) if status == nt_fs::STATUS_OBJECT_NAME_INVALID =>
                refuse!(b"target-shape", status),
            Err(status) => return status,
        };
        if target16.len() > OBJ_NAME_CAP || target16.iter().any(|unit| *unit > 0x7f) {
            let bad = target16.iter().position(|unit| *unit > 0x7f)
                .map_or(u64::MAX, |index| u64::from(target16[index]) | (index as u64) << 16);
            refuse!(b"target-unit", nt_fs::STATUS_OBJECT_NAME_INVALID, target16.len(), bad);
        }
        let mut tbuf = [0u8; OBJ_NAME_CAP]; // keep the target's case (a device path)
        let tl = target16.len();
        for (byte, &unit) in tbuf[..tl].iter_mut().zip(&target16) {
            *byte = unit as u8;
        }
        drop(target16);
        drop(transient_scope);
        let Some(path) = captured.path() else {
            refuse!(b"path-absent", 0xC000_0033, tl, u64::MAX);
        };
        let permanent = captured.attributes & OBJ_PERMANENT != 0;
        if captured.attributes & OBJ_OPENLINK != 0 {
            refuse!(b"attributes", 0xC000_000D, tl, u64::MAX);
        }
        // ObCreateObject captures the descriptor before the name is looked up.
        let creator = match captured.security_descriptor {
            0 => None,
            address => match self.capture_named_creator_security_descriptor(address) {
                Ok(descriptor) => Some(descriptor),
                Err(status) => return status,
            },
        };
        let caller = match self.native_handle_caller(previous_mode) {
            Ok(caller) => caller,
            Err(status) => return status,
        };
        let (root_idx, path) = match self.native_directory_root_and_path(
            caller, captured.root, path,
        ) {
            Ok(resolved) => resolved,
            Err(status) => refuse!(b"root-path", status, tl, u64::MAX),
        };
        let mut absolute_link = [0u8; NAMED_OBJECT_PATH_CAP];
        let Some(absolute_link_len) =
            self.object_namespace_absolute_name_into(root_idx, path, &mut absolute_link)
        else {
            refuse!(b"absolute-name", nt_fs::STATUS_OBJECT_NAME_INVALID, tl, u64::MAX);
        };
        let Some(absolute_link) =
            core::str::from_utf8(&absolute_link[..absolute_link_len]).ok()
        else {
            refuse!(b"absolute-utf8", nt_fs::STATUS_OBJECT_NAME_INVALID, tl, u64::MAX);
        };
        let Some(target) = core::str::from_utf8(&tbuf[..tl]).ok() else {
            refuse!(b"target-utf8", nt_fs::STATUS_OBJECT_NAME_INVALID, tl, u64::MAX);
        };
        let name = match self.admit_named_object_create(caller, OBJ_KIND_SYMBOLIC_LINK,
            captured.attributes, root_idx, path) {
            Ok(NamedObjectCreate::Insert(name)) => name,
            Ok(NamedObjectCreate::Open(index)) => {
                let access = match self.authorize_named_object_open(
                    caller, index, desired_access, path) {
                    Ok(access) => access,
                    Err(status) => return status,
                };
                return match self.publish_symbolic_link_handle(index, access, captured.attributes, out) {
                    Ok(()) => 0x4000_0000, // STATUS_OBJECT_NAME_EXISTS
                    Err(status) => status,
                };
            }
            Err(status) => refuse!(b"admission", status, tl, u64::MAX),
        };
        let assigned = {
            let _durable = allocator::enter_durable();
            assign_named_object_security(NamedObjectType::SymbolicLink, &self.pm,
                &mut self.token_store, caller, creator.as_deref(), &name.parent_descriptor)
        };
        let descriptor = match assigned {
            Ok(descriptor) => descriptor,
            Err(status) => refuse!(b"security", status, tl, u64::MAX),
        };
        let canonical_id = match crate::object_manager_create_symbolic_link_any_case(
            absolute_link, target, permanent,
        ) {
            Ok(id) => id,
            Err(status) => refuse!(b"canonical-create", status.raw() as u32, tl, u64::MAX),
        };
        let index = match self.publish_named_object(&name, OBJ_KIND_SYMBOLIC_LINK,
            permanent, descriptor) {
            Ok(index) => index,
            Err(status) => {
                let _ = crate::object_manager_delete_symbolic_link_exact(
                    absolute_link, canonical_id);
                refuse!(b"publish", status, tl, u64::MAX);
            }
        };
        self.obj_ns[index].bind_symbolic_link(&tbuf[..tl], canonical_id);
        // ObInsertObject grants the creator its request without a check.
        let access = NamedObjectType::SymbolicLink.creator_access(desired_access);
        if let Err(status) = self.publish_symbolic_link_handle(index, access, captured.attributes, out) {
            // Closing the last handle to a temporary link has already deleted it.
            if crate::object_manager_delete_symbolic_link_exact(absolute_link, canonical_id).is_ok() {
                self.rollback_new_namespace_object(index);
            }
            return status;
        }
        0
    }

    /// NtOpenSymbolicLinkObject(*Handle[R10]=args[0], access, *OA[R8]=args[2]).
    pub(super) unsafe fn nt_open_symbolic_link_object(
        &mut self, args: &[u64], previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let out = args[0];
        if out == 0 {
            return 0xC000_0005;
        }
        if out & 7 != 0 {
            return 0x8000_0002;
        }
        if !self.probe_event_output(out, 8) {
            return 0xC000_0005;
        }
        let opened = self.capture_named_object_attributes(args[2]).and_then(|captured| {
            let path = captured.path().ok_or(0xC000_0033u32)?;
            let caller = self.native_handle_caller(previous_mode)?;
            let (root, path) = self.native_directory_root_and_path(caller, captured.root, path)?;
            let (index, access) = self.open_named_object(OBJ_KIND_SYMBOLIC_LINK,
                nt_ulong_arg(args[1]), captured.attributes, root, path, previous_mode)?;
            self.publish_symbolic_link_handle(index, access, captured.attributes, out)
        });
        match opened {
            Ok(()) => 0,
            Err(status) => status,
        }
    }

    /// Mint a handle holding `access` and store it at `out`, or leave no handle behind.
    unsafe fn publish_symbolic_link_handle(
        &mut self, index: usize, access: u32, attributes: u32, out: u64,
    ) -> Result<(), u32> {
        let handle = self.mint_object_namespace_handle(index, access, attributes).ok_or(0xC000_009Au32)?;
        if self.xas_write_u64(out, handle) {
            return Ok(());
        }
        if let Some(pid) = self.pm_pid_for_pi(self.pi) {
            let _ = self.close_process_handle(pid, handle);
        }
        Err(0xC000_0005)
    }
}
