//! Native symbolic-link creation (`NtCreateSymbolicLinkObject`) and its failure receipt.
use super::*;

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
        let (root_idx, path) = match self.event_root_and_path(captured.root, path) {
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
        let local = self.obj_resolve_open_link(path, root_idx);
        if let Some(index) = local {
            if self.obj_ns[index].kind != OBJ_KIND_SYMBOLIC_LINK {
                refuse!(b"local-kind", 0xC000_0024, tl, u64::MAX);
            }
            if self.obj_ns[index].target() != &tbuf[..tl] {
                refuse!(b"local-target", 0xC000_0035, tl, u64::MAX);
            }
        }
        let open_if = captured.attributes & 0x80 != 0;
        let case_insensitive = captured.attributes & 0x40 != 0;
        let (canonical_id, opened_existing) =
            match crate::object_manager_create_or_open_symbolic_link_path(
                absolute_link,
                target,
                permanent,
                open_if,
                case_insensitive,
            ) {
                Ok(result) => result,
                Err(status) => refuse!(b"canonical-create", status.raw() as u32, tl, u64::MAX),
            };
        let prior_payload = local.map(|index| self.obj_ns[index].payload);
        let index = match local {
            Some(index) => {
                if self.obj_ns[index].payload != 0
                    && self.obj_ns[index].payload != canonical_id
                {
                    if !opened_existing {
                        let _ = crate::object_manager_delete_symbolic_link_exact(
                            absolute_link,
                            canonical_id,
                        );
                    }
                    return 0xC000_0008;
                }
                index
            }
            None => match self.obj_create(
                path,
                root_idx,
                OBJ_KIND_SYMBOLIC_LINK,
                &tbuf[..tl],
                permanent || opened_existing,
            ) {
                Some(index) => index,
                None => {
                    if !opened_existing {
                        let _ = crate::object_manager_delete_symbolic_link_exact(
                            absolute_link,
                            canonical_id,
                        );
                    }
                    return 0xC000_003A;
                }
            },
        };
        self.obj_ns[index].payload = canonical_id;
        let Some(handle) = self.mint_object_namespace_handle(index, desired_access) else {
            if !opened_existing {
                if crate::object_manager_delete_symbolic_link_exact(
                    absolute_link,
                    canonical_id,
                )
                .is_ok()
                {
                    if let Some(payload) = prior_payload {
                        self.obj_ns[index].payload = payload;
                    } else {
                        self.rollback_new_namespace_object(index);
                    }
                }
            }
            return 0xC000_009A;
        };
        if !self.xas_write_u64(out, handle) {
            let closed = self
                .pm_pid_for_pi(self.pi)
                .is_some_and(|pid| self.close_process_handle(pid, handle));
            if !opened_existing && closed {
                let deleted = crate::object_manager_delete_symbolic_link_exact(
                    absolute_link,
                    canonical_id,
                )
                .is_ok();
                if deleted {
                    if let Some(payload) = prior_payload {
                        self.obj_ns[index].payload = payload;
                    } else {
                        self.rollback_new_namespace_object(index);
                    }
                }
            }
            return 0xC000_0005;
        }
        if opened_existing { 0x4000_0000 } else { 0 }
    }
}
