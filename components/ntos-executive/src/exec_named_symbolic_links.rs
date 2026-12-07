//! Native symbolic-link creation (`NtCreateSymbolicLinkObject`) and its failure receipt.
use super::*;

impl ExecNtHandler {
    /// NtCreateSymbolicLinkObject(*Handle[R10]=args[0], access, *OA[R8]=args[2],
    /// *LinkTarget[R9]=args[3]). SmpInit creates the \?? drive-letter and device links.
    pub(super) unsafe fn nt_create_symbolic_link_object(&mut self, args: &[u64]) -> u32 {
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
        // Capture each caller buffer once, through the prepared reader, before any other work
        // (#656): a stale read of SMSS's target failed its DosDevices links.
        let transient_scope = allocator::enter_transient();
        let target16 = match self.capture_user_unicode_string16(self.pi, tgt) {
            Ok(target) => target,
            Err(status) => return status,
        };
        if target16.len() > OBJ_NAME_CAP || target16.iter().any(|unit| *unit > 0x7f) {
            return nt_fs::STATUS_OBJECT_NAME_INVALID;
        }
        let mut tbuf = [0u8; OBJ_NAME_CAP]; // keep the target's case (a device path)
        let tl = target16.len();
        for (byte, &unit) in tbuf[..tl].iter_mut().zip(&target16) {
            *byte = unit as u8;
        }
        drop(target16);
        drop(transient_scope);
        let Some(path) = captured.path() else {
            return 0xC000_0033;
        };
        let permanent = captured.attributes & OBJ_PERMANENT != 0;
        let (root_idx, path) = match self.event_root_and_path(captured.root, path) {
            Ok(resolved) => resolved,
            Err(status) => return status,
        };
        let mut absolute_link = [0u8; NAMED_OBJECT_PATH_CAP];
        let Some(absolute_link_len) =
            self.object_namespace_absolute_name_into(root_idx, path, &mut absolute_link)
        else {
            return nt_fs::STATUS_OBJECT_NAME_INVALID;
        };
        let Some(absolute_link) =
            core::str::from_utf8(&absolute_link[..absolute_link_len]).ok()
        else {
            return nt_fs::STATUS_OBJECT_NAME_INVALID;
        };
        let Some(target) = core::str::from_utf8(&tbuf[..tl]).ok() else {
            return nt_fs::STATUS_OBJECT_NAME_INVALID;
        };
        let local = self.obj_resolve_open_link(path, root_idx);
        if let Some(index) = local {
            if self.obj_ns[index].kind != OBJ_KIND_SYMBOLIC_LINK {
                return 0xC000_0024;
            }
            if self.obj_ns[index].target() != &tbuf[..tl] {
                return 0xC000_0035;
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
                Err(status) => return status.raw() as u32,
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

    /// `[symlink-create-fail]` (#656, KVM 47848798990): SMSS's DosDevices link create failed
    /// with STATUS_OBJECT_NAME_INVALID and SmpInit stopped the boot. The handler has several
    /// such exits. Re-read the caller's attributes, read-only, and recompute the root path so
    /// the receipt names which input was refused. It decides nothing.
    pub(super) unsafe fn trace_symbolic_link_failure(&mut self, args: &[u64], status: u32) {
        print_str(b"[symlink-create-fail] pi=");
        print_u64(self.pi as u64);
        print_str(b" status=0x");
        print_hex(status);
        match self.capture_named_object_attributes(args[2]) {
            Err(capture) => {
                print_str(b" capture=0x");
                print_hex(capture);
            }
            Ok(captured) => {
                print_str(b" root=0x");
                print_hex_u64(captured.root);
                print_str(b" attributes=0x");
                print_hex(captured.attributes);
                print_str(b" name=");
                match captured.path() {
                    Some(path) => print_str(path),
                    None => print_str(b"<none>"),
                }
                if let Some(path) = captured.path() {
                    match self.event_root_and_path(captured.root, path) {
                        Err(resolve) => {
                            print_str(b" resolve=0x");
                            print_hex(resolve);
                        }
                        Ok((root_index, path)) => {
                            print_str(b" root-index=");
                            print_u64(root_index as u64);
                            let mut absolute = [0u8; NAMED_OBJECT_PATH_CAP];
                            print_str(b" absolute=");
                            match self.object_namespace_absolute_name_into(
                                root_index, path, &mut absolute,
                            ) {
                                Some(length) => print_str(&absolute[..length]),
                                None => print_str(b"<none>"),
                            }
                        }
                    }
                }
            }
        }
        print_str(b" target=");
        match self.capture_user_unicode_string16(self.pi, args[3]) {
            Ok(target) => {
                for unit in target.iter() {
                    let byte = if *unit < 0x80 { *unit as u8 } else { b'?' };
                    print_str(&[byte]);
                }
            }
            Err(read) => {
                print_str(b"<0x");
                print_hex(read);
                print_str(b">");
            }
        }
        print_str(b"\n");
    }
}
