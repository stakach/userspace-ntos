//! The links that drivers create and delete, as the processes' name table shows them (#1169).
use super::named_objects::NewObjectName;
use super::*;
use nt_io_manager::link_changes::{apply_link_changes, LinkApplied, LinkChange};
use nt_security::NamedObjectType;
use nt_user_host::ps_object_security::assign_system_named_object_security;

impl ExecNtHandler {
    /// Bring this table up to date with the links that drivers created and deleted. Every lookup
    /// by name and every listing starts here.
    pub(super) fn follow_driver_links(&mut self) {
        let io = unsafe { driver_launch::io_manager_mut() };
        if !io.has_link_changes() {
            return;
        }
        let _durable = allocator::enter_durable();
        let mut changes = io.take_link_changes();
        apply_link_changes(&mut changes, |change| match self.apply_driver_link(change) {
            Ok(()) => LinkApplied::Done,
            Err(nt_fs::STATUS_OBJECT_PATH_NOT_FOUND) => LinkApplied::NoDirectory,
            Err(nt_process::STATUS_INSUFFICIENT_RESOURCES) => LinkApplied::Blocked,
            Err(status) => {
                trace_unfollowed_link(change, status);
                LinkApplied::Done
            }
        });
        io.return_link_changes(changes);
    }

    fn apply_driver_link(&mut self, change: &LinkChange) -> Result<(), u32> {
        let (LinkChange::Created { link, .. } | LinkChange::Deleted { link }) = change;
        let link = native_object_path(link)?;
        let split = link.iter().rposition(|&byte| byte == b'\\')
            .ok_or(nt_fs::STATUS_OBJECT_NAME_INVALID)?;
        let (directory, leaf) = (&link[..split], &link[split + 1..]);
        if leaf.is_empty() || leaf.len() > OBJ_NAME_CAP {
            return Err(nt_fs::STATUS_OBJECT_NAME_INVALID);
        }
        let parent = if directory.is_empty() { 0 } else {
            self.obj_resolve(directory, 0).ok_or(nt_fs::STATUS_OBJECT_PATH_NOT_FOUND)?
        };
        let existing = self.obj_child(parent, leaf);
        let LinkChange::Created { target, object, .. } = change else {
            if let Some(index) = existing {
                self.unname_symbolic_link(index);
            }
            return Ok(());
        };
        if existing.is_some() {
            return Err(0xC000_0035); // STATUS_OBJECT_NAME_COLLISION
        }
        let target = native_object_path(target)?;
        if target.len() > OBJ_NAME_CAP {
            return Err(nt_fs::STATUS_OBJECT_NAME_INVALID);
        }
        // `IoCreateSymbolicLink` (`io/iomgr/symlink.c:23`) names SePublicDefaultSd.
        let public = nt_security::public_default_security_descriptor()?;
        let parent_descriptor = self.directory_security_descriptor(parent)?.to_vec();
        let descriptor = assign_system_named_object_security(NamedObjectType::SymbolicLink,
            &self.pm, &mut self.token_store, Some(&public), &parent_descriptor)?;
        let name = NewObjectName { parent, leaf, ignores_case: true, parent_descriptor };
        let index = self.publish_named_object(&name, OBJ_KIND_SYMBOLIC_LINK, true, descriptor)?;
        self.obj_ns[index].bind_symbolic_link(&target, object.0);
        Ok(())
    }

    /// The link's name is gone from the Object Manager. Open handles keep the link itself.
    fn unname_symbolic_link(&mut self, index: usize) {
        let entry = &mut self.obj_ns[index];
        if entry.kind != OBJ_KIND_SYMBOLIC_LINK {
            return;
        }
        let parent = core::mem::replace(&mut entry.parent, OBJ_PARENT_ANONYMOUS);
        entry.name = [0; OBJ_NAME_CAP];
        entry.name_len = 0;
        entry.permanent = false;
        if let Some(identity) = self.obj_ns.get(parent).map(|entry| entry.identity) {
            self.retire_directory_security_body(parent, identity);
        }
        if let Some(tag) = Self::object_namespace_handle_tag(OBJ_KIND_SYMBOLIC_LINK, index) {
            self.release_opaque_namespace_reference(tag);
        }
    }
}

/// This table keeps names in ASCII.
fn native_object_path(path: &nt_types::NtPath) -> Result<Vec<u8>, u32> {
    let path = path.to_unicode_string();
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(path.as_units().len())
        .map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
    for &unit in path.as_units() {
        if unit > 0x7f {
            return Err(nt_fs::STATUS_OBJECT_NAME_INVALID);
        }
        bytes.push(unit as u8);
    }
    Ok(bytes)
}

/// A driver's link that no process will see.
fn trace_unfollowed_link(change: &LinkChange, status: u32) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    if TRACED.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    let (LinkChange::Created { link, .. } | LinkChange::Deleted { link }) = change;
    print_str(b"[driver-link] not followed status=");
    print_hex(status);
    print_str(b" link=");
    for &unit in link.to_unicode_string().as_units() {
        print_str(&[if (0x20..0x7f).contains(&unit) { unit as u8 } else { b'?' }]);
    }
    print_str(b"\n");
}
