//! `NtRenameKey` (`references/wine/server/registry.c` `rename_key`), and what must follow a
//! renamed key: its overlay subtree and the change-notify sessions below it.

use super::*;
use crate::mutable_hive_edit_route::{EditOwner, STATUS_DEVICE_NOT_READY};
use crate::mutable_hive_prepared_edit::PreparedEdit;

const KEY_WRITE: u32 = 0x0002_0006;

impl ExecNtHandler {
    /// `NtRenameKey(KeyHandle[0], NewName[1])`. As in Wine, an unreadable or empty name is refused
    /// before the handle is looked at, and a path only after the access check.
    pub(super) unsafe fn nt_rename_key(&mut self, args: &[u64]) -> u32 {
        let name = match self.read_registry_name_checked(args[1]) {
            Ok(name) if name.is_empty() => return STATUS_INVALID_PARAMETER,
            Ok(name) => name,
            Err(status) => return status,
        };
        let key = match self.resolve_registry_key(args[0], KEY_WRITE) {
            Ok(key) => key,
            Err(status) => return status,
        };
        if !nt_hive_core::valid_key_name(&name) {
            return STATUS_INVALID_PARAMETER;
        }
        if key == MACHINE_ROOT_KEY || key == USER_ROOT_KEY {
            return STATUS_CANNOT_DELETE;
        }
        let Some(old) = self.registry_target_path(key).map(|path| nt_hive_core::canon_path(&path))
        else {
            return STATUS_INVALID_HANDLE;
        };
        let Some((parent, _)) = old.rsplit_once('\\') else {
            return STATUS_CANNOT_DELETE;
        };
        let new = nt_hive_core::canon_path(&alloc::format!("{parent}\\{name}"));
        // A volatile sibling lives in the overlay, which no hive's own check can see.
        if self.overlay.find(&new).is_some() {
            return STATUS_CANNOT_DELETE;
        }
        if self.cm_system_key_target(key).is_some() {
            return self.rename_system_key(key, &name);
        }
        if overlay_key_idx(key).is_some() {
            return self.rename_overlay_key(&old, &new);
        }
        if let Some(mutable) = self.mutable_key_handle(key) {
            return self.rename_mutable_key(key, mutable, &name);
        }
        // As in NtDeleteKey: borrowed regf keys are read-only, and CM offers neither service for
        // the volatile keys it owns outside SYSTEM.
        nt_security::STATUS_ACCESS_DENIED
    }

    unsafe fn rename_system_key(&mut self, key: KeyRef, name: &str) -> u32 {
        let retained = match crate::registry_mutation_work::retain_hosted_existing(self, key) {
            Ok(retained) => retained,
            Err(status) => return status,
        };
        let information = match retained.information() {
            Ok(information) => information,
            Err(status) => {
                retained.abort(self);
                return status;
            }
        };
        let mutation =
            nt_config_client::SystemHiveMutation::RenameKey { path: &information.path, name };
        match crate::registry_mutation_work::submit_hosted_existing(
            self, retained, information.mount_generation, mutation,
        ) {
            Ok(()) => 0x103,
            Err(status) => status,
        }
    }

    unsafe fn rename_overlay_key(&mut self, old: &str, new: &str) -> u32 {
        match self.acquire_registry_target(new) {
            Ok(sibling) => {
                self.release_registry_key_target(sibling);
                return STATUS_CANNOT_DELETE;
            }
            Err(STATUS_OBJECT_NAME_NOT_FOUND) => {}
            Err(status) => return status,
        }
        self.registry_key_renamed(old, new);
        0
    }

    unsafe fn rename_mutable_key(
        &mut self,
        key: KeyRef,
        mutable: ResolvedHiveKey,
        name: &str,
    ) -> u32 {
        if mutable.hive == HIVE_SEL_SYSTEM {
            return STATUS_INVALID_HANDLE;
        }
        let journal = match self.mutable_edit_owner() {
            EditOwner::NotReady => return STATUS_DEVICE_NOT_READY,
            EditOwner::NativeWal => {
                return match crate::mutable_hive_mutation_work::submit_hosted_rename_key(
                    self, key, mutable, name.into(),
                ) {
                    Ok(()) => 0x103,
                    Err(status) => status,
                };
            }
            EditOwner::BootWal => Self::boot_v2_rename_mutable_key,
            EditOwner::LegacyJournal => Self::journal_rename_mutable_key,
        };
        let Some(old) = self.mutable_hives.key_name(mutable) else {
            return STATUS_INVALID_HANDLE;
        };
        match journal(self, mutable, name) {
            Ok(()) => {
                self.mutable_registry_key_renamed(mutable, &old);
                0
            }
            Err(status) => status,
        }
    }

    fn boot_v2_rename_mutable_key(
        &mut self,
        key: ResolvedHiveKey,
        name: &str,
    ) -> Result<(), u32> {
        let relative = self.mutable_key_relative_path(key).ok_or(STATUS_INVALID_HANDLE)?;
        let prepared = self
            .mutable_hives
            .prepare_owned_rename_key(key.hive, key.key, &relative, name)
            .map_err(crate::mutable_hive_mutation_work::rename_key_error)?;
        self.boot_v2_journal(key.hive, PreparedEdit::RenameKey(prepared), b"rename-key")
            .map(|_| ())
    }

    /// The pre-WAL volume format: append to the hive's sidecar log, then apply.
    fn journal_rename_mutable_key(&mut self, key: ResolvedHiveKey, name: &str) -> Result<(), u32> {
        let relative = self.mutable_key_relative_path(key).ok_or(STATUS_INVALID_HANDLE)?;
        let path = self
            .mutable_hive_checkpoint_path_owned(key.hive)
            .ok_or(STATUS_INVALID_HANDLE)?;
        // The journal reports only that an edit did not apply, so learn why before it is written.
        let prepared = self
            .mutable_hives
            .prepare_owned_rename_key(key.hive, key.key, &relative, name)
            .map_err(crate::mutable_hive_mutation_work::rename_key_error)?;
        if self.mutable_hives.release_unentered_owned_rename_key(prepared).is_err() {
            return Err(STATUS_DEVICE_NOT_READY);
        }
        let hive = self.mutable_hives.hive_mut(key.hive).ok_or(STATUS_INVALID_HANDLE)?;
        let provider = crate::writable_fs::WritableHiveIoProvider::new(&path);
        nt_hive_core::HiveManager::for_live_hive(provider, hive)
            .mutate_with_live_apply(
                hive,
                nt_hive_core::HiveLogOp::RenameKey { path: &relative, name },
                |hive| hive.rename_key(key.key, name).is_ok(),
            )
            .map_err(Self::mutable_hive_journal_status)?;
        self.note_mutable_hive_journal_record(key.hive);
        Ok(())
    }

    /// `key` was published under a new name; `old` is the name it had.
    pub(crate) unsafe fn mutable_registry_key_renamed(&mut self, key: ResolvedHiveKey, old: &str) {
        let new = self.mutable_hives.key_name(key).expect("a renamed key stays mounted");
        self.registry_key_renamed(old, &new);
    }

    /// The key at `root` and everything below it were deleted.
    pub(crate) unsafe fn registry_subtree_deleted(&mut self, root: &str) {
        {
            let _durable = allocator::enter_durable();
            let _ = self.overlay.detach_subtree(&nt_hive_core::canon_path(root));
        }
        self.registry_hive_unloaded(root);
    }

    /// The key at canonical `old` is now at canonical `new`: move what is stored by name.
    pub(crate) unsafe fn registry_key_renamed(&mut self, old: &str, new: &str) {
        let _durable = allocator::enter_durable();
        if self.overlay.rename_subtree(old, new).is_err() {
            // Out of memory: the old name must stop answering even so.
            let _ = self.overlay.detach_subtree(old);
        }
        self.registry_notify_key_renamed(old, new);
    }
}
