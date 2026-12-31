//! `NtRestoreKey`: replace a key's values and everything below it by the hive in a file that
//! `NtSaveKey` wrote.
//!
//! The whole content is one log record, so a power cut leaves either the old key or the restored
//! one. ReactOS and Wine do not implement this service; the contract is `RegRestoreKeyW`'s.

use super::*;
use crate::mutable_hive_edit_route::{EditOwner, STATUS_DEVICE_NOT_READY};
use crate::mutable_hive_mutation_work::restore_key_error;
use crate::mutable_hive_prepared_edit::PreparedEdit;
use alloc::vec::Vec;
use nt_hive_regf::SavedHiveError;

const REG_WHOLE_HIVE_VOLATILE: u32 = 1;
const REG_REFRESH_HIVE: u32 = 2;
const REG_NO_LAZY_FLUSH: u32 = 4;
const REG_FORCE_RESTORE: u32 = 8;
const FILE_READ_DATA: u32 = 0x0000_0001;
const GENERIC_READ: u32 = 0x8000_0000;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;
const STATUS_NOT_REGISTRY_FILE: u32 = 0xC000_015C;
const STATUS_REGISTRY_CORRUPT: u32 = 0xC000_014C;

static RESTORE_KEY_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

impl ExecNtHandler {
    /// `NtRestoreKey(KeyHandle[0], FileHandle[1], Flags[2])`. The privilege, not the handle's
    /// access, authorises the change.
    pub(super) unsafe fn nt_restore_key(&mut self, args: &[u64]) -> u32 {
        let flags = nt_ulong_arg(args[2]);
        const KNOWN: u32 =
            REG_WHOLE_HIVE_VOLATILE | REG_REFRESH_HIVE | REG_NO_LAZY_FLUSH | REG_FORCE_RESTORE;
        if flags & !KNOWN != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if flags & (REG_WHOLE_HIVE_VOLATILE | REG_REFRESH_HIVE) != 0 {
            // Neither a volatile hive nor a return to the last flush exists here.
            return nt_fs::STATUS_NOT_SUPPORTED;
        }
        if !self.current_token_has_privilege(nt_security::SE_RESTORE) {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
        let key = match self.resolve_registry_key(args[0], 0) {
            Ok(key) => key,
            Err(status) => return status,
        };
        let file = match self.registry_file_for(args[1], FILE_READ_DATA | GENERIC_READ) {
            Ok(file) => file,
            Err(status) => return status,
        };
        // The queued edit keeps the image after this request has ended.
        let _durable = allocator::enter_durable();
        let image = match Self::read_registry_file(file).and_then(|bytes| {
            nt_hive_regf::saved_hive_image(bytes).map_err(|error| match error {
                SavedHiveError::NotRegistryFile => STATUS_NOT_REGISTRY_FILE,
                SavedHiveError::Corrupt => STATUS_REGISTRY_CORRUPT,
                SavedHiveError::OutOfMemory => nt_fs::STATUS_INSUFFICIENT_RESOURCES,
            })
        }) {
            Ok(image) => image,
            Err(status) => {
                trace_restore_key(0, status);
                return status;
            }
        };
        let bytes = image.len();
        let status = self.restore_key_image(key, image, flags & REG_FORCE_RESTORE != 0);
        trace_restore_key(bytes, status);
        status
    }

    unsafe fn restore_key_image(&mut self, key: KeyRef, image: Vec<u8>, force: bool) -> u32 {
        if self.cm_system_key_target(key).is_some() {
            // CM knows its own open keys; volatile keys below this one may live in the overlay.
            let Some(path) = self.registry_target_path(key) else { return STATUS_INVALID_HANDLE };
            if !force && self.overlay_key_open_below(&path) {
                return STATUS_ACCESS_DENIED;
            }
            return self.restore_system_key(key, &image, force);
        }
        match self.mutable_key_handle(key) {
            Some(mutable) => self.restore_mutable_key(key, mutable, image, force),
            // As in NtDeleteKey: borrowed regf keys are read-only, and neither an overlay key nor
            // a volatile CM key has a hive that could hold the restored content.
            None => STATUS_ACCESS_DENIED,
        }
    }

    unsafe fn restore_system_key(&mut self, key: KeyRef, image: &[u8], force: bool) -> u32 {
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
        let mutation = nt_config_client::SystemHiveMutation::RestoreSubtree {
            path: &information.path, image, force,
        };
        match crate::registry_mutation_work::submit_hosted_existing(
            self, retained, information.mount_generation, mutation,
        ) {
            Ok(()) => 0x103,
            Err(status) => status,
        }
    }

    unsafe fn restore_mutable_key(
        &mut self,
        key: KeyRef,
        mutable: ResolvedHiveKey,
        image: Vec<u8>,
        force: bool,
    ) -> u32 {
        if mutable.hive == HIVE_SEL_SYSTEM {
            return STATUS_INVALID_HANDLE;
        }
        let journal = match self.mutable_edit_owner() {
            EditOwner::NotReady => return STATUS_DEVICE_NOT_READY,
            EditOwner::NativeWal => {
                return match crate::mutable_hive_mutation_work::submit_hosted_restore_key(
                    self, key, mutable, image, force,
                ) {
                    Ok(()) => 0x103,
                    Err(status) => status,
                };
            }
            EditOwner::BootWal => Self::boot_v2_restore_mutable_key,
            EditOwner::LegacyJournal => Self::journal_restore_mutable_key,
        };
        if !force && self.mutable_key_open_below(mutable) {
            return STATUS_ACCESS_DENIED;
        }
        match journal(self, mutable, &image) {
            Ok(()) => {
                self.mutable_registry_key_restored(mutable);
                0
            }
            Err(status) => status,
        }
    }

    fn boot_v2_restore_mutable_key(&mut self, key: ResolvedHiveKey, image: &[u8]) -> Result<(), u32> {
        let relative = self.mutable_key_relative_path(key).ok_or(STATUS_INVALID_HANDLE)?;
        let prepared = self
            .mutable_hives
            .prepare_owned_restore_key(key.hive, key.key, &relative, image)
            .map_err(restore_key_error)?;
        self.boot_v2_journal(key.hive, PreparedEdit::RestoreKey(prepared), b"restore-key")
            .map(|_| ())
    }

    /// The pre-WAL volume format: append to the hive's sidecar log, then apply.
    fn journal_restore_mutable_key(&mut self, key: ResolvedHiveKey, image: &[u8]) -> Result<(), u32> {
        let relative = self.mutable_key_relative_path(key).ok_or(STATUS_INVALID_HANDLE)?;
        let path = self
            .mutable_hive_checkpoint_path_owned(key.hive)
            .ok_or(STATUS_INVALID_HANDLE)?;
        // The journal reports only that an edit did not apply, so learn why before it is written.
        let prepared = self
            .mutable_hives
            .prepare_owned_restore_key(key.hive, key.key, &relative, image)
            .map_err(restore_key_error)?;
        if self.mutable_hives.release_unentered_owned_restore_key(prepared).is_err() {
            return Err(STATUS_DEVICE_NOT_READY);
        }
        let source = nt_hive_core::decode_image(image).map_err(|_| STATUS_REGISTRY_CORRUPT)?;
        let hive = self.mutable_hives.hive_mut(key.hive).ok_or(STATUS_INVALID_HANDLE)?;
        let provider = crate::writable_fs::WritableHiveIoProvider::new(&path);
        nt_hive_core::HiveManager::for_live_hive(provider, hive)
            .mutate_with_live_apply(
                hive,
                nt_hive_core::HiveLogOp::RestoreSubtree { path: &relative, image },
                |hive| hive.replace_subtree(key.key, &source).is_ok(),
            )
            .map_err(Self::mutable_hive_journal_status)?;
        self.note_mutable_hive_journal_record(key.hive);
        Ok(())
    }

    /// Whether a key below `key` is open. Its handles would name nothing after a restore.
    pub(crate) fn mutable_key_open_below(&self, key: ResolvedHiveKey) -> bool {
        let Some(hive) = self.mutable_hives.hive(key.hive) else { return false };
        let open = self.mutable_key_handles.iter().enumerate().any(|(index, entry)| {
            entry.is_some_and(|open| open.hive == key.hive && hive.is_below(open.key, key.key))
                && self.registry_target_referenced(MUTABLE_KEY_TAG | index as u32)
        });
        open || self.mutable_hives.key_name(key).is_some_and(|path| self.overlay_key_open_below(&path))
    }

    fn overlay_key_open_below(&self, path: &str) -> bool {
        self.overlay
            .keys_below(&nt_hive_core::canon_path(path))
            .any(|index| self.registry_target_referenced(OVERLAY_KEY_TAG | index as u32))
    }

    fn registry_target_referenced(&self, target: KeyRef) -> bool {
        self.pm.handle_object_reference_count(nt_process::HandleObject::RegistryKey(target)) != 0
    }

    pub(crate) unsafe fn mutable_registry_key_restored(&mut self, key: ResolvedHiveKey) {
        let path = self.mutable_hives.key_name(key).expect("a restored key stays mounted");
        self.registry_key_restored(&path);
    }

    /// The content of the key at `path` was replaced: the volatile keys below it are gone too.
    pub(crate) unsafe fn registry_key_restored(&mut self, path: &str) {
        {
            let _durable = allocator::enter_durable();
            let _ = self.overlay.detach_below(&nt_hive_core::canon_path(path));
        }
        self.registry_subtree_replaced(path);
    }
}

/// One bounded line per restore. 0x103 means the edit was queued and reports its own failure.
fn trace_restore_key(bytes: usize, status: u32) {
    if RESTORE_KEY_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    print_str(b"[restore-key] image-bytes=");
    print_u64(bytes as u64);
    print_str(b" status=");
    print_hex(status);
    print_str(b"\n");
}
