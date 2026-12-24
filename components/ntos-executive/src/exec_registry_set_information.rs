//! `NtSetInformationKey`. `KeyWriteTimeInformation` is the class that every NT has; neither
//! ReactOS nor Wine implements the service.

use super::*;
use crate::mutable_hive_edit_route::{EditOwner, STATUS_DEVICE_NOT_READY};
use crate::mutable_hive_prepared_edit::PreparedEdit;

const KEY_SET_VALUE: u32 = 0x0002;
const KEY_WRITE_TIME_INFORMATION: u32 = 0;

impl ExecNtHandler {
    /// `NtSetInformationKey(KeyHandle[0], KeySetInformationClass[1], KeySetInformation[2],
    /// KeySetInformationLength[3])`.
    pub(super) unsafe fn nt_set_information_key(&mut self, args: &[u64]) -> u32 {
        if nt_ulong_arg(args[1]) != KEY_WRITE_TIME_INFORMATION {
            return nt_process::STATUS_INVALID_INFO_CLASS;
        }
        if nt_ulong_arg(args[3]) as usize != core::mem::size_of::<u64>() {
            return nt_process::STATUS_INFO_LENGTH_MISMATCH;
        }
        let time = match self.capture_user_u64(args[2]) {
            Ok(time) => time,
            Err(status) => return status,
        };
        let key = match self.resolve_registry_key(args[0], KEY_SET_VALUE) {
            Ok(key) => key,
            Err(status) => return status,
        };
        if self.cm_system_key_target(key).is_some() {
            return self.set_system_key_write_time(key, time);
        }
        if let Some(index) = overlay_key_idx(key) {
            return if self.overlay.set_last_write_time(index, time) {
                0
            } else {
                STATUS_INVALID_HANDLE
            };
        }
        if let Some(mutable) = self.mutable_key_handle(key) {
            return self.set_mutable_key_write_time(key, mutable, time);
        }
        // As in NtRenameKey: borrowed regf keys are read-only, and CM records no time for the
        // volatile keys it owns outside SYSTEM.
        nt_security::STATUS_ACCESS_DENIED
    }

    unsafe fn set_system_key_write_time(&mut self, key: KeyRef, time: u64) -> u32 {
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
        let mutation = nt_config_client::SystemHiveMutation::SetLastWriteTime {
            path: &information.path,
            time,
        };
        match crate::registry_mutation_work::submit_hosted_existing(
            self, retained, information.mount_generation, mutation,
        ) {
            Ok(()) => 0x103,
            Err(status) => status,
        }
    }

    unsafe fn set_mutable_key_write_time(
        &mut self,
        key: KeyRef,
        mutable: ResolvedHiveKey,
        time: u64,
    ) -> u32 {
        if mutable.hive == HIVE_SEL_SYSTEM {
            return STATUS_INVALID_HANDLE;
        }
        let result = match self.mutable_edit_owner() {
            EditOwner::NotReady => Err(STATUS_DEVICE_NOT_READY),
            EditOwner::NativeWal => {
                return match crate::mutable_hive_mutation_work::submit_hosted_last_write_time(
                    self, key, mutable, time,
                ) {
                    Ok(()) => 0x103,
                    Err(status) => status,
                };
            }
            EditOwner::BootWal => self.boot_v2_set_mutable_key_write_time(mutable, time),
            EditOwner::LegacyJournal => self.journal_set_mutable_key_write_time(mutable, time),
        };
        result.err().unwrap_or(0)
    }

    fn boot_v2_set_mutable_key_write_time(
        &mut self,
        key: ResolvedHiveKey,
        time: u64,
    ) -> Result<(), u32> {
        let relative = self.mutable_key_relative_path(key).ok_or(STATUS_INVALID_HANDLE)?;
        let prepared = self
            .mutable_hives
            .prepare_owned_last_write_time(key.hive, key.key, &relative, time)
            .map_err(crate::mutable_hive_mutation_work::last_write_time_error)?;
        self.boot_v2_journal(key.hive, PreparedEdit::LastWriteTime(prepared), b"set-write-time")
            .map(|_| ())
    }

    /// The pre-WAL volume format: append to the hive's sidecar log, then apply.
    fn journal_set_mutable_key_write_time(
        &mut self,
        key: ResolvedHiveKey,
        time: u64,
    ) -> Result<(), u32> {
        let relative = self.mutable_key_relative_path(key).ok_or(STATUS_INVALID_HANDLE)?;
        let path = self
            .mutable_hive_checkpoint_path_owned(key.hive)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let hive = self.mutable_hives.hive_mut(key.hive).ok_or(STATUS_INVALID_HANDLE)?;
        let provider = crate::writable_fs::WritableHiveIoProvider::new(&path);
        nt_hive_core::HiveManager::for_live_hive(provider, hive)
            .mutate_with_live_apply(
                hive,
                nt_hive_core::HiveLogOp::SetLastWriteTime { path: &relative, time },
                |hive| hive.set_last_write_time(key.key, time),
            )
            .map_err(Self::mutable_hive_journal_status)?;
        self.note_mutable_hive_journal_record(key.hive);
        Ok(())
    }
}
