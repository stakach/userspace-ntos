//! Renaming a key in place: the live and transactional edit, and its retained durable form.
//!
//! Children, values and open handles name a key by its cell, so only the cell's name changes.
//! Contract: `references/wine/server/registry.c` `rename_key`.

use super::{CellId, Hive, HiveId, HiveTransaction, MutableHiveSet, String, Vec, WriteStamp};
use crate::{try_encode_log_record, HiveLogOp};
use alloc::collections::TryReserveError;

/// Wine's `MAX_NAME_LEN`: the longest key name, in UTF-16 units.
pub const MAX_KEY_NAME_UNITS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameKeyError {
    NotFound,
    /// Not exactly one path component of a valid length.
    InvalidName,
    /// The key has no parent, or the parent already has a subkey with this name.
    CannotRename,
    KeyMustBeDurable,
    InsufficientResources,
    RetainedPublication,
}

/// Move-only rename. The key keeps its old name while its WAL effect is pending.
#[must_use = "the retained rename requires durable publication or pre-entry release"]
#[derive(Debug)]
pub struct OwnedPreparedRenameKey {
    hive_id: HiveId,
    owner: u64,
    key: CellId,
    parent: CellId,
    name: String,
    stamp: WriteStamp,
    record: Vec<u8>,
    entered: bool,
}

impl OwnedPreparedRenameKey {
    pub fn record(&self) -> &[u8] { &self.record }
    pub fn sequence(&self) -> u64 { self.stamp.sequence }
    pub fn hive_id(&self) -> HiveId { self.hive_id }

    /// # Safety
    /// Caller must prove this exact record entered its bound physical WAL route. An uncertain
    /// entry must retain the owner and must never be treated as a pre-entry release.
    pub unsafe fn mark_entered(&mut self) { self.entered = true; }
}

/// What canonical `path` is called once the key named `old` is named `new`; `None` when it is
/// neither that key nor below it.
pub fn renamed_path(path: &str, old: &str, new: &str) -> Result<Option<String>, TryReserveError> {
    let Some(rest) = path.strip_prefix(old).filter(|rest| rest.is_empty() || rest.starts_with('\\'))
    else {
        return Ok(None);
    };
    let mut renamed = String::new();
    renamed.try_reserve_exact(new.len() + rest.len())?;
    renamed.push_str(new);
    renamed.push_str(rest);
    Ok(Some(renamed))
}

/// Whether `name` is one path component a key can be renamed to.
pub fn valid_key_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['\\', '\0'])
        && name.encode_utf16().count() <= MAX_KEY_NAME_UNITS
}

fn owned_name(name: &str) -> Result<String, RenameKeyError> {
    let mut owned = String::new();
    owned.try_reserve_exact(name.len()).map_err(|_| RenameKeyError::InsufficientResources)?;
    owned.push_str(name);
    Ok(owned)
}

impl Hive {
    /// The parent of `key`, once `name` is known to be free beneath it.
    fn rename_parent(&self, key: CellId, name: &str) -> Result<CellId, RenameKeyError> {
        let cell = self.key(key).ok_or(RenameKeyError::NotFound)?;
        if !valid_key_name(name) {
            return Err(RenameKeyError::InvalidName);
        }
        let parent = cell.parent.ok_or(RenameKeyError::CannotRename)?;
        if self.open_subkey(parent, name).is_some() {
            return Err(RenameKeyError::CannotRename);
        }
        Ok(parent)
    }

    /// Give `key` its new name at `sequence`. Allocates nothing.
    fn publish_name(&mut self, key: CellId, parent: CellId, name: String, sequence: u64) {
        for (cell, name) in [(key, Some(name)), (parent, None)] {
            if self.is_volatile(cell) {
                if let (Some(cell), Some(name)) = (self.key_mut(cell), name) { cell.name = name; }
                self.touch(cell);
                continue;
            }
            if let Some(cell) = self.key_mut(cell) {
                if let Some(name) = name { cell.name = name; }
                cell.last_write_sequence = sequence;
            }
            self.mark_dirty(cell);
        }
    }

    /// `NtRenameKey` on the live arena.
    pub fn rename_key(&mut self, key: CellId, name: &str) -> Result<(), RenameKeyError> {
        if self.pending_value_journal.is_some() {
            return Err(RenameKeyError::RetainedPublication);
        }
        let parent = self.rename_parent(key, name)?;
        let name = owned_name(name)?;
        if !self.is_volatile(key) { self.sequence += 1; }
        self.publish_name(key, parent, name, self.sequence);
        Ok(())
    }
}

impl HiveTransaction<'_> {
    pub fn rename_key(&mut self, key: CellId, name: &str) -> Result<(), RenameKeyError> {
        if self.hive.pending_value_journal.is_some() {
            return Err(RenameKeyError::RetainedPublication);
        }
        let parent = self.hive.rename_parent(key, name)?;
        self.snapshot_cell(parent);
        self.snapshot_cell(key);
        self.hive.rename_key(key, name)
    }
}

impl MutableHiveSet {
    pub fn prepare_owned_rename_key(
        &mut self,
        hive_id: HiveId,
        key: CellId,
        path: &str,
        name: &str,
    ) -> Result<OwnedPreparedRenameKey, RenameKeyError> {
        if self.has_retained_publication(hive_id) {
            return Err(RenameKeyError::RetainedPublication);
        }
        let hive = self.hives.iter().find(|(id, _)| *id == hive_id)
            .map(|(_, hive)| hive).ok_or(RenameKeyError::NotFound)?;
        if hive.pending_value_journal.is_some() {
            return Err(RenameKeyError::RetainedPublication);
        }
        if hive.open_key(path) != Some(key) {
            return Err(RenameKeyError::NotFound);
        }
        let parent = hive.rename_parent(key, name)?;
        if hive.is_volatile(key) {
            return Err(RenameKeyError::KeyMustBeDurable);
        }
        let stamp = hive.next_stamp()
            .ok_or(RenameKeyError::InsufficientResources)?;
        let record = try_encode_log_record(&HiveLogOp::RenameKey { path, name }, stamp)
            .map_err(|_| RenameKeyError::InsufficientResources)?;
        let name = owned_name(name)?;
        let owner = self.reserve_retained_owner()
            .ok_or(RenameKeyError::InsufficientResources)?;
        self.retained_value_owners.push((hive_id, owner));
        Ok(OwnedPreparedRenameKey {
            hive_id, owner, key, parent, name, stamp, record, entered: false,
        })
    }

    pub fn release_unentered_owned_rename_key(
        &mut self,
        prepared: OwnedPreparedRenameKey,
    ) -> Result<(), (RenameKeyError, OwnedPreparedRenameKey)> {
        let reservation = self.retained_value_owners.iter().position(|(id, owner)|
            *id == prepared.hive_id && *owner == prepared.owner);
        match reservation {
            Some(index) if !prepared.entered => {
                self.retained_value_owners.remove(index);
                Ok(())
            }
            _ => Err((RenameKeyError::RetainedPublication, prepared)),
        }
    }

    /// Publish after the exact WAL marker and paired anchor are durable.
    ///
    /// # Safety
    /// Caller must consume an opaque receipt binding this record and mounted hive/log identity
    /// after both anchor barriers. A sequence alone is never proof.
    pub unsafe fn publish_owned_rename_key_unchecked(
        &mut self,
        prepared: OwnedPreparedRenameKey,
        durable_sequence: u64,
    ) -> Result<(), (RenameKeyError, OwnedPreparedRenameKey)> {
        let reservation = self.retained_value_owners.iter().position(|(id, owner)|
            *id == prepared.hive_id && *owner == prepared.owner);
        let hive = self.hives.iter_mut().find(|(id, _)| *id == prepared.hive_id)
            .map(|(_, hive)| hive);
        let (Some(reservation), Some(hive)) = (reservation, hive) else {
            return Err((RenameKeyError::RetainedPublication, prepared));
        };
        if !prepared.entered
            || prepared.stamp.sequence != durable_sequence
            || hive.sequence.checked_add(1) != Some(prepared.stamp.sequence)
            || hive.is_volatile(prepared.key)
            || hive.rename_parent(prepared.key, &prepared.name) != Ok(prepared.parent)
        {
            return Err((RenameKeyError::RetainedPublication, prepared));
        }
        let OwnedPreparedRenameKey { key, parent, name, stamp, .. } = prepared;
        hive.begin_stamped(stamp);
        hive.publish_name(key, parent, name, stamp.sequence);
        self.retained_value_owners.remove(reservation);
        Ok(())
    }
}
