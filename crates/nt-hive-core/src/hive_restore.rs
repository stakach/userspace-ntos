//! The retained durable form of a restored key (`NtRestoreKey`): [`Hive::replace_subtree`] once its
//! exact log record is anchored.

use super::{CellId, Hive, HiveId, MutableHiveSet, SubtreeEditError, Vec, WriteStamp};
use crate::{decode_image, try_encode_log_record, HiveLogOp};

/// Move-only restore. The key keeps its old content while its WAL effect is pending.
#[must_use = "the retained restore requires durable publication or pre-entry release"]
pub struct OwnedPreparedRestoreKey {
    hive_id: HiveId,
    owner: u64,
    key: CellId,
    source: Hive,
    stamp: WriteStamp,
    record: Vec<u8>,
    entered: bool,
}

impl OwnedPreparedRestoreKey {
    pub fn record(&self) -> &[u8] { &self.record }
    pub fn sequence(&self) -> u64 { self.stamp.sequence }

    /// # Safety
    /// Caller must prove this exact record entered its bound physical WAL route. An uncertain
    /// entry must retain the owner and must never be treated as a pre-entry release.
    pub unsafe fn mark_entered(&mut self) { self.entered = true; }
}

impl MutableHiveSet {
    /// Prepare to give `key`, which is at `path`, the content of the hive in `image`.
    pub fn prepare_owned_restore_key(
        &mut self,
        hive_id: HiveId,
        key: CellId,
        path: &str,
        image: &[u8],
    ) -> Result<OwnedPreparedRestoreKey, SubtreeEditError> {
        if self.has_retained_publication(hive_id) {
            return Err(SubtreeEditError::RetainedPublication);
        }
        let hive = self.hives.iter().find(|(id, _)| *id == hive_id)
            .map(|(_, hive)| hive).ok_or(SubtreeEditError::NotFound)?;
        if hive.open_key(path) != Some(key) {
            return Err(SubtreeEditError::NotFound);
        }
        hive.admit_subtree_edit(key)?;
        let source = decode_image(image).map_err(|_| SubtreeEditError::Corrupt)?;
        source.admit_replacement()?;
        let stamp = hive.next_stamp().ok_or(SubtreeEditError::InsufficientResources)?;
        let record = try_encode_log_record(&HiveLogOp::RestoreSubtree { path, image }, stamp)
            .map_err(|_| SubtreeEditError::InsufficientResources)?;
        let owner = self.reserve_retained_owner().ok_or(SubtreeEditError::InsufficientResources)?;
        self.retained_value_owners.push((hive_id, owner));
        Ok(OwnedPreparedRestoreKey { hive_id, owner, key, source, stamp, record, entered: false })
    }

    pub fn release_unentered_owned_restore_key(
        &mut self,
        prepared: OwnedPreparedRestoreKey,
    ) -> Result<(), (SubtreeEditError, OwnedPreparedRestoreKey)> {
        match self.restore_reservation(&prepared) {
            Some(index) if !prepared.entered => {
                self.retained_value_owners.remove(index);
                Ok(())
            }
            _ => Err((SubtreeEditError::RetainedPublication, prepared)),
        }
    }

    /// Publish after the exact WAL marker and paired anchor are durable. Out of memory changes
    /// nothing and returns the owner, so the caller publishes again.
    ///
    /// # Safety
    /// Caller must consume an opaque receipt binding this record and mounted hive/log identity
    /// after both anchor barriers. A sequence alone is never proof.
    pub unsafe fn publish_owned_restore_key_unchecked(
        &mut self,
        prepared: OwnedPreparedRestoreKey,
        durable_sequence: u64,
    ) -> Result<(), (SubtreeEditError, OwnedPreparedRestoreKey)> {
        let reservation = self.restore_reservation(&prepared);
        let hive = self.hives.iter_mut().find(|(id, _)| *id == prepared.hive_id)
            .map(|(_, hive)| hive);
        let (Some(reservation), Some(hive)) = (reservation, hive) else {
            return Err((SubtreeEditError::RetainedPublication, prepared));
        };
        let previous = hive.stamp_at(hive.sequence);
        if !prepared.entered
            || prepared.stamp.sequence != durable_sequence
            || previous.sequence.checked_add(1) != Some(durable_sequence)
        {
            return Err((SubtreeEditError::RetainedPublication, prepared));
        }
        hive.write_time = prepared.stamp.time;
        let replaced = hive.replace_subtree(prepared.key, &prepared.source);
        if let Err(error) = replaced {
            hive.write_time = previous.time;
            return Err((error, prepared));
        }
        debug_assert_eq!(hive.sequence, durable_sequence);
        self.retained_value_owners.remove(reservation);
        Ok(())
    }

    fn restore_reservation(&self, prepared: &OwnedPreparedRestoreKey) -> Option<usize> {
        self.retained_value_owners.iter().position(|(id, owner)|
            *id == prepared.hive_id && *owner == prepared.owner)
    }
}
