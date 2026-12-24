//! `NtSetInformationKey` with `KeyWriteTimeInformation`: a key's explicit time, live and in its
//! retained durable form.

use super::{CellId, Hive, HiveId, HiveTransaction, MutableHiveSet, Vec, WriteStamp};
use crate::{try_encode_log_record, HiveLogOp};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastWriteTimeError {
    NotFound,
    KeyMustBeDurable,
    InsufficientResources,
    RetainedPublication,
}

/// Move-only edit. The key keeps its old time while its WAL effect is pending.
#[must_use = "the retained time requires durable publication or pre-entry release"]
#[derive(Debug)]
pub struct OwnedPreparedLastWriteTime {
    hive_id: HiveId,
    owner: u64,
    key: CellId,
    time: u64,
    stamp: WriteStamp,
    record: Vec<u8>,
    entered: bool,
}

impl OwnedPreparedLastWriteTime {
    pub fn record(&self) -> &[u8] { &self.record }
    pub fn sequence(&self) -> u64 { self.stamp.sequence }
    pub fn hive_id(&self) -> HiveId { self.hive_id }

    /// # Safety
    /// Caller must prove this exact record entered its bound physical WAL route. An uncertain
    /// entry must retain the owner and must never be treated as a pre-entry release.
    pub unsafe fn mark_entered(&mut self) { self.entered = true; }
}

impl Hive {
    /// Give `key` an explicit time, as an import or `NtSetInformationKey` does.
    pub fn set_last_write_time(&mut self, key: CellId, time: u64) -> bool {
        if self.pending_value_journal.is_some() || self.key(key).is_none() { return false; }
        if !self.is_volatile(key) { self.sequence += 1; }
        self.publish_last_write_time(key, time);
        true
    }

    fn publish_last_write_time(&mut self, key: CellId, time: u64) {
        self.mark_dirty(key);
        self.key_mut(key).expect("existing key").last_write_time = time;
    }
}

impl HiveTransaction<'_> {
    /// See [`Hive::set_last_write_time`].
    pub fn set_last_write_time(&mut self, key: CellId, time: u64) -> bool {
        if self.hive.key(key).is_none() { return false; }
        self.snapshot_cell(key);
        self.hive.set_last_write_time(key, time)
    }
}

impl MutableHiveSet {
    pub fn prepare_owned_last_write_time(
        &mut self,
        hive_id: HiveId,
        key: CellId,
        path: &str,
        time: u64,
    ) -> Result<OwnedPreparedLastWriteTime, LastWriteTimeError> {
        if self.has_retained_publication(hive_id) {
            return Err(LastWriteTimeError::RetainedPublication);
        }
        let hive = self.hives.iter().find(|(id, _)| *id == hive_id)
            .map(|(_, hive)| hive).ok_or(LastWriteTimeError::NotFound)?;
        if hive.pending_value_journal.is_some() {
            return Err(LastWriteTimeError::RetainedPublication);
        }
        if hive.open_key(path) != Some(key) {
            return Err(LastWriteTimeError::NotFound);
        }
        if hive.is_volatile(key) {
            return Err(LastWriteTimeError::KeyMustBeDurable);
        }
        let stamp = hive.next_stamp().ok_or(LastWriteTimeError::InsufficientResources)?;
        let record = try_encode_log_record(&HiveLogOp::SetLastWriteTime { path, time }, stamp)
            .map_err(|_| LastWriteTimeError::InsufficientResources)?;
        let owner = self.reserve_retained_owner()
            .ok_or(LastWriteTimeError::InsufficientResources)?;
        self.retained_value_owners.push((hive_id, owner));
        Ok(OwnedPreparedLastWriteTime {
            hive_id, owner, key, time, stamp, record, entered: false,
        })
    }

    pub fn release_unentered_owned_last_write_time(
        &mut self,
        prepared: OwnedPreparedLastWriteTime,
    ) -> Result<(), (LastWriteTimeError, OwnedPreparedLastWriteTime)> {
        let reservation = self.retained_value_owners.iter().position(|(id, owner)|
            *id == prepared.hive_id && *owner == prepared.owner);
        match reservation {
            Some(index) if !prepared.entered => {
                self.retained_value_owners.remove(index);
                Ok(())
            }
            _ => Err((LastWriteTimeError::RetainedPublication, prepared)),
        }
    }

    /// Publish after the exact WAL marker and paired anchor are durable.
    ///
    /// # Safety
    /// Caller must consume an opaque receipt binding this record and mounted hive/log identity
    /// after both anchor barriers. A sequence alone is never proof.
    pub unsafe fn publish_owned_last_write_time_unchecked(
        &mut self,
        prepared: OwnedPreparedLastWriteTime,
        durable_sequence: u64,
    ) -> Result<(), (LastWriteTimeError, OwnedPreparedLastWriteTime)> {
        let reservation = self.retained_value_owners.iter().position(|(id, owner)|
            *id == prepared.hive_id && *owner == prepared.owner);
        let hive = self.hives.iter_mut().find(|(id, _)| *id == prepared.hive_id)
            .map(|(_, hive)| hive);
        let (Some(reservation), Some(hive)) = (reservation, hive) else {
            return Err((LastWriteTimeError::RetainedPublication, prepared));
        };
        if !prepared.entered
            || prepared.stamp.sequence != durable_sequence
            || hive.sequence.checked_add(1) != Some(prepared.stamp.sequence)
            || hive.key(prepared.key).is_none()
            || hive.is_volatile(prepared.key)
        {
            return Err((LastWriteTimeError::RetainedPublication, prepared));
        }
        hive.begin_stamped(prepared.stamp);
        hive.publish_last_write_time(prepared.key, prepared.time);
        self.retained_value_owners.remove(reservation);
        Ok(())
    }
}
