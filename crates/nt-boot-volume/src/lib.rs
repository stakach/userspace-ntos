//! What a boot does with the disk area that keeps the writable volume, before anything uses it.
//!
//! The area holds a journal and two snapshot slots. Recovery finishes an interrupted change of the
//! slots, reads the newest whole snapshot, and replays the journal records that were committed
//! after it. It runs over any block device, so a host tool can recover a recorded disk with the
//! code that the executive boots with.

#![no_std]

extern crate alloc;

mod journal;
mod layout;
mod repair;

pub use journal::{hive_primary_sequence, validate_first_hive_record};
pub use layout::{
    snapshot_store, RESERVE_SECTORS, SNAPSHOT_SECTORS, SNAPSHOT_START_SECTORS, WAL_SECTORS,
    WAL_START_SECTORS,
};

use alloc::vec::Vec;
use nt_fs::{
    FileSystem, RegistryWalError, RegistryWalVerifiedDevice, SnapshotBlockDevice,
    SnapshotBlockStoreError, StoredSnapshotMetadata,
};
use nt_hive_core::HiveLogReplayError;
use nt_hive_regf::BootSystemWalSuffix;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryError {
    /// The snapshot slots cannot be read or repaired.
    Snapshot(SnapshotBlockStoreError),
    /// The recovered volume or journal refused a step with this NT status.
    Volume(u32),
    Journal(RegistryWalError),
    /// A committed record is not the next change of its hive.
    Record(HiveLogReplayError),
    SystemPrimaryRead,
    SystemLogRead,
    /// The volume holds neither a SYSTEM hive nor a journal for one.
    SystemMissing,
}

/// The device, with what recovery proved about its journal.
pub enum RecoveredDevice<D> {
    /// A snapshot from before the volume had a journal.
    Legacy(D),
    Journaled(RegistryWalVerifiedDevice<D>),
}

pub struct RecoveredVolume<D> {
    pub fs: FileSystem,
    pub metadata: StoredSnapshotMetadata,
    pub system_primary: Option<Vec<u8>>,
    /// The snapshot's SYSTEM log followed by the SYSTEM records of the journal.
    pub system_log: Vec<u8>,
    pub system_suffix: Option<BootSystemWalSuffix>,
    pub device: RecoveredDevice<D>,
}

/// Recover the volume kept on `device`; `None` if it never held one. A repair whose outcome is
/// uncertain keeps the device for good, so that nothing else can write there before the next boot.
pub fn recover<D: SnapshotBlockDevice>(
    device: D,
    system_hive_path: &str,
) -> Result<Option<RecoveredVolume<D>>, RecoveryError> {
    let store = snapshot_store();
    let mut device = repair::finish_interrupted_change(store, device)?;
    let Some((mut fs, metadata)) =
        FileSystem::restore_volume_snapshot_with_metadata_from_store(&store, &mut device)
            .map_err(RecoveryError::Snapshot)?
    else {
        return Ok(None);
    };
    let capacity = store.payload_capacity(&device).map_err(RecoveryError::Snapshot)?;
    fs.set_snapshot_payload_capacity(capacity).map_err(RecoveryError::Volume)?;
    let system_primary = fs
        .try_file_bytes_owned(system_hive_path)
        .map_err(|_| RecoveryError::SystemPrimaryRead)?;
    let system_log_path = alloc::format!("{system_hive_path}.LOG");
    let snapshot_log = fs
        .try_file_bytes_owned(&system_log_path)
        .map_err(|_| RecoveryError::SystemLogRead)?
        .unwrap_or_default();
    let journal = journal::replay(
        metadata, snapshot_log, device, &mut fs, system_hive_path, &system_log_path,
    )?;
    fs.reconcile_unpublished_replay_snapshot().map_err(RecoveryError::Volume)?;
    if system_primary.is_none() && journal.system_log.is_empty() {
        return Err(RecoveryError::SystemMissing);
    }
    Ok(Some(RecoveredVolume {
        fs,
        metadata,
        system_primary,
        system_log: journal.system_log,
        system_suffix: journal.system_suffix,
        device: journal.device,
    }))
}
