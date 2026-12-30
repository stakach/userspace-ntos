//! Replay the journal records that were committed after the snapshot.

use alloc::vec::Vec;
use nt_fs::{OwnedBoundedBlockRange, SnapshotBlockDevice};
use nt_hive_regf::BootSystemWalSuffix;

use crate::{RecoveredDevice, RecoveryError, WAL_SECTORS, WAL_START_SECTORS};

pub(crate) struct Replayed<D> {
    pub(crate) system_log: Vec<u8>,
    pub(crate) system_suffix: Option<BootSystemWalSuffix>,
    pub(crate) device: RecoveredDevice<D>,
}

pub(crate) fn replay<D: SnapshotBlockDevice>(
    metadata: nt_fs::StoredSnapshotMetadata,
    log: Vec<u8>,
    dev: D,
    fs: &mut nt_fs::FileSystem,
    system_hive_path: &str,
    system_log_path: &str,
) -> Result<Replayed<D>, RecoveryError> {
    let nt_fs::SnapshotReadFormat::Wal { anchor, selected_base_serial } = metadata.format else {
        return Ok(Replayed {
            system_log: log, system_suffix: None, device: RecoveredDevice::Legacy(dev),
        });
    };
    let range = OwnedBoundedBlockRange::new(dev, WAL_START_SECTORS, WAL_SECTORS)
        .map_err(|(error, _dev)| RecoveryError::Snapshot(error))?;
    // SAFETY: `recover` read this anchor from the snapshot of the same device, which it owns.
    // It is the least that the journal must hold; only what follows it may be cleared.
    let mut wal = unsafe { nt_fs::RegistryWal::recover_with_floor(range, anchor) }
        .map_err(RecoveryError::Journal)?;
    if wal.state() == nt_fs::RegistryWalState::RecoveredUncommitted {
        if let Err(error) = wal.clear_recovered_tail() {
            // A failed clearing barrier owns an uncertain physical effect. Retain its device
            // so no later mount or writer can reuse it in the same boot.
            core::mem::forget(wal);
            return Err(RecoveryError::Journal(error));
        }
    }
    // The serial belongs to the physical volume, not to SYSTEM. Other hive journals can
    // interleave with legacy raw SYSTEM records, so the old SYSTEM-only concatenation would
    // feed their typed framing into CM. Authenticate the exact recovered prefix before routing
    // any record into the still-unpublished filesystem.
    let Some((incarnation, recovered_serial, _)) = wal.verified_prefix() else {
        return Err(RecoveryError::Volume(nt_fs::STATUS_DATA_ERROR));
    };
    if incarnation != anchor.incarnation
        || recovered_serial < anchor.serial
        || recovered_serial < selected_base_serial
        || wal.verified_record_end_lba(anchor.serial) != Some(anchor.end_lba)
    {
        return Err(RecoveryError::Volume(nt_fs::STATUS_DATA_ERROR));
    }
    let base = usize::try_from(selected_base_serial)
        .map_err(|_| RecoveryError::Snapshot(nt_fs::SnapshotBlockStoreError::Corrupt))?;
    let suffix = wal.records().get(base..)
        .ok_or(RecoveryError::Snapshot(nt_fs::SnapshotBlockStoreError::Corrupt))?;
    let snapshot_log_len = log.len();
    let mut verified_log = log;
    let mut first_sequence = None;
    let mut last_sequence = None;
    let mut hive_sequences: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    let mut pre_read = nt_fs::BootSystemPreRead::new(
        fs, system_hive_path, system_log_path,
    );
    for record in suffix {
        match nt_fs::decode_volume_wal_payload(&record.payload)
            .map_err(|_| RecoveryError::Volume(nt_fs::STATUS_DATA_ERROR))?
        {
            nt_fs::VolumeWalPayload::System(bytes) => {
                let span = if let Some(previous) = last_sequence {
                    nt_hive_core::complete_log_sequence_span_from(bytes, previous)
                } else {
                    nt_hive_core::complete_log_sequence_span(bytes)
                };
                let (first, last) = span.map_err(RecoveryError::Record)?;
                verified_log.try_reserve(bytes.len()).map_err(|_| {
                    RecoveryError::Volume(nt_fs::STATUS_INSUFFICIENT_RESOURCES)
                })?;
                verified_log.extend_from_slice(bytes);
                first_sequence.get_or_insert(first);
                last_sequence = Some(last);
            }
            nt_fs::VolumeWalPayload::HiveLog(payload) => {
                // The sector CRC covers the frame. Prove the contained hive record itself is
                // complete before appending it at its exact persisted file identity/offset.
                let previous = hive_sequences.iter_mut()
                    .find(|(file_id, _)| *file_id == payload.file_id);
                if let Some((_, previous_sequence)) = previous {
                    let span = nt_hive_core::complete_log_sequence_span_from(
                        payload.record, *previous_sequence,
                    ).map_err(RecoveryError::Record)?;
                    *previous_sequence = span.1;
                } else {
                    let last = validate_first_hive_record(
                        fs, payload.path, payload.expected_log_len, payload.record,
                    ).map_err(RecoveryError::Volume)?;
                    hive_sequences.try_reserve(1).map_err(|_| {
                        RecoveryError::Volume(nt_fs::STATUS_INSUFFICIENT_RESOURCES)
                    })?;
                    hive_sequences.push((payload.file_id, last));
                }
                pre_read.replay_hive_log(fs, payload)
                    .map_err(|error| RecoveryError::Volume(match error {
                        nt_fs::HiveLogWalReplayError::OutOfMemory =>
                            nt_fs::STATUS_INSUFFICIENT_RESOURCES,
                        _ => nt_fs::STATUS_DATA_ERROR,
                    }))?;
                fs.protect_wal_log(payload.path, payload.file_id)
                    .map_err(RecoveryError::Volume)?;
            }
            nt_fs::VolumeWalPayload::FileDelta(payload) => {
                // Every record in this suffix shares one sequence cursor, even when hive
                // appends or legacy SYSTEM records occur between file deltas. A failed replay
                // discards the still-unpublished volume instead of exposing partial changes.
                pre_read.replay_file_delta(fs, payload)
                    .map_err(|error| RecoveryError::Volume(match error {
                        nt_fs::FileDeltaWalReplayError::OutOfMemory =>
                            nt_fs::STATUS_INSUFFICIENT_RESOURCES,
                        _ => nt_fs::STATUS_DATA_ERROR,
                    }))?;
            }
            // No native owner can produce or admit these typed volume records yet.
            nt_fs::VolumeWalPayload::FileBasic(_)
            | nt_fs::VolumeWalPayload::FileCreate(_)
            | nt_fs::VolumeWalPayload::FileRename(_) => {
                return Err(RecoveryError::Volume(nt_fs::STATUS_DATA_ERROR));
            }
        }
    }
    let wal_suffix = first_sequence.zip(last_sequence).map(|(first_sequence, last_sequence)| {
        BootSystemWalSuffix {
            snapshot_log_len,
            first_sequence,
            last_sequence,
        }
    });
    let verified = match wal.into_verified_device() {
        Ok(verified) => verified.into_full_device(),
        Err(wal) => {
            core::mem::forget(wal);
            return Err(RecoveryError::Journal(nt_fs::RegistryWalError::InvalidState));
        }
    };
    Ok(Replayed {
        system_log: verified_log,
        system_suffix: wal_suffix,
        device: RecoveredDevice::Journaled(verified),
    })
}

/// The sequence of the hive that `log_path` belongs to: 0 if it has none.
pub fn hive_primary_sequence(fs: &nt_fs::FileSystem, log_path: &str) -> Result<u64, u32> {
    let image_path = log_path.strip_suffix(".LOG").ok_or(nt_fs::STATUS_INVALID_PARAMETER)?;
    let Some(image) = fs.try_file_bytes_owned(image_path)? else { return Ok(0); };
    if let Ok(hive) = nt_hive_core::decode_image(&image) {
        return Ok(hive.sequence);
    }
    if nt_hive_regf::RegfHive::new(&image).is_some() {
        return Ok(0);
    }
    Err(nt_fs::STATUS_DATA_ERROR)
}

/// Check a hive's first record since its snapshot against the hive and log in that snapshot.
/// Returns the record's last sequence.
pub fn validate_first_hive_record(
    fs: &nt_fs::FileSystem,
    path: &str,
    expected_log_len: u64,
    record: &[u8],
) -> Result<u64, u32> {
    let primary = hive_primary_sequence(fs, path)?;
    let sidecar = fs.try_file_bytes_owned(path)?.ok_or(nt_fs::STATUS_OBJECT_NAME_NOT_FOUND)?;
    let prefix_len = usize::try_from(expected_log_len).map_err(|_| nt_fs::STATUS_DATA_ERROR)?;
    let prefix = sidecar.get(..prefix_len).ok_or(nt_fs::STATUS_DATA_ERROR)?;
    nt_hive_core::validate_first_hive_wal_append(primary, prefix, record)
        .map_err(|_| nt_fs::STATUS_DATA_ERROR)
}
