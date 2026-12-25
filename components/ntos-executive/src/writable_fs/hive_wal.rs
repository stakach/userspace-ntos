//! Strict non-SYSTEM hive-log publication through the mounted v2 sector WAL.

use super::*;
use nt_fs::{
    HiveLogWalPayload, RegistryWal, RegistryWalError,
};

#[path = "hive_wal_native.rs"]
mod native;
pub(crate) use native::*;
#[path = "hive_wal_boot.rs"]
mod boot;
pub(crate) use boot::*;

struct LogBaseline {
    path: alloc::string::String,
    file_id: u64,
    expected_len: u64,
    last_sequence: u64,
    authority: nt_fs::HiveLogBaselineAuthority,
}

impl LogBaseline {
    fn log(&self) -> nt_fs::AcknowledgedHiveLog<'_> {
        nt_fs::AcknowledgedHiveLog {
            path: &self.path, file_id: self.file_id, length: self.expected_len,
        }
    }
}

// This module uses the executive's serialized filesystem admission. The cache is only a live
// accelerator: boot validates the actual snapshot and WAL from the physical reserve again.
static mut LOG_BASELINES: alloc::vec::Vec<LogBaseline> = alloc::vec::Vec::new();

unsafe fn baselines() -> &'static mut alloc::vec::Vec<LogBaseline> {
    &mut *core::ptr::addr_of_mut!(LOG_BASELINES)
}

/// Call only after the two-slot fold and its CM acknowledgement have published the exact
/// capture. The image takes the place of the WAL records it holds.
pub(super) unsafe fn note_volume_wal_folded(fs: &nt_fs::FileSystem) {
    let image = SNAPSHOT_PUBLICATION.published_image();
    for baseline in baselines() {
        baseline.authority = baseline.authority.after_durable_fold(fs, baseline.log(), image);
    }
}

fn wal_status(error: RegistryWalError) -> u32 {
    match error {
        RegistryWalError::OutOfSpace
        | RegistryWalError::OutOfMemory
        | RegistryWalError::GenerationExhausted => nt_fs::STATUS_INSUFFICIENT_RESOURCES,
        RegistryWalError::Storage(error) => snapshot_store_error_status(error),
        RegistryWalError::InvalidGeometry
        | RegistryWalError::WrongIncarnation
        | RegistryWalError::Corrupt
        | RegistryWalError::InvalidState => nt_fs::STATUS_DATA_ERROR,
        RegistryWalError::Uncertain => nt_fs::STATUS_DEVICE_NOT_READY,
    }
}

fn block(status: u32) -> u32 {
    WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true, Ordering::Release);
    status
}

fn semantic_error(_: nt_hive_core::HiveLogReplayError) -> u32 {
    nt_fs::STATUS_DATA_ERROR
}

struct Baseline {
    file_id: u64,
    length: u64,
    last_sequence: u64,
    /// The record follows the last acknowledged one. Any other log must be read, and must be
    /// in a published image, before the record can enter the WAL.
    continues: bool,
}

fn clone_path(path: &str) -> Result<alloc::string::String, u32> {
    let mut result = alloc::string::String::new();
    result.try_reserve_exact(path.len()).map_err(|_| nt_fs::STATUS_INSUFFICIENT_RESOURCES)?;
    result.push_str(path);
    Ok(result)
}

// A refused pre-WAL cancellation retains its exact claim for a later no-effect retry, even
// if the mounted route changes before the next admission.
static mut UNADMITTED_CAPACITY: Option<nt_fs::SnapshotCapacityReservation> = None;

unsafe fn cancel_unentered_capacity(
    reservation: &mut Option<nt_fs::SnapshotCapacityReservation>,
) -> Result<(), u32> {
    let token = reservation.take().ok_or(nt_fs::STATUS_DATA_ERROR)?;
    let cancellation = match writable_fs() {
        Ok(fs) => fs.cancel_snapshot_reservation(token),
        Err(status) => Err((status, token)),
    };
    if let Err((status, token)) = cancellation {
        *reservation = Some(token);
        return Err(status);
    }
    Ok(())
}

unsafe fn defer_unadmitted_capacity(
    reservation: &mut Option<nt_fs::SnapshotCapacityReservation>,
) -> Result<(), u32> {
    let slot = &mut *core::ptr::addr_of_mut!(UNADMITTED_CAPACITY);
    if slot.is_some() || reservation.is_none() {
        return Err(nt_fs::STATUS_DATA_ERROR);
    }
    *slot = reservation.take();
    Ok(())
}

unsafe fn cancel_unadmitted_capacity(
    token: nt_fs::SnapshotCapacityReservation, status: u32,
) -> u32 {
    let mut reservation = Some(token);
    match cancel_unentered_capacity(&mut reservation) {
        Ok(()) => status,
        Err(error) => {
            if let Err(status) = defer_unadmitted_capacity(&mut reservation) {
                // Serialized admission checks the retry owner before reserving. Pin the
                // remaining charge and block if that invariant is ever violated.
                core::mem::forget(reservation);
                return block(status);
            }
            error
        }
    }
}

unsafe fn retry_unadmitted_capacity_cancel() -> Result<(), u32> {
    let slot = &mut *core::ptr::addr_of_mut!(UNADMITTED_CAPACITY);
    if slot.is_some() {
        cancel_unentered_capacity(slot)?;
    }
    Ok(())
}

/// Both mounted routes precharge an absent LOG's CREATE and its future WAL append.
unsafe fn inspect_baseline_with_reservation(
    path: &str, record: &[u8],
    reservation: &mut nt_fs::SnapshotCapacityReservation,
) -> Result<Baseline, u32> {
    // Classify before creating a missing stream. A prior anchored suffix still names its
    // original file, so replacing that file cannot silently establish a new baseline.
    let last_acknowledged = acknowledged_sequence(path)?;
    let fs = writable_fs()?;
    if fs.existing_file_id(path).is_none() {
        let created = fs.zw_create_file_reserved(reservation, path,
            nt_fs::FILE_WRITE_DATA | nt_fs::SYNCHRONIZE,
            0, 0, nt_fs::FILE_OPEN_IF, nt_fs::FILE_NON_DIRECTORY_FILE);
        if created.status != nt_fs::STATUS_SUCCESS { return Err(created.status); }
        let close = fs.zw_close(created.handle);
        if close != nt_fs::STATUS_SUCCESS { return Err(close); }
        mark_snapshot_dirty();
    }
    let fs = writable_fs()?;
    let file_id = fs.existing_file_id(path).ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let length = fs.file_len(path).ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    if let Some(last_acknowledged) = last_acknowledged {
        let (_, last_sequence) = nt_hive_core::complete_log_sequence_span_from(
            record, last_acknowledged).map_err(semantic_error)?;
        return Ok(Baseline { file_id, length, last_sequence, continues: true });
    }
    // A new or externally changed stream needs an immutable snapshot before WAL writes.
    if !published_image_holds(path)? {
        mark_snapshot_dirty();
        crate::serial_records::print_exact_line(format_args!(
            "[hive-log-image] owed file/bytes={}/{} path={}", file_id, length, path));
    }
    Ok(Baseline { file_id, length, last_sequence: 0, continues: false })
}

/// The sequence that the log's next record follows, if the log still is the file that the last
/// acknowledged record left.
unsafe fn acknowledged_sequence(path: &str) -> Result<Option<u64>, u32> {
    let fs = writable_fs()?;
    let Some(entry) = baselines().iter().find(|entry| entry.path == path) else {
        return Ok(None);
    };
    let continues = entry.authority.continues(fs, entry.log())
        .map_err(|_| block(nt_fs::STATUS_DATA_ERROR))?;
    Ok(continues.then_some(entry.last_sequence))
}

/// The published image holds this log and its hive file as they are now, so a replay can start
/// from it. What else has changed on the volume stays owed to a later image.
unsafe fn published_image_holds(path: &str) -> Result<bool, u32> {
    Ok(writable_fs()?.hive_log_unchanged_since(path, SNAPSHOT_PUBLICATION.published_image()))
}

/// Read-only preflight for a log's next record: must a new image be published before it?
unsafe fn baseline_needs_checkpoint(path: &str) -> Result<bool, u32> {
    Ok(acknowledged_sequence(path)?.is_none() && !published_image_holds(path)?)
}

unsafe fn finish_baseline(path: &str, record: &[u8], baseline: &mut Baseline) -> Result<(), u32> {
    if baseline.continues { return Ok(()); }
    let fs = writable_fs()?;
    if fs.existing_file_id(path) != Some(baseline.file_id)
        || fs.file_len(path) != Some(baseline.length) {
        return Err(block(nt_fs::STATUS_DATA_ERROR));
    }
    baseline.last_sequence = validate_first_record(fs, path, baseline.length, record)?;
    let (first, _) = nt_hive_core::complete_log_sequence_span(record)
        .map_err(semantic_error)?;
    if let Some(entry) = baselines().iter_mut().find(|entry| entry.path == path) {
        entry.file_id = baseline.file_id;
        entry.expected_len = baseline.length;
        entry.last_sequence = first - 1;
        entry.authority = nt_fs::HiveLogBaselineAuthority::Unpublished;
    } else {
        baselines().try_reserve(1).map_err(|_| nt_fs::STATUS_INSUFFICIENT_RESOURCES)?;
        baselines().push(LogBaseline { path: clone_path(path)?,
            file_id: baseline.file_id, expected_len: baseline.length,
            last_sequence: first - 1,
            authority: nt_fs::HiveLogBaselineAuthority::Unpublished });
    }
    baseline.continues = true;
    Ok(())
}

/// The journal carries the exact charge acquired before its baseline CREATE and all WAL
/// effects. A failed replay returns that token to the journal; it cannot be released or reused
/// while the durable anchor may still require this append.
unsafe fn replay_anchored_record_reserved(
    path: &str, record: &[u8], baseline: &Baseline, new_log_len: u64,
    reservation: &mut Option<nt_fs::SnapshotCapacityReservation>,
) -> Result<(), u32> {
    let fs = writable_fs().map_err(|_| block(nt_fs::STATUS_INVALID_HANDLE))?;
    let token = reservation.take().ok_or_else(|| block(nt_fs::STATUS_DATA_ERROR))?;
    let payload = HiveLogWalPayload { file_id: baseline.file_id,
        expected_log_len: baseline.length, path, record };
    if let Err((error, token)) = fs.replay_hive_log_wal_payload_reserved(token, payload) {
        *reservation = Some(token);
        return Err(block(match error {
            nt_fs::HiveLogWalReplayError::Capacity => nt_fs::STATUS_DISK_FULL,
            nt_fs::HiveLogWalReplayError::OutOfMemory =>
                nt_fs::STATUS_INSUFFICIENT_RESOURCES,
            _ => nt_fs::STATUS_DATA_ERROR,
        }));
    }
    advance_anchored_baseline(path, baseline, new_log_len)
}

unsafe fn advance_anchored_baseline(
    path: &str, baseline: &Baseline, new_log_len: u64,
) -> Result<(), u32> {
    let entry = baselines().iter_mut().find(|entry|
        entry.path == path && entry.file_id == baseline.file_id)
        .ok_or_else(|| block(nt_fs::STATUS_DATA_ERROR))?;
    entry.expected_len = new_log_len;
    entry.last_sequence = baseline.last_sequence;
    entry.authority = nt_fs::HiveLogBaselineAuthority::AnchoredSuffix;
    Ok(())
}

/// A core checkpoint carries its sequence. An installed REGF source (or an absent writable
/// primary still sourced from the installed media) starts the mutable journal at sequence zero.
fn primary_sequence(fs: &nt_fs::FileSystem, log_path: &str) -> Result<u64, u32> {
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

/// The sidecar the last acknowledged edit left is the live one and ends at the hive's live
/// sequence. The baseline advances only after the WAL marker and both anchor acknowledgements,
/// so a hive whose live sequence is the baseline's has no edit that is not durable. Reads no
/// file bytes: a flush can ask this on every call.
pub(super) unsafe fn verify_acknowledged_hive_log(
    log_path: &str,
    live_sequence: u64,
) -> Result<(), u32> {
    let fs = writable_fs()?;
    let baseline = baselines().iter().find(|entry| entry.path == log_path)
        .ok_or(nt_fs::STATUS_DATA_ERROR)?;
    if baseline.last_sequence != live_sequence
        || fs.existing_file_id(log_path) != Some(baseline.file_id)
        || fs.file_len(log_path) != Some(baseline.expected_len)
    {
        return Err(nt_fs::STATUS_DATA_ERROR);
    }
    Ok(())
}

/// Match an acknowledged hive edit to the exact live sidecar before shutdown claims that the
/// paired volume WAL covers it. The baseline advances only after the WAL marker and both anchor
/// acknowledgements; the semantic scan rejects torn or skipped records even if the file length
/// and live sequence happen to match.
pub(crate) unsafe fn verify_published_hive_log_tail(
    log_path: &str,
    live_sequence: u64,
) -> Result<(), u32> {
    verify_acknowledged_hive_log(log_path, live_sequence)?;
    let fs = writable_fs()?;
    let primary = primary_sequence(fs, log_path)?;
    let sidecar = fs.try_file_bytes_owned(log_path)?
        .ok_or(nt_fs::STATUS_DATA_ERROR)?;
    let end = nt_hive_core::complete_hive_log_end_sequence(primary, &sidecar)
        .map_err(semantic_error)?;
    if end != live_sequence {
        return Err(nt_fs::STATUS_DATA_ERROR);
    }
    Ok(())
}

pub(super) fn validate_first_record(
    fs: &nt_fs::FileSystem,
    path: &str,
    expected_log_len: u64,
    record: &[u8],
) -> Result<u64, u32> {
    let primary = primary_sequence(fs, path)?;
    let sidecar = fs.try_file_bytes_owned(path)?.ok_or(nt_fs::STATUS_OBJECT_NAME_NOT_FOUND)?;
    let prefix_len = usize::try_from(expected_log_len).map_err(|_| nt_fs::STATUS_DATA_ERROR)?;
    let prefix = sidecar.get(..prefix_len).ok_or(nt_fs::STATUS_DATA_ERROR)?;
    nt_hive_core::validate_first_hive_wal_append(primary, prefix, record)
        .map_err(semantic_error)
}
