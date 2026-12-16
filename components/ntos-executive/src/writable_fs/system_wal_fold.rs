//! Fold a CM-owned SYSTEM checkpoint into both snapshot slots before retiring its WAL epoch.
//!
//! The physical reserve and CM preparation remain installed together through every effect. A
//! failed write or an uncertain CM acknowledgement blocks later writers; boot recovery can use
//! the old folded slot until RESETTING is published.

use super::*;
use nt_fs::SnapshotBlockDevice;

#[path = "system_wal_fold/native.rs"]
pub(crate) mod native;

struct FoldWork {
    capture_epoch: Option<nt_fs::SnapshotCaptureEpoch<'static>>,
    prepared: Option<nt_config_client::PreparedSystemHiveCheckpoint>,
    lease: snapshot_storage::Lease,
    old_continuation: Option<nt_fs::RegistryWalContinuation>,
    // Keep the pre-fold proof private while either snapshot slot may be changing.
    old_pair: Option<nt_fs::VerifiedPairedWalSnapshot>,
    next_continuation: Option<nt_fs::RegistryWalContinuation>,
    next_pair: Option<nt_fs::VerifiedPairedWalSnapshot>,
    publish_prepared_after_ack: bool,
    phase: Phase,
}

type Phase = nt_hosted_runtime::RetainedSystemFoldPhase;

// An uncertain physical fold remains here until restart and boot recovery. CM retains the exact
// ACK result, so an uncertain ACK may be retried with this preparation and without replaying I/O.
static mut FOLD_WORK: Option<FoldWork> = None;
static FOLD_SETTLEMENT_TRACES: AtomicU64 = AtomicU64::new(0);
static FOLD_ADMISSION_TRACES: AtomicU64 = AtomicU64::new(0);

/// Record the admitted manifest and CM preparation before a clean pair can return without
/// starting a fold. This never acquires a lease or asks CM for a second observation.
fn trace_fold_admission(
    route: &[u8], manifest: &nt_fs::WalSnapshotManifest,
    restored_required: bool, prepared: Option<bool>, status: u32,
) {
    if FOLD_ADMISSION_TRACES.fetch_update(Ordering::AcqRel, Ordering::Acquire,
        |used| (used < 16).then_some(used + 1)).is_err() {
        return;
    }
    print_str(b"[system-wal-fold-admission] route="); print_str(route);
    print_str(b" base/high/restored-required=");
    for value in [manifest.base_serial, manifest.high_water_serial,
        u64::from(restored_required)] {
        print_str(b"/"); print_u64(value);
    }
    let cm_state: &[u8] = match prepared {
        Some(true) => b"prepared",
        Some(false) => b"clean",
        None => b"refused",
    };
    print_str(b" cm="); print_str(cm_state);
    print_str(b" status=0x"); print_hex(status); print_str(b"\n");
}

/// The physical fold can finish while its Config Manager receipt is still owned.
pub(crate) fn print_system_wal_fold_census() {
    let work = unsafe { (&*core::ptr::addr_of!(FOLD_WORK)).as_ref() };
    if let Some(work) = work {
        print_fold_settlement(b"census", work, 0);
    }
}

fn print_fold_settlement(stage: &[u8], work: &FoldWork, status: u32) {
    let sample = FOLD_SETTLEMENT_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if stage != b"census" && sample > 16 && !sample.is_power_of_two() { return; }
    print_str(b"[system-wal-fold-settlement] stage="); print_str(stage);
    print_str(b" phase="); print_str(match work.phase {
        Phase::Folding => b"folding",
        Phase::Acknowledging => b"acknowledging",
        Phase::Installing => b"installing",
        Phase::Failed => b"failed",
    });
    print_str(b" token/image-generation/cm-idle/volume-owned/status=");
    let (token, generation) = work.prepared.as_ref().map_or((0, 0), |prepared|
        (prepared.transfer_token, prepared.image_generation));
    for value in [token, generation, u64::from(crate::config_manager_channel_idle()),
        u64::from(volume_owner::owns_volume())] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b"/0x"); print_hex(status); print_str(b"\n");
}

/// One terminal observation; do not enter CM or the physical reserve while Receive is gone.
pub(crate) unsafe fn print_quiesce_owner() {
    let work = (&*core::ptr::addr_of!(FOLD_WORK)).as_ref();
    print_str(b"[quiesce-system-fold] phase=");
    print_str(match work.map(|work| work.phase) {
        None => b"absent",
        Some(Phase::Folding) => b"folding",
        Some(Phase::Acknowledging) => b"acknowledging",
        Some(Phase::Installing) => b"installing",
        Some(Phase::Failed) => b"failed",
    });
    print_str(b" lease="); print_u64(u64::from(work.is_some()));
    print_str(b" ack-pending=");
    print_u64(u64::from(work.is_some_and(|work| matches!(work.phase,
        Phase::Acknowledging | Phase::Installing))));
    print_str(b"\n");
    native::print_quiesce_owner();
}

/// The service loop must redrive this exact CM ACK before trying another reserve owner.
pub(crate) fn system_wal_fold_ack_pending() -> bool {
    unsafe { (*core::ptr::addr_of!(FOLD_WORK)).as_ref()
        .is_some_and(|work| matches!(work.phase, Phase::Acknowledging | Phase::Installing)) }
}

/// Advance only the exact fold owner after both native snapshot slots reached terminal ACK.
/// The caller has parked its physical Receive parent; this is never a general filesystem sweep.
pub(crate) unsafe fn redrive_retained_system_wal_fold_after_native_completion() -> bool {
    let Some(phase) = (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().map(|work| work.phase) else {
        return false;
    };
    let cm_channel_idle = matches!(phase, Phase::Acknowledging)
        && crate::config_manager_channel_idle();
    if !phase.can_redrive(cm_channel_idle) {
        return false;
    }
    // The retained checkpoint token and reserve remain installed on any uncertain CM receipt.
    // A later pump pass may retry only that same acknowledgement and installation.
    fold_system_wal_if_dirty().is_ok()
}

/// Borrow the retained physical lease without transferring it to a recover/rollover operation
/// whose error type does not return the device. The lease itself always stays in FOLD_WORK.
struct FoldLease<'a>(&'a mut snapshot_storage::Lease);

impl SnapshotBlockDevice for FoldLease<'_> {
    fn sector_size(&self) -> usize { self.0.sector_size() }
    fn sector_count(&self) -> u64 { self.0.sector_count() }
    fn read_sector(&mut self, lba: u64, out: &mut [u8]) -> Result<(), nt_fs::SnapshotBlockStoreError> {
        self.0.read_sector(lba, out)
    }
    fn read_sectors(&mut self, lba: u64, out: &mut [u8]) -> Result<(), nt_fs::SnapshotBlockStoreError> {
        self.0.read_sectors(lba, out)
    }
    fn write_sector(&mut self, lba: u64, data: &[u8]) -> Result<(), nt_fs::SnapshotBlockStoreError> {
        self.0.write_sector(lba, data)
    }
    fn write_sectors(&mut self, lba: u64, data: &[u8]) -> Result<(), nt_fs::SnapshotBlockStoreError> {
        self.0.write_sectors(lba, data)
    }
    fn flush(&mut self) -> Result<(), nt_fs::SnapshotBlockStoreError> { self.0.flush() }
}

fn block(status: u32) -> u32 {
    SNAPSHOT_PUBLICATION.fail_fold();
    WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true, Ordering::Release);
    WRITABLE_FS_SNAPSHOT_FAILURES.fetch_add(1, Ordering::Relaxed);
    status
}

/// Reclaim a WAL epoch only when its used region reaches three quarters of the reserve. A
/// routine CM fold advances the payload base without rewriting the whole WAL; the old typed
/// continuation still names the same anchored prefix for the next mutation.
fn needs_epoch_rollover(high_water_end_lba: u64, wal_sectors: u64) -> bool {
    high_water_end_lba != 0
        && high_water_end_lba >= wal_sectors.saturating_sub(wal_sectors / 4)
}

fn report_fold_failure(stage: &[u8], status: u32) -> u32 {
    print_str(b"[system-wal-fold] stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
    status
}

/// Background/shutdown checkpoint boundary. A clean CM observation has no image to fold.
/// An ambiguous ACK may be retried; an uncertain physical fold refuses reentry.
pub(crate) unsafe fn fold_system_wal_if_dirty() -> Result<bool, u32> {
    if volume_owner::owns_volume() { return Err(snapshot_storage::BUSY); }
    // The timer invokes this under a rewindable transient scope. CM checkpoint bytes and the
    // folded live file survive that scope; allocate every retained owner and image durably.
    let _durable = crate::allocator::enter_durable();
    if let Some(work) = (*core::ptr::addr_of!(FOLD_WORK)).as_ref() {
        return match work.phase {
            Phase::Acknowledging => acknowledge_retained(),
            Phase::Installing => install_retained(),
            Phase::Folding => Err(nt_fs::STATUS_DEVICE_NOT_READY),
            Phase::Failed => Err(nt_fs::STATUS_DEVICE_NOT_READY),
        };
    }
    match crate::fs_loader::exec_fs_mount_identity()
        .and_then(crate::fs_loader::exec_block_route_kind) {
        Some(nt_fs::BlockSourceKind::Native) => return native::fold_system_wal_native(),
        // Boot I/O is fenced during handoff. Preserve fold demand for the timer to retry
        // after the native route commits; probing a snapshot header here would poison mount.
        Some(nt_fs::BlockSourceKind::Draining) => return Err(nt_fs::STATUS_DEVICE_NOT_READY),
        Some(nt_fs::BlockSourceKind::Boot) | None => {}
    }
    ensure_mounted()?;
    if legacy_snapshot_writes_allowed() || WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire) {
        return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
    }
    let mut lease = snapshot_storage::acquire()?;
    let store = lease.store();
    let manifest = snapshot_storage::peek_wal_continuation(&mut lease)
        .map_err(|status| {
            WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true, Ordering::Release);
            report_fold_failure(b"cached-manifest", status)
        })?;
    let restored_required = SYSTEM_WAL_FOLD_REQUIRED.load(Ordering::Acquire);
    let prepared_result = if restored_required {
        // The restored suffix is durable but CM mounted its composed image clean. Keep CM's
        // exact generation and ACK token while both snapshot slots acquire that image.
        crate::config_manager_prepare_system_hive_checkpoint_for_restored_wal().map(Some)
    } else {
        crate::config_manager_prepare_system_hive_checkpoint()
    };
    let prepared = prepared_result.map_err(|status| {
        trace_fold_admission(b"boot", &manifest, restored_required, None, status as u32);
        status as u32
    })?;
    trace_fold_admission(b"boot", &manifest, restored_required, Some(prepared.is_some()), 0);
    // Other mutable hives share this physical WAL. Their records also need a two-slot fold
    // before an image checkpoint truncates a sidecar or the epoch is reclaimed.
    if prepared.is_none() && manifest.base_serial == manifest.high_water_serial {
        return Ok(false);
    }
    system_snapshot_capacity::begin_fold(prepared.as_ref().map(|checkpoint| checkpoint.image.len()))?;
    let old = snapshot_storage::take_wal_continuation(&mut lease);
    let refused = old.as_ref().err().copied();
    let (old_continuation, old_pair) = match old {
        Ok((continuation, pair, observed)) if observed == manifest => (Some(continuation), Some(pair)),
        Ok((continuation, pair, _)) => {
            core::mem::forget(continuation);
            core::mem::forget(pair);
            WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true, Ordering::Release);
            core::mem::forget(lease);
            return Err(nt_fs::STATUS_DATA_ERROR);
        }
        Err(_) => (None, None),
    };
    *core::ptr::addr_of_mut!(FOLD_WORK) = Some(FoldWork {
        capture_epoch: None,
        prepared, lease, old_continuation, old_pair, next_continuation: None,
        next_pair: None, publish_prepared_after_ack: false,
        phase: Phase::Folding,
    });
    if let Some(status) = refused {
        return Err(block(status));
    }
    mark_runtime_dirty();

    let result = fold_retained(store, manifest);
    if let Err(status) = result {
        return Err(block(report_fold_failure(b"fold-retained", status)));
    }
    (&mut *core::ptr::addr_of_mut!(FOLD_WORK)).as_mut()
        .expect("retained fold owner").phase = Phase::Acknowledging;
    acknowledge_retained()
}

unsafe fn fold_retained(
    store: nt_fs::SnapshotBlockStore,
    manifest: nt_fs::WalSnapshotManifest,
) -> Result<(), u32> {
    if volume_owner::owns_volume() { return Err(snapshot_storage::BUSY); }
    let work = (&mut *core::ptr::addr_of_mut!(FOLD_WORK))
        .as_mut().ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    let fs = (&mut *core::ptr::addr_of_mut!(EXEC_WRITABLE_FS))
        .as_mut().ok_or(nt_fs::STATUS_INVALID_HANDLE)?;

    // A CM preparation is the full post-WAL SYSTEM state. A non-SYSTEM-only epoch has no
    // SYSTEM image to replace; the frozen volume already holds its exact hive log appends.
    apply_prepared_checkpoint(fs, &mut work.prepared)?;

    let folded = nt_fs::WalSnapshotManifest {
        incarnation: manifest.incarnation,
        base_serial: manifest.high_water_serial,
        high_water_serial: manifest.high_water_serial,
        high_water_end_lba: manifest.high_water_end_lba,
    };
    // Both folded slots must contain the same CM image. Capture before the first disk write so
    // native I/O reentry cannot change the live tree between CRC and payload serialization.
    work.capture_epoch = Some(SNAPSHOT_PUBLICATION.begin_fold_capture()
        .map_err(|_| nt_fs::STATUS_INSUFFICIENT_RESOURCES)?);
    let snapshot = snapshot_capture::CapturedSnapshot::capture(&work.lease, fs)
        .map_err(|status| report_fold_failure(b"capture", status))?;
    let snapshot_bytes = snapshot.as_slice();
    let bytes = snapshot_bytes.len();
    let generation = store.commit_next_with_wal_manifest(&mut work.lease, snapshot_bytes, folded)
        .map_err(|error| report_fold_failure(b"first-snapshot", snapshot_store_error_status(error)))?;
    WRITABLE_FS_SNAPSHOT_COMMITS.fetch_add(1, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_GENERATION.store(generation, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_BYTES.store(bytes as u64, Ordering::Relaxed);
    // The second commit replaces the other slot. Both must carry the folded base before the
    // rollover can publish a RESETTING header or erase any old WAL sectors.
    let generation = store.commit_next_with_wal_manifest(&mut work.lease, snapshot_bytes, folded)
        .map_err(|error| report_fold_failure(b"second-snapshot", snapshot_store_error_status(error)))?;
    WRITABLE_FS_SNAPSHOT_COMMITS.fetch_add(1, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_GENERATION.store(generation, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_BYTES.store(bytes as u64, Ordering::Relaxed);

    drop(snapshot);
    let (start, sectors) = snapshot_storage::wal_bounds(&work.lease)?;
    if needs_epoch_rollover(manifest.high_water_end_lba, sectors) {
        let expected = nt_fs::WalSnapshotAnchor {
            incarnation: manifest.incarnation,
            serial: manifest.high_water_serial,
            end_lba: manifest.high_water_end_lba,
        };
        let borrowed = FoldLease(&mut work.lease);
        let range = nt_fs::OwnedBoundedBlockRange::new(borrowed, start, sectors)
            .map_err(|(error, _borrowed)| snapshot_store_error_status(error))?;
        let prior = work.old_continuation.take()
            .ok_or(nt_fs::STATUS_DEVICE_NOT_READY)?;
        // Boot performed the full WAL scan. The token was minted only after both headers were
        // anchored and remained bound to this exact mounted reserve until fold admission.
        let wal = match unsafe { nt_fs::RegistryWal::resume_from_continuation(range, prior, expected) } {
            Ok(wal) => wal,
            Err((_error, range, prior)) => {
                drop(range);
                work.old_continuation = Some(prior);
                return Err(nt_fs::STATUS_DATA_ERROR);
            }
        };
        let verified = wal.into_verified_device().map_err(|wal| {
            core::mem::forget(wal);
            nt_fs::STATUS_DATA_ERROR
        })?;
        let next = manifest.incarnation.checked_add(1).ok_or(nt_fs::STATUS_DATA_ERROR)?;
        let mut rollover = nt_fs::WalSnapshotEpochRollover::admit(store, verified, next)
            .map_err(|(error, _verified)| snapshot_store_error_status(error))?;
        if let Err(error) = rollover.publish_resetting() {
            core::mem::forget(rollover);
            return Err(snapshot_store_error_status(error));
        }
        if let Err(error) = rollover.finish() {
            core::mem::forget(rollover);
            return Err(snapshot_store_error_status(error));
        }
        let (_borrowed, token) = rollover.into_continuation().map_err(|rollover| {
            core::mem::forget(rollover);
            nt_fs::STATUS_DATA_ERROR
        })?;
        drop(_borrowed);
        // The rollover's completed READY/erase barriers mint the empty next-incarnation token.
        // It stays private until the exact CM checkpoint ACK has been observed.
        work.next_continuation = Some(token);
    }
    let pair = store.verify_paired_wal_snapshot(&mut work.lease)
        .map_err(snapshot_store_error_status)?;
    let token = work.next_continuation.as_ref().or(work.old_continuation.as_ref())
        .ok_or(nt_fs::STATUS_DEVICE_NOT_READY)?;
    if pair.anchor() != token.anchor() {
        return Err(nt_fs::STATUS_DATA_ERROR);
    }
    work.next_pair = Some(pair);
    Ok(())
}

fn apply_prepared_checkpoint(
    fs: &mut nt_fs::FileSystem,
    prepared: &mut Option<nt_config_client::PreparedSystemHiveCheckpoint>,
) -> Result<(), u32> {
    if let Some(prepared) = prepared.as_mut() {
        if nt_hive_core::image_len_if_valid(&prepared.image).ok()
            != Some(prepared.image.len()) { return Err(nt_fs::STATUS_DATA_ERROR); }
        let image = core::mem::take(&mut prepared.image);
        if let Err((status, image)) = replace_reserved_system_file(fs, image) {
            if let Some(image) = image { prepared.image = image; }
            return Err(status);
        }
        let log_path = alloc::format!("{}.LOG", CONFIG_SYSTEM_HIVE_PATH);
        replace_boot_file(fs, &log_path, alloc::vec::Vec::new())?;
    }
    Ok(())
}

fn replace_reserved_system_file(
    fs: &mut nt_fs::FileSystem, image: alloc::vec::Vec<u8>,
) -> Result<(), (u32, Option<alloc::vec::Vec<u8>>)> {
    let file = fs.zw_create_file(
        CONFIG_SYSTEM_HIVE_PATH,
        nt_fs::FILE_WRITE_DATA | nt_fs::SYNCHRONIZE,
        0,
        0,
        nt_fs::FILE_OPEN,
        nt_fs::FILE_NON_DIRECTORY_FILE,
    );
    if file.status != nt_fs::STATUS_SUCCESS {
        return Err((file.status, Some(image)));
    }
    let result = unsafe { system_snapshot_capacity::replace_folded(fs, file.handle, image) };
    let result = match result {
        Ok(()) => {
            let status = fs.zw_flush_buffers_file(file.handle);
            if status == nt_fs::STATUS_SUCCESS { Ok(()) } else {
                Err((status, None))
            }
        }
        Err((status, image)) => Err((status, Some(image))),
    };
    let _ = fs.zw_close(file.handle);
    result
}

/// Prepare the exact post-CM volume privately while preserving the original image for the
/// final shared-overlay publication after durable native I/O and CM acknowledgement.
fn stage_prepared_checkpoint(
    fs: &mut nt_fs::FileSystem,
    prepared: &Option<nt_config_client::PreparedSystemHiveCheckpoint>,
) -> Result<(), u32> {
    let Some(prepared) = prepared.as_ref() else { return Ok(()); };
    if nt_hive_core::image_len_if_valid(&prepared.image).ok() != Some(prepared.image.len()) {
        return Err(nt_fs::STATUS_DATA_ERROR);
    }
    let mut image = alloc::vec::Vec::new();
    image.try_reserve_exact(prepared.image.len())
        .map_err(|_| nt_fs::STATUS_INSUFFICIENT_RESOURCES)?;
    image.extend_from_slice(&prepared.image);
    replace_boot_file(fs, CONFIG_SYSTEM_HIVE_PATH, image)?;
    let log_path = alloc::format!("{}.LOG", CONFIG_SYSTEM_HIVE_PATH);
    replace_boot_file(fs, &log_path, alloc::vec::Vec::new())
}

unsafe fn acknowledge_retained() -> Result<bool, u32> {
    let work = (&*core::ptr::addr_of!(FOLD_WORK)).as_ref()
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    debug_assert!(work.phase == Phase::Acknowledging);
    print_fold_settlement(b"ack-enter", work, 0);
    if let Some(prepared) = work.prepared.as_ref() {
        if let Err(status) = crate::config_manager_acknowledge_system_hive_checkpoint(prepared) {
            print_fold_settlement(b"ack-refused", work, status as u32);
            return Err(block(status as u32));
        }
    }
    print_fold_settlement(b"ack-settled", work, 0);
    (&mut *core::ptr::addr_of_mut!(FOLD_WORK)).as_mut()
        .expect("acknowledged fold owner").phase = Phase::Installing;
    install_retained()
}

unsafe fn install_retained() -> Result<bool, u32> {
    if volume_owner::owns_volume() { return Err(snapshot_storage::BUSY); }
    let work = (&mut *core::ptr::addr_of_mut!(FOLD_WORK)).as_mut()
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
    debug_assert!(work.phase == Phase::Installing);
    if work.publish_prepared_after_ack {
        let fs = (&mut *core::ptr::addr_of_mut!(EXEC_WRITABLE_FS))
            .as_mut().ok_or(nt_fs::STATUS_INVALID_HANDLE)?;
        // CM has acknowledged the durable fold. Protected log nodes may now accept the
        // one shared-overlay replacement; this entire step runs in one outer service turn.
        fs.release_wal_log_protection_after_fold();
        if let Err(status) = apply_prepared_checkpoint(fs, &mut work.prepared) {
            // Some in-memory replacement may have happened; never replay it with a consumed
            // prepared image or release the physical lease to another writer.
            work.phase = Phase::Failed;
            return Err(block(status));
        }
        work.publish_prepared_after_ack = false;
    }
    let rollover = work.next_continuation.is_some();
    let token = if rollover {
        work.next_continuation.take()
    } else {
        work.old_continuation.take()
    }.ok_or(nt_fs::STATUS_DEVICE_NOT_READY)?;
    let pair = work.next_pair.take().ok_or(nt_fs::STATUS_DEVICE_NOT_READY)?;
    if let Err((status, token, pair)) = snapshot_storage::install_wal_continuation(&work.lease, token, pair) {
        if rollover {
            work.next_continuation = Some(token);
        } else {
            work.old_continuation = Some(token);
        }
        work.next_pair = Some(pair);
        return Err(block(status));
    }
    // The fold lease excluded native checkpoint admission, which is the only post-cutover path
    // that clears the dirty bit. Ordinary overlay mutations during native I/O mark it and remain
    // pending for a later checkpoint; journal-bearing CM mutations cannot acquire this lease.
    // Keep all such work visible after installing the folded pair.
    (&mut *core::ptr::addr_of_mut!(EXEC_WRITABLE_FS)).as_mut()
        .ok_or(nt_fs::STATUS_INVALID_HANDLE)?
        .release_wal_log_protection_after_fold();
    let capture_epoch = work.capture_epoch.take().ok_or(nt_fs::STATUS_DATA_ERROR)?;
    let folded_epoch = capture_epoch.epoch();
    let prior_clean_epoch = capture_epoch.prior_clean_published_epoch();
    if capture_epoch.publish().is_err() {
        work.phase = Phase::Failed;
        return Err(block(nt_fs::STATUS_DATA_ERROR));
    }
    hive_wal::note_volume_wal_folded(folded_epoch, prior_clean_epoch);
    if let Err(status) = system_snapshot_capacity::finish_fold() {
        work.phase = Phase::Failed;
        return Err(block(status));
    }
    print_fold_settlement(b"installed", work, 0);
    *core::ptr::addr_of_mut!(FOLD_WORK) = None;
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    crate::service_sec_image::note_system_wal_fold_complete();
    WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(false, Ordering::Release);
    Ok(true)
}
