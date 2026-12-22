//! Retained native publication of a non-SYSTEM hive log record.

use super::*;
use alloc::{string::String, vec::Vec};
use nt_fs::{
    AnchoredWalPublication, AsyncSnapshotIoKind, AsyncSnapshotRequest,
    AsyncWalIoKind, AsyncWalIoRequest, AsyncWalRefusal, AsyncWalSnapshotAnchorUpdate,
    BlockOperation, OwnedBoundedBlockRange, RecheckedPairedWalSnapshot,
    SnapshotBlockStoreError, RegistryWalState,
};
use nt_memory_manager::SectionMountId;

type Wal = RegistryWal<OwnedBoundedBlockRange<snapshot_storage::Lease>>;
type Anchor = AsyncWalSnapshotAnchorUpdate<snapshot_storage::Lease>;

enum Phase {
    Baseline { started: bool },
    Rechecking { recheck_id: u64 },
    Wal { wal: Wal, proof: RecheckedPairedWalSnapshot,
        store: nt_fs::SnapshotBlockStore,
        mount: SectionMountId, base_lba: u64, snapshot_lba: u64, entered: bool },
    Anchor { update: Anchor, store: nt_fs::SnapshotBlockStore, mount: SectionMountId,
        base_lba: u64, entered: bool },
    Ready { lease: snapshot_storage::Lease,
        anchored: Option<AnchoredWalPublication> },
    AwaitInstall { lease: snapshot_storage::Lease },
    Released,
    Failed,
}

struct Journal {
    id: u64,
    path: String,
    record: Vec<u8>,
    encoded: Vec<u8>,
    new_log_len: u64,
    baseline: Baseline,
    capacity_reservation: Option<nt_fs::SnapshotCapacityReservation>,
    phase: Phase,
    failed: Option<u32>,
    wal_entered_ever: bool,
}

static mut JOURNAL: Option<Journal> = None;
// A refused pre-WAL cancellation retains its exact claim for a later no-effect retry. Dropping
// the token would leave its FileSystem-owned charge unreachable, although it cannot be reused.
static mut UNADMITTED_CAPACITY: Option<nt_fs::SnapshotCapacityReservation> = None;

pub(crate) unsafe fn has_retained_native_hive_journal() -> bool {
    (&*core::ptr::addr_of!(JOURNAL)).is_some()
}
static mut NEXT_ID: u64 = 1;

#[derive(Clone, Copy)]
enum HiveRequest { Wal(AsyncWalIoRequest), Anchor(AsyncSnapshotRequest) }

#[must_use = "retain until exact native terminal and acknowledgement"]
pub(crate) struct HiveTicket { id: u64, request: HiveRequest }

impl HiveTicket {
    pub(crate) fn owner_id(&self) -> u64 { self.id }
    pub(crate) fn enters_wal_effect(&self) -> bool { matches!(self.request, HiveRequest::Wal(_)) }
}

/// Scheduling witness minted only when an entered physical HiveTicket has settled the
/// journal into Ready. It does not transfer the journal, its reserve, or a caller Reply.
#[must_use = "pass the exact ready journal to its retained mutation row"]
pub(crate) struct HiveJournalReady { id: u64 }

impl HiveJournalReady {
    pub(crate) fn owner_id(self) -> u64 { self.id }
}

pub(crate) struct NativeHiveJournalReceipt {
    pub(crate) id: u64,
    pub(crate) file_id: u64,
    pub(crate) expected_log_len: u64,
    pub(crate) log_path: String,
    pub(crate) anchored: AnchoredWalPublication,
}

fn clone_owned(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let mut result = Vec::new();
    result.try_reserve_exact(bytes.len()).map_err(|_| nt_fs::STATUS_INSUFFICIENT_RESOURCES)?;
    result.extend_from_slice(bytes);
    Ok(result)
}

unsafe fn cancel_unadmitted_capacity(
    token: nt_fs::SnapshotCapacityReservation, status: u32,
) -> u32 {
    let cancellation = match writable_fs() {
        Ok(fs) => fs.cancel_snapshot_reservation(token),
        Err(error) => Err((error, token)),
    };
    match cancellation {
        Ok(()) => status,
        Err((error, token)) => {
            *core::ptr::addr_of_mut!(UNADMITTED_CAPACITY) = Some(token);
            error
        }
    }
}

unsafe fn retry_unadmitted_capacity_cancel() -> Result<(), u32> {
    let slot = &mut *core::ptr::addr_of_mut!(UNADMITTED_CAPACITY);
    let Some(token) = slot.take() else { return Ok(()); };
    let cancellation = match writable_fs() {
        Ok(fs) => fs.cancel_snapshot_reservation(token),
        Err(error) => Err((error, token)),
    };
    if let Err((error, token)) = cancellation {
        *slot = Some(token);
        return Err(error);
    }
    Ok(())
}

unsafe fn restore_unentered_wal(
    mut wal: Wal, proof: RecheckedPairedWalSnapshot, status: u32,
) -> (u32, bool) {
    if wal.state() == RegistryWalState::PendingPrepare && wal.cancel_pending().is_err() {
        core::mem::forget(wal);
        core::mem::forget(proof);
        return (block(nt_fs::STATUS_DATA_ERROR), false);
    }
    let (range, continuation) = match wal.into_continuation() {
        Ok(parts) => parts,
        Err(wal) => {
            core::mem::forget(wal);
            core::mem::forget(proof);
            return (block(nt_fs::STATUS_DATA_ERROR), false);
        }
    };
    let lease = range.into_device();
    if let Err((error, continuation, pair)) =
        snapshot_storage::install_wal_continuation(&lease, continuation, proof.into_pair()) {
        core::mem::forget(lease);
        core::mem::forget(continuation);
        core::mem::forget(pair);
        return (block(error), false);
    }
    drop(lease);
    (status, true)
}

unsafe fn restore_unentered_recheck(
    lease: snapshot_storage::Lease,
    continuation: nt_fs::RegistryWalContinuation,
    proof: RecheckedPairedWalSnapshot,
    status: u32,
) -> (u32, bool) {
    if let Err((error, continuation, pair)) =
        snapshot_storage::install_wal_continuation(&lease, continuation, proof.into_pair()) {
        core::mem::forget(lease);
        core::mem::forget(continuation);
        core::mem::forget(pair);
        return (block(error), false);
    }
    drop(lease);
    (status, true)
}

/// Admit one exact record. The caller retains its prepared CM mutation until the receipt is
/// published; a BUSY result means this owner was not admitted and may be retried unchanged.
pub(crate) unsafe fn begin_native_hive_journal(path: &str, record: &[u8]) -> Result<u64, u32> {
    let _durable = crate::allocator::enter_durable();
    if (&*core::ptr::addr_of!(JOURNAL)).is_some()
        || boot::has_retained_boot_hive_journal() {
        return Err(snapshot_storage::BUSY);
    }
    ensure_mounted()?;
    retry_unadmitted_capacity_cancel()?;
    let mount = crate::fs_loader::exec_fs_mount_identity()
        .ok_or(nt_fs::STATUS_DEVICE_NOT_READY)?;
    if crate::fs_loader::exec_block_route_kind(mount) != Some(nt_fs::BlockSourceKind::Native) {
        return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
    }
    if record.is_empty() || legacy_snapshot_writes_allowed()
        || WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire) {
        return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
    }
    let path = clone_path(path)?;
    let record = clone_owned(record)?;
    let record_len = u64::try_from(record.len())
        .map_err(|_| nt_fs::STATUS_INVALID_PARAMETER)?;
    let id = *core::ptr::addr_of!(NEXT_ID);
    let next = id.checked_add(1)
        .ok_or(nt_fs::STATUS_INSUFFICIENT_RESOURCES)?;
    let mut capacity_reservation = writable_fs()?
        .reserve_snapshot_append_by_path(&path, record.len())?;
    let baseline = match inspect_baseline_with_reservation(
        &path, &record, Some(&mut capacity_reservation)) {
        Ok(baseline) => baseline,
        Err(status) => return Err(cancel_unadmitted_capacity(capacity_reservation, status)),
    };
    let new_log_len = baseline.length.checked_add(record_len)
        .ok_or(nt_fs::STATUS_INVALID_PARAMETER);
    let new_log_len = match new_log_len {
        Ok(length) => length,
        Err(status) => return Err(cancel_unadmitted_capacity(capacity_reservation, status)),
    };
    let encoded = nt_fs::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: baseline.file_id, expected_log_len: baseline.length,
        path: &path, record: &record,
    }).map_err(|error| match error {
        nt_fs::VolumeWalPayloadError::OutOfMemory => nt_fs::STATUS_INSUFFICIENT_RESOURCES,
        _ => nt_fs::STATUS_INVALID_PARAMETER,
    });
    let encoded = match encoded {
        Ok(encoded) => encoded,
        Err(status) => return Err(cancel_unadmitted_capacity(capacity_reservation, status)),
    };
    let protected = writable_fs()
        .and_then(|fs| fs.protect_wal_log(&path, baseline.file_id));
    if let Err(status) = protected {
        return Err(cancel_unadmitted_capacity(capacity_reservation, status));
    }
    *core::ptr::addr_of_mut!(NEXT_ID) = next;
    *core::ptr::addr_of_mut!(JOURNAL) = Some(Journal { id, path, record, encoded,
        new_log_len, baseline, capacity_reservation: Some(capacity_reservation),
        phase: Phase::Baseline { started: false }, failed: None,
        wal_entered_ever: false });
    Ok(id)
}

pub(crate) unsafe fn poll_native_hive_journal(id: u64)
    -> Result<Option<NativeHiveJournalReceipt>, u32>
{
    let _durable = crate::allocator::enter_durable();
    let slot = &mut *core::ptr::addr_of_mut!(JOURNAL);
    let Some(journal) = slot.as_mut() else { return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST); };
    if journal.id != id { return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST); }
    if let Some(status) = journal.failed { return Err(status); }
    match &mut journal.phase {
        Phase::Baseline { started } => {
            // This hive and SYSTEM share the volume WAL. Seal the SYSTEM batch before
            // trying to acquire its recheck owner, retaining this journal on BUSY.
            match super::system_wal_batch_native::request_drain_if_active() {
                Ok(()) => {}
                Err(status) if status == snapshot_storage::BUSY => return Ok(None),
                Err(status) => return Err(status),
            }
            if journal.baseline.needs_checkpoint {
                if !*started { *started = true; }
                match super::native_checkpoint::checkpoint_dirty_native() {
                    Ok(_) => finish_baseline(&journal.path, &journal.record,
                        &mut journal.baseline)?,
                    Err(status) if status == snapshot_storage::BUSY => return Ok(None),
                    Err(status) => return Err(status),
                }
            }
            let recheck_id = match snapshot_storage::begin_wal_continuation_recheck() {
                Ok(id) => id,
                Err(status) if status == snapshot_storage::BUSY => return Ok(None),
                Err(status) => return Err(status),
            };
            journal.phase = Phase::Rechecking { recheck_id };
        }
        Phase::Rechecking { recheck_id } => {
            let recheck_id = *recheck_id;
            let (lease, continuation, proof) = match
                snapshot_storage::take_rechecked_wal_continuation(recheck_id) {
                Ok(Some(parts)) => parts,
                Ok(None) => return Ok(None),
                Err(status) => {
                    if snapshot_storage::recheck_was_aborted_no_effect(recheck_id) {
                        journal.phase = Phase::Released;
                    }
                    journal.failed = Some(status);
                    return Err(status);
                }
            };
            if let Err(status) = proof.check_named_hive_replay_capacity(
                &lease, &continuation, journal.record.len(),
            ) {
                let (status, restored) = restore_unentered_recheck(
                    lease, continuation, proof, status);
                journal.phase = if restored { Phase::Released } else { Phase::Failed };
                journal.failed = Some(status);
                return Err(status);
            }
            let mount = *lease.identity();
            let store = lease.store();
            // Anchor requests already carry store-relative-to-reserve LBAs.
            let snapshot_lba = match snapshot_storage::physical_lba(&lease, 0) {
                Ok(lba) => lba,
                Err(status) => {
                    let (status, restored) = restore_unentered_recheck(
                        lease, continuation, proof, status);
                    journal.phase = if restored { Phase::Released } else { Phase::Failed };
                    journal.failed = Some(status);
                    return Err(block(status));
                }
            };
            let base_lba = match snapshot_storage::physical_lba(&lease,
                snapshot_storage::WAL_START_SECTORS) {
                Ok(lba) => lba,
                Err(status) => {
                    let (status, restored) = restore_unentered_recheck(
                        lease, continuation, proof, status);
                    journal.phase = if restored { Phase::Released } else { Phase::Failed };
                    journal.failed = Some(status);
                    return Err(status);
                }
            };
            let anchored = proof.anchor();
            let range = match snapshot_storage::owned_wal_region(lease) {
                Ok(range) => range,
                Err((status, lease)) => {
                    let (status, restored) = restore_unentered_recheck(
                        lease, continuation, proof, status);
                    journal.phase = if restored { Phase::Released } else { Phase::Failed };
                    journal.failed = Some(status);
                    return Err(status);
                }
            };
            let mut wal = match RegistryWal::resume_from_continuation(range, continuation, anchored) {
                Ok(wal) => wal,
                Err((error, range, continuation)) => {
                    let (status, restored) = restore_unentered_recheck(
                        range.into_device(), continuation, proof, wal_status(error));
                    journal.phase = if restored { Phase::Released } else { Phase::Failed };
                    journal.failed = Some(status);
                    return Err(status);
                }
            };
            if let Err(error) = wal.begin(core::mem::take(&mut journal.encoded)) {
                let (status, restored) = restore_unentered_wal(wal, proof, wal_status(error));
                journal.phase = if restored { Phase::Released } else { Phase::Failed };
                journal.failed = Some(status);
                return Err(status);
            }
            if let Err(error) = wal.start_async_prepare() {
                let (status, restored) = restore_unentered_wal(wal, proof, wal_status(error));
                journal.phase = if restored { Phase::Released } else { Phase::Failed };
                journal.failed = Some(status);
                return Err(status);
            }
            journal.phase = Phase::Wal { wal, proof, store, mount, base_lba,
                snapshot_lba, entered: false };
        }
        Phase::Ready { .. } => {
            let log_path = clone_path(&journal.path)?;
            let Phase::Ready { lease, anchored } = core::mem::replace(&mut journal.phase,
                Phase::Failed) else { unreachable!() };
            let anchored = anchored.ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
            journal.phase = Phase::AwaitInstall { lease };
            return Ok(Some(NativeHiveJournalReceipt { id, file_id: journal.baseline.file_id,
                expected_log_len: journal.baseline.length,
                log_path, anchored }));
        }
        Phase::Wal { .. } | Phase::Anchor { .. } | Phase::AwaitInstall { .. } => {}
        Phase::Released | Phase::Failed => return Err(nt_fs::STATUS_DEVICE_NOT_READY),
    }
    Ok(None)
}

pub(crate) unsafe fn native_hive_journal_has_entered_wal(id: u64) -> bool {
    (&*core::ptr::addr_of!(JOURNAL)).as_ref()
        .is_some_and(|journal| journal.id == id && journal.wal_entered_ever)
}

/// Release a purely local admission before the reserve has transferred to this journal.
/// A header recheck or later phase still owns the physical reserve and cannot be erased by a
/// failed caller reply, even when no WAL write has entered yet.
pub(crate) unsafe fn abort_unentered_native_hive_journal(id: u64) -> Result<(), u32> {
    let slot = &mut *core::ptr::addr_of_mut!(JOURNAL);
    let journal = slot.as_mut().ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    if journal.id != id || journal.wal_entered_ever {
        return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
    }
    if !matches!(journal.phase, Phase::Baseline { .. } | Phase::Released) {
        return Err(snapshot_storage::BUSY);
    }
    let token = journal.capacity_reservation.take()
        .ok_or(nt_fs::STATUS_DATA_ERROR)?;
    let cancellation = match writable_fs() {
        Ok(fs) => fs.cancel_snapshot_reservation(token),
        Err(status) => Err((status, token)),
    };
    if let Err((status, token)) = cancellation {
        journal.capacity_reservation = Some(token);
        return Err(status);
    }
    *slot = None;
    Ok(())
}

/// Journal `id` has a header recheck, WAL or anchor command to enter or settle.
pub(crate) unsafe fn native_hive_journal_io_active(id: u64) -> bool {
    (&*core::ptr::addr_of!(JOURNAL)).as_ref().is_some_and(|journal| journal.id == id
        && journal.failed.is_none()
        && matches!(journal.phase, Phase::Rechecking { .. } | Phase::Wal { .. } | Phase::Anchor { .. }))
}

/// Claim the next command of exactly journal `id`: its header recheck read, or its next WAL or
/// anchor command. A nested frame whose provider waits on this journal drives it this way.
pub(crate) unsafe fn claim_native_hive_io_for(id: u64)
    -> Option<super::native_snapshot_io::SnapshotClaim>
{
    let journal = (&*core::ptr::addr_of!(JOURNAL)).as_ref()?;
    if journal.id != id || journal.failed.is_some() { return None; }
    if let Phase::Rechecking { recheck_id } = journal.phase {
        return snapshot_storage::claim_storage_io_for(recheck_id);
    }
    claim_next_native_hive_io().map(|(ticket, mount, operation, input)|
        super::native_snapshot_io::SnapshotClaim::from_hive(mount, operation, input, ticket))
}

pub(crate) unsafe fn claim_next_native_hive_io()
    -> Option<(HiveTicket, SectionMountId, BlockOperation, Vec<u8>)>
{
    let _durable = crate::allocator::enter_durable();
    let journal = (&mut *core::ptr::addr_of_mut!(JOURNAL)).as_mut()?;
    if journal.failed.is_some() { return None; }
    match &mut journal.phase {
        Phase::Wal { wal, mount, base_lba, entered, .. } => {
            if *entered { return None; }
            if !wal.async_active() && wal.state() == RegistryWalState::Prepared {
                if let Err(error) = wal.start_async_commit() {
                    journal.failed = Some(block(wal_status(error)));
                    return None;
                }
            }
            let request = match wal.enter_next_async() {
                Ok(Some(request)) => request,
                Ok(None) => return None,
                Err(error) => { journal.failed = Some(block(wal_status(error))); return None; }
            };
            let operation = match request.kind {
                AsyncWalIoKind::Flush => BlockOperation::Flush,
                AsyncWalIoKind::Write => {
                    let sectors = u32::try_from(request.bytes / 512).unwrap_or(0);
                    if request.bytes != sectors as usize * 512
                        || !snapshot_storage::wal_request_fits(request.lba, u64::from(sectors)) {
                        let _ = wal.release_unentered_async(request);
                        journal.failed = Some(block(nt_fs::STATUS_INVALID_PARAMETER));
                        return None;
                    }
                    let Some(lba) = base_lba.checked_add(request.lba) else {
                        let _ = wal.release_unentered_async(request);
                        journal.failed = Some(block(nt_fs::STATUS_INVALID_PARAMETER));
                        return None;
                    };
                    BlockOperation::Write { lba, sectors }
                }
            };
            let input = match wal.async_write_bytes(request) {
                Some(bytes) => match clone_owned(bytes) {
                    Ok(input) => input,
                    Err(_) => { let _ = wal.release_unentered_async(request); return None; }
                },
                None => Vec::new(),
            };
            Some((HiveTicket { id: journal.id, request: HiveRequest::Wal(request) },
                *mount, operation, input))
        }
        Phase::Anchor { update, store, mount, base_lba, entered } => {
            if *entered { return None; }
            let request = match update.enter_next() {
                Ok(Some(request)) => request,
                Ok(None) => return None,
                Err(_) => { journal.failed = Some(block(nt_fs::STATUS_DEVICE_NOT_READY));
                    return None; }
            };
            let operation = match request.kind {
                AsyncSnapshotIoKind::Flush => BlockOperation::Flush,
                AsyncSnapshotIoKind::Write => {
                    let sectors = u32::try_from(request.bytes / 512).unwrap_or(0);
                    if request.bytes != sectors as usize * 512
                        || !store.contains_sector_range(request.lba, u64::from(sectors)) {
                        let _ = update.release_unentered(request);
                        journal.failed = Some(block(nt_fs::STATUS_INVALID_PARAMETER));
                        return None;
                    }
                    let Some(lba) = base_lba.checked_add(request.lba) else {
                        let _ = update.release_unentered(request);
                        journal.failed = Some(block(nt_fs::STATUS_INVALID_PARAMETER));
                        return None;
                    };
                    BlockOperation::Write { lba, sectors }
                }
                AsyncSnapshotIoKind::Read => {
                    let _ = update.release_unentered(request);
                    journal.failed = Some(block(nt_fs::STATUS_INVALID_DEVICE_REQUEST));
                    return None;
                }
            };
            let input = match update.write_bytes(request) {
                Some(bytes) => match clone_owned(bytes) {
                    Ok(input) => input,
                    Err(_) => { let _ = update.release_unentered(request); return None; }
                },
                None => Vec::new(),
            };
            Some((HiveTicket { id: journal.id, request: HiveRequest::Anchor(request) },
                *mount, operation, input))
        }
        _ => None,
    }
}

pub(crate) unsafe fn mark_native_hive_io_entered(ticket: &HiveTicket) -> Result<(), u32> {
    let journal = (&mut *core::ptr::addr_of_mut!(JOURNAL)).as_mut()
        .ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    if journal.id != ticket.id { return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST); }
    match (&mut journal.phase, ticket.request) {
        (Phase::Wal { wal, entered, .. }, HiveRequest::Wal(request)) if !*entered => {
            wal.mark_entered_async(request).map_err(wal_status)?;
            *entered = true;
            journal.wal_entered_ever = true;
            Ok(())
        }
        (Phase::Anchor { update, entered, .. }, HiveRequest::Anchor(request))
            if !*entered && update.pending() == Some(request) => {
            *entered = true;
            Ok(())
        }
        _ => Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST),
    }
}

pub(crate) unsafe fn release_unentered_native_hive_io(ticket: HiveTicket) -> Result<(), u32> {
    let journal = (&mut *core::ptr::addr_of_mut!(JOURNAL)).as_mut()
        .ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    if journal.id != ticket.id { return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST); }
    match (&mut journal.phase, ticket.request) {
        (Phase::Wal { wal, entered, .. }, HiveRequest::Wal(request)) if !*entered =>
            wal.release_unentered_async(request).map_err(wal_status),
        (Phase::Anchor { update, entered, .. }, HiveRequest::Anchor(request)) if !*entered =>
            update.release_unentered(request).map_err(|_| nt_fs::STATUS_INVALID_DEVICE_REQUEST),
        _ => Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST),
    }
}

pub(crate) unsafe fn refuse_unentered_native_hive_io(
    ticket: HiveTicket, status: nt_status::NtStatus,
) -> Result<(), u32> {
    let slot = &mut *core::ptr::addr_of_mut!(JOURNAL);
    let journal = slot.as_mut()
        .ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    if journal.id != ticket.id { return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST); }
    let mut restore_no_effect = false;
    match (&mut journal.phase, ticket.request) {
        (Phase::Wal { wal, entered, .. }, HiveRequest::Wal(request)) if !*entered => {
            match wal.refuse_unentered_async(request).map_err(wal_status)? {
                AsyncWalRefusal::NoEffect => restore_no_effect = true,
                AsyncWalRefusal::RetainedEffects => {
                    journal.failed = Some(block(status.0 as u32));
                }
            }
        }
        (Phase::Anchor { update, entered, .. }, HiveRequest::Anchor(request)) if !*entered => {
            // Earlier WAL marker and possibly the first anchor already crossed native ACK.
            // Retire only this unentered request; keep the exact update and reserve pinned.
            update.release_unentered(request)
                .map_err(|_| nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
            journal.failed = Some(block(status.0 as u32));
        }
        _ => return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST),
    }
    if restore_no_effect {
        let Phase::Wal { wal, proof, .. } =
            core::mem::replace(&mut journal.phase, Phase::Failed) else { unreachable!() };
        let (settled, restored) = restore_unentered_wal(wal, proof, status.0 as u32);
        journal.phase = if restored { Phase::Released } else { Phase::Failed };
        journal.failed = Some(settled);
    }
    Ok(())
}

pub(crate) unsafe fn complete_native_hive_io(
    ticket: HiveTicket, result: Result<&[u8], nt_status::NtStatus>,
) -> Result<(super::super::native_snapshot_io::SnapshotCompletion,
    Option<HiveJournalReady>), u32> {
    let id = ticket.id;
    let completion = complete_native_hive_io_inner(ticket, result)?;
    // Wal and Anchor have an autonomous next-command claim. The mutation row can collect
    // a receipt only in Ready, so an intermediate physical step needs no row wake.
    let ready = matches!(&completion, super::super::native_snapshot_io::SnapshotCompletion::Settled)
        && (&*core::ptr::addr_of!(JOURNAL)).as_ref().is_some_and(|journal|
            journal.id == id && matches!(&journal.phase, Phase::Ready { .. }));
    Ok((completion, ready.then_some(HiveJournalReady { id })))
}

unsafe fn complete_native_hive_io_inner(
    ticket: HiveTicket, result: Result<&[u8], nt_status::NtStatus>,
) -> Result<super::super::native_snapshot_io::SnapshotCompletion, u32> {
    use super::super::native_snapshot_io::SnapshotCompletion;
    let _durable = crate::allocator::enter_durable();
    let journal = (&mut *core::ptr::addr_of_mut!(JOURNAL)).as_mut()
        .ok_or(nt_fs::STATUS_INVALID_DEVICE_REQUEST)?;
    if journal.id != ticket.id { return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST); }
    match (&mut journal.phase, ticket.request) {
        (Phase::Wal { wal, entered, .. }, HiveRequest::Wal(request)) if *entered => {
            let effect = match result {
                Ok(bytes) if bytes.is_empty() => Ok(()),
                _ => Err(SnapshotBlockStoreError::Io),
            };
            if let Err(error) = wal.complete_async(request, effect) {
                if error == nt_fs::RegistryWalError::InvalidState {
                    return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
                }
                journal.failed = Some(block(wal_status(error)));
                return Ok(SnapshotCompletion::Failed(journal.failed.unwrap()));
            }
            *entered = false;
            if wal.async_active() || wal.state() != RegistryWalState::Ready { return Ok(SnapshotCompletion::Settled); }
            let Phase::Wal { wal, proof, store, mount, snapshot_lba, .. } =
                core::mem::replace(&mut journal.phase, Phase::Failed) else { unreachable!() };
            let verified = match wal.into_verified_device() {
                Ok(verified) => verified.into_full_device(),
                Err(wal) => { core::mem::forget(wal); core::mem::forget(proof);
                    return Ok(SnapshotCompletion::Failed(block(nt_fs::STATUS_DATA_ERROR))); }
            };
            let update = match AsyncWalSnapshotAnchorUpdate::admit_verified_wal_pair(
                store, verified, proof) {
                Ok(update) => update,
                Err((error, verified, proof)) => {
                    core::mem::forget(verified);
                    core::mem::forget(proof);
                    return Ok(SnapshotCompletion::Failed(block(snapshot_store_error_status(error))));
                }
            };
            journal.phase = Phase::Anchor { update, store, mount,
                base_lba: snapshot_lba, entered: false };
            Ok(SnapshotCompletion::Settled)
        }
        (Phase::Anchor { update, entered, .. }, HiveRequest::Anchor(request)) if *entered => {
            if update.pending() != Some(request) {
                return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
            }
            let settled = matches!(result, Ok(bytes) if bytes.is_empty());
            if update.complete(request, settled).is_err() {
                journal.failed = Some(block(nt_fs::STATUS_DEVICE_NOT_READY));
                return Ok(SnapshotCompletion::Failed(journal.failed.unwrap()));
            }
            *entered = false;
            if !update.is_done() { return Ok(SnapshotCompletion::Settled); }
            let Phase::Anchor { update, .. } =
                core::mem::replace(&mut journal.phase, Phase::Failed) else { unreachable!() };
            let (lease, anchored) = match update.into_anchored_publication() {
                Ok(parts) => parts,
                Err(update) => { core::mem::forget(update);
                    return Ok(SnapshotCompletion::Failed(block(nt_fs::STATUS_DATA_ERROR))); }
            };
            if let Err(status) = replay_anchored_record_reserved(&journal.path, &journal.record,
                &journal.baseline, journal.new_log_len, &mut journal.capacity_reservation) {
                core::mem::forget(lease);
                core::mem::forget(anchored);
                return Ok(SnapshotCompletion::Failed(status));
            }
            journal.phase = Phase::Ready { lease, anchored: Some(anchored) };
            Ok(SnapshotCompletion::Settled)
        }
        _ => Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST),
    }
}

pub(crate) unsafe fn install_native_hive_publication(
    id: u64, continuation: nt_fs::RegistryWalContinuation,
    pair: nt_fs::VerifiedPairedWalSnapshot,
) -> Result<(), (u32, nt_fs::RegistryWalContinuation, nt_fs::VerifiedPairedWalSnapshot)> {
    let slot = &mut *core::ptr::addr_of_mut!(JOURNAL);
    let Some(journal) = slot.as_ref() else {
        return Err((nt_fs::STATUS_INVALID_DEVICE_REQUEST, continuation, pair));
    };
    if journal.id != id { return Err((nt_fs::STATUS_INVALID_DEVICE_REQUEST, continuation, pair)); }
    let Phase::AwaitInstall { lease } = &journal.phase else {
        return Err((nt_fs::STATUS_INVALID_DEVICE_REQUEST, continuation, pair));
    };
    if journal.capacity_reservation.is_some() {
        return Err((block(nt_fs::STATUS_DATA_ERROR), continuation, pair));
    }
    if let Err((status, continuation, pair)) =
        snapshot_storage::install_wal_continuation(lease, continuation, pair) {
        return Err((block(status), continuation, pair));
    }
    let Some(Journal { phase: Phase::AwaitInstall { lease }, record, .. }) = slot.take()
        else { unreachable!("checked installed hive WAL owner") };
    drop(lease);
    OVERLAY_WRITES.fetch_add(1, Ordering::Relaxed);
    OVERLAY_BYTES_WRITTEN.fetch_add(record.len() as u64, Ordering::Relaxed);
    mark_runtime_dirty();
    Ok(())
}
