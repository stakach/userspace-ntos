//! Fold a CM-owned SYSTEM checkpoint into both snapshot slots before retiring its WAL epoch.
//!
//! The physical reserve and CM preparation remain installed together through every effect. A
//! failed write or an uncertain CM acknowledgement blocks later writers; boot recovery can use
//! the old folded slot until RESETTING is published.

use super::*;
use nt_fs::{BlockSourceKind, SnapshotBlockDevice, WalSnapshotManifest};
use nt_memory_manager::SectionMountId;
use nt_config_client::PreparedSystemHiveCheckpoint;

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

/// CM BEGIN has returned its immutable image but capacity admission has not
/// succeeded. Neither the physical reserve nor the admitted fold fence is owned
/// while waiting, so the exact conflicting mutation can commit or abort.
struct PreCapacityFold {
    prepared: PreparedSystemHiveCheckpoint,
    mount: SectionMountId,
    manifest: WalSnapshotManifest,
    phase: PreCapacityPhase,
    // Diagnostic origin only; retained across capacity and header retries.
    trigger: &'static [u8],
}

enum PreCapacityPhase {
    Waiting { retry_after_100ns: u64, last_status: Option<u32> },
    Failed { status: u32, lease: Option<snapshot_storage::Lease> },
}

// A single move-only preparation spans Boot, Draining and Native. It is moved
// into FOLD_WORK or native::WORK only after capacity grants its fold fence.
static mut PRE_CAPACITY_FOLD: Option<PreCapacityFold> = None;
const CAPACITY_RETRY_100NS: u64 = 5 * 10_000_000;

pub(crate) fn pre_capacity_fold_retry_deadline() -> Option<u64> {
    let work = unsafe { (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref() }?;
    match &work.phase {
        PreCapacityPhase::Waiting { retry_after_100ns, .. } => Some(*retry_after_100ns),
        PreCapacityPhase::Failed { .. } => None,
    }
}

/// A prepared checkpoint needs the receive loop through either no-effect retry
/// phase, before or after the capacity fence is granted.
pub(crate) fn system_wal_fold_retry_pending() -> bool {
    pre_capacity_fold_retry_deadline().is_some() || unsafe { native::admission_pending() }
}

/// An existing fold must redrive its exact owner even after the captured volume
/// became clean. Failed owners retain their refusal until recovery as well.
pub(crate) fn system_wal_fold_owner_retained() -> bool {
    unsafe {
        (&*core::ptr::addr_of!(FOLD_WORK)).is_some()
            || (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).is_some()
            || native::owner_retained()
    }
}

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
    print_pre_capacity_fold();
}

fn print_pre_capacity_fold() {
    let work = unsafe { (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref() };
    let Some(work) = work else { return; };
    let (phase, retry, status, lease): (&[u8], u64, Option<u32>, bool) = match &work.phase {
        PreCapacityPhase::Waiting { retry_after_100ns, last_status } =>
            (b"waiting", *retry_after_100ns, *last_status, false),
        PreCapacityPhase::Failed { status, lease } =>
            (b"failed", 0, Some(*status), lease.is_some()),
    };
    print_str(b"[system-wal-pre-capacity] phase="); print_str(phase);
    print_str(b" mount/token/generation/base/high/retry/lease=");
    for value in [work.mount.value(), work.prepared.transfer_token,
        work.prepared.mount_generation, work.manifest.base_serial, work.manifest.high_water_serial,
        retry, u64::from(lease)] {
        print_str(b"/"); print_u64(value);
    }
    print_str(b" status=");
    match status {
        Some(status) => { print_str(b"0x"); print_hex(status); }
        None => print_str(b"unattempted"),
    }
    print_str(b"\n");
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
    print_pre_capacity_fold();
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
    fold_system_wal_if_dirty(b"ack-redrive").is_ok()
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

/// Both admission retries accept a monotonically extending suffix only within the
/// same physical WAL incarnation and replay base.
fn manifest_contradiction(observed: WalSnapshotManifest, manifest: WalSnapshotManifest) -> bool {
    observed.incarnation != manifest.incarnation
        || observed.base_serial != manifest.base_serial
        || observed.high_water_serial < manifest.high_water_serial
        || observed.high_water_end_lba < manifest.high_water_end_lba
        || (observed.high_water_serial == manifest.high_water_serial
            && observed.high_water_end_lba != manifest.high_water_end_lba)
}

unsafe fn defer_pre_capacity_fold(status: u32) -> Result<bool, u32> {
    let retry_after_100ns = crate::monotonic_time_100ns().saturating_add(CAPACITY_RETRY_100NS);
    let work = (&mut *core::ptr::addr_of_mut!(PRE_CAPACITY_FOLD)).as_mut()
        .expect("retained pre-capacity fold");
    work.phase = PreCapacityPhase::Waiting { retry_after_100ns, last_status: Some(status) };
    crate::service_sec_image::note_system_wal_fold_retry(retry_after_100ns);
    Err(status)
}

unsafe fn fail_pre_capacity_fold(
    lease: Option<snapshot_storage::Lease>, stage: &'static [u8], status: u32,
) -> Result<bool, u32> {
    let work = (&mut *core::ptr::addr_of_mut!(PRE_CAPACITY_FOLD)).as_mut()
        .expect("retained pre-capacity fold");
    work.phase = PreCapacityPhase::Failed { status, lease };
    let status = block(report_fold_failure(stage, status));
    print_pre_capacity_fold();
    Err(status)
}

/// The mounted route and CM generation must still identify the captured owner.
/// The storage lease itself excludes WAL publication while we validate its proof.
unsafe fn validate_pre_capacity_identity() -> bool {
    let work = (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref()
        .expect("retained pre-capacity fold");
    crate::fs_loader::exec_fs_mount_identity() == Some(work.mount)
        && work.prepared.mount_generation != 0
        && crate::LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.load(Ordering::Acquire)
            == work.prepared.mount_generation
}

unsafe fn admit_pre_capacity_fold(
    lease: snapshot_storage::Lease, observed: WalSnapshotManifest, route: BlockSourceKind,
) -> Result<bool, u32> {
    let work = (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref()
        .expect("retained pre-capacity fold");
    if *lease.identity() != work.mount || !validate_pre_capacity_identity() {
        return fail_pre_capacity_fold(Some(lease), b"capacity-mount", nt_fs::STATUS_DATA_ERROR);
    }
    if legacy_snapshot_writes_allowed()
        || WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire)
        || (*core::ptr::addr_of!(EXEC_WRITABLE_FS)).is_none()
    {
        return fail_pre_capacity_fold(Some(lease), b"capacity-blocked", nt_fs::STATUS_DEVICE_NOT_READY);
    }
    if manifest_contradiction(observed, work.manifest) {
        return fail_pre_capacity_fold(Some(lease), b"capacity-manifest", nt_fs::STATUS_DATA_ERROR);
    }
    // Retain the most recent proven suffix even if capacity remains unavailable.
    let work = (&mut *core::ptr::addr_of_mut!(PRE_CAPACITY_FOLD)).as_mut()
        .expect("retained pre-capacity fold");
    work.manifest = observed;
    // CM BEGIN may have run the storage handoff while this reserve was held.
    // No Boot header operation may enter after that cutover.
    match crate::fs_loader::exec_block_route_kind(work.mount) {
        Some(current) if current == route && current != BlockSourceKind::Draining => {}
        Some(_) => {
            drop(lease);
            return defer_pre_capacity_fold(snapshot_storage::BUSY);
        }
        None => return fail_pre_capacity_fold(Some(lease), b"capacity-route", nt_fs::STATUS_DATA_ERROR),
    }
    match system_snapshot_capacity::begin_fold(Some(work.prepared.image.len())) {
        Ok(()) => {}
        Err(snapshot_storage::BUSY) => {
            drop(lease);
            return defer_pre_capacity_fold(snapshot_storage::BUSY);
        }
        Err(status) => return fail_pre_capacity_fold(Some(lease), b"capacity-admission", status),
    }
    let work = (&mut *core::ptr::addr_of_mut!(PRE_CAPACITY_FOLD)).take()
        .expect("admitted pre-capacity fold");
    enter_admitted_fold(lease, Some(work.prepared), observed, route, work.trigger)
}

unsafe fn retry_pre_capacity_fold() -> Result<bool, u32> {
    let work = (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref()
        .expect("retained pre-capacity fold");
    match &work.phase {
        PreCapacityPhase::Failed { status, .. } => return Err(*status),
        PreCapacityPhase::Waiting { retry_after_100ns, .. }
            if crate::monotonic_time_100ns() < *retry_after_100ns =>
                return Err(snapshot_storage::BUSY),
        PreCapacityPhase::Waiting { .. } => {}
    }
    // A direct checkpoint can bypass the timer's CM-idle selector. Leave its
    // exact preparation and existing scheduled wake in place while CM is busy.
    if !crate::config_manager_channel_idle() {
        return Err(snapshot_storage::BUSY);
    }
    if !validate_pre_capacity_identity() {
        return fail_pre_capacity_fold(None, b"capacity-retry-mount", nt_fs::STATUS_DATA_ERROR);
    }
    if legacy_snapshot_writes_allowed()
        || WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire)
        || (*core::ptr::addr_of!(EXEC_WRITABLE_FS)).is_none()
    {
        return fail_pre_capacity_fold(None, b"capacity-retry-blocked", nt_fs::STATUS_DEVICE_NOT_READY);
    }
    let mount = work.mount;
    let route = match crate::fs_loader::exec_block_route_kind(mount) {
        Some(BlockSourceKind::Draining) => return defer_pre_capacity_fold(snapshot_storage::BUSY),
        Some(route) => route,
        None => return fail_pre_capacity_fold(None, b"capacity-retry-route", nt_fs::STATUS_DATA_ERROR),
    };
    if route == BlockSourceKind::Native {
        if let Err(status) = super::system_wal_batch_native::request_drain_if_active() {
            // A batch's retained no-effect refusal can carry a non-Busy NTSTATUS.
            // Its own retry/terminal owner decides whether that status blocks storage.
            return defer_pre_capacity_fold(status);
        }
    }
    let mut lease = match snapshot_storage::acquire() {
        Ok(lease) => lease,
        Err(snapshot_storage::BUSY) => return defer_pre_capacity_fold(snapshot_storage::BUSY),
        Err(status) => return fail_pre_capacity_fold(None, b"capacity-retry-acquire", status),
    };
    if *lease.identity() != mount {
        return fail_pre_capacity_fold(Some(lease), b"capacity-retry-lease", nt_fs::STATUS_DATA_ERROR);
    }
    // The route is rechecked before any synchronous Boot read.
    match crate::fs_loader::exec_block_route_kind(mount) {
        Some(current) if current == route => {}
        Some(_) => {
            drop(lease);
            return defer_pre_capacity_fold(snapshot_storage::BUSY);
        }
        None => return fail_pre_capacity_fold(Some(lease), b"capacity-retry-route", nt_fs::STATUS_DATA_ERROR),
    }
    let observed = match observe_fold_manifest(&mut lease, route) {
        Ok(observed) => observed,
        Err(status) => return fail_pre_capacity_fold(Some(lease), b"capacity-retry-manifest", status),
    };
    admit_pre_capacity_fold(lease, observed, route)
}

fn observe_fold_manifest(
    lease: &mut snapshot_storage::Lease, route: BlockSourceKind,
) -> Result<WalSnapshotManifest, u32> {
    match route {
        BlockSourceKind::Boot => snapshot_storage::peek_wal_continuation(lease),
        BlockSourceKind::Native => snapshot_storage::cached_wal_manifest(lease),
        BlockSourceKind::Draining => Err(nt_fs::STATUS_DEVICE_NOT_READY),
    }
}

unsafe fn prepare_fold_admission(route: BlockSourceKind, trigger: &'static [u8]) -> Result<bool, u32> {
    if route == BlockSourceKind::Native {
        super::system_wal_batch_native::request_drain_if_active()?;
    }
    let mut lease = snapshot_storage::acquire()?;
    let mount = *lease.identity();
    // There is no CM ownership yet; defer if the route changed before the read.
    if crate::fs_loader::exec_block_route_kind(mount) != Some(route) {
        return Err(snapshot_storage::BUSY);
    }
    let manifest = observe_fold_manifest(&mut lease, route).map_err(|status| {
        if route == BlockSourceKind::Native {
            block(report_fold_failure(b"cached-manifest-native", status))
        } else {
            WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true, Ordering::Release);
            report_fold_failure(b"cached-manifest", status)
        }
    })?;
    let route_name: &[u8] = if route == BlockSourceKind::Native { b"native" } else { b"boot" };
    let restored_required = SYSTEM_WAL_FOLD_REQUIRED.load(Ordering::Acquire);
    let prepared_result = if restored_required {
        crate::config_manager_prepare_system_hive_checkpoint_for_restored_wal().map(Some)
    } else {
        crate::config_manager_prepare_system_hive_checkpoint()
    };
    let prepared = prepared_result.map_err(|status| {
        trace_fold_admission(route_name, &manifest, restored_required, None, status as u32);
        status as u32
    })?;
    if let Some(prepared) = prepared {
        // Keep the exact CM owner before any fallible local admission. This is
        // the only pre-capacity slot; the lease prevents competing preparation.
        *core::ptr::addr_of_mut!(PRE_CAPACITY_FOLD) = Some(PreCapacityFold {
            prepared, mount, manifest, trigger,
            phase: PreCapacityPhase::Waiting { retry_after_100ns: 0, last_status: None },
        });
        trace_fold_admission(route_name, &manifest, restored_required, Some(true), 0);
        return admit_pre_capacity_fold(lease, manifest, route);
    }
    trace_fold_admission(route_name, &manifest, restored_required, Some(false), 0);
    // A clean SYSTEM observation has no retained CM token and cannot exclude a new
    // mutation. A refused capacity or changed route must obtain a fresh observation.
    if crate::fs_loader::exec_fs_mount_identity() != Some(mount)
        || crate::fs_loader::exec_block_route_kind(mount) != Some(route)
    {
        return Err(snapshot_storage::BUSY);
    }
    if legacy_snapshot_writes_allowed()
        || WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire)
        || (*core::ptr::addr_of!(EXEC_WRITABLE_FS)).is_none()
    {
        return Err(nt_fs::STATUS_DEVICE_NOT_READY);
    }
    if manifest.base_serial == manifest.high_water_serial {
        return Ok(false);
    }
    system_snapshot_capacity::begin_fold(None)?;
    enter_admitted_fold(lease, None, manifest, route, trigger)
}

/// Background/shutdown checkpoint boundary. A clean CM observation has no image to fold.
/// An ambiguous ACK may be retried; an uncertain physical fold refuses reentry.
pub(crate) unsafe fn fold_system_wal_if_dirty(trigger: &'static [u8]) -> Result<bool, u32> {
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
    if (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).is_some() {
        return retry_pre_capacity_fold();
    }
    match crate::fs_loader::exec_fs_mount_identity()
        .and_then(crate::fs_loader::exec_block_route_kind) {
        Some(BlockSourceKind::Native) => return native::fold_system_wal_native(trigger),
        Some(BlockSourceKind::Draining) => return Err(nt_fs::STATUS_DEVICE_NOT_READY),
        Some(BlockSourceKind::Boot) | None => {}
    }
    ensure_mounted()?;
    if legacy_snapshot_writes_allowed() || WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire) {
        return Err(nt_fs::STATUS_INVALID_DEVICE_REQUEST);
    }
    // ensure_mounted may have published the mount, or storage may now be native.
    match crate::fs_loader::exec_fs_mount_identity()
        .and_then(crate::fs_loader::exec_block_route_kind) {
        Some(BlockSourceKind::Native) => native::fold_system_wal_native(trigger),
        Some(BlockSourceKind::Boot) => prepare_fold_admission(BlockSourceKind::Boot, trigger),
        _ => Err(nt_fs::STATUS_DEVICE_NOT_READY),
    }
}

unsafe fn enter_admitted_fold(
    mut lease: snapshot_storage::Lease,
    prepared: Option<PreparedSystemHiveCheckpoint>,
    manifest: WalSnapshotManifest,
    route: BlockSourceKind, trigger: &'static [u8],
) -> Result<bool, u32> {
    if route == BlockSourceKind::Native {
        let mount = *lease.identity();
        return Err(native::begin_recheck_with_prepared(lease, prepared, manifest, mount, None, trigger));
    }
    let store = lease.store();
    let (old_continuation, old_pair, refused) = match snapshot_storage::take_wal_continuation(&mut lease) {
        Ok((continuation, pair, observed)) => (Some(continuation), Some(pair),
            (observed != manifest).then_some(nt_fs::STATUS_DATA_ERROR)),
        Err(status) => (None, None, Some(status)),
    };
    *core::ptr::addr_of_mut!(FOLD_WORK) = Some(FoldWork {
        capture_epoch: None,
        prepared, lease, old_continuation, old_pair, next_continuation: None,
        next_pair: None, publish_prepared_after_ack: false,
        phase: if refused.is_some() { Phase::Failed } else { Phase::Folding },
    });
    if let Some(status) = refused {
        return Err(block(report_fold_failure(b"take-fold-continuation", status)));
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
    let first_generation = store.commit_next_with_wal_manifest(&mut work.lease, snapshot_bytes, folded)
        .map_err(|error| report_fold_failure(b"first-snapshot", snapshot_store_error_status(error)))?;
    WRITABLE_FS_SNAPSHOT_COMMITS.fetch_add(1, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_GENERATION.store(first_generation, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_BYTES.store(bytes as u64, Ordering::Relaxed);
    // The second commit replaces the other slot. Both must carry the folded base before the
    // rollover can publish a RESETTING header or erase any old WAL sectors.
    let generation = store.commit_next_with_wal_manifest(&mut work.lease, snapshot_bytes, folded)
        .map_err(|error| report_fold_failure(b"second-snapshot", snapshot_store_error_status(error)))?;
    WRITABLE_FS_SNAPSHOT_COMMITS.fetch_add(1, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_GENERATION.store(generation, Ordering::Relaxed);
    WRITABLE_FS_SNAPSHOT_COMMIT_BYTES.store(bytes as u64, Ordering::Relaxed);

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
    let mut pair = store.verify_paired_wal_snapshot(&mut work.lease)
        .map_err(snapshot_store_error_status)?;
    if pair.certify_canonical_volume_capture(first_generation, snapshot.proof()).is_err()
        || pair.certify_canonical_volume_capture(generation, snapshot.proof()).is_err()
    {
        return Err(nt_fs::STATUS_DATA_ERROR);
    }
    drop(snapshot);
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
