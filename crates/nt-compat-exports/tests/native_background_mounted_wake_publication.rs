//! #637: new nonbatch background ownership must not revive a prior mounted wake.
//! Execute the native fold admission transition, exact header-ready selector, shared
//! mounted timer publication/selection and real coalesced wake/rearm demand. The
//! reserve/header builder and hardware timer are fixture boundaries; no physical I/O.

const BLOCK: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const FOLD: &str = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
const CHECKPOINT: &str = include_str!("../../../components/ntos-executive/src/writable_fs/native_checkpoint.rs");
const PUBLICATION: &str = include_str!("../../nt-fs/src/snapshot_publication.rs");
const HEADER: &str = include_str!("../../../components/ntos-executive/src/writable_fs/snapshot_storage/native_header_recheck.rs");
const SNAPSHOT: &str = include_str!("../../../components/ntos-executive/src/writable_fs/native_snapshot_io.rs");
const FS: &str = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
const OUTER: &str = include_str!("../../../components/ntos-executive/src/outer_native_io.rs");
const WAKE: &str = include_str!("../../nt-time/src/deferred_work.rs");
const TIMER: &str = include_str!("../../nt-kernel-exec/src/timer.rs");

fn block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = source[start..].find('{').unwrap() + start;
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}
fn append_blocks(fixture: &mut String, source: &str, markers: &[&str]) {
    for marker in markers {
        fixture.push_str(block(source, marker));
        fixture.push('\n');
    }
}
fn append_declarations(fixture: &mut String, source: &str, markers: &[&str]) {
    for marker in markers {
        let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
        let end = start + source[start..].find(';').unwrap();
        fixture.push_str(&source[start..=end]);
        fixture.push('\n');
    }
}

#[test]
fn independent_fold_admission_has_its_own_current_mounted_wake() {
    let mut fixture = String::from(SUPPORT);
    fixture.push_str("\nmod nt_time {\n");
    fixture.push_str(WAKE.split("\n#[cfg(test)]").next().unwrap());
    fixture.push_str("\n}\nmod nt_kernel_exec {\nuse super::*;\n");
    let timer_start = TIMER.find("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub enum TimerRearmOutcome").unwrap();
    let timer_end = TIMER.find("/// Outer receive preconditions").unwrap();
    fixture.push_str(&TIMER[timer_start..timer_end]);
    fixture.push_str("\n}\nmod snapshot_publication {\n");
    fixture.push_str(PUBLICATION.split("\n#[cfg(test)]").next().unwrap());
    fixture.push_str("\n}\nmod outer_native_io {\n");
    fixture.push_str(OUTER);
    fixture.push_str("\n}\nmod writable_fs {\nuse super::*;\n");
    append_blocks(&mut fixture, FS, &["fn mark_runtime_dirty(", "pub(crate) fn checkpoint_epochs("]);
    fixture.push_str("\npub(crate) mod snapshot_storage {\nuse super::*;\n");
    append_blocks(&mut fixture, HEADER, &["enum HeaderState {", "struct PendingHeader {", "pub(crate) unsafe fn header_outer_io_queued(",
        "pub(crate) unsafe fn begin_wal_continuation_recheck_with_lease("]);
    append_declarations(&mut fixture, HEADER, &["static mut PENDING_HEADER:", "static mut NEXT_HEADER_ID:"]);
    fixture.push_str(HEADER_SUPPORT);
    fixture.push_str("\n}\npub(crate) mod native_checkpoint { use super::*;\n");
    append_blocks(&mut fixture, CHECKPOINT, &["enum Work {", "fn reserve_trace(", "fn trace_started(",
        "pub(super) unsafe fn checkpoint_dirty_native(", "pub(super) unsafe fn outer_io_queued("]);
    append_declarations(&mut fixture, CHECKPOINT, &["static mut WORK:", "static CHECKPOINT_MEASURES:",
        "static CHECKPOINT_MEASURE_LIMIT_REPORTED:"]);
    fixture.push_str(CHECKPOINT_SUPPORT);
    fixture.push_str("\n}\npub(crate) mod system_wal_batch_native {\n\
        pub fn timer_wake_due(_:u64)->bool{false} pub fn outer_io_queued()->bool{false}\n\
        pub fn timer_due_for_outer(_:u64)->bool{false}\n\
        pub fn request_drain_if_active()->Result<(),u32>{Ok(())} }\n\
        pub(crate) mod system_wal_fold { pub(crate) mod native { use super::super::*;\n");
    append_blocks(&mut fixture, FOLD, &["enum Work {", "fn reserve_trace(", "fn trace_started(",
        "pub(super) unsafe fn begin_recheck_with_prepared(", "pub(crate) unsafe fn outer_io_queued("]);
    append_declarations(&mut fixture, FOLD, &["static mut WORK:", "const ADMISSION_RETRY_100NS:",
        "static FOLD_MEASURES:", "static FOLD_MEASURE_LIMIT_REPORTED:"]);
    fixture.push_str(FOLD_SUPPORT);
    fixture.push_str("\n}}\npub(crate) mod native_snapshot_io {\n");
    append_blocks(&mut fixture, SNAPSHOT, &["pub(crate) unsafe fn background_non_batch_io_queued("]);
    fixture.push_str("\n}\n}\nmod service_sec_image {\nuse super::*;\n");
    append_declarations(&mut fixture, SERVICE, &["static MOUNTED_NATIVE_TIMER_REARM_DEMAND:"]);
    append_blocks(&mut fixture, SERVICE, &["pub(crate) fn request_mounted_native_timer_rearm(",
        "pub(crate) fn request_mounted_native_timer_rearm_after_service("]);
    fixture.push_str(SERVICE_SUPPORT);
    fixture.push_str("\n}\nmod mounted_native_block {\nuse super::*;\nuse crate::writable_fs::system_wal_batch_native as batch;\n");
    append_declarations(&mut fixture, BLOCK, &["static WAKE:", "static WAKE_LATENCY:", "static WAKE_UNSAMPLED:",
        "static SERVICE_ACTIVE:", "static NATIVE_PENDING_IRP:", "const MOUNTED_RETRY_DELAY_100NS:"]);
    append_blocks(&mut fixture, BLOCK, &["fn queued_timer_work(", "fn claimable_timer_work(",
        "fn batch_timer_slot_available(", "fn batch_timer_available(", "pub(super) fn background_needs_new_wake(",
        "pub(super) fn publish_wake(",
        "pub(super) fn wake_due(", "pub(super) fn shared_timer_deadline(", "pub(super) fn nested_ready("]);
    fixture.push_str(BLOCK_SUPPORT);
    fixture.push_str("\n}\nmod driver_launch {\n    pub fn publish_mounted_native_block_wake(now: u64) { crate::mounted_native_block::publish_wake(now); }\n    pub fn mounted_native_background_needs_new_wake() -> bool { crate::mounted_native_block::background_needs_new_wake() }\n}\n");
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("nt-source25-fold-publication-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    let _remove = Remove(dir.clone());
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let built = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&source).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(built.status.success(), "source25 fold fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(ran.status.success(), "source25 fold wake fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const OLD_NOW: u64 = 1_000;
const NEW_NOW: u64 = 430_000_000;
const HEADER_ID: u64 = 188;
const MOUNT: SectionMountId = SectionMountId(1);
const PREPARED: u64 = 363;
static NOW: AtomicU64 = AtomicU64::new(OLD_NOW);
static SECTOR: AtomicBool = AtomicBool::new(false);
static SECTOR_UNKNOWN: AtomicBool = AtomicBool::new(false);
static ROUTE: AtomicBool = AtomicBool::new(true);
static REFUSE_HEADER: AtomicBool = AtomicBool::new(false);
static PUBLISH_SECTOR_IN_HEADER: AtomicBool = AtomicBool::new(false);
static WRITABLE_FS_RUNTIME_DIRTY: AtomicBool = AtomicBool::new(false);
static LEASE_DROPS: AtomicU64 = AtomicU64::new(0);
static mut EXEC_WRITABLE_FS: Option<()> = Some(());
static WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED: AtomicBool = AtomicBool::new(false);
static WRITABLE_FS_SNAPSHOT_COMMITS: AtomicU64 = AtomicU64::new(0);
static WRITABLE_FS_SNAPSHOT_COMMIT_GENERATION: AtomicU64 = AtomicU64::new(0);
static WRITABLE_FS_SNAPSHOT_COMMIT_BYTES: AtomicU64 = AtomicU64::new(0);
static SNAPSHOT_PUBLICATION: nt_fs::SnapshotPublicationState = nt_fs::SnapshotPublicationState::new();
fn legacy_snapshot_writes_allowed() -> bool { false }
fn block(status: u32) -> u32 { status }
mod volume_owner { pub fn owns_volume() -> bool { false } }
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Acquire) }
fn set_now(now: u64) { NOW.store(now, Ordering::Release); }
fn disk_census_ticks() -> u64 { monotonic_time_100ns() }
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
#[derive(Clone, Copy, Debug, PartialEq, Eq)] struct SectionMountId(u64);
mod nt_config_client { pub struct PreparedSystemHiveCheckpoint(pub u64); }
mod nt_fs {
    pub use crate::snapshot_publication::{SnapshotCaptureEpoch, SnapshotPublicationState};
    #[derive(Clone, Copy)] pub struct WalSnapshotManifest { pub base_serial: u64, pub high_water_serial: u64 }
    impl WalSnapshotManifest { pub fn ordinary_checkpoint_ready(self) -> bool { self.base_serial == self.high_water_serial } }
    pub struct AsyncSnapshotHeaderRecheck;
    impl AsyncSnapshotHeaderRecheck {
        pub fn pending(&self) -> Option<()> { None }
        pub fn is_done(&self) -> bool { false }
    }
    pub struct RecheckedPairedWalSnapshot;
    pub struct RegistryWalContinuation(pub u64);
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
    pub const STATUS_DEVICE_NOT_READY: u32 = 0xc000_00a3;
    pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
}
mod mounted_volume {
    pub fn mounted_sector_claimable() -> Option<bool> {
        (!super::SECTOR_UNKNOWN.load(super::Ordering::Acquire))
            .then(|| super::SECTOR.load(super::Ordering::Acquire))
    }
}
mod native_disk_relation { pub fn native_storage_route() -> Option<()> { super::ROUTE.load(super::Ordering::Acquire).then_some(()) } }
"#;

const HEADER_SUPPORT: &str = r#"
pub(crate) const BUSY: u32 = 0x8000_0011;
pub(crate) struct Lease { pub mount: SectionMountId, pub owner: u64 }
impl Drop for Lease { fn drop(&mut self) { LEASE_DROPS.fetch_add(1, Ordering::Relaxed); } }
pub(crate) fn acquire() -> Result<Lease, u32> { Ok(Lease { mount: MOUNT, owner: PREPARED }) }
pub(crate) fn cached_wal_manifest(lease: &Lease) -> Result<nt_fs::WalSnapshotManifest, u32> {
    assert_eq!((lease.mount, lease.owner), (MOUNT, PREPARED));
    Ok(nt_fs::WalSnapshotManifest { base_serial: PREPARED, high_water_serial: PREPARED })
}
// Exact lower header admission is a fixture boundary: move the supplied reserve into the
// same generation's header row, or return it without effects. Its real READY selector runs.
pub(crate) unsafe fn begin_wal_continuation_recheck_returning_lease(lease: Lease) -> Result<u64, (u32, Lease)> {
    assert_eq!((lease.mount, lease.owner), (MOUNT, PREPARED));
    if REFUSE_HEADER.load(Ordering::Acquire) { return Err((BUSY, lease)); }
    assert!((&*core::ptr::addr_of!(PENDING_HEADER)).is_none());
    let id = NEXT_HEADER_ID;
    NEXT_HEADER_ID += 1;
    PENDING_HEADER = Some(PendingHeader { id, lease: Some(lease),
        token: Some(nt_fs::RegistryWalContinuation(PREPARED)),
        state: HeaderState::Running(nt_fs::AsyncSnapshotHeaderRecheck), entered: false, failed: None });
    if PUBLISH_SECTOR_IN_HEADER.load(Ordering::Acquire) {
        SECTOR.store(true, Ordering::Release);
        // Inject only an independent publication at the lower fixture boundary. The
        // real caller has an older WORK borrow here, so no nested queue scan is modeled.
        crate::mounted_native_block::publish_fixture_sector_demand(crate::monotonic_time_100ns());
    }
    Ok(id)
}
pub(crate) fn reset() { unsafe { PENDING_HEADER = None; NEXT_HEADER_ID = HEADER_ID; } }
pub(crate) fn exact_owner() -> Option<(u64, u64, u64)> {
    unsafe { (&*core::ptr::addr_of!(PENDING_HEADER)).as_ref().map(|row|
        (row.id, row.lease.as_ref().unwrap().owner, row.token.as_ref().unwrap().0)) }
}
"#;

const CHECKPOINT_SUPPORT: &str = r#"
struct Commit;
impl Commit { fn pending(&self) -> Option<()> { None } fn is_done(&self) -> bool { false } }
unsafe fn advance_recheck() -> Result<(), u32> { panic!("fixture only admits initial checkpoint") }
pub(crate) fn reset() { unsafe { WORK = None; } SNAPSHOT_PUBLICATION.mark_dirty(); }
pub(crate) fn begin_fixture() -> Result<bool, u32> { unsafe { checkpoint_dirty_native() } }
pub(crate) fn retained_fixture() -> Option<(u64, u64)> {
    match unsafe { (&*core::ptr::addr_of!(WORK)).as_ref() } {
        Some(Work::Rechecking { id, capture_epoch, .. }) => Some((*id, capture_epoch.epoch())),
        None => None,
        _ => panic!("wrong checkpoint owner"),
    }
}
"#;

const FOLD_SUPPORT: &str = r#"
struct Cursor;
impl Cursor { fn pending(&self) -> Option<()> { None } fn is_done(&self) -> bool { false } }
struct Active { entered: bool, failed: bool, cursor: Option<Cursor> }
struct StalledState;
fn stall_admission(_: &mut Option<Work>, _: Option<snapshot_storage::Lease>,
    _: Option<nt_config_client::PreparedSystemHiveCheckpoint>, _: SectionMountId,
    _: nt_fs::WalSnapshotManifest, _: Option<u64>, _: &'static [u8], _: u32) -> u32 {
    panic!("fixture only permits success or certified no-entry BUSY")
}
pub(crate) fn begin_fixture() -> u32 {
    unsafe { begin_recheck_with_prepared(snapshot_storage::Lease { mount: MOUNT, owner: PREPARED },
        Some(nt_config_client::PreparedSystemHiveCheckpoint(PREPARED)),
        nt_fs::WalSnapshotManifest { base_serial: PREPARED - 1, high_water_serial: PREPARED },
        MOUNT, None, b"fixture") }
}
pub(crate) fn reset() { unsafe { WORK = None; } }
pub(crate) fn retained_fixture() -> (u64, u64, bool) {
    match unsafe { (&*core::ptr::addr_of!(WORK)).as_ref().unwrap() } {
        Work::Rechecking { id, prepared, manifest, mount, .. } => {
            assert_eq!((*mount, manifest.high_water_serial), (MOUNT, PREPARED));
            (*id, prepared.as_ref().unwrap().0, true)
        }
        Work::AdmissionPending { prepared, manifest, mount, last_status, .. } => {
            assert_eq!((*mount, manifest.high_water_serial, *last_status), (MOUNT, PREPARED, snapshot_storage::BUSY));
            (0, prepared.as_ref().unwrap().0, false)
        }
        _ => panic!("wrong fold owner")
    }
}
"#;

const SERVICE_SUPPORT: &str = r#"
pub(crate) fn demand_pending() -> bool { MOUNTED_NATIVE_TIMER_REARM_DEMAND.is_pending() }
pub(crate) fn acknowledge_rearm() {
    if let Some(attempt) = MOUNTED_NATIVE_TIMER_REARM_DEMAND.begin(Some(true)) {
        assert!(attempt.finish(nt_kernel_exec::TimerRearmOutcome::Programmed));
    }
}
"#;

const BLOCK_SUPPORT: &str = r#"
static mut PENDING: Option<()> = None;
pub(crate) fn occupied(value: bool) {
    unsafe { PENDING = value.then_some(()); }
    NATIVE_PENDING_IRP.store(if value { 300 } else { 0 }, Ordering::Release);
}
pub(crate) fn publication() -> Option<(u64, u64)> { WAKE.pending_publication(true) }
pub(crate) fn delay() -> u64 { MOUNTED_RETRY_DELAY_100NS }
pub(crate) fn publish_fixture_sector_demand(now: u64) {
    WAKE.publish(now + MOUNTED_RETRY_DELAY_100NS);
    crate::service_sec_image::request_mounted_native_timer_rearm_after_service();
}
"#;

const CASES: &str = r#"
use writable_fs::system_wal_fold::native as fold;
use writable_fs::snapshot_storage as storage;
use writable_fs::native_checkpoint as checkpoint;
use mounted_native_block::{shared_timer_deadline, wake_due, nested_ready, publication, delay, occupied};
fn setup_old_wake() -> (u64, u64) {
    fold::reset(); checkpoint::reset(); storage::reset(); LEASE_DROPS.store(0, Ordering::Relaxed);
    REFUSE_HEADER.store(false, Ordering::Release); WRITABLE_FS_RUNTIME_DIRTY.store(false, Ordering::Release);
    PUBLISH_SECTOR_IN_HEADER.store(false, Ordering::Release);
    occupied(false); ROUTE.store(true, Ordering::Release); SECTOR.store(true, Ordering::Release);
    SECTOR_UNKNOWN.store(false, Ordering::Release);
    set_now(OLD_NOW);
    service_sec_image::request_mounted_native_timer_rearm();
    assert!(service_sec_image::demand_pending());
    service_sec_image::acknowledge_rearm();
    assert!(!service_sec_image::demand_pending());
    let old = publication().unwrap();
    assert_eq!(old.0, OLD_NOW + delay());
    assert_eq!(shared_timer_deadline(OLD_NOW), Some(old.0));
    old
}
fn begin_exact_fold() {
    assert_eq!(fold::begin_fixture(), storage::BUSY);
    assert_eq!(fold::retained_fixture(), (HEADER_ID, PREPARED, true));
    assert_eq!(storage::exact_owner(), Some((HEADER_ID, PREPARED, PREPARED)));
    assert!(WRITABLE_FS_RUNTIME_DIRTY.load(Ordering::Acquire));
    assert_eq!(LEASE_DROPS.load(Ordering::Relaxed), 0);
}
#[test]
fn a_fresh_fold_after_idle_must_not_revive_an_old_unnotified_sector_deadline() {
    let old = setup_old_wake();
    SECTOR.store(false, Ordering::Release);
    set_now(NEW_NOW);
    assert_eq!(shared_timer_deadline(NEW_NOW), None);
    assert_eq!(publication(), Some(old));
    begin_exact_fold();
    let new = publication();
    assert_eq!(new.map(|receipt| receipt.0), Some(NEW_NOW + delay()), "new fold must own a current deadline");
    assert_ne!(new.map(|receipt| receipt.1), Some(old.1));
    assert!(service_sec_image::demand_pending());
    assert_eq!(shared_timer_deadline(NEW_NOW), Some(NEW_NOW + delay()));
    assert_eq!(wake_due(NEW_NOW), 0);
    set_now(NEW_NOW + delay());
    assert_eq!(wake_due(NEW_NOW + delay()), 1);
    assert_eq!(wake_due(NEW_NOW + delay()), 0);
    assert_eq!(fold::retained_fixture(), (HEADER_ID, PREPARED, true));
}
#[test]
fn a_new_fold_cannot_inherit_a_spent_sector_notification() {
    let old = setup_old_wake();
    assert_eq!(wake_due(old.0), 1);
    SECTOR.store(false, Ordering::Release);
    set_now(NEW_NOW);
    assert_eq!(shared_timer_deadline(NEW_NOW), None);
    assert_eq!(publication(), None);
    begin_exact_fold();
    assert_eq!(shared_timer_deadline(NEW_NOW), Some(NEW_NOW + delay()));
    assert!(service_sec_image::demand_pending());
    assert_eq!(wake_due(NEW_NOW + delay()), 1);
}
#[test]
fn a_new_fold_can_publish_while_the_existing_physical_slot_is_occupied() {
    let old = setup_old_wake();
    SECTOR.store(false, Ordering::Release);
    occupied(true);
    set_now(NEW_NOW);
    begin_exact_fold();
    assert_eq!(shared_timer_deadline(NEW_NOW), None);
    assert!(!nested_ready());
    assert_eq!(wake_due(NEW_NOW), 0);
    let new = publication().unwrap();
    assert_eq!(new.0, NEW_NOW + delay());
    assert_ne!(new.1, old.1);
    occupied(false);
    assert_eq!(shared_timer_deadline(NEW_NOW), Some(NEW_NOW + delay()));
    assert!(service_sec_image::demand_pending());
}
#[test]
fn a_live_earlier_queued_sector_keeps_its_exact_publication() {
    let old = setup_old_wake();
    set_now(OLD_NOW + 1);
    begin_exact_fold();
    assert_eq!(publication(), Some(old));
    assert_eq!(shared_timer_deadline(OLD_NOW + 1), Some(old.0));
    assert_eq!(wake_due(old.0), 1);
    assert_eq!(wake_due(old.0), 0);
}
#[test]
fn unknown_sector_borrow_does_not_authorize_replacing_its_publication() {
    let old = setup_old_wake();
    SECTOR_UNKNOWN.store(true, Ordering::Release);
    set_now(OLD_NOW + 1);
    begin_exact_fold();
    assert_eq!(publication(), Some(old));
    SECTOR_UNKNOWN.store(false, Ordering::Release);
    assert_eq!(shared_timer_deadline(OLD_NOW + 1), Some(old.0));
}
#[test]
fn an_already_notified_live_sector_keeps_its_coalesced_state() {
    let old = setup_old_wake();
    set_now(old.0);
    assert_eq!(wake_due(old.0), 1);
    begin_exact_fold();
    assert_eq!(publication(), None);
    assert_eq!(shared_timer_deadline(old.0), None);
    assert_eq!(wake_due(old.0), 0);
    assert!(nested_ready());
}
#[test]
fn a_newer_sector_publication_during_header_admission_is_preserved() {
    let old = setup_old_wake();
    SECTOR.store(false, Ordering::Release);
    set_now(NEW_NOW);
    PUBLISH_SECTOR_IN_HEADER.store(true, Ordering::Release);
    begin_exact_fold();
    let new = publication().unwrap();
    assert_eq!(new.0, NEW_NOW + delay());
    assert_eq!(new.1, old.1 + 1, "the independent sector published exactly once");
    assert!(service_sec_image::demand_pending());
}
#[test]
fn new_checkpoint_recheck_after_idle_has_a_fresh_publication() {
    let old = setup_old_wake();
    SECTOR.store(false, Ordering::Release);
    set_now(NEW_NOW);
    assert_eq!(shared_timer_deadline(NEW_NOW), None);
    assert_eq!(checkpoint::begin_fixture(), Err(storage::BUSY));
    let (header, epoch) = checkpoint::retained_fixture().unwrap();
    assert_eq!(header, HEADER_ID);
    assert_ne!(epoch, 0);
    assert_eq!(storage::exact_owner(), Some((HEADER_ID, PREPARED, PREPARED)));
    assert_eq!(LEASE_DROPS.load(Ordering::Relaxed), 0);
    assert_eq!(shared_timer_deadline(NEW_NOW), Some(NEW_NOW + delay()));
    assert_ne!(publication().map(|value| value.1), Some(old.1));
    assert!(service_sec_image::demand_pending());
}
#[test]
fn checkpoint_header_refusal_restores_dirty_owner_without_new_wake() {
    let old = setup_old_wake();
    SECTOR.store(false, Ordering::Release);
    set_now(NEW_NOW);
    REFUSE_HEADER.store(true, Ordering::Release);
    assert_eq!(checkpoint::begin_fixture(), Err(storage::BUSY));
    assert!(SNAPSHOT_PUBLICATION.is_dirty());
    assert_eq!(checkpoint::retained_fixture(), None);
    assert_eq!(storage::exact_owner(), None);
    assert_eq!(LEASE_DROPS.load(Ordering::Relaxed), 1);
    assert_eq!(shared_timer_deadline(NEW_NOW), None);
    assert_eq!(publication(), Some(old));
    assert!(!service_sec_image::demand_pending());
}
#[test]
fn certified_header_admission_refusal_does_not_publish_new_mounted_demand() {
    let old = setup_old_wake();
    SECTOR.store(false, Ordering::Release);
    set_now(NEW_NOW);
    REFUSE_HEADER.store(true, Ordering::Release);
    assert_eq!(fold::begin_fixture(), storage::BUSY);
    assert_eq!(fold::retained_fixture(), (0, PREPARED, false));
    assert_eq!(storage::exact_owner(), None);
    assert_eq!(LEASE_DROPS.load(Ordering::Relaxed), 1);
    assert!(!service_sec_image::demand_pending());
    assert_eq!(shared_timer_deadline(NEW_NOW), None);
    assert_eq!(publication(), Some(old));
}
"#;
