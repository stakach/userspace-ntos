//! #917: a deferred volume checkpoint must not start another fold merely because
//! a separately durable WAL suffix arrived after its clean snapshot published.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const VOLUME: &str = include_str!("../../../components/ntos-executive/src/writable_fs.rs");
const CHECKPOINT: &str = include_str!("../../../components/ntos-executive/src/writable_fs/native_checkpoint.rs");
const FOLD: &str = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold.rs");
const NATIVE_FOLD: &str = include_str!("../../../components/ntos-executive/src/writable_fs/system_wal_fold/native.rs");
const CHANGE_MARK: &str = include_str!("../../nt-fs/src/volume_change_mark.rs");
const PUBLICATION: &str = include_str!("../../nt-fs/src/snapshot_publication.rs");
const DEFERRAL: &str = include_str!("../../../components/ntos-executive/src/volume_checkpoint_deferral.rs");
const LAZY: &str = include_str!("../../../components/ntos-executive/src/volume_lazy_flush.rs");

fn append_item(output: &mut String, source: &str, marker: &str) {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let (item, _) = source[start..].split_once("\n}\n").expect("top-level item boundary");
    output.push_str(item);
    output.push_str("\n}\n");
}

fn append_module(output: &mut String, name: &str, source: &str) {
    output.push_str(&format!("\nmod {name} {{\n"));
    output.push_str(source.split("\n#[cfg(test)]").next().unwrap());
    output.push_str("\n}\n");
}

#[test]
fn actual_checkpoint_boundary_and_native_clean_reserve_do_not_chase_anchored_wal() {
    let mut fixture = String::from(SUPPORT);
    append_module(&mut fixture, "volume_change_mark", CHANGE_MARK);
    fixture.push_str("pub use volume_change_mark::VolumeChangeMark;\n");
    append_module(&mut fixture, "snapshot_publication", PUBLICATION);
    append_module(&mut fixture, "volume_checkpoint_deferral", DEFERRAL);
    append_module(&mut fixture, "volume_lazy_flush", LAZY);
    fixture.push_str("\nmod service_sec_image { use super::*;\n");
    for marker in ["fn checkpoint_service_loop_volume(", "fn owe_lazy_volume_checkpoint(",
        "pub(crate) fn await_volume_flush(",
        "fn publish_required_dirty_volume(", "fn fold_background_system_wal("] {
        append_item(&mut fixture, SERVICE, marker);
    }
    fixture.push_str(SERVICE_SUPPORT);
    fixture.push_str("\n}\nmod writable_fs { use super::*;\n");
    for marker in ["pub(crate) fn snapshot_publication_owed(", "pub(crate) fn checkpoint_epochs("] {
        append_item(&mut fixture, VOLUME, marker);
    }
    // Keep both actual route selection and the Boot route's clean lease/barrier. Only
    // the later dirty-image physical producer is outside this fixture's scope.
    let checkpoint = &VOLUME[VOLUME.find("pub(crate) unsafe fn checkpoint_dirty_volume()").unwrap()..];
    let (frontier, _) = checkpoint.split_once("    let begun_epoch = capture.epoch();")
        .expect("boot clean capture boundary");
    fixture.push_str(frontier);
    fixture.push_str("    panic!(\"fixture never enters a dirty Boot image write\");\n}\n");
    fixture.push_str(VOLUME_SUPPORT);
    fixture.push_str("\nmod native_checkpoint { use super::*;\n");
    for marker in ["enum Work {", "fn reserve_trace(", "fn trace_started(",
        "pub(super) unsafe fn checkpoint_dirty_native("] {
        append_item(&mut fixture, CHECKPOINT, marker);
    }
    fixture.push_str(NATIVE_CHECKPOINT_SUPPORT);
    fixture.push_str("\n}\nmod system_wal_fold { use super::*;\n");
    fixture.push_str(FOLD_SUPPORT);
    append_item(&mut fixture, FOLD, "pub(crate) fn pre_capacity_fold_retry_deadline(");
    // Compile the actual retained-owner observations against explicit slot states.
    append_item(&mut fixture, FOLD, "pub(crate) fn system_wal_fold_owner_retained(");
    fixture.push_str("mod native { use super::*;\n");
    fixture.push_str(NATIVE_FOLD_SUPPORT);
    append_item(&mut fixture, NATIVE_FOLD, "pub(super) unsafe fn owner_retained(");
    fixture.push_str("\n}\n}\n}\n");
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("nt-required-fold-gate-{}-{}",
        std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos()));
    struct Remove(std::path::PathBuf);
    impl Drop for Remove { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
    std::fs::create_dir(&directory).unwrap();
    let _remove = Remove(directory.clone());
    let source = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compiled = std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&source).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "required fold fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = std::process::Command::new(binary).arg("--test-threads=1").output().unwrap();
    assert!(result.status.success(), "required fold fixture behavior:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use volume_lazy_flush::StoragePath;
const BUSY: u32 = 0x80000011;
const NOT_READY: u32 = 0xc00000a3;
const DATA_ERROR: u32 = 0xc000003e;
static NOW: AtomicU64 = AtomicU64::new(100);
static ROUTE: AtomicU32 = AtomicU32::new(1);
static LEGACY: AtomicBool = AtomicBool::new(false);
static WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED: AtomicBool = AtomicBool::new(false);
static VOLUME_OWNED: AtomicBool = AtomicBool::new(false);
static MOUNT_DIRTY: AtomicBool = AtomicBool::new(false);
static RUNTIME_DIRTY: AtomicBool = AtomicBool::new(false);
static DRAIN_STATUS: AtomicU32 = AtomicU32::new(0);
static ACQUIRE_STATUS: AtomicU32 = AtomicU32::new(0);
static BASE: AtomicU64 = AtomicU64::new(0);
static HIGH: AtomicU64 = AtomicU64::new(0);
static NEW_FOLDS: AtomicU64 = AtomicU64::new(0);
static REDRIVES: AtomicU64 = AtomicU64::new(0);
static DRAINS: AtomicU64 = AtomicU64::new(0);
static ACQUIRES: AtomicU64 = AtomicU64::new(0);
static LEASE_DROPS: AtomicU64 = AtomicU64::new(0);
static HEADER_BEGINS: AtomicU64 = AtomicU64::new(0);
static ACCOUNTED: AtomicU64 = AtomicU64::new(0);
static BACKGROUND_CHECKS: AtomicU64 = AtomicU64::new(0);
static REG_FLUSH_KEY_BOOT_HIVE_CHECKPOINTS: AtomicU64 = AtomicU64::new(0);
static REG_FLUSH_KEY_DYNAMIC_HIVE_CHECKPOINTS: AtomicU64 = AtomicU64::new(0);
static SNAPSHOT_PUBLICATION: snapshot_publication::SnapshotPublicationState = snapshot_publication::SnapshotPublicationState::new();
static mut EXEC_WRITABLE_FS: Option<()> = Some(());
mod nt_fs {
    pub use crate::snapshot_publication::SnapshotCaptureEpoch;
    pub const STATUS_SUCCESS: u32 = 0;
    pub const STATUS_DEVICE_NOT_READY: u32 = super::NOT_READY;
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000009a;
    pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc0000010;
    pub struct RegistryWalContinuation;
    #[derive(Clone, Copy)] pub enum BlockSourceKind { Boot, Native, Draining }
}
mod allocator {
    pub const ALLOC_CTX_WRITABLE_SNAPSHOT: u32 = 0;
    pub fn enter_transient() {}
    pub fn enter_context(_: u32) {}
    pub fn enter_scope(_: &[u8]) {}
}
mod fs_loader {
    pub fn exec_fs_mount_identity() -> Option<u64> { Some(1) }
    pub fn exec_block_route_kind(_: u64) -> Option<crate::nt_fs::BlockSourceKind> {
        use crate::nt_fs::BlockSourceKind::*;
        Some(match crate::ROUTE.load(crate::Ordering::Acquire) { 1 => Native, 2 => Boot, 3 => Draining, _ => unreachable!() })
    }
}
mod driver_launch { pub fn mounted_native_background_needs_new_wake() -> bool { true } }
mod volume_owner { pub fn owns_volume() -> bool { crate::VOLUME_OWNED.load(crate::Ordering::Acquire) } }
fn print_str(_: &[u8]) {} fn print_hex(_: u32) {} fn print_u64(_: u64) {}
fn monotonic_time_100ns() -> u64 { NOW.load(Ordering::Acquire) }
fn disk_census_ticks() -> u64 { monotonic_time_100ns() }
fn report_service_finalize_failure(_: &[u8], status: u32) -> u32 { status }
struct ExecNtHandler {
    writable_fs_dirty: bool,
    writable_fs_commit_required: bool,
    volume_checkpoint_deferral: volume_checkpoint_deferral::Deferral<u64>,
}
impl ExecNtHandler {
    fn new() -> Self { Self { writable_fs_dirty: true, writable_fs_commit_required: true,
        volume_checkpoint_deferral: volume_checkpoint_deferral::Deferral::new() } }
    fn refresh_boot_hive_checkpoints_from_writable_config(&mut self) -> Result<bool,u32> { Ok(false) }
    fn complete_committed_mutable_hive_journal_snapshot(&mut self, _: &[u8]) { ACCOUNTED.fetch_add(1,Ordering::Relaxed); }
}
#[derive(Clone, Copy, Debug)]
enum Retained { BootFolding, Acknowledging, Installing, Failed, CapacityWaiting, CapacityFailed,
    NativeAdmission, NativeRechecking, NativeActive, NativeStalled }
impl Retained {
    fn uncertain(self) -> bool { matches!(self,Self::Failed|Self::CapacityFailed|Self::NativeStalled) }
}
"#;

const SERVICE_SUPPORT: &str = r#"
static VOLUME_LAZY_FLUSH_OWED: AtomicBool = AtomicBool::new(false);
static VOLUME_LAZY_FLUSH: AtomicU64 = AtomicU64::new(0);
static VOLUME_FLUSH_AWAITED: AtomicBool = AtomicBool::new(false);
static CHECKPOINT_TRIGGER_MEASURES: AtomicU64 = AtomicU64::new(0);
static CHECKPOINT_TRIGGER_LIMIT_REPORTED: AtomicBool = AtomicBool::new(false);
static SYSTEM_WAL_FOLD_DUE: AtomicBool = AtomicBool::new(false);
static SYSTEM_WAL_FIRST_DIRTY_100NS: AtomicU64 = AtomicU64::new(0);
pub fn seed_episode(first_dirty: u64, lazy: bool) {
    SYSTEM_WAL_FIRST_DIRTY_100NS.store(first_dirty,Ordering::Release);
    SYSTEM_WAL_FOLD_DUE.store(false,Ordering::Release);
    VOLUME_LAZY_FLUSH.store(0,Ordering::Release);
    VOLUME_FLUSH_AWAITED.store(false,Ordering::Release);
    VOLUME_LAZY_FLUSH_OWED.store(lazy,Ordering::Release);
}
pub fn first_dirty(value: u64) { SYSTEM_WAL_FIRST_DIRTY_100NS.store(value,Ordering::Release); }
pub fn lazy_owed() -> bool { VOLUME_LAZY_FLUSH_OWED.load(Ordering::Acquire) }
pub fn boundary(handler: &mut ExecNtHandler) -> u32 { checkpoint_service_loop_volume(handler) }
pub fn request_mounted_native_timer_rearm() {}
pub fn request_mounted_native_timer_rearm_after_service() {}
unsafe fn rearm_registered_active_delay_timer() {}
fn trace_system_wal_fold_boundary(_: &[u8], _: u32, _: bool) {}
// The late append is younger than the existing 60s background cadence. It must
// not be folded via the fresh required-checkpoint path solely due to this retry.
fn maybe_fold_system_wal() -> Result<(),u32> { BACKGROUND_CHECKS.fetch_add(1,Ordering::Relaxed); Ok(()) }
"#;

const VOLUME_SUPPORT: &str = r#"
pub(crate) use system_wal_fold::{fold_system_wal_if_dirty, pre_capacity_fold_retry_deadline, system_wal_fold_owner_retained};
static WRITABLE_FS_SNAPSHOT_COMMITS: AtomicU64 = AtomicU64::new(0);
static WRITABLE_FS_SNAPSHOT_COMMIT_GENERATION: AtomicU64 = AtomicU64::new(0);
static WRITABLE_FS_SNAPSHOT_COMMIT_BYTES: AtomicU64 = AtomicU64::new(0);
pub static OVERLAY_CREATES: AtomicU64 = AtomicU64::new(0);
pub static OVERLAY_READS: AtomicU64 = AtomicU64::new(0);
pub static OVERLAY_WRITES: AtomicU64 = AtomicU64::new(0);
pub static OVERLAY_SET_INFO: AtomicU64 = AtomicU64::new(0);
pub fn take_mount_dirty() -> bool { MOUNT_DIRTY.swap(false,Ordering::AcqRel) }
pub fn take_runtime_dirty() -> bool { RUNTIME_DIRTY.swap(false,Ordering::AcqRel) }
pub fn snapshot_restore_seen() -> bool { true }
pub fn legacy_snapshot_writes_allowed() -> bool { LEGACY.load(Ordering::Acquire) }
pub fn system_wal_fold_blocked() -> bool { WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire) }
pub unsafe fn storage_path() -> StoragePath {
    if system_wal_fold_blocked() { return StoragePath::Blocked; }
    match ROUTE.load(Ordering::Acquire) { 1=>StoragePath::Native,2=>StoragePath::Boot,3=>StoragePath::Draining,_=>unreachable!() }
}
pub fn reserve_progress() -> u64 { LEASE_DROPS.load(Ordering::Acquire) }
pub unsafe fn compact_unreferenced_blobs() -> Result<(),u32> { Ok(()) }
pub fn seed_owner(owner: Option<Retained>) { system_wal_fold::seed_owner(owner); }
pub fn owner_present() -> bool { unsafe { system_wal_fold::observed_owner().is_some() } }
pub fn reset_checkpoint() { native_checkpoint::reset(); }
/// A hive journal asks for the snapshot that its log's first record needs.
pub fn journal_baseline() -> Result<bool,u32> { unsafe { native_checkpoint::checkpoint_dirty_native() } }
mod system_wal_batch_native {
    pub fn request_drain_if_active() -> Result<(),u32> {
        crate::DRAINS.fetch_add(1,crate::Ordering::Relaxed);
        match crate::DRAIN_STATUS.load(crate::Ordering::Acquire) { 0 => Ok(()), status => Err(status) }
    }
}
mod snapshot_storage {
    use super::*;
    pub const BUSY: u32 = crate::BUSY;
    pub struct Lease;
    impl Drop for Lease { fn drop(&mut self) { LEASE_DROPS.fetch_add(1,Ordering::Relaxed); } }
    pub unsafe fn acquire() -> Result<Lease,u32> {
        ACQUIRES.fetch_add(1,Ordering::Relaxed);
        match ACQUIRE_STATUS.load(Ordering::Acquire) { 0 => Ok(Lease), status => Err(status) }
    }
    pub struct Manifest;
    impl Manifest { pub fn ordinary_checkpoint_ready(&self) -> bool { BASE.load(Ordering::Acquire)==HIGH.load(Ordering::Acquire) } }
    pub unsafe fn peek_wal_continuation(_: &mut Lease) -> Result<Manifest,u32> { Ok(Manifest) }
    pub unsafe fn cached_wal_manifest(_: &Lease) -> Result<Manifest,u32> { Ok(Manifest) }
    pub unsafe fn begin_wal_continuation_recheck_with_lease(_: Lease) -> Result<u64,u32> {
        HEADER_BEGINS.fetch_add(1,Ordering::Relaxed);
        panic!("a clean observation must not enter a snapshot header recheck")
    }
}
"#;

const NATIVE_CHECKPOINT_SUPPORT: &str = r#"
struct Commit;
static mut WORK: Option<Work> = None;
static CHECKPOINT_MEASURES: AtomicU64 = AtomicU64::new(0);
static CHECKPOINT_MEASURE_LIMIT_REPORTED: AtomicBool = AtomicBool::new(false);
fn block(status: u32) -> u32 { WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true,Ordering::Release); status }
unsafe fn advance_recheck() -> Result<(),u32> { panic!("fixture does not create an ordinary checkpoint owner") }
pub(super) fn reset() { unsafe { WORK = None; } }
"#;

const FOLD_SUPPORT: &str = r#"
struct ParentWork { owner: Retained }
struct PreCapacityFold { phase: PreCapacityPhase }
enum PreCapacityPhase { Waiting { retry_after_100ns: u64 }, Failed { status: u32 } }
static mut FOLD_WORK: Option<ParentWork> = None;
static mut PRE_CAPACITY_FOLD: Option<PreCapacityFold> = None;
pub(super) fn seed_owner(owner: Option<Retained>) {
    unsafe {
        FOLD_WORK = None;
        PRE_CAPACITY_FOLD = None;
        native::WORK = None;
        if let Some(owner) = owner {
            match owner {
                Retained::CapacityWaiting => PRE_CAPACITY_FOLD = Some(PreCapacityFold { phase: PreCapacityPhase::Waiting { retry_after_100ns: 200 } }),
                Retained::CapacityFailed => PRE_CAPACITY_FOLD = Some(PreCapacityFold { phase: PreCapacityPhase::Failed { status: DATA_ERROR } }),
                Retained::NativeAdmission | Retained::NativeRechecking | Retained::NativeActive | Retained::NativeStalled => native::WORK = Some(owner),
                _ => FOLD_WORK = Some(ParentWork { owner }),
            }
        }
    }
}
pub(super) unsafe fn observed_owner() -> Option<Retained> {
    if let Some(owner) = (&*core::ptr::addr_of!(FOLD_WORK)).as_ref() { return Some(owner.owner); }
    if let Some(work) = (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref() {
        return Some(match work.phase { PreCapacityPhase::Waiting { .. } => Retained::CapacityWaiting, PreCapacityPhase::Failed { .. } => Retained::CapacityFailed });
    }
    *core::ptr::addr_of!(native::WORK)
}
// Physical effect boundary: distinguish fresh admission, retained progress and
// uncertain failure. None of these mocked operations can certify a clean barrier.
pub(crate) unsafe fn fold_system_wal_if_dirty(trigger: &[u8]) -> Result<bool,u32> {
    assert_eq!(trigger,b"required-checkpoint");
    if let Some(owner) = observed_owner() {
        REDRIVES.fetch_add(1,Ordering::Relaxed);
        return Err(if owner.uncertain() { DATA_ERROR } else { BUSY });
    }
    NEW_FOLDS.fetch_add(1,Ordering::Relaxed);
    seed_owner(Some(Retained::NativeActive));
    Err(BUSY)
}
"#;
const NATIVE_FOLD_SUPPORT: &str = r#"
pub(super) static mut WORK: Option<Retained> = None;
"#;

const CASES: &str = r#"
fn reset() {
    writable_fs::seed_owner(None);
    writable_fs::reset_checkpoint();
    SNAPSHOT_PUBLICATION.mark_dirty();
    SNAPSHOT_PUBLICATION.begin_dirty_capture().unwrap().unwrap().publish().unwrap();
    for counter in [&NEW_FOLDS,&REDRIVES,&DRAINS,&ACQUIRES,&LEASE_DROPS,&HEADER_BEGINS,&ACCOUNTED,&BACKGROUND_CHECKS] {
        counter.store(0,Ordering::Relaxed);
    }
    for flag in [&LEGACY,&WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED,&VOLUME_OWNED,&MOUNT_DIRTY,&RUNTIME_DIRTY] {
        flag.store(false,Ordering::Release);
    }
    NOW.store(100,Ordering::Release);
    ROUTE.store(1,Ordering::Release);
    DRAIN_STATUS.store(0,Ordering::Release);
    ACQUIRE_STATUS.store(0,Ordering::Release);
    BASE.store(1336,Ordering::Release);
    HIGH.store(1336,Ordering::Release);
    service_sec_image::seed_episode(0,false);
}
fn n(counter: &AtomicU64) -> u64 { counter.load(Ordering::Acquire) }
fn assert_owed(handler: &ExecNtHandler) {
    assert!(handler.writable_fs_dirty && handler.writable_fs_commit_required);
}
fn append_durable_wal() {
    HIGH.fetch_add(1,Ordering::Release);
    RUNTIME_DIRTY.store(true,Ordering::Release);
    service_sec_image::first_dirty(NOW.load(Ordering::Acquire));
}
fn prior_fold_then_late_wal() -> ExecNtHandler {
    reset();
    let mut handler = ExecNtHandler::new();
    SNAPSHOT_PUBLICATION.mark_dirty();
    append_durable_wal();
    service_sec_image::seed_episode(100,true);
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!(n(&NEW_FOLDS),1,"dirty original checkpoint must begin one fold");
    assert_owed(&handler);
    assert_eq!(n(&ACQUIRES),0);
    SNAPSHOT_PUBLICATION.begin_fold_capture().unwrap().publish().unwrap();
    writable_fs::seed_owner(None);
    BASE.store(n(&HIGH),Ordering::Release);
    service_sec_image::first_dirty(0);
    NOW.store(101,Ordering::Release);
    append_durable_wal();
    assert!(!SNAPSHOT_PUBLICATION.is_dirty());
    assert_eq!(n(&HIGH),n(&BASE)+1);
    handler
}
#[test]
fn already_published_lazy_epoch_with_one_new_anchored_record_uses_clean_barrier() {
    let mut handler = prior_fold_then_late_wal();
    let published = SNAPSHOT_PUBLICATION.epochs();
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!(n(&NEW_FOLDS),1,"clean snapshot already published: later anchored WAL must not mint another fold");
    assert_eq!((n(&DRAINS),n(&ACQUIRES),n(&LEASE_DROPS),n(&HEADER_BEGINS)),(1,1,1,0));
    assert_eq!(n(&HIGH),n(&BASE)+1,"settlement must leave the independently durable suffix replayable");
    assert_eq!(SNAPSHOT_PUBLICATION.epochs(),published);
    assert!(!handler.writable_fs_dirty && !handler.writable_fs_commit_required);
    assert!(!service_sec_image::lazy_owed());
    assert_eq!(n(&ACCOUNTED),1);
}
#[test]
fn newly_dirty_volume_after_previous_capture_still_folds_stale_base() {
    let mut handler = prior_fold_then_late_wal();
    SNAPSHOT_PUBLICATION.mark_dirty();
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!(n(&NEW_FOLDS),2);
    assert_eq!(n(&ACQUIRES),0);
    assert_owed(&handler);
    assert!(SNAPSHOT_PUBLICATION.is_dirty());
}
#[test]
fn clean_barrier_defers_on_batch_then_reserve_busy_and_only_exact_success_settles() {
    let mut handler = prior_fold_then_late_wal();
    DRAIN_STATUS.store(BUSY,Ordering::Release);
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!((n(&NEW_FOLDS),n(&DRAINS),n(&ACQUIRES),n(&ACCOUNTED)),(1,1,0,0));
    assert_owed(&handler);
    assert!(service_sec_image::lazy_owed());
    DRAIN_STATUS.store(0,Ordering::Release);
    ACQUIRE_STATUS.store(BUSY,Ordering::Release);
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!((n(&NEW_FOLDS),n(&DRAINS),n(&ACQUIRES),n(&ACCOUNTED)),(1,2,1,0));
    assert_owed(&handler);
    ACQUIRE_STATUS.store(0,Ordering::Release);
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!((n(&NEW_FOLDS),n(&DRAINS),n(&ACQUIRES),n(&LEASE_DROPS),n(&ACCOUNTED)),(1,3,2,1,1));
    assert!(!handler.writable_fs_commit_required);
}
/// A dirty volume behind one WAL record, with nobody asking for durability yet.
fn dirty_volume_behind_the_wal() -> ExecNtHandler {
    reset();
    let mut handler = ExecNtHandler::new();
    handler.writable_fs_dirty = false;
    handler.writable_fs_commit_required = false;
    append_durable_wal();
    SNAPSHOT_PUBLICATION.mark_dirty();
    handler
}
#[test]
fn a_caller_that_only_a_fold_can_serve_does_not_wait_for_the_lazy_delay() {
    let mut handler = dirty_volume_behind_the_wal();
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!(n(&NEW_FOLDS),0,"nobody waits: the lazy delay still paces the fold");
    assert_eq!(writable_fs::journal_baseline(),Err(BUSY));
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!(n(&NEW_FOLDS),1,"the refused caller needs this fold now");
}
#[test]
fn a_waiting_caller_does_not_start_a_fold_the_storage_path_cannot_serve() {
    let mut handler = dirty_volume_behind_the_wal();
    assert_eq!(writable_fs::journal_baseline(),Err(BUSY));
    ROUTE.store(3,Ordering::Release);
    assert_eq!(service_sec_image::boundary(&mut handler),0);
    assert_eq!(n(&NEW_FOLDS),0);
}
#[test]
fn clean_barrier_refusal_keeps_required_state_and_is_never_success() {
    let mut handler = prior_fold_then_late_wal();
    ACQUIRE_STATUS.store(DATA_ERROR,Ordering::Release);
    assert_eq!(service_sec_image::boundary(&mut handler),DATA_ERROR);
    assert_eq!((n(&NEW_FOLDS),n(&DRAINS),n(&ACQUIRES),n(&ACCOUNTED)),(1,1,1,0));
    assert_owed(&handler);
}
#[test]
fn retained_or_uncertain_fold_states_redrive_even_when_cadence_and_dirty_are_clear() {
    for owner in [Retained::BootFolding,Retained::Acknowledging,Retained::Installing,Retained::Failed,
        Retained::CapacityWaiting,Retained::CapacityFailed,Retained::NativeAdmission,
        Retained::NativeRechecking,Retained::NativeActive,Retained::NativeStalled] {
        reset();
        let mut handler = ExecNtHandler::new();
        writable_fs::seed_owner(Some(owner));
        // Stalled/failed owners block the mount. The checkpoint path must report
        // its refusal without abandoning the owner even though the route cannot fold.
        WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(owner.uncertain(),Ordering::Release);
        let expected = if owner.uncertain() { NOT_READY } else { 0 };
        let redrives = u64::from(!owner.uncertain());
        assert_eq!(service_sec_image::boundary(&mut handler),expected,"{owner:?}");
        assert_eq!((n(&REDRIVES),n(&NEW_FOLDS),n(&DRAINS),n(&ACQUIRES),n(&ACCOUNTED)),(redrives,0,0,0,0),"{owner:?}");
        assert!(writable_fs::owner_present(),"retained owner was abandoned: {owner:?}");
        assert_owed(&handler);
    }
}
#[test]
fn boot_clean_reserve_barrier_also_avoids_fresh_fold_but_preserves_legacy_and_draining_guards() {
    for (route,legacy) in [(2,false),(2,true),(3,false)] {
        reset();
        ROUTE.store(route,Ordering::Release);
        LEGACY.store(legacy,Ordering::Release);
        let mut handler = ExecNtHandler::new();
        append_durable_wal();
        assert_eq!(service_sec_image::boundary(&mut handler),0);
        assert_eq!(n(&NEW_FOLDS),0);
        if route == 3 { assert_owed(&handler); assert_eq!(n(&ACQUIRES),0); }
        else { assert_eq!((n(&ACQUIRES),n(&LEASE_DROPS),n(&ACCOUNTED)),(1,1,1)); assert!(!handler.writable_fs_commit_required); }
    }
}
"#;
