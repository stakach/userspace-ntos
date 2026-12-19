//! The synchronous boot fold must retain CM's checkpoint before its capacity fence is admitted.

use std::process::Command;

#[test]
fn boot_fold_capacity_refusal_preserves_exact_checkpoint_until_retry() {
    let source = include_str!(
        "../../../components/ntos-executive/src/writable_fs/system_wal_fold.rs"
    );
    let signature = "pub(crate) unsafe fn fold_system_wal_if_dirty()";
    let (_, tail) = source.split_once(signature).expect("production fold entry");
    let (body, _) = tail.split_once("\n}\n").expect("fold entry boundary");
    let fixture = format!("{MOCKS}\nunsafe fn fold_system_wal_if_dirty(){body}\n}}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-boot-system-fold-capacity-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "boot fold admission fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "boot fold admission regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const MOCKS: &str = r#"
use std::sync::{Mutex, atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering}};
static PREPARED_DROPS: AtomicUsize = AtomicUsize::new(0);
static CM_PREPARES: AtomicUsize = AtomicUsize::new(0);
static CM_TOKEN: AtomicU64 = AtomicU64::new(0);
const CHECKPOINT_TOKEN: u64 = 171;
const CHECKPOINT_IMAGE: &[u8] = b"boot SYSTEM image";
static CAPACITY_STATUS: AtomicU32 = AtomicU32::new(0);
static CAPACITY_FENCED: AtomicBool = AtomicBool::new(false);
static CAPACITY_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
static CAPACITY_IMAGE_LEN: AtomicUsize = AtomicUsize::new(0);
static WAL_TAKES: AtomicUsize = AtomicUsize::new(0);
static PHYSICAL_FOLDS: AtomicUsize = AtomicUsize::new(0);
static ACK_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
static LEASE_DROPS: AtomicUsize = AtomicUsize::new(0);
static SYSTEM_WAL_FOLD_REQUIRED: AtomicBool = AtomicBool::new(true);
static WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED: AtomicBool = AtomicBool::new(false);
static NOW_100NS: AtomicU64 = AtomicU64::new(100_000_000);
static mut FOLD_WORK: Option<FoldWork> = None;
type SectionMountId = u64;
const MOUNT: SectionMountId = 9;

struct Prepared { transfer_token: u64, image: Vec<u8> }
impl Drop for Prepared {
    fn drop(&mut self) { PREPARED_DROPS.fetch_add(1, Ordering::AcqRel); }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Manifest {
    incarnation: u64, base_serial: u64, high_water_serial: u64, high_water_end_lba: u64,
}
const fn manifest() -> Manifest {
    Manifest { incarnation: 1, base_serial: 3, high_water_serial: 7, high_water_end_lba: 20 }
}
static CURRENT_MOUNT: AtomicU64 = AtomicU64::new(MOUNT);
static CURRENT_ROUTE: AtomicU32 = AtomicU32::new(0);
static OBSERVED_MANIFEST: Mutex<Manifest> = Mutex::new(manifest());
static TAKEN_MANIFEST: Mutex<Option<Manifest>> = Mutex::new(None);
struct Lease(SectionMountId);
impl Lease {
    fn identity(&self) -> &SectionMountId { &self.0 }
    fn store(&self) -> () { () }
}
impl Drop for Lease {
    fn drop(&mut self) { LEASE_DROPS.fetch_add(1, Ordering::AcqRel); }
}
#[derive(Debug, Eq, PartialEq)]
enum Phase { Acknowledging, Installing, Folding, Failed }
struct FoldWork {
    capture_epoch: Option<()>, prepared: Option<Prepared>, lease: Lease,
    old_continuation: Option<()>, old_pair: Option<()>, next_continuation: Option<()>,
    next_pair: Option<()>, publish_prepared_after_ack: bool, phase: Phase,
}
mod nt_fs {
    #[derive(Clone, Copy)]
    pub enum BlockSourceKind { Native, Draining, Boot }
    pub const STATUS_DEVICE_NOT_READY: u32 = 0xc000_00a3;
    pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010;
    pub const STATUS_DATA_ERROR: u32 = 0xc000_003e;
}
mod volume_owner { pub fn owns_volume() -> bool { false } }
mod allocator { pub fn enter_durable() {} }
mod fs_loader {
    use super::*;
    pub fn exec_fs_mount_identity() -> Option<SectionMountId> {
        Some(CURRENT_MOUNT.load(Ordering::Acquire))
    }
    pub fn exec_block_route_kind(mount: SectionMountId) -> Option<nt_fs::BlockSourceKind> {
        assert_eq!(Some(mount), exec_fs_mount_identity());
        Some(match CURRENT_ROUTE.load(Ordering::Acquire) {
            0 => nt_fs::BlockSourceKind::Boot,
            1 => nt_fs::BlockSourceKind::Draining,
            2 => nt_fs::BlockSourceKind::Native,
            _ => unreachable!(),
        })
    }
}
mod native {
    // No native request enters in this boundary control. The final handoff fixture
    // must exercise the actual native admission owner with the transferred token.
    pub unsafe fn fold_system_wal_native() -> Result<bool, u32> { Err(super::snapshot_storage::BUSY) }
}
fn ensure_mounted() -> Result<(), u32> { Ok(()) }
fn legacy_snapshot_writes_allowed() -> bool { false }
fn report_fold_failure(_: &[u8], status: u32) -> u32 { status }
fn trace_fold_admission(_: &[u8], _: &Manifest, _: bool, _: Option<bool>, _: u32) {}
fn block(status: u32) -> u32 {
    WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(true, Ordering::Release);
    status
}
fn mark_runtime_dirty() {}
fn monotonic_time_100ns() -> u64 { NOW_100NS.load(Ordering::Acquire) }
fn config_manager_prepare_system_hive_checkpoint_for_restored_wal() -> Result<Prepared, i32> {
    CM_PREPARES.fetch_add(1, Ordering::AcqRel);
    if CM_TOKEN.compare_exchange(0, CHECKPOINT_TOKEN, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return Err(snapshot_storage::BUSY as i32);
    }
    Ok(Prepared { transfer_token: CHECKPOINT_TOKEN, image: CHECKPOINT_IMAGE.to_vec() })
}
fn config_manager_prepare_system_hive_checkpoint() -> Result<Option<Prepared>, i32> {
    config_manager_prepare_system_hive_checkpoint_for_restored_wal().map(Some)
}
mod system_snapshot_capacity {
    use super::*;
    pub fn begin_fold(image_len: Option<usize>) -> Result<(), u32> {
        CAPACITY_ATTEMPTS.fetch_add(1, Ordering::AcqRel);
        CAPACITY_IMAGE_LEN.store(image_len.unwrap_or(0), Ordering::Release);
        let status = CAPACITY_STATUS.load(Ordering::Acquire);
        if status != 0 { return Err(status); }
        if CAPACITY_FENCED.swap(true, Ordering::AcqRel) { Err(snapshot_storage::BUSY) } else { Ok(()) }
    }
}
mod snapshot_storage {
    use super::*;
    pub(super) type Lease = super::Lease;
    pub const BUSY: u32 = 0x8000_0011;
    pub fn acquire() -> Result<Lease, u32> {
        Ok(super::Lease(CURRENT_MOUNT.load(Ordering::Acquire)))
    }
    pub fn peek_wal_continuation(_: &mut Lease) -> Result<Manifest, u32> {
        Ok(*OBSERVED_MANIFEST.lock().unwrap())
    }
    pub fn take_wal_continuation(_: &mut Lease) -> Result<((), (), Manifest), u32> {
        assert_eq!(CURRENT_ROUTE.load(Ordering::Acquire), 0,
            "synchronous boot reserve may not enter a draining or native route");
        assert!(CAPACITY_FENCED.load(Ordering::Acquire));
        WAL_TAKES.fetch_add(1, Ordering::AcqRel);
        let observed = *OBSERVED_MANIFEST.lock().unwrap();
        Ok(((), (), TAKEN_MANIFEST.lock().unwrap().unwrap_or(observed)))
    }
}
unsafe fn fold_retained(_: (), observed: Manifest) -> Result<(), u32> {
    let work = (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().expect("exact pre-effect owner");
    assert_eq!(work.phase, Phase::Folding);
    assert_eq!(observed, *OBSERVED_MANIFEST.lock().unwrap());
    assert!(work.old_continuation.is_some() && work.old_pair.is_some());
    let prepared = work.prepared.as_ref().expect("original CM checkpoint");
    assert_eq!(prepared.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(prepared.image.as_slice(), CHECKPOINT_IMAGE);
    PHYSICAL_FOLDS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}
unsafe fn acknowledge_retained() -> Result<bool, u32> {
    let work = (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().expect("retained ACK owner");
    assert_eq!(work.phase, Phase::Acknowledging);
    let prepared = work.prepared.as_ref().unwrap();
    assert_eq!(prepared.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(prepared.image.as_slice(), CHECKPOINT_IMAGE);
    ACK_ATTEMPTS.fetch_add(1, Ordering::AcqRel);
    Err(snapshot_storage::BUSY)
}
unsafe fn install_retained() -> Result<bool, u32> { panic!("no ACK received") }
fn reset() {
    unsafe { FOLD_WORK = None; }
    for counter in [&PREPARED_DROPS, &CM_PREPARES, &CAPACITY_ATTEMPTS, &CAPACITY_IMAGE_LEN,
        &WAL_TAKES, &PHYSICAL_FOLDS, &ACK_ATTEMPTS, &LEASE_DROPS] {
        counter.store(0, Ordering::Release);
    }
    CM_TOKEN.store(0, Ordering::Release);
    CURRENT_MOUNT.store(MOUNT, Ordering::Release);
    CURRENT_ROUTE.store(0, Ordering::Release);
    *OBSERVED_MANIFEST.lock().unwrap() = manifest();
    *TAKEN_MANIFEST.lock().unwrap() = None;
    CAPACITY_STATUS.store(0, Ordering::Release);
    CAPACITY_FENCED.store(false, Ordering::Release);
    SYSTEM_WAL_FOLD_REQUIRED.store(true, Ordering::Release);
    WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.store(false, Ordering::Release);
    NOW_100NS.store(100_000_000, Ordering::Release);
}
"#;

const CASES: &str = r#"
#[test]
fn successful_capacity_transfers_the_original_boot_checkpoint_to_effect_owner() {
    reset();
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    let work = unsafe { (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().unwrap() };
    assert_eq!(work.phase, Phase::Acknowledging);
}

#[test]
fn capacity_refusal_keeps_one_preparation_for_the_boot_fold_retry() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);

    NOW_100NS.store(200_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);

    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 3);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);

    // Retry the exact ACK instead of preparing or committing the image again.
    NOW_100NS.store(400_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 3);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
}

fn retain_boot_capacity_refusal() {
    reset();
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(snapshot_storage::BUSY));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 1);
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(200_000_000, Ordering::Release);
}

fn assert_boot_no_effect_checkpoint_retained() {
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
}

#[test]
fn boot_capacity_retry_refuses_changed_mount_and_wal_before_any_effect() {
    retain_boot_capacity_refusal();
    CURRENT_MOUNT.store(MOUNT + 1, Ordering::Release);
    assert!(unsafe { fold_system_wal_if_dirty() }.is_err());
    assert_boot_no_effect_checkpoint_retained();

    for changed in [
        Manifest { incarnation: 2, ..manifest() },
        Manifest { base_serial: 4, ..manifest() },
        Manifest { high_water_serial: 6, ..manifest() },
        Manifest { high_water_end_lba: 19, ..manifest() },
        Manifest { high_water_end_lba: 21, ..manifest() },
    ] {
        retain_boot_capacity_refusal();
        *OBSERVED_MANIFEST.lock().unwrap() = changed;
        assert!(unsafe { fold_system_wal_if_dirty() }.is_err());
        assert_boot_no_effect_checkpoint_retained();
    }
}

#[test]
fn boot_capacity_owner_survives_mount_route_cutover_without_boot_io_or_second_begin() {
    retain_boot_capacity_refusal();
    CURRENT_ROUTE.store(1, Ordering::Release);
    assert!(unsafe { fold_system_wal_if_dirty() }.is_err());
    assert_boot_no_effect_checkpoint_retained();

    CURRENT_ROUTE.store(2, Ordering::Release);
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert!(unsafe { fold_system_wal_if_dirty() }.is_err());
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
}

#[test]
fn boot_capacity_owner_preserves_checkpoint_if_taken_manifest_contradicts_read() {
    reset();
    *TAKEN_MANIFEST.lock().unwrap() = Some(Manifest { incarnation: 2, ..manifest() });
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert!(WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire));
}

#[test]
fn contradictory_capacity_refusal_does_not_discard_the_boot_checkpoint() {
    reset();
    CAPACITY_STATUS.store(nt_fs::STATUS_DATA_ERROR, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty() }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
}
"#;
