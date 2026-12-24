//! Execute the native block pending terminal body across exact completion and strict ACK.

use std::{fs, path::PathBuf, process::Command};

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");

struct FixtureDir(PathBuf);

impl Drop for FixtureDir {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

#[test]
fn block_stage_samples_only_a_settled_exact_ack() {
    let start = SOURCE.find("unsafe fn poll_pending() -> usize {")
        .expect("native physical pending owner");
    let tail = &SOURCE[start..];
    let body = &tail[..tail.find("\n// Native dispatch may enter")
        .expect("pending owner end")];
    let owner_start = SOURCE.find("    fn stage_owner(&self)")
        .expect("native retained-claim stage owner");
    let owner_tail = &SOURCE[owner_start..];
    let owner_body = &owner_tail[..owner_tail.find("    fn census_kind(&self)")
        .expect("end of native stage owner")];
    let dir = FixtureDir(std::env::temp_dir().join(format!(
        "nt-block-stage-ack-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    )));
    fs::create_dir(&dir.0).expect("create fixture directory");
    let path = dir.0.join("block_stage.rs");
    let binary = dir.0.join("block_stage_test");
    fs::write(&path, format!("{}\nimpl WorkClaim {{\n{}\n}}\n{}\n{}",
        PREFIX, owner_body, body, SUFFIX))
        .expect("write production-body fixture");
    let build = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .arg("--edition=2021").arg("--test").arg(&path).arg("-o").arg(&binary)
        .output().expect("compile production body");
    assert!(build.status.success(), "fixture compile failed:\n{}",
        String::from_utf8_lossy(&build.stderr));
    let run = Command::new(&binary).arg("--test-threads=1")
        .output().expect("run fixture");
    assert!(run.status.success(), "production block owner failed:\n{}\n{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const PREFIX: &str = r#"
#![allow(dead_code, static_mut_refs)]
use std::sync::atomic::{AtomicU64, Ordering};
static NATIVE_PENDING_IRP: AtomicU64 = AtomicU64::new(0);
static SAMPLES: AtomicU64 = AtomicU64::new(0);
static SETTLED: AtomicU64 = AtomicU64::new(0);
static ACK_MODE: AtomicU64 = AtomicU64::new(0);
static COMPLETION_IDENTITY: AtomicU64 = AtomicU64::new(1);
static CLOCK: AtomicU64 = AtomicU64::new(100);
const IO_MANAGER_COMPONENT_ID: u64 = 9;
mod major { pub const IRP_MJ_INTERNAL_DEVICE_CONTROL: u8 = 15; }
mod nt_status {
    #[derive(Clone, Copy)] pub struct NtStatus(pub i32);
    impl NtStatus { pub fn is_success(self) -> bool { self.0 >= 0 } }
}
mod completion_retry {
    pub fn retried<T, E>(value: Result<T, E>) -> Result<T, E> { value }
}
#[derive(Clone, Copy)] struct Id(u64);
impl Id { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct Scsi { pdo: Id }
#[derive(Clone, Copy)] struct Route { driver_id: Id, scsi: Scsi }
struct Command;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NativeBlockStageOwner {
    Sector, Mutation, Relation, Hive, Storage, Checkpoint, Fold, SystemBatch,
}
struct SnapshotClaim(usize);
impl SnapshotClaim { fn owner_index(&self) -> usize { self.0 } }
struct SectorClaim(usize);
enum WorkClaim { Sector(SectorClaim), Snapshot(SnapshotClaim), DiskFile { mount: u64 } }
impl WorkClaim {
    fn census_kind(&self) -> usize {
        match self { Self::Sector(claim) => claim.0, Self::Snapshot(claim) => 4 + claim.0,
            Self::DiskFile { .. } => 11 }
    }
}
struct Terminal { status: nt_status::NtStatus, packet: Vec<u8> }
struct Stage { ticket: u64, irp: u64, owner: u8, terminal_at: Option<u64> }
impl Stage {
    fn complete(self, ack_at: Option<u64>, finished_at: Option<u64>) -> Option<Self> {
        let (Some(terminal), Some(ack), Some(finished)) =
            (self.terminal_at, ack_at, finished_at) else { return None; };
        if self.ticket == 0 || self.irp == 0 || self.owner != 7
            || terminal > ack || ack > finished { return None; }
        Some(self)
    }
}
struct Pending {
    claim: (), ticket: u64, route: Route, command: Command, irp: Id,
    requestor_tid: u64, terminal: Option<Terminal>, started_ticks: u64,
    dispatch_returned_ticks: u64, terminal_ticks: u64, stage: Option<Stage>,
}
static mut PENDING: Option<Pending> = None;
struct Completion {
    client_id: u64, driver_id: u64, completion_driver_id: u64,
    device_id: u64, completion_device_id: u64,
    requestor_tid: u64, major: u8, status: u32,
}
unsafe fn completed_device_control_irp_exact(irp: u64) -> Option<Completion> {
    (irp == 41).then(|| {
        let identity = COMPLETION_IDENTITY.load(Ordering::Relaxed);
        Completion { client_id: IO_MANAGER_COMPONENT_ID, driver_id: identity,
            completion_driver_id: identity, device_id: 2, completion_device_id: 2,
            requestor_tid: 3, major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL, status: 0 }
    })
}
fn packet_capacity(_: &Command) -> Option<usize> { Some(0) }
unsafe fn copy_completed_irp_output_exact(_: u64, _: u64, _: &mut [u8])
    -> Result<usize, ()> { Ok(0) }
unsafe fn acknowledge_completed_irp_strict(_: u64) -> Result<(), ()> {
    if ACK_MODE.load(Ordering::Relaxed) == 0 { Ok(()) } else { Err(()) }
}
fn diagnostic_time_100ns() -> Option<u64> { Some(CLOCK.fetch_add(10, Ordering::Relaxed)) }
fn observe_native_block_stage(stage: Stage) {
    assert_eq!((stage.ticket, stage.irp, stage.owner), (17, 41, 7));
    SAMPLES.fetch_add(1, Ordering::Relaxed);
}
fn settle(_: Pending, _: Terminal) { SETTLED.fetch_add(1, Ordering::Relaxed); }
struct Phase;
impl Phase { fn record(&self, _: u64, _: u64) {} }
static NATIVE_DISPATCH_TERMINAL_PHASE: Phase = Phase;
static NATIVE_DISPATCH_RETURN_TERMINAL_PHASE: Phase = Phase;
fn disk_census_ticks() -> u64 { 1 }
fn prepare() {
    SAMPLES.store(0, Ordering::Relaxed);
    SETTLED.store(0, Ordering::Relaxed);
    ACK_MODE.store(0, Ordering::Relaxed);
    COMPLETION_IDENTITY.store(1, Ordering::Relaxed);
    CLOCK.store(100, Ordering::Relaxed);
    NATIVE_PENDING_IRP.store(41, Ordering::Relaxed);
    unsafe { PENDING = Some(Pending {
        claim: (), ticket: 17, route: Route { driver_id: Id(1), scsi: Scsi { pdo: Id(2) } },
        command: Command, irp: Id(41), requestor_tid: 3, terminal: None,
        started_ticks: 1, dispatch_returned_ticks: 1, terminal_ticks: 0,
        stage: Some(Stage { ticket: 17, irp: 41, owner: 7, terminal_at: None }),
    }); }
}
"#;

const SUFFIX: &str = r#"
#[test]
fn source_class_and_snapshot_owner_come_from_the_retained_claim() {
    for kind in 0..4 {
        assert_eq!(WorkClaim::Sector(SectorClaim(kind)).stage_owner(),
            Some((kind as u8 + 1, NativeBlockStageOwner::Sector)));
    }
    let owners = [NativeBlockStageOwner::Mutation, NativeBlockStageOwner::Relation,
        NativeBlockStageOwner::Hive, NativeBlockStageOwner::Storage,
        NativeBlockStageOwner::Checkpoint, NativeBlockStageOwner::Fold,
        NativeBlockStageOwner::SystemBatch];
    for (index, owner) in owners.into_iter().enumerate() {
        assert_eq!(WorkClaim::Snapshot(SnapshotClaim(index)).stage_owner(),
            Some((13, owner)));
    }
    assert_eq!(WorkClaim::Snapshot(SnapshotClaim(7)).stage_owner(), None);
    assert_eq!(WorkClaim::DiskFile { mount: 1 }.stage_owner(), None);
}
#[test]
fn exact_terminal_and_ack_emit_once_after_settle() {
    prepare();
    assert_eq!(unsafe { poll_pending() }, 1);
    assert_eq!(SETTLED.load(Ordering::Relaxed), 1);
    assert_eq!(SAMPLES.load(Ordering::Relaxed), 1);
    assert!(unsafe { PENDING.is_none() });
    assert_eq!(unsafe { poll_pending() }, 0);
    assert_eq!(SAMPLES.load(Ordering::Relaxed), 1);
}
#[test]
fn wrong_completion_identity_retains_ticket_and_never_samples() {
    prepare();
    COMPLETION_IDENTITY.store(8, Ordering::Relaxed);
    assert_eq!(unsafe { poll_pending() }, 0);
    assert!(unsafe { PENDING.is_some() });
    assert_eq!(NATIVE_PENDING_IRP.load(Ordering::Relaxed), 41);
    assert_eq!(SAMPLES.load(Ordering::Relaxed), 0);
    assert_eq!(SETTLED.load(Ordering::Relaxed), 0);
}
#[test]
fn uncertain_ack_retains_exact_ticket_and_sample_until_ack() {
    prepare();
    ACK_MODE.store(1, Ordering::Relaxed);
    assert_eq!(unsafe { poll_pending() }, 0);
    assert!(unsafe { PENDING.as_ref().unwrap().terminal.is_some() });
    assert_eq!(NATIVE_PENDING_IRP.load(Ordering::Relaxed), 41);
    assert_eq!(SAMPLES.load(Ordering::Relaxed), 0);
    assert_eq!(SETTLED.load(Ordering::Relaxed), 0);
    ACK_MODE.store(0, Ordering::Relaxed);
    assert_eq!(unsafe { poll_pending() }, 1);
    assert_eq!(SAMPLES.load(Ordering::Relaxed), 1);
    assert_eq!(SETTLED.load(Ordering::Relaxed), 1);
}
"#;
