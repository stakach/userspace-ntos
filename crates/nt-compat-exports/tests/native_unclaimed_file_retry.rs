//! Boot 46329910024 retained a Hook File pump with no new child, a live exact
//! key, and a retryable receive continuation. The child selector required a
//! child, while the retry selector required a claim that only the child path
//! could create. Compile the production retry selector against controlled rows.

use std::process::Command;

const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unclaimed_retryable_file_pump_is_driven_without_a_new_child() {
    let selector = OWNERS
        .split_once("pub(super) unsafe fn redrive_retryable_generic_file_pump_after(")
        .expect("native retry selector")
        .1
        .split_once("\npub(super) enum DispatchResult")
        .expect("retry selector boundary")
        .0;
    let row_authority = OWNERS
        .split_once("impl Row {")
        .expect("native File row authority")
        .1
        .split_once("\n}\n\n/// Counts dispatches")
        .expect("File row authority boundary")
        .0;
    let fences = OWNERS
        .split_once("\nfn pump_occupies(")
        .expect("native Hook row occupancy")
        .1
        .split_once("\npub(super) fn generic_file_pump_unsettled_after(")
        .expect("Hook row fence boundary")
        .0;
    assert!(!selector.contains("drive_one_nested_file_child_step"),
        "a no-child retry must not select or replay a nested child");
    let source = format!(
        "{SUPPORT}\nimpl Row {{{row_authority}\n}}\nfn pump_occupies({fences}\n\
         mod native {{\nuse super::*;\n\
         pub(super) unsafe fn redrive_retryable_generic_file_pump_after({selector}\n}}\n{CASES}"
    );
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-unclaimed-file-retry-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native File selector fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "unclaimed File retry regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flight { PumpSuspended, PumpReturned, Blocked }
#[derive(Clone, Copy, PartialEq, Eq)]
struct HookPumpIdentity { owner_id: u64, device: u64, current_key: u64 }
#[derive(Clone, Copy)]
struct Authority { current: bool }
impl Authority { fn live(&self) -> bool { self.current } }
struct Invocation { key: u64 }
impl Invocation { fn key(&self) -> u64 { self.key } }
struct Continuation { retryable: bool, child_ready: bool, awaiting_wake: bool }
impl Continuation {
    fn retry_without_new_child(&self) -> bool { self.retryable }
    fn child_work_ready(&self) -> bool { self.child_ready }
    fn awaiting_own_wake(&self) -> bool { self.awaiting_wake }
}
struct SuspendedFilePumpOwner { invocation: Invocation, continuation: Continuation }
enum Payload { PumpSuspended(SuspendedFilePumpOwner) }
struct Row {
    id: u64,
    irp_id: Option<u64>,
    primary_device: Option<u64>,
    completion_storage: Option<(u64, u64)>,
    flight: Flight,
    hook_pump: Option<HookPumpIdentity>,
    hook_pump_claimed: bool,
    authorities: Vec<Authority>,
    payload: Option<Payload>,
    recorded_generic_child_ran: Option<bool>,
}
#[derive(Clone, Copy)]
struct GenericFilePumpSelector {
    row_id: u64, irp_id: u64, key: u64, hook_owner_id: u64, device: u64,
}
#[derive(Debug, PartialEq, Eq)]
enum GenericFilePumpDrive { NoWork, SchedulerYielded, Returned }
static mut ROWS: Vec<Row> = Vec::new();
static ORPHANED: AtomicBool = AtomicBool::new(false);
static RESUMES: AtomicUsize = AtomicUsize::new(0);
static CHILD_STEPS: AtomicUsize = AtomicUsize::new(0);
fn rows() -> &'static mut Vec<Row> { unsafe { &mut *std::ptr::addr_of_mut!(ROWS) } }
fn generic_orphan_after(_: u64) -> bool { ORPHANED.load(Ordering::SeqCst) }
fn hosted_completion_storage_instance(dependent: u64) -> u64 { dependent + 1000 }
fn live_route(id: u64) -> bool {
    let row = rows().iter().find(|row| row.id == id).expect("retained File row");
    row.live_route()
}
fn resume_generic_file_pump(selector: GenericFilePumpSelector) -> GenericFilePumpDrive {
    let row = rows().iter().find(|row| row.id == selector.row_id)
        .expect("retry retained its exact File row");
    assert_eq!(row.irp_id, Some(selector.irp_id));
    assert!(row.hook_pump_claimed, "claim the row before entering its receive half");
    assert!(row.authorities.iter().all(Authority::live));
    assert!(live_route(selector.row_id),
        "the exact completion-storage source must still be live before a retry claim");
    let identity = row.hook_pump.expect("retained Hook identity");
    assert_eq!(identity.current_key, selector.key);
    assert_eq!(identity.owner_id, selector.hook_owner_id);
    assert_eq!(identity.device, selector.device);
    assert!(matches!(row.payload.as_ref(), Some(Payload::PumpSuspended(pump))
        if pump.invocation.key() == selector.key
            && pump.continuation.retry_without_new_child()
            && !pump.continuation.awaiting_own_wake()
            && !pump.continuation.child_work_ready()));
    RESUMES.fetch_add(1, Ordering::SeqCst);
    GenericFilePumpDrive::SchedulerYielded
}
fn redrive_recorded_generic_file_pump(_: GenericFilePumpSelector) -> GenericFilePumpDrive {
    panic!("an unrecorded retry cannot consume a child receipt")
}
"#;

const CASES: &str = r#"
use native::redrive_retryable_generic_file_pump_after;

fn row(id: u64, flight: Flight, claimed: bool, key: u64, live: bool, retryable: bool) -> Row {
    Row {
        id, irp_id: Some(id + 100), flight,
        primary_device: Some(id + 300),
        completion_storage: Some((id + 400, id + 1400)),
        hook_pump: Some(HookPumpIdentity {
            owner_id: id + 200, device: id + 300, current_key: key,
        }),
        hook_pump_claimed: claimed,
        authorities: vec![Authority { current: live }],
        payload: Some(Payload::PumpSuspended(SuspendedFilePumpOwner {
            invocation: Invocation { key },
            continuation: Continuation { retryable, child_ready: false, awaiting_wake: false },
        })),
        recorded_generic_child_ran: None,
    }
}
fn reset(next: Vec<Row>) {
    *rows() = next;
    ORPHANED.store(false, Ordering::SeqCst);
    RESUMES.store(0, Ordering::SeqCst);
    CHILD_STEPS.store(0, Ordering::SeqCst);
}
fn no_effects() {
    assert_eq!(RESUMES.load(Ordering::SeqCst), 0);
    assert_eq!(CHILD_STEPS.load(Ordering::SeqCst), 0);
}

#[test]
fn exact_unclaimed_retryable_row_gets_one_receive_only_retry() {
    reset(vec![row(27, Flight::PumpSuspended, false, 41, true, true)]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::SchedulerYielded);
    assert!(rows()[0].hook_pump_claimed);
    assert_eq!(RESUMES.load(Ordering::SeqCst), 1);
    assert_eq!(CHILD_STEPS.load(Ordering::SeqCst), 0);
}

#[test]
fn durable_retry_waits_for_its_exact_owner_then_resumes() {
    let mut kept = row(27, Flight::PumpSuspended, false, 41, true, true);
    let Some(Payload::PumpSuspended(pump)) = kept.payload.as_mut() else { unreachable!() };
    pump.continuation.awaiting_wake = true;
    reset(vec![kept]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
    assert!(!rows()[0].hook_pump_claimed, "Busy must leave the same exact row unclaimed");
    let Some(Payload::PumpSuspended(pump)) = rows()[0].payload.as_mut() else { unreachable!() };
    assert!(pump.continuation.retry_without_new_child(), "Busy remains durably retryable");
    pump.continuation.awaiting_wake = false;
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::SchedulerYielded);
    assert_eq!(RESUMES.load(Ordering::SeqCst), 1);
    assert_eq!(CHILD_STEPS.load(Ordering::SeqCst), 0);
}

#[test]
fn stale_key_cannot_claim_or_resume_the_row() {
    let mut stale = row(27, Flight::PumpSuspended, true, 41, true, true);
    let Some(Payload::PumpSuspended(pump)) = stale.payload.as_mut() else { unreachable!() };
    pump.invocation.key = 40;
    reset(vec![stale]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}

#[test]
fn stale_physical_authority_cannot_resume_the_row() {
    reset(vec![row(27, Flight::PumpSuspended, true, 41, false, true)]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}

#[test]
fn missing_completion_storage_cannot_claim_or_resume_the_row() {
    let mut stale = row(27, Flight::PumpSuspended, false, 41, true, true);
    stale.completion_storage = None;
    reset(vec![stale]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}

#[test]
fn replaced_completion_storage_cannot_claim_or_resume_the_row() {
    let mut stale = row(27, Flight::PumpSuspended, false, 41, true, true);
    stale.completion_storage = Some((427, 1428));
    reset(vec![stale]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}

#[test]
fn empty_authority_set_cannot_claim_or_resume_the_row() {
    let mut stale = row(27, Flight::PumpSuspended, false, 41, true, true);
    stale.authorities.clear();
    reset(vec![stale]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}

#[test]
fn a_newer_unsettled_hook_row_blocks_the_older_retry() {
    reset(vec![row(27, Flight::PumpSuspended, true, 41, true, true),
        row(28, Flight::PumpReturned, false, 42, true, false)]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}

#[test]
fn an_own_wait_without_an_ack_is_not_retryable() {
    reset(vec![row(27, Flight::PumpSuspended, false, 41, true, false)]);
    assert_eq!(unsafe { redrive_retryable_generic_file_pump_after(0) },
        GenericFilePumpDrive::NoWork);
    no_effects();
}
"#;
