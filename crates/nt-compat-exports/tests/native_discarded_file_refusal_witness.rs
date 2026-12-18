//! #589: a File `NotAdmitted` return is a certain prerequisite witness only after
//! its prepared IRP was successfully discarded. The aggregate refusal counter is
//! updated before discard and cannot carry this authority.
//!
//! Compile the actual native match arm with small File owner and discard doubles.
//! This is deliberately RED until the native arm records a post-discard witness.

use std::process::Command;

const FILE_OWNERS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

fn not_admitted_arm() -> &'static str {
    let start = FILE_OWNERS
        .find("ExternalFileIrpResult::NotAdmitted { prepared } => {")
        .expect("native File no-admission arm");
    let end = FILE_OWNERS[start..]
        .find("ExternalFileIrpResult::NotEntered { status, prepared } => {")
        .expect("next File result arm") + start;
    FILE_OWNERS[start..end].trim_end()
}

#[test]
fn no_entry_witness_is_published_only_after_successful_discard() {
    let source = format!(
        "{SUPPORT}\nfn settle_not_admitted(id: u64, irp_id: IrpId, prepared: Prepared) \
         -> Result<DispatchResult, ScsiDispatchRefusal> {{\n    let mut phase: Option<&mut FileRpcPhaseGuard> = None;\n    match (ExternalFileIrpResult::NotAdmitted {{ prepared }}) {{\n        {}\n        _ => unreachable!(),\n    }}\n}}\n{CASES}",
        not_admitted_arm(),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-discarded-file-refusal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native File no-admission fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(
        run.status.success(),
        "native post-discard witness regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};

mod nt_hosted_runtime {
    pub enum GapFileRpcRefusal { NoEntry }
}
struct FileRpcPhaseGuard {
    gap_refusal: Option<nt_hosted_runtime::GapFileRpcRefusal>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IrpId(u64);
impl IrpId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Status;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScsiDispatchRefusal { Status(Status), NoEntry(NoEntryWitness) }
mod nt_status {
    pub struct NtStatus;
    impl NtStatus { pub const DEVICE_BUSY: crate::Status = crate::Status; }
}
#[derive(Clone, Copy)]
struct Projection { major: u8 }
struct Prepared;
impl Prepared { fn projection(&self) -> Projection { Projection { major: 0x0f } } }
enum ExternalFileIrpResult { NotAdmitted { prepared: Prepared }, NotEntered }
enum DispatchResult { Outstanding { irp_id: IrpId } }
enum Payload { Prepared(Prepared) }
enum QueueReason { NoLane }
struct Row { queue_not_admitted: bool }

#[derive(Default)]
struct State {
    deferred: bool,
    queued: bool,
    discard_fails: bool,
    discarded: usize,
    captured: usize,
    published: usize,
    published_before_discard: bool,
    certified: usize,
    certified_before_discard: bool,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
static ADMISSION_REFUSALS: AtomicU64 = AtomicU64::new(0);
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State::default())) }
fn reset(deferred: bool, queued: bool, discard_fails: bool) {
    *state().lock().unwrap() = State { deferred, queued, discard_fails, ..State::default() };
    ADMISSION_REFUSALS.store(0, Ordering::Relaxed);
}
fn trace_file_return_probe(_: u64, _: IrpId) {}
fn take_deferred(_: u64) -> bool { state().lock().unwrap().deferred }
fn block(_: u64, _: Payload, _: Status) {}
fn row(_: u64) -> Row { Row { queue_not_admitted: state().lock().unwrap().queued } }
fn queue_unadmitted(_: u64, _: Prepared, _: QueueReason) {}
fn trace_add_device_admission_refusal(_: u64, _: IrpId, _: u8) {}
fn discard(_: u64, _: Prepared) -> Result<(), Status> {
    let mut state = state().lock().unwrap();
    if state.discard_fails { Err(Status) }
    else { state.discarded += 1; Ok(()) }
}

// The native arm must first capture an exact, live File/route identity while its row
// still exists, then publish that witness only after discard consumes the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NoEntryWitness { irp_id: IrpId }
fn certify_scsi_no_entry_refusal(witness: NoEntryWitness) -> Option<NoEntryWitness> {
    let mut state = state().lock().unwrap();
    state.certified_before_discard |= state.discarded == 0;
    state.certified += 1;
    Some(witness)
}
fn capture_no_entry_refusal(_: u64, irp_id: IrpId) -> Option<NoEntryWitness> {
    state().lock().unwrap().captured += 1;
    Some(NoEntryWitness { irp_id })
}
fn publish_discarded_no_entry_refusal(witness: Option<NoEntryWitness>) {
    let Some(witness) = witness else { return };
    assert_eq!(witness.irp_id, IrpId(101));
    let mut state = state().lock().unwrap();
    state.published_before_discard |= state.discarded == 0;
    state.published += 1;
}
"#;

const CASES: &str = r#"
#[test]
fn successful_discard_certifies_once_and_only_after_owner_retirement() {
    reset(false, false, false);
    assert!(matches!(settle_not_admitted(46, IrpId(101), Prepared),
        Err(ScsiDispatchRefusal::NoEntry(NoEntryWitness { irp_id: IrpId(101) }))));
    let state = state().lock().unwrap();
    assert_eq!(state.discarded, 1);
    assert_eq!(state.captured, 1, "capture exact File route while its row still exists");
    assert_eq!(state.published, 1, "publish the certain no-entry witness once");
    assert!(!state.published_before_discard);
    assert_eq!(state.certified, 1, "typed SCSI proof comes from this retired File row");
    assert!(!state.certified_before_discard);
    assert_eq!(ADMISSION_REFUSALS.load(Ordering::Relaxed), 1);
}

#[test]
fn rejected_discard_cannot_certify_a_refusal() {
    reset(false, false, true);
    assert!(matches!(settle_not_admitted(46, IrpId(101), Prepared), Ok(DispatchResult::Outstanding { .. })));
    let state = state().lock().unwrap();
    assert_eq!(state.discarded, 0);
    assert_eq!(state.published, 0, "a retained prepared IRP gives no no-entry witness");
    assert_eq!(state.certified, 0);
}

#[test]
fn deferred_or_queued_owner_is_not_a_certified_caller_refusal() {
    for (deferred, queued) in [(true, false), (false, true)] {
        reset(deferred, queued, false);
        assert!(matches!(settle_not_admitted(46, IrpId(101), Prepared), Ok(DispatchResult::Outstanding { .. })));
        let state = state().lock().unwrap();
        assert_eq!(state.captured, 0);
        assert_eq!(state.published, 0);
        assert_eq!(state.certified, 0);
    }
}
"#;
