//! #1254: a finished forward keeps its File row until the provider has acknowledged the IRP. A
//! row whose acknowledgement cannot start (its driver stopped, or its retry time has not come)
//! refuses without entering anything. A nested pass must count that as a refusal; otherwise it
//! fences the innocent callback that asked for the pass.
//!
//! Compiles the native steps with small row doubles and drives the real pass.

use std::process::Command;

const LOWER_FILE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_lower_file_work.rs");
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const REDRIVE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nt-component-suspension/src/nested_child_redrive.rs"
);

#[test]
fn a_lower_file_row_with_an_uncertain_acknowledgement_has_no_nested_step() {
    let start = LOWER_FILE.find("    unsafe fn ready_for_nested_step(").expect("native readiness");
    let end = LOWER_FILE[start..].find("\n    }\n").unwrap() + start + 7;
    run("lower-file-readiness", &format!(
        "{LOWER_SUPPORT}\nimpl Work {{\n{}\n}}\n{LOWER_CASES}", &LOWER_FILE[start..end]));
}

#[test]
fn an_acknowledgement_refused_before_entry_leaves_the_nested_caller_waiting() {
    let start = OWNERS.find("fn admit_acknowledgement(").expect("native admission step");
    let end = OWNERS[start..].find("\n}\n").unwrap() + start + 3;
    run("acknowledgement-refusal", &format!(
        "#[path = {REDRIVE:?}]\nmod redrive;\n{SUPPORT}\n{}\n{CASES}", &OWNERS[start..end]));
}

fn run(name: &str, fixture: &str) {
    let directory = std::env::temp_dir().join(format!("nt-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
use redrive::{nested_rows_pass, AdmissionCounts, NestedChildRedrive};

mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct NtStatus(pub u32);
    impl NtStatus {
        pub const DEVICE_BUSY: Self = Self(0x80000011);
        pub const UNSUCCESSFUL: Self = Self(0xc0000001);
    }
}
use nt_status::NtStatus;

struct Row { blocked: Option<NtStatus>, retry_after: u64 }
static mut ROW: Row = Row { blocked: None, retry_after: 0 };
static ADMISSION_REFUSALS: AtomicU64 = AtomicU64::new(0);
fn row(_: u64) -> &'static mut Row { unsafe { &mut *core::ptr::addr_of_mut!(ROW) } }
fn monotonic_time_100ns() -> u64 { 100 }
fn ensure_completion(id: u64) -> Result<(), NtStatus> {
    row(id).blocked.map_or(Ok(()), Err)
}
fn counts() -> AdmissionCounts {
    AdmissionCounts { refusals: ADMISSION_REFUSALS.load(Ordering::Acquire), admitted: 0 }
}
/// A nested pass over one row whose only remaining step is its acknowledgement.
fn pass(blocked: Option<NtStatus>, retry_after: u64) -> (Result<(), NtStatus>, Option<NestedChildRedrive>) {
    *row(0) = Row { blocked, retry_after };
    let mut admitted = Ok(());
    let (_, pass) = nested_rows_pass(1, counts, || { admitted = admit_acknowledgement(0); false });
    (admitted, pass)
}
"#;

const CASES: &str = r#"
#[test]
fn a_row_blocked_by_its_stopped_driver_is_waiting() {
    assert_eq!(pass(Some(NtStatus::UNSUCCESSFUL), 0),
        (Err(NtStatus::UNSUCCESSFUL), Some(NestedChildRedrive::Waiting)));
}

#[test]
fn a_row_before_its_retry_time_is_waiting() {
    assert_eq!(pass(None, 101),
        (Err(NtStatus::DEVICE_BUSY), Some(NestedChildRedrive::Waiting)));
}

#[test]
fn an_admitted_acknowledgement_without_progress_stays_uncertain() {
    assert_eq!(pass(None, 100), (Ok(()), Some(NestedChildRedrive::Uncertain)));
}
"#;

const LOWER_SUPPORT: &str = r#"
mod hosted_backend_pumps { pub fn collectable(_: ()) -> bool { unreachable!() } }
mod nt_io_manager { pub mod retained_file_lifecycle_forward {
    #[derive(Clone, Copy)]
    pub enum FileLifecycleForwardPhase { Pending, Terminal { status: u32 }, AckIndeterminate(u32) }
} }
use nt_io_manager::retained_file_lifecycle_forward::FileLifecycleForwardPhase;
struct Running; impl Running { fn ticket(&self) {} }
struct Forward(FileLifecycleForwardPhase);
impl Forward { fn phase(&self) -> FileLifecycleForwardPhase { self.0 } }
struct Ack { reply_entered: bool }
#[derive(Clone, Copy)] struct Irp; impl Irp { fn raw(&self) -> u64 { 0 } }
fn completed_irp_exact(_: u64) -> Option<()> { None }
struct Source; impl Source {
    fn completion_finished(&self) -> bool { true }
    fn completion_command(&self, _: u64) -> Result<(), ()> { Ok(()) }
}
#[derive(Default)]
struct Origin { inline: bool, pending: bool, token: u64, reply_entered: bool }
impl Origin {
    fn inline_held(&self) -> bool { self.inline }
    fn pending(&self) -> bool { self.pending }
    fn stopped(&self) -> bool { false }
    fn may_discard(&self) -> bool { true }
    fn armed(&self) -> bool { true }
    fn completed(&self) -> bool { true }
    fn held(&self) -> bool { false }
    fn terminal_ready(&self, _: ()) -> bool { true }
    fn preparation_uncertain(&self) -> bool { false }
}
struct Work {
    provider_running: Option<Running>, post_retirement_pending_terminal: Option<bool>,
    origin: Origin, source_released: bool, source: Source, ack: Option<Ack>,
    subsidiary_irp: Option<Irp>, initial_status: Option<i32>, forward: Option<Forward>,
}
impl Work { unsafe fn provider_dispatch_ready(&self) -> bool { true } }
fn work(phase: FileLifecycleForwardPhase, origin: Origin, ack: bool) -> Work {
    Work { provider_running: None, post_retirement_pending_terminal: None, origin,
        source_released: false, source: Source, ack: ack.then_some(Ack { reply_entered: false }),
        subsidiary_irp: Some(Irp), initial_status: Some(0), forward: Some(Forward(phase)) }
}
fn origins() -> [(Origin, bool); 3] {
    [(Origin { inline: true, ..Origin::default() }, false),
     (Origin { pending: true, ..Origin::default() }, false), (Origin::default(), true)]
}
"#;

const LOWER_CASES: &str = r#"
#[test]
fn an_uncertain_acknowledgement_leaves_no_step() {
    for (origin, ack) in origins() {
        let row = work(FileLifecycleForwardPhase::AckIndeterminate(1), origin, ack);
        assert!(!unsafe { row.ready_for_nested_step() });
    }
}

#[test]
fn a_terminal_that_is_not_yet_acknowledged_has_a_step() {
    for (origin, ack) in origins() {
        let row = work(FileLifecycleForwardPhase::Terminal { status: 0 }, origin, ack);
        assert!(unsafe { row.ready_for_nested_step() });
    }
}
"#;
