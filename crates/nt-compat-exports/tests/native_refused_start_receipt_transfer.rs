//! #589: the AddDevice runner's certified no-entry observation is transferred to
//! one exact START owner without running the generic nested selector again.
//!
//! Compile the native transfer function with a move-only observation and kept-row
//! doubles. The independent nt-driver-start tests cover refusal/candidate selection;
//! this fixture checks the native effect boundary after that selection.

use std::process::Command;

const DRIVER_LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROOT_MAINTENANCE: &str = include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const BACKEND: &str = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");

fn native_function(name: &str) -> &'static str {
    let signature = format!("pub(crate) unsafe fn {name}(");
    let start = DRIVER_LAUNCH
        .find(&signature)
        .unwrap_or_else(|| panic!("native exact START prerequisite function missing: {name}"));
    let end = DRIVER_LAUNCH[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("native exact START prerequisite function unclosed: {name}"))
        + start + 2;
    &DRIVER_LAUNCH[start..end]
}

#[test]
fn refused_child_certificate_resumes_only_its_exact_start() {
    let source = format!(
        "{SUPPORT}\n{}\n{}\n{}\n{CASES}",
        native_function("resume_refused_start_prerequisite"),
        native_function("run_one_exact_start_prerequisite_child_step"),
        native_function("run_one_exact_start_prerequisite_parent_step"),
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-refused-start-receipt-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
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
        "native START receipt fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr),
    );
    let run = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "native exact START receipt regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr),
    );
    let exact_child = ROOT_MAINTENANCE
        .find("run_one_exact_start_prerequisite_child_step(")
        .expect("parked AddDevice root must drive its retained exact START child");
    let add_device_child = ROOT_MAINTENANCE
        .find("run_one_pending_add_device_child_step(")
        .expect("flat-root AddDevice child selection");
    assert!(
        exact_child < add_device_child,
        "root must drain the retained exact START child before retrying AddDevice",
    );
    let initial_transfer = SERVICE
        .split("unsafe fn resume_add_device_start_prerequisite(")
        .nth(1)
        .expect("native AddDevice prerequisite transfer");
    let initial_transfer = initial_transfer
        .split("unsafe fn run_one_pending_add_device_child_step(")
        .next()
        .unwrap();
    assert!(
        initial_transfer.contains("ExactStartPrerequisiteProgress::Retained"),
        "a START that already returned must not leave a chain blocking a later refusal",
    );
    assert!(
        ROOT_MAINTENANCE.contains("ExactStartPrerequisiteProgress::Returned"),
        "the root must retire the chain when a later exact child completes START",
    );
    let ordinary_redrive = BACKEND
        .split("pub(super) unsafe fn redrive()")
        .nth(1)
        .expect("generic kept backend redrive")
        .split("pub(super) unsafe fn redrive_exact_start(")
        .next()
        .unwrap();
    assert!(
        ordinary_redrive.contains("root_add_device_exclusive_pending()"),
        "generic redrive cannot return a START behind a retained AddDevice chain",
    );
    let budget = ROOT_MAINTENANCE
        .split("if start_child_steps == 64")
        .nth(1)
        .expect("finite root START child budget")
        .split("break 'queued_callback_settlement;")
        .next()
        .unwrap();
    assert!(
        budget.contains("set_root_add_device_awaiting_lane(false)")
            && budget.contains("prepare_parked_add_device_receive("),
        "ready local child work needs a finite retry wake after the root budget",
    );
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, OnceLock};

mod nt_component_suspension {
    pub mod peer_registry { pub type PeerRoute = u64; }
}
mod service_sec_image {
    pub struct NestedChildStep { pub ran: bool, pub receipt: Box<u8> }
    impl NestedChildStep { pub fn ran_child(&self) -> bool { self.ran } }
    pub fn drive_one_nested_file_child_step() -> NestedChildStep {
        let mut state = super::state().lock().unwrap();
        state.nested_child_runs += 1;
        if state.next_child_refused {
            state.refusals += 1;
            NestedChildStep { ran: false, receipt: Box::new(1) }
        } else {
            NestedChildStep { ran: true, receipt: Box::new(2) }
        }
    }
}

struct AdmissionCounts { refusals: usize }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExactStartPrerequisiteProgress { Blocked, Retained, Returned }
fn hosted_admission_epoch() -> u64 { state().lock().unwrap().epoch }
fn hosted_admission_counts() -> AdmissionCounts {
    AdmissionCounts { refusals: state().lock().unwrap().refusals }
}

#[derive(Default)]
struct State {
    add_device_owner: u64,
    exact_start: u64,
    route: u64,
    epoch: u64,
    claim_count: usize,
    release_count: usize,
    deposit_count: usize,
    resume_count: usize,
    resumed_ticket: u64,
    unrelated_resumed: bool,
    reject_deposit: bool,
    resume_allowed: bool,
    child_ready: bool,
    parent_retryable: bool,
    first_redrive_yields_child: bool,
    next_child_refused: bool,
    refusals: usize,
    nested_child_runs: usize,
    unrelated_start_ready: bool,
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State::default())) }
fn reset() {
    *state().lock().unwrap() = State {
        add_device_owner: 77, exact_start: 12, route: 9, epoch: 5,
        resume_allowed: true, child_ready: true,
        ..State::default()
    };
}
fn no_effect() -> service_sec_image::NestedChildStep {
    service_sec_image::NestedChildStep { ran: false, receipt: Box::new(1) }
}

mod hosted_backend_pumps {
    use super::*;
    pub struct Claim { pub id: u64 }
    pub fn exact_start_resume_allowed() -> bool { state().lock().unwrap().resume_allowed }
    pub fn exact_start_parent_retryable(id: u64, route: u64) -> bool {
        let state = state().lock().unwrap();
        id == state.exact_start && route == state.route && state.parent_retryable
    }

    pub fn claim_exact_start_child(id: u64, route: u64, epoch: u64) -> Option<Claim> {
        let mut state = state().lock().unwrap();
        if id != state.exact_start || route != state.route || epoch != state.epoch
            || !state.child_ready
        {
            return None;
        }
        state.claim_count += 1;
        Some(Claim { id })
    }

    pub fn release_start_child(_: Claim, refused_epoch: Option<u64>) {
        let mut state = state().lock().unwrap();
        assert!(refused_epoch.is_none() || refused_epoch == Some(state.epoch));
        state.release_count += 1;
        state.child_ready = refused_epoch.is_none();
    }

    pub fn deposit_start_child(
        claim: Claim,
        step: service_sec_image::NestedChildStep,
    ) -> Result<u64, service_sec_image::NestedChildStep> {
        let mut state = state().lock().unwrap();
        assert_eq!(*step.receipt, if step.ran_child() { 2 } else { 1 });
        assert_eq!(claim.id, state.exact_start);
        if state.reject_deposit { return Err(step); }
        state.deposit_count += 1;
        state.child_ready = false;
        Ok(claim.id)
    }

    pub fn claim_newest_start_child(_: u64) -> Option<Claim> {
        panic!("an AddDevice prerequisite must never run the ordinary START selector")
    }

    pub unsafe fn redrive_exact_start(id: u64, route: u64) -> bool {
        let mut state = state().lock().unwrap();
        if id != state.exact_start || route != state.route {
            state.unrelated_resumed = true;
        }
        state.resumed_ticket = id;
        state.resume_count += 1;
        if state.first_redrive_yields_child && state.resume_count == 1 {
            state.child_ready = true;
            return false;
        }
        true
    }
}
"#;

const CASES: &str = r#"
#[test]
fn retryable_parent_without_a_child_runs_once_under_the_exact_add_device() {
    reset();
    state().lock().unwrap().child_ready = false;
    state().lock().unwrap().first_redrive_yields_child = true;
    state().lock().unwrap().parent_retryable = true;
    assert_eq!(unsafe { run_one_exact_start_prerequisite_parent_step(12, 9, || true) },
        ExactStartPrerequisiteProgress::Retained);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (0, 0, 1));
    assert_eq!(state.nested_child_runs, 0);
    assert!(state.child_ready);
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn no_effect_receipt_goes_to_one_exact_start_and_leaves_add_device_owned() {
    reset();
    let owner = state().lock().unwrap().add_device_owner;
    let advanced = unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || {
        state().lock().unwrap().add_device_owner == owner
    }) };
    assert_eq!(advanced, ExactStartPrerequisiteProgress::Returned);
    let state = state().lock().unwrap();
    assert_eq!(state.add_device_owner, 77);
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (1, 1, 1));
    assert_eq!(state.resumed_ticket, 12);
    assert!(!state.unrelated_resumed);
}

#[test]
fn entered_or_uncertain_child_and_foreign_route_do_not_advance_start() {
    reset();
    assert_eq!(unsafe { resume_refused_start_prerequisite(
        12, 9, 5, service_sec_image::NestedChildStep { ran: true, receipt: Box::new(1) },
        || true,
    ) }, ExactStartPrerequisiteProgress::Blocked);
    assert_eq!(unsafe { resume_refused_start_prerequisite(12, 10, 5, no_effect(), || true) }, ExactStartPrerequisiteProgress::Blocked);
    assert_eq!(unsafe { resume_refused_start_prerequisite(13, 9, 5, no_effect(), || true) }, ExactStartPrerequisiteProgress::Blocked);
    assert_eq!(unsafe { resume_refused_start_prerequisite(12, 9, 6, no_effect(), || true) }, ExactStartPrerequisiteProgress::Blocked);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (0, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn lost_add_device_authority_restores_unmodified_start_claim() {
    reset();
    let mut checks = 0;
    assert_eq!(unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || {
        checks += 1;
        checks == 1
    }) }, ExactStartPrerequisiteProgress::Blocked);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.release_count), (1, 1));
    assert_eq!((state.deposit_count, state.resume_count), (0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn authority_loss_after_deposit_never_resumes_an_unowned_reply() {
    reset();
    let mut checks = 0;
    assert_eq!(unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || {
        checks += 1;
        checks < 3
    }) }, ExactStartPrerequisiteProgress::Retained);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count), (1, 1));
    assert_eq!(state.resume_count, 0);
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn rejected_deposit_cannot_resume_start_or_release_add_device() {
    reset();
    state().lock().unwrap().reject_deposit = true;
    assert_eq!(unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || true) }, ExactStartPrerequisiteProgress::Blocked);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (1, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn blocked_exact_resume_does_not_consume_the_no_effect_certificate() {
    reset();
    state().lock().unwrap().resume_allowed = false;
    assert_eq!(unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || true) }, ExactStartPrerequisiteProgress::Blocked);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (0, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn exact_start_child_yielded_by_zero_redrive_runs_under_parked_add_device() {
    reset();
    {
        let mut state = state().lock().unwrap();
        state.exact_start = 17;
        state.first_redrive_yields_child = true;
        state.unrelated_start_ready = true;
    }
    let owner = state().lock().unwrap().add_device_owner;
    let exact = || state().lock().unwrap().add_device_owner == owner;
    assert_eq!(unsafe { resume_refused_start_prerequisite(17, 9, 5, no_effect(), exact) }, ExactStartPrerequisiteProgress::Retained);
    {
        let state = state().lock().unwrap();
        assert_eq!(state.resume_count, 1, "first START redrive entered once");
        assert!(state.child_ready, "first redrive yielded a second File child");
        assert_eq!(state.nested_child_runs, 0, "the transferred receipt did not rerun child work");
        assert_eq!(state.add_device_owner, owner, "AddDevice and its Reply remain parked");
    }
    assert_eq!(unsafe { run_one_exact_start_prerequisite_child_step(17, 9, exact) }, ExactStartPrerequisiteProgress::Returned);
    let state = state().lock().unwrap();
    assert_eq!(state.nested_child_runs, 1, "one yielded File child ran");
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (2, 2, 2));
    assert_eq!(state.resumed_ticket, 17);
    assert!(!state.unrelated_resumed);
    assert!(state.unrelated_start_ready, "unrelated START remained parked");
    assert_eq!(state.add_device_owner, owner, "AddDevice and its Reply remain parked");
}

#[test]
fn yielded_child_requires_same_ticket_route_and_add_device_authority() {
    reset();
    state().lock().unwrap().exact_start = 17;
    assert_eq!(unsafe { run_one_exact_start_prerequisite_child_step(18, 9, || true) }, ExactStartPrerequisiteProgress::Blocked);
    assert_eq!(unsafe { run_one_exact_start_prerequisite_child_step(17, 10, || true) }, ExactStartPrerequisiteProgress::Blocked);
    assert_eq!(unsafe { run_one_exact_start_prerequisite_child_step(17, 9, || false) }, ExactStartPrerequisiteProgress::Blocked);
    let state = state().lock().unwrap();
    assert_eq!((state.nested_child_runs, state.deposit_count, state.resume_count), (0, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn yielded_child_no_entry_refusal_restores_exact_start_without_redrive() {
    reset();
    {
        let mut state = state().lock().unwrap();
        state.exact_start = 17;
        state.next_child_refused = true;
    }
    assert_eq!(unsafe { run_one_exact_start_prerequisite_child_step(17, 9, || true) }, ExactStartPrerequisiteProgress::Blocked);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.release_count, state.nested_child_runs), (1, 1, 1));
    assert_eq!((state.deposit_count, state.resume_count), (0, 0));
    assert!(!state.child_ready, "same-epoch refusal waits for a new admission epoch");
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn returned_first_start_allows_later_refusal_on_another_route() {
    reset();
    state().lock().unwrap().exact_start = 17;
    let first = unsafe { resume_refused_start_prerequisite(17, 9, 5, no_effect(), || true) };
    assert_eq!(first, ExactStartPrerequisiteProgress::Returned);
    {
        let mut state = state().lock().unwrap();
        state.exact_start = 18;
        state.route = 10;
        state.child_ready = true;
    }
    let second = unsafe { resume_refused_start_prerequisite(18, 10, 5, no_effect(), || true) };
    assert_eq!(second, ExactStartPrerequisiteProgress::Returned);
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (2, 2, 2));
    assert_eq!(state.resumed_ticket, 18);
    assert_eq!(state.add_device_owner, 77);
}
"#;
