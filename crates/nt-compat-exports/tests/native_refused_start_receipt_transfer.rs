//! #589: the AddDevice runner's certified no-entry observation is transferred to
//! one exact START owner without running the generic nested selector again.
//!
//! Compile the native transfer function with a move-only observation and kept-row
//! doubles. The independent nt-driver-start tests cover refusal/candidate selection;
//! this fixture checks the native effect boundary after that selection.

use std::process::Command;

const DRIVER_LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn transfer_function() -> &'static str {
    let start = DRIVER_LAUNCH
        .find("pub(crate) unsafe fn resume_refused_start_prerequisite(")
        .expect("native exact START prerequisite transfer");
    let end = DRIVER_LAUNCH[start..]
        .find("pub(crate) fn matching_start_child_candidates(")
        .expect("next native START helper")
        + start;
    DRIVER_LAUNCH[start..end].trim_end()
}

#[test]
fn refused_child_certificate_resumes_only_its_exact_start() {
    let source = format!("{SUPPORT}\n{}\n{CASES}", transfer_function());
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
}

const SUPPORT: &str = r#"
use std::sync::{Mutex, OnceLock};

mod nt_component_suspension {
    pub mod peer_registry { pub type PeerRoute = u64; }
}
mod service_sec_image {
    pub struct NestedChildStep { pub ran: bool, pub receipt: Box<u8> }
    impl NestedChildStep { pub fn ran_child(&self) -> bool { self.ran } }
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
}
static STATE: OnceLock<Mutex<State>> = OnceLock::new();
fn state() -> &'static Mutex<State> { STATE.get_or_init(|| Mutex::new(State::default())) }
fn reset() {
    *state().lock().unwrap() = State {
        add_device_owner: 77, exact_start: 12, route: 9, epoch: 5,
        resume_allowed: true,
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

    pub fn claim_exact_start_child(id: u64, route: u64, epoch: u64) -> Option<Claim> {
        let mut state = state().lock().unwrap();
        if id != state.exact_start || route != state.route || epoch != state.epoch {
            return None;
        }
        state.claim_count += 1;
        Some(Claim { id })
    }

    pub fn release_start_child(_: Claim, refused_epoch: Option<u64>) {
        assert_eq!(refused_epoch, None);
        state().lock().unwrap().release_count += 1;
    }

    pub fn deposit_start_child(
        claim: Claim,
        step: service_sec_image::NestedChildStep,
    ) -> Result<u64, service_sec_image::NestedChildStep> {
        let mut state = state().lock().unwrap();
        assert!(!step.ran_child(), "an entered child cannot restore START");
        assert_eq!(*step.receipt, 1);
        assert_eq!(claim.id, state.exact_start);
        if state.reject_deposit { return Err(step); }
        state.deposit_count += 1;
        Ok(claim.id)
    }

    pub unsafe fn redrive_exact_start(id: u64) -> bool {
        let mut state = state().lock().unwrap();
        if id != state.exact_start { state.unrelated_resumed = true; }
        state.resumed_ticket = id;
        state.resume_count += 1;
        true
    }
}
"#;

const CASES: &str = r#"
#[test]
fn no_effect_receipt_goes_to_one_exact_start_and_leaves_add_device_owned() {
    reset();
    let owner = state().lock().unwrap().add_device_owner;
    let advanced = unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || {
        state().lock().unwrap().add_device_owner == owner
    }) };
    assert!(advanced);
    let state = state().lock().unwrap();
    assert_eq!(state.add_device_owner, 77);
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (1, 1, 1));
    assert_eq!(state.resumed_ticket, 12);
    assert!(!state.unrelated_resumed);
}

#[test]
fn entered_or_uncertain_child_and_foreign_route_do_not_advance_start() {
    reset();
    assert!(!unsafe { resume_refused_start_prerequisite(
        12, 9, 5, service_sec_image::NestedChildStep { ran: true, receipt: Box::new(1) },
        || true,
    ) });
    assert!(!unsafe { resume_refused_start_prerequisite(12, 10, 5, no_effect(), || true) });
    assert!(!unsafe { resume_refused_start_prerequisite(13, 9, 5, no_effect(), || true) });
    assert!(!unsafe { resume_refused_start_prerequisite(12, 9, 6, no_effect(), || true) });
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (0, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn lost_add_device_authority_restores_unmodified_start_claim() {
    reset();
    let mut checks = 0;
    assert!(!unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || {
        checks += 1;
        checks == 1
    }) });
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.release_count), (1, 1));
    assert_eq!((state.deposit_count, state.resume_count), (0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn authority_loss_after_deposit_never_resumes_an_unowned_reply() {
    reset();
    let mut checks = 0;
    assert!(!unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || {
        checks += 1;
        checks < 3
    }) });
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count), (1, 1));
    assert_eq!(state.resume_count, 0);
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn rejected_deposit_cannot_resume_start_or_release_add_device() {
    reset();
    state().lock().unwrap().reject_deposit = true;
    assert!(!unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || true) });
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (1, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}

#[test]
fn blocked_exact_resume_does_not_consume_the_no_effect_certificate() {
    reset();
    state().lock().unwrap().resume_allowed = false;
    assert!(!unsafe { resume_refused_start_prerequisite(12, 9, 5, no_effect(), || true) });
    let state = state().lock().unwrap();
    assert_eq!((state.claim_count, state.deposit_count, state.resume_count), (0, 0, 0));
    assert_eq!(state.add_device_owner, 77);
}
"#;
