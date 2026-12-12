//! Execute the native member scheduler-yield handoff against a parked physical parent.
//! The continuation must own a restore-admissible row before root services its yield.

use std::process::Command;

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const NESTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");

#[test]
fn member_handoff_makes_the_exact_parked_parent_restore_admissible() {
    let start = SCHEDULER.find("unsafe fn park_member_scheduler_service(")
        .expect("native member scheduler service handoff");
    let end = SCHEDULER[start..].find("\nunsafe fn drive_entered_pump(")
        .expect("end of native handoff") + start;
    let native = &SCHEDULER[start..end];
    syn::parse_file(native).expect("complete native member handoff");

    let directory = std::env::temp_dir().join(format!(
        "nt-queued-scheduler-parent-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, format!("{SUPPORT}\n{native}\n{RUNNER}")).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "fixture setup must compile before behavioral RED:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(run.status.success(), "parked parent was not transferred into a retryable restore:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

#[test]
fn native_parent_transfer_preserves_exact_restore_ownership() {
    let start = NESTED.find("unsafe fn retain_parked_parent_for_restore(")
        .expect("native parked-parent transfer");
    let end = NESTED[start..].find("\n}\n")
        .expect("end of native transfer") + start + 2;
    let native = &NESTED[start..end];
    syn::parse_file(native).expect("complete native parent transfer");

    let directory = std::env::temp_dir().join(format!(
        "nt-native-scheduler-parent-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, format!("{NESTED_SUPPORT}\n{native}\n{NESTED_RUNNER}")).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native parent fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(run.status.success(), "exact native transfer contract:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
static PHASE: AtomicU64 = AtomicU64::new(0);
const PARKED: u64 = 1;
const RESTORE_PENDING: u64 = 2;
#[derive(Clone, Copy, Debug, Eq, PartialEq)] struct Ticket(u64);
struct ParkedParentHandle;
impl ParkedParentHandle {
    fn into_ticket(self) -> Ticket { Ticket(31) }
    fn into_scheduler_service_ticket(self) -> Result<Ticket, Ticket> {
        assert_eq!(PHASE.swap(RESTORE_PENDING, Ordering::SeqCst), PARKED);
        Ok(Ticket(31))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum SchedulerYieldStep {
    Service, Restore(Ticket), Receive, Quarantined(Ticket),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum SchedulerYieldOrigin {
    ServiceRefused, PhysicalParkRetained,
}
#[derive(Clone, Copy)] struct EnteredPump { route: Option<u64>, step: SchedulerYieldStep }
struct PendingSchedulerYield {
    entered: EnteredPump, dispatch: Option<u64>, origin: SchedulerYieldOrigin,
    waiting_for_projection: bool, waiting_for_page: bool, service_epoch: Option<u64>,
}
enum SchedulerReceiveIteration { Retained(PendingSchedulerYield) }
fn scheduler_service_epoch() -> u64 { 7 }
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub mod nested {
        pub enum ServiceParkOutcome {
            NoRunningLane, Parked(super::super::super::super::super::ParkedParentHandle),
            RefusedNoEffect(()), Retained(()),
        }
        pub unsafe fn park_current_service() -> ServiceParkOutcome {
            super::super::super::super::super::PHASE.store(
                super::super::super::super::super::PARKED,
                super::super::super::super::super::Ordering::SeqCst,
            );
            ServiceParkOutcome::Parked(super::super::super::super::super::ParkedParentHandle)
        }
    }
    pub fn dispatch(route: u64) -> Result<u64, ()> { Ok(route) }
}}}}
fn pending_ticket(_: Ticket) -> bool { PHASE.load(Ordering::SeqCst) == RESTORE_PENDING }
"#;

const RUNNER: &str = r#"
#[test]
fn parked_parent_becomes_retryable_before_its_scheduler_service() {
    let entered = EnteredPump { route: Some(13), step: SchedulerYieldStep::Receive };
    let SchedulerReceiveIteration::Retained(pending) = (unsafe { member_service_owed(entered) });
    assert_eq!(pending.origin, SchedulerYieldOrigin::ServiceRefused);
    let SchedulerYieldStep::Restore(ticket) = pending.entered.step else {
        panic!("parked parent must retain the exact restore ticket");
    };
    assert!(pending_ticket(ticket), "the exact parent is still Parked, so the restore refuses it");
    assert_eq!(pending.service_epoch, Some(7));
}
"#;

const NESTED_SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)] enum ParentPhase { Parked, RestorePending }
struct Physical { held: bool }
impl Physical { fn held(&self) -> bool { self.held } }
struct Parent {
    generation: u64, phase: ParentPhase, physical: Physical, child_work_retained: bool,
}
struct ParkedParentHandle { index: usize, generation: u64 }
#[derive(Debug)] struct Error;
impl Error { const Admission: Self = Self; }
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
fn row_matches(handle: &ParkedParentHandle, parent: &Parent) -> bool {
    handle.generation == parent.generation
}
"#;

const NESTED_RUNNER: &str = r#"
#[test]
fn scheduler_transfer_marks_only_its_exact_parked_row_retryable() {
    unsafe {
        PARENTS = vec![Some(Parent { generation: 9, phase: ParentPhase::Parked,
            physical: Physical { held: true }, child_work_retained: false })];
        let exact = ParkedParentHandle { index: 0, generation: 9 };
        retain_parked_parent_for_restore(&exact, false).unwrap();
        let row = PARENTS[0].as_ref().unwrap();
        assert_eq!(row.phase, ParentPhase::RestorePending);
        assert!(!row.child_work_retained, "scheduler service does not claim child work");
    }
}
#[test]
fn child_work_and_refused_transfers_keep_their_owners() {
    unsafe {
        PARENTS = vec![Some(Parent { generation: 10, phase: ParentPhase::Parked,
            physical: Physical { held: true }, child_work_retained: false })];
        let old = ParkedParentHandle { index: 0, generation: 9 };
        assert!(retain_parked_parent_for_restore(&old, false).is_err());
        assert_eq!(PARENTS[0].as_ref().unwrap().phase, ParentPhase::Parked);
        let exact = ParkedParentHandle { index: 0, generation: 10 };
        retain_parked_parent_for_restore(&exact, true).unwrap();
        let row = PARENTS[0].as_ref().unwrap();
        assert_eq!(row.phase, ParentPhase::RestorePending);
        assert!(row.child_work_retained);
        assert!(retain_parked_parent_for_restore(&exact, false).is_err(),
            "scheduler service cannot take a child-work owner");
    }
}
"#;
