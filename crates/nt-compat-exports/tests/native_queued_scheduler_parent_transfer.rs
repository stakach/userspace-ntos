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
#[derive(Clone, Copy)] struct Channel { ingress_route: Option<u64>, reply_cap: u64 }
#[derive(Clone, Copy)] struct PumpResult { reply_cap: u64 }
#[derive(Clone, Copy)] struct EnteredPump {
    route: Option<u64>, step: SchedulerYieldStep, channel: Channel, result: PumpResult,
}
struct PendingSchedulerYield {
    entered: EnteredPump, dispatch: Option<u64>, origin: SchedulerYieldOrigin,
    waiting_for_projection: bool, waiting_for_page: bool, service_epoch: Option<u64>,
}
impl PendingSchedulerYield {
    fn child_work_identity(&self) -> Option<(u64, u64, u64)> {
        let route = self.entered.route?;
        let dispatch = self.dispatch?;
        let reply = self.entered.result.reply_cap;
        (reply != 0 && self.entered.channel.ingress_route == Some(route)
            && self.entered.channel.reply_cap == reply).then_some((route, dispatch, reply))
    }
}
enum SchedulerReceiveIteration { Retained(PendingSchedulerYield) }
fn scheduler_service_epoch() -> u64 { 7 }
static LIVE_ROUTE: AtomicU64 = AtomicU64::new(13);
static LIVE_DISPATCH: AtomicU64 = AtomicU64::new(13);
static LIVE_REPLY: AtomicU64 = AtomicU64::new(82015);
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
    pub fn dispatch(route: u64) -> Result<u64, ()> {
        (route == super::super::super::super::LIVE_ROUTE.load(
            super::super::super::super::Ordering::SeqCst))
            .then(|| super::super::super::super::LIVE_DISPATCH.load(
                super::super::super::super::Ordering::SeqCst)).ok_or(())
    }
    pub fn current_reply(route: u64) -> Result<u64, ()> {
        (route == super::super::super::super::LIVE_ROUTE.load(
            super::super::super::super::Ordering::SeqCst))
            .then(|| super::super::super::super::LIVE_REPLY.load(
                super::super::super::super::Ordering::SeqCst)).ok_or(())
    }
}}}}
fn pending_ticket(_: Ticket) -> bool { PHASE.load(Ordering::SeqCst) == RESTORE_PENDING }
"#;

const RUNNER: &str = r#"
fn entered(route: u64, channel_reply: u64, result_reply: u64) -> EnteredPump {
    EnteredPump {
        route: Some(route), step: SchedulerYieldStep::Receive,
        channel: Channel { ingress_route: Some(route), reply_cap: channel_reply },
        result: PumpResult { reply_cap: result_reply },
    }
}
#[test]
fn parked_parent_becomes_retryable_before_its_scheduler_service() {
    let SchedulerReceiveIteration::Retained(pending) =
        (unsafe { member_service_owed(entered(13, 82015, 82015)) });
    assert_eq!(pending.origin, SchedulerYieldOrigin::ServiceRefused);
    let SchedulerYieldStep::Restore(ticket) = pending.entered.step else {
        panic!("parked parent must retain the exact restore ticket");
    };
    assert!(pending_ticket(ticket), "the exact parent is still Parked, so the restore refuses it");
    assert_eq!(pending.service_epoch, Some(7));
}
#[test]
fn renewed_member_yield_adopts_only_its_exact_new_reply_before_parking() {
    // The prior wait's Reply was 81942. The next received Call and canonical route now
    // own 82015; root must be able to select the returned scheduler continuation.
    LIVE_ROUTE.store(13, Ordering::SeqCst);
    LIVE_DISPATCH.store(13, Ordering::SeqCst);
    LIVE_REPLY.store(82015, Ordering::SeqCst);
    let SchedulerReceiveIteration::Retained(pending) =
        (unsafe { member_service_owed(entered(13, 81942, 82015)) });
    assert_eq!(pending.entered.channel.reply_cap, 82015,
        "the new exact Reply must replace the previous wait's Reply");
    assert_eq!(pending.child_work_identity(), Some((13, 13, 82015)));
}
#[test]
fn stale_or_missing_canonical_reply_cannot_refresh_member_channel() {
    LIVE_ROUTE.store(13, Ordering::SeqCst);
    LIVE_DISPATCH.store(13, Ordering::SeqCst);
    for (route, result_reply, live_reply) in
        [(13, 82015, 81942), (14, 82015, 82015), (13, 0, 0)] {
        LIVE_REPLY.store(live_reply, Ordering::SeqCst);
        let SchedulerReceiveIteration::Retained(pending) =
            (unsafe { member_service_owed(entered(route, 81942, result_reply)) });
        assert_eq!(pending.entered.channel.reply_cap, 81942,
            "a stale, foreign or zero Reply must not be adopted");
        assert_eq!(pending.child_work_identity(), None);
    }
    LIVE_REPLY.store(82015, Ordering::SeqCst);
    let mut foreign_channel = entered(13, 81942, 82015);
    foreign_channel.channel.ingress_route = Some(14);
    let SchedulerReceiveIteration::Retained(pending) =
        (unsafe { member_service_owed(foreign_channel) });
    assert_eq!(pending.entered.channel.reply_cap, 81942);
    assert_eq!(pending.child_work_identity(), None);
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
