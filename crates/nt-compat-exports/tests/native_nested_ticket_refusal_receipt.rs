//! #785: distinguish a service-owned nested parent from a physical restore retry at the
//! exact child-pending refusal, without treating a recycled or unrelated ticket as evidence.

use std::process::Command;

const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

struct FixtureDirectory(std::path::PathBuf);
impl Drop for FixtureDirectory {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn refused_ticket_receipt_extracts_exact_phase_and_physical_step() {
    let start = NESTED.find("fn pending_ticket_refusal_snapshot(")
        .expect("native refusal snapshot");
    let end = NESTED[start..].find("\n}\n").expect("end of snapshot") + start + 3;
    let snapshot = &NESTED[start..end];
    let mut policy = String::new();
    for marker in ["fn ticket_matches(", "fn restore_refusal_is_retryable(",
        "unsafe fn pending_ticket_phase(", "unsafe fn pending_ticket(",
        "unsafe fn restore_ready_ticket("] {
        let start = NESTED.find(marker).expect(marker);
        let end = NESTED[start..].find("\n}\n").expect("policy function end") + start + 2;
        policy.push_str(&NESTED[start..end]);
        policy.push('\n');
    }
    let fixture = format!("{SUPPORT}\n{snapshot}\n{policy}\n{CASES}");
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-nested-ticket-refusal-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "refusal fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "refusal fixture:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

#[test]
fn newer_scope_receipt_requires_one_exact_retained_owner() {
    let start = NESTED.find("fn newer_scope_owner_snapshot<'a>(")
        .expect("native newer-scope owner lookup");
    let end = NESTED[start..].find("\nfn trace_nested_restore_owner_in_rows<'a>(")
        .map(|offset| start + offset).expect("end of owner lookup");
    let fixture = format!("{NEWER_SUPPORT}\n{}\n{NEWER_CASES}", &NESTED[start..end]);
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-newer-scope-owner-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "newer-scope fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "newer-scope fixture:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

#[test]
fn receipt_is_at_refusal_and_names_the_held_add_device_reservation() {
    let retry = SCHEDULER.split_once("unsafe fn resume_pending_child_work(")
        .expect("child retry").1.split_once("\n/// Preserve the exact dispatch generation")
        .expect("end of child retry").0;
    let refusal = retry.find("Err(_) => {").expect("inner refusal");
    let reason = retry[refusal..].find("trace_child_pending_reason(2, &pending)")
        .expect("reason 2 receipt");
    assert!(retry[refusal..refusal + reason].contains(
        "runtime::nested::trace_pending_ticket_refusal(ticket)"));
    assert!(NESTED.contains("let facts = pending_ticket_refusal_snapshot(ticket, row);"));
    assert!(NESTED.contains("exact.map_or(0, |row| row.reply)"));

    let wait = FLOW.split_once("pub(super) unsafe fn wait_retained_settlement(")
        .expect("retained wait").1.split_once("\n}").expect("end of retained wait").0;
    assert!(wait.contains("trace_retained_add_device_owner(nt_handler, ingress.parked_turns.add_device());"));
    assert!(ROOT.contains("reservation.diagnostic_generation()"));
    assert!(ROOT.contains("root_add_device_owner_exact_present(handler, owner)"));
    assert!(ROOT.contains("root_add_device_still_parked(handler, owner)"));
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity { route: u64, dispatch: u64 }
impl Identity {
    fn identity(&self) -> Self { *self }
    fn route(self) -> u64 { self.route }
    fn dispatch(self) -> u64 { self.dispatch }
}
type NestedExecutionScope = Identity;
#[derive(Clone, Copy)]
struct NestedRestoreTicket { index: usize, generation: u64, identity: Identity }
#[derive(Clone, Copy, Eq, PartialEq)]
enum ParentPhase {
    Acquiring, Parked, RestorePending, ServiceAwait, RestoreAttempt, AbortPending,
    AbortAttempt, Quarantined, ReceiveParentRestored,
}
#[derive(Clone, Copy)]
enum RestoreStep {
    Canonical, Projection, ProjectionEntered, Release, UncertainRelease, Finalize, Done,
}
struct Physical { held: bool, step: Result<RestoreStep, ()> }
impl Physical {
    fn held(&self) -> bool { self.held }
    fn restore_step(&self) -> Result<RestoreStep, ()> { self.step }
}
struct Parent {
    generation: u64, scope: Option<Identity>, route: u64, dispatch: u64,
    phase: ParentPhase, physical: Physical,
    claimed_receive: Option<u64>, child_work_retained: bool, root_queued: bool,
}
static mut PARENTS: Vec<Option<Parent>> = Vec::new();
"#;

const CASES: &str = r#"
fn parent(phase: ParentPhase, step: Result<RestoreStep, ()>) -> Parent {
    Parent { generation: 1776,
        scope: Some(Identity { route: 1152921504606847000, dispatch: 633 }),
        route: 1152921504606847000, dispatch: 633, phase,
        physical: Physical { held: true, step }, claimed_receive: None,
        child_work_retained: false, root_queued: false }
}
fn ticket() -> NestedRestoreTicket {
    NestedRestoreTicket { index: 20, generation: 1776,
        identity: Identity { route: 1152921504606847000, dispatch: 633 } }
}
fn install(row: Parent) {
    let rows = unsafe { &mut *core::ptr::addr_of_mut!(PARENTS) };
    rows.clear();
    rows.resize_with(ticket().index + 1, || None);
    rows[ticket().index] = Some(row);
}
#[test]
fn only_the_exact_retryable_restore_pending_phase_is_ready() { unsafe {
    for step in [RestoreStep::Canonical, RestoreStep::Projection, RestoreStep::ProjectionEntered,
        RestoreStep::Release, RestoreStep::UncertainRelease, RestoreStep::Finalize, RestoreStep::Done] {
        let ready = matches!(step, RestoreStep::Canonical | RestoreStep::Projection | RestoreStep::Finalize);
        install(parent(ParentPhase::RestorePending, Ok(step)));
        assert_eq!(pending_ticket(ticket()), ready);
        assert_eq!(restore_ready_ticket(ticket()), ready);
        install(parent(ParentPhase::ServiceAwait, Ok(step)));
        assert!(pending_ticket(ticket()));
        assert!(!restore_ready_ticket(ticket()));
    }
    install(parent(ParentPhase::RestorePending, Err(())));
    assert!(!pending_ticket(ticket()) && !restore_ready_ticket(ticket()));
    for phase in [ParentPhase::Acquiring, ParentPhase::Parked, ParentPhase::RestoreAttempt,
        ParentPhase::AbortPending, ParentPhase::AbortAttempt, ParentPhase::Quarantined,
        ParentPhase::ReceiveParentRestored] {
        install(parent(phase, Ok(RestoreStep::Canonical)));
        assert!(!pending_ticket(ticket()) && !restore_ready_ticket(ticket()));
    }
    // The same held service ticket becomes ready only after its owner changes the phase.
    install(parent(ParentPhase::ServiceAwait, Ok(RestoreStep::Canonical)));
    assert!(pending_ticket(ticket()) && !restore_ready_ticket(ticket()));
    (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket().index].as_mut().unwrap().phase = ParentPhase::RestorePending;
    assert!(pending_ticket(ticket()) && restore_ready_ticket(ticket()));
} }
#[test]
fn claimed_stale_unheld_or_unowned_ticket_is_never_ready() { unsafe {
    for case in 0..6 {
        let mut row = parent(ParentPhase::RestorePending, Ok(RestoreStep::Canonical));
        match case {
            0 => row.claimed_receive = Some(4),
            1 => row.generation += 1,
            2 => row.scope = None,
            3 => row.route += 1,
            4 => row.dispatch += 1,
            5 => row.physical.held = false,
            _ => unreachable!(),
        }
        install(row);
        assert!(!pending_ticket(ticket()) && !restore_ready_ticket(ticket()));
    }
    install(parent(ParentPhase::ServiceAwait, Ok(RestoreStep::Canonical)));
    (&mut *core::ptr::addr_of_mut!(PARENTS))[ticket().index].as_mut().unwrap().claimed_receive = Some(4);
    assert!(!pending_ticket(ticket()) && !restore_ready_ticket(ticket()));
    (&mut *core::ptr::addr_of_mut!(PARENTS)).clear();
    assert!(!pending_ticket(ticket()) && !restore_ready_ticket(ticket()));
} }
#[test]
fn service_await_is_not_a_physical_restore_retry() {
    let row = parent(ParentPhase::ServiceAwait, Ok(RestoreStep::Canonical));
    assert_eq!(pending_ticket_refusal_snapshot(ticket(), Some(&row)),
        Some([4, 1, 1, 0, 0, 0]));
}
#[test]
fn retryable_physical_steps_are_named_without_reclassification() {
    for (step, expected) in [
        (RestoreStep::Canonical, 1), (RestoreStep::Projection, 2),
        (RestoreStep::ProjectionEntered, 3), (RestoreStep::Release, 4),
        (RestoreStep::UncertainRelease, 5), (RestoreStep::Finalize, 6),
        (RestoreStep::Done, 7),
    ] {
        let row = parent(ParentPhase::RestorePending, Ok(step));
        assert_eq!(pending_ticket_refusal_snapshot(ticket(), Some(&row)),
            Some([3, expected, 1, 0, 0, 0]));
    }
    let row = parent(ParentPhase::RestorePending, Err(()));
    assert_eq!(pending_ticket_refusal_snapshot(ticket(), Some(&row)),
        Some([3, 8, 1, 0, 0, 0]));
}
#[test]
fn claimed_and_queued_facts_are_observed_without_moving_the_row() {
    let mut row = parent(ParentPhase::Quarantined, Ok(RestoreStep::Finalize));
    row.claimed_receive = Some(7);
    row.child_work_retained = true;
    row.root_queued = true;
    assert_eq!(pending_ticket_refusal_snapshot(ticket(), Some(&row)),
        Some([8, 6, 1, 1, 1, 1]));
    assert_eq!(row.claimed_receive, Some(7));
}
#[test]
fn unrelated_or_recycled_ticket_has_no_receipt() {
    let row = parent(ParentPhase::ServiceAwait, Ok(RestoreStep::Canonical));
    let mut other = ticket();
    other.generation += 1;
    assert_eq!(pending_ticket_refusal_snapshot(other, Some(&row)), None);
    other = ticket();
    other.identity.route += 1;
    assert_eq!(pending_ticket_refusal_snapshot(other, Some(&row)), None);
    other = ticket();
    other.identity.dispatch += 1;
    assert_eq!(pending_ticket_refusal_snapshot(other, Some(&row)), None);
    other = ticket();
    let mut mismatched_row = parent(ParentPhase::ServiceAwait, Ok(RestoreStep::Canonical));
    mismatched_row.route += 1;
    assert_eq!(pending_ticket_refusal_snapshot(other, Some(&mismatched_row)), None);
    mismatched_row = parent(ParentPhase::ServiceAwait, Ok(RestoreStep::Canonical));
    mismatched_row.dispatch += 1;
    assert_eq!(pending_ticket_refusal_snapshot(other, Some(&mismatched_row)), None);
    assert_eq!(pending_ticket_refusal_snapshot(ticket(), None), None);
}
"#;

const NEWER_SUPPORT: &str = r#"
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LaneHandle(u32);
mod nt_component_suspension { pub(super) use super::LaneHandle; }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route(u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Dispatch { lane: LaneHandle, epoch: u64 }
impl Dispatch { fn lane(self) -> LaneHandle { self.lane } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Identity { route: Route, dispatch: Dispatch, sequence: u64 }
impl Identity {
    fn route(self) -> Route { self.route }
    fn dispatch(self) -> Dispatch { self.dispatch }
    fn sequence(self) -> u64 { self.sequence }
}
struct NestedExecutionScope(Identity);
impl NestedExecutionScope { fn identity(&self) -> Identity { self.0 } }
struct Physical { held: bool, route: Route }
impl Physical {
    fn held(&self) -> bool { self.held }
    fn route(&self) -> Route { self.route }
}
struct Parent {
    scope: Option<NestedExecutionScope>, route: Route, dispatch: Dispatch,
    reply: u64, physical: Physical, generation: u64,
}
"#;

const NEWER_CASES: &str = r#"
fn row(sequence: u64) -> Parent {
    let route = Route(7006);
    let dispatch = Dispatch { lane: LaneHandle(26), epoch: 657 };
    Parent { scope: Some(NestedExecutionScope(Identity { route, dispatch, sequence })),
        route, dispatch, reply: 82272, physical: Physical { held: true, route },
        generation: 1852 }
}
fn select(rows: &[Option<Parent>], sequence: u64, reply: Option<u64>) -> (u64, Option<usize>) {
    let (count, found) = newer_scope_owner_snapshot(rows.iter().enumerate(),
        LaneHandle(26), sequence, reply);
    (count, found.map(|(index, _)| index))
}
#[test]
fn exact_scope_and_reply_select_one_live_row() {
    let rows = [None, Some(row(1852))];
    assert_eq!(select(&rows, 1852, Some(82272)), (1, Some(1)));
    assert_eq!(select(&rows, 1852, None), (1, Some(1)));
}
#[test]
fn absent_and_recycled_scope_never_select() {
    assert_eq!(select(&[], 1852, Some(82272)), (0, None));
    let rows = [Some(row(1851))];
    assert_eq!(select(&rows, 1852, Some(82272)), (0, None));
    let rows = [Some(row(1852))];
    assert_eq!(select(&rows, 1852, Some(82273)), (0, None));
}
#[test]
fn changed_identity_or_released_physical_owner_is_absent() {
    let mut wrong = row(1852);
    wrong.route = Route(7007);
    assert_eq!(select(&[Some(wrong)], 1852, Some(82272)), (0, None));
    let mut wrong = row(1852);
    wrong.dispatch.epoch += 1;
    assert_eq!(select(&[Some(wrong)], 1852, Some(82272)), (0, None));
    let mut wrong = row(1852);
    wrong.physical.route = Route(7007);
    assert_eq!(select(&[Some(wrong)], 1852, Some(82272)), (0, None));
    let mut wrong = row(1852);
    wrong.physical.held = false;
    assert_eq!(select(&[Some(wrong)], 1852, Some(82272)), (0, None));
}
#[test]
fn duplicate_exact_rows_report_ambiguity_without_first_match() {
    let rows = [Some(row(1852)), Some(row(1852))];
    assert_eq!(select(&rows, 1852, Some(82272)), (2, None));
}
"#;
