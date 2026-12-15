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
    let fixture = format!("{SUPPORT}\n{snapshot}\n{CASES}");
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
#[derive(Clone, Copy)]
struct Identity { route: u64, dispatch: u64 }
#[derive(Clone, Copy)]
struct NestedRestoreTicket { index: usize, generation: u64, identity: Identity }
#[derive(Clone, Copy)]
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
fn ticket_matches(ticket: NestedRestoreTicket, parent: &Parent) -> bool {
    ticket.generation == parent.generation
        && parent.scope.is_some_and(|scope| scope.route == ticket.identity.route
            && scope.dispatch == ticket.identity.dispatch)
        && parent.route == ticket.identity.route
        && parent.dispatch == ticket.identity.dispatch
}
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
