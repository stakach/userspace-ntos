//! #727 7d: a selected Receive child whose ACK was refused before any effect (A) or is
//! indeterminate (B) is quarantined with its parked parent. Its Call, Reply and parent stay
//! retained in their rows and are never resumed; the child stops owning the root's loop.
//!
//! The `characterisation_*` tests are not RED: they pin properties main already has, which
//! the containment relies on once the loop is no longer gated by the child.

const HOSTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const NESTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/executive_ingress.rs");
const STARTUP: &str =
    include_str!("../../../components/ntos-executive/src/hosted_provider_export_lane.rs");
const NESTED_EXECUTION: &str = include_str!(
    "../../nt-component-suspension/src/ingress_receiver/nested_execution.rs");

fn function(source: &'static str, name: &str) -> &'static str {
    let start = source.find(&format!("fn {name}")).unwrap_or_else(|| panic!("missing fn {name}"));
    let end = source[start..].find("\n}\n").unwrap_or_else(|| panic!("unclosed fn {name}"))
        + start;
    &source[start..end]
}

fn ordered(body: &str, steps: &[&str]) {
    let mut at = 0;
    for step in steps {
        let found = body[at..].find(step)
            .unwrap_or_else(|| panic!("`{step}` after its predecessor in:\n{body}"));
        at += found + step.len();
    }
}

/// The parent row is quarantined only while it is still the parked, unclaimed parent of a
/// Receive child: no page was claimed, so nothing else of it moves.
#[test]
fn an_unclaimed_receive_parent_is_quarantined_in_place() {
    let body = function(NESTED, "quarantine_unclaimed_receive_parent(");
    for check in [
        "!row_matches(handle, parent)",
        "!parent.receive_child",
        "parent.phase != ParentPhase::Parked",
        "parent.claimed_receive.is_some()",
        "parent.receive_restore.is_some()",
        "!parent.physical.held()",
    ] {
        assert!(body.contains(check), "the primitive refuses unless `{check}` is false");
    }
    ordered(body, &["return Err(Error::Admission);", "parent.phase = ParentPhase::Quarantined;"]);
    for effect in ["resume_nested_execution", "restore_stages", "lanes()", "rows[", "= None"] {
        assert!(!body.contains(effect), "quarantine changes only the phase tag: `{effect}`");
    }
}

/// Only a delivered, unacknowledged child (A/B) is quarantined, its parent first, through the
/// Selected borrow, so the settlement transition cannot fail after the parent changed.
#[test]
fn only_an_unacknowledged_child_is_quarantined_with_its_parent() {
    let body = function(HOSTED, "quarantine_unacknowledged_receive_child(");
    for check in [
        "call.reply() == reply",
        "!row.delivered",
        "row.completion.is_some()",
        "call.is_acknowledged()",
    ] {
        assert!(body.contains(check), "`{check}`");
    }
    ordered(body, &[
        "call.reply_indeterminate()",
        "state.selected_mut().ok_or(Error::Admission)?",
        "super::nested::quarantine_unclaimed_receive_parent(parent)?;",
        "selected.quarantine(cause);",
    ]);
}

/// The Reply-slot rule: the child's Reply leaves the root's slot before its settlement is
/// quarantined, and the next receive installs a fresh slot.
#[test]
fn the_childs_reply_is_quarantined_before_its_settlement() {
    let body = function(INGRESS, "receive_after_reply(");
    ordered(body, &[
        "crate::root_reply_park::quarantine_current_hosted_reply()",
        "runtime::quarantine_unacknowledged_receive_child(reply_cptr)",
        "[receive-child-quarantine] reply=",
        "let retry_scope = match scope",
        "ReceiveScope::HeldExecutor,",
        "ReceiveScope::Isolated => ReceiveScope::Isolated,",
        "return receive_waiting(0, blocking, retry_scope);",
    ]);
}

/// A quarantined child keeps its Call until rundown. Cancellation ends that Call without
/// settling the quarantined parent's barrier; restart and Reply still refuse.
#[test]
fn rundown_cancels_a_quarantined_child_without_settling_its_parent() {
    let cancelling = function(HOSTED, "cancelling_receive(");
    assert!(cancelling.contains("state.is_quarantined()"));
    assert!(cancelling.contains("return Ok(None);"));
    assert!(cancelling.contains("settling_receive(receive)"));
    let cancel = function(HOSTED, "cancel_hosted_inner(");
    assert!(cancel.contains("let receive = cancelling_receive(&mut row.receive_settlement)?;"));
    let restartable = function(HOSTED, "restartable_row(");
    assert!(restartable.contains("!receive.state.can_settle()"));
    // A quarantined parent's scope is never lent to a child again.
    let scope = function(HOSTED, "with_bound_receive_scope<T>(");
    assert!(scope.contains("selected(row)"), "{scope}");
}

/// Characterisation (not RED): a parked parent's lane is NestedExecution from its park, and
/// only its restore resumes it, so a quarantined parent's lane is never selected again.
#[test]
fn characterisation_a_parked_parents_lane_stays_nested() {
    let suspend = function(NESTED_EXECUTION, "suspend_for_nested_execution<");
    assert!(suspend.contains("LanePhase::NestedExecution(sequence)"));
}

/// Characterisation (not RED), the queued-startup isolation pin: a queued startup may run in
/// the provider of a quarantined parent, and it never touches that parent's retained Reply,
/// lane or settlement row. It reaches parent rows only through its own `park_current`
/// handle, which parks the running lane.
#[test]
fn characterisation_a_queued_startup_never_touches_a_quarantined_parent() {
    for foreign in [
        "receive_settlement",
        "with_bound_receive_scope",
        "take_outer_boundary",
        "quarantine_unclaimed_receive_parent",
        "quarantine_unacknowledged_receive_child",
        "receive_child",
        "REPLY_MAIN_SLOT",
        "claimed_receive",
    ] {
        assert!(!STARTUP.contains(foreign), "the startup owner must not name `{foreign}`");
    }
    let run = function(STARTUP, "run_startup(");
    ordered(run, &[
        "runtime::nested::park_current()",
        "runtime::nested::restore_or_retain(&mut parent)",
        "runtime::nested::claim_refused(&mut parent)",
    ]);
    let park = function(NESTED, "park_current()");
    assert!(park.contains("park_current_attempt(None)"));
}
