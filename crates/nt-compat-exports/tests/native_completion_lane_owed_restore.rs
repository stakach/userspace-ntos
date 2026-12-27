//! A completion worker's resumed slice can stop while its lane is still held for a nested turn
//! (#1165). The lane row must keep that owed restore: reported as an unfinished pump it became
//! uncertain, nothing restored the lane again, and every older parent waited behind it.

const LANE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_source_completion_lane.rs");
const ORIGIN: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_forward_origin.rs");
const SCHEDULER: &str = include_str!(
    "../../../components/ntos-executive/src/component_scheduler.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let source = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    source.split_once("\n}\n").expect("function end").0
}

#[test]
fn a_resumed_slice_keeps_its_owed_restore_and_then_continues_that_receive() {
    let slice = body(LANE, "unsafe fn continue_yields(");
    let owed = slice.find("owed_nested_restore(&pump)")
        .expect("RED: an owed nested restore is reported as a finished pump");
    let keep = slice.find("Resumed::Yield(step, pump, *channel)").unwrap();
    let nested = slice.find("component_pump_continue_nested_restore_receive(")
        .expect("RED: only a scheduler yield's receive is ever continued");
    let after = slice.find("component_pump_continue_receive_after_scheduler_service(").unwrap();
    let finish = slice.find("Resumed::Pump(pump)").unwrap();
    assert!(owed < keep && keep < nested && nested < finish && after < finish);
}

#[test]
fn the_generic_pump_and_the_lane_share_one_reading_of_the_owed_restore() {
    let owed = body(SCHEDULER, "fn owed_nested_restore(");
    assert!(owed.contains("SchedulerYieldStep::owed_restore(")
        && owed.contains("nested_restore_yield") && owed.contains("nested_restore_quarantined"));
}

#[test]
fn a_kept_restore_is_offered_only_when_it_can_be_admitted() {
    let ready = body(LANE, "pub(super) unsafe fn continuation_ready(");
    assert_eq!(ready.matches("restore_turn(").count(), 1,
        "RED: a nested pass is offered a restore that its own parent must refuse");
    let retained = body(LANE, "unsafe fn scheduler_yield_ready(");
    assert!(retained.contains("scheduler_yield_turn("), "{retained}");
    let turn = body(SCHEDULER, "unsafe fn scheduler_yield_turn(");
    assert!(turn.contains("restore_turn(") && turn.contains("autonomous_continuation_parent_turn("));
}

#[test]
fn a_kept_lane_leaves_the_restore_order() {
    let retain = body(LANE, "unsafe fn retain_scheduler_yield(");
    assert!(retain.contains("leave_restore_order("),
        "RED: every older parent waits for a lane whose frames left the root stack");
}

#[test]
fn a_slice_that_ran_is_progress_and_an_uncertain_end_is_named() {
    let progress = body(ORIGIN, "pub(super) fn progress(");
    assert!(progress.contains("terminal_slices: self.terminal_slices"),
        "RED: a slice that ran and stopped again looks like a row that did nothing");
    let begin = body(ORIGIN, "pub(super) unsafe fn begin_terminal(");
    assert!(begin.contains("self.terminal_slices = hosted_source_completion_lane::slices("));
    let uncertain = begin.split_once("SourceCompletionDispatch::Uncertain => {").unwrap().1;
    assert!(uncertain.contains("trace_uncertain("), "a lane that stops for good must say so");
}
