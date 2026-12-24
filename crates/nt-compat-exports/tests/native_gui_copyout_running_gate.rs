//! #732 (KVM 51549154070): the running-lane gate selects a retained GUI copyout by the exact
//! lane dispatch that is running, and drives it as the ordinary retry does.

const OWNER: &str =
    include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");
const RESUME: &str = include_str!("../../../components/ntos-executive/src/component_resume.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("{signature}"));
    let end = source[start..].find("\n}\n").unwrap_or_else(|| panic!("{signature} end"));
    &source[start..start + end]
}

#[test]
fn the_row_is_selected_by_the_running_dispatch_not_by_its_deadline() {
    let select = body(OWNER, "unsafe fn next_running(");
    assert!(select.contains("row.lane_dispatch == dispatch"));
    assert!(select.contains("row.drivable()"));
    assert!(!select.contains("due_at"), "the running lane cannot wait for a retry deadline");
    // The deadline retry admits the same rows once they are due.
    let retry = body(OWNER, "unsafe fn next_retry(");
    assert!(retry.contains("row.drivable()") && retry.contains("row.due_at <= now"));
    let drivable = body(OWNER, "impl Row {");
    for fence in ["origin.attached()", "!self.native_in_flight", "!self.reply_gate.quarantined()",
        "self.terminal.is_none()"]
    {
        assert!(drivable.contains(fence), "missing fence {fence}");
    }
}

#[test]
fn the_gate_and_the_deadline_retry_share_one_drive() {
    let gate = body(RESUME, "unsafe fn redrive_exact_running_gui_copyout(");
    assert!(gate.contains("outer_entry_gated(handler)"));
    assert!(gate.contains("next_running(dispatch)"));
    assert!(gate.contains("drive_gui_copyout(handler, ticket)"));
    let outer = body(RESUME, "unsafe fn run_outer(");
    assert!(outer.contains("drive_gui_copyout(handler, ticket)"));
}

#[test]
fn a_pool_holder_is_resolved_to_the_one_lane_whose_stack_it_runs_on() {
    let handoff = body(GLUE, "unsafe fn hand_off_to_lane_stack(");
    assert!(handoff.contains("lane.stack_base") && handoff.contains("lane.stack_frames"));
    assert!(handoff.contains("handoff_exact_component_once(tcb)"));
    assert!(handoff.contains("HolderHandoff::Unregistered"));
}
