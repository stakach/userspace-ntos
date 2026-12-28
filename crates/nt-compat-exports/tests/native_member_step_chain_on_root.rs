//! A kept provider step runs on a member of the executor pool. The autonomous calls served below
//! its stopped parent can only be resumed by root, so root does that before the pump is handed
//! over. On a member the attempt would do nothing but move its own deadline on, for ever.

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const ADD_DEVICE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_add_device_continuation.rs");
const CHAIN: &str = include_str!("../../../components/ntos-executive/src/autonomous_continuation.rs");

fn body<'a>(source: &'a str, declaration: &str, end: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    &source[start..start + source[start..].find(end).unwrap()]
}

fn ordered(body: &str, steps: &[&str]) {
    let mut at = 0;
    for step in steps {
        at += body[at..].find(step).unwrap_or_else(|| panic!("missing or out of order: {step}"));
    }
}

#[test]
fn only_root_resumes_a_chain() {
    let leaf = body(CHAIN, "unsafe fn redrive_leaf(", "\n}\n");
    ordered(leaf, &["root_scheduling_witness().is_none()", "defer(leaf, phase)", "redrive_inner("]);
}

#[test]
fn root_settles_the_chain_before_an_add_device_step_goes_to_a_member() {
    let resume = body(ADD_DEVICE, "pub(super) unsafe fn resume(", "\n    }\n");
    ordered(resume, &[
        "component_scheduler::HostedPumpRestore::chain_parent",
        "component_scheduler::settle_chain_on_root(chain)",
        "return AddDevicePumpProgress::RetainedRefusal(self);",
        "self.pump.take()",
        "run_add_device_step_turn(",
    ]);
}

#[test]
fn a_fenced_chain_is_left_to_the_step_that_reports_it() {
    let settle = body(SCHEDULER, "unsafe fn settle_chain_on_root(", "\n}\n");
    ordered(settle, &["redrive_autonomous_restore_dependency(ticket)",
        "|| crate::spawn_hosts::autonomous_continuation_parent_fenced(ticket)"]);
    // The deadline the owner sleeps on belongs to the same parent root settles.
    let wake = body(SCHEDULER, "pub(crate) fn awaiting_own_wake(&self) -> bool", "\n    }\n");
    assert!(wake.contains("autonomous_parent_waiting(self.chain_parent())"));
}
