//! #853: sample the actual File-owner nesting at entry before the scheduler scope hides it.

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native receipt boundary");
    let end = source[start..].find("\n}").expect("receipt terminator") + start + 2;
    &source[start..end]
}

#[test]
fn nested_file_entry_receipt_samples_before_scope_and_reports_exact_parent_rows() {
    let entry = function(SCHEDULER, "unsafe fn hosted_component_pump_inner(");
    let flags = entry.find("channel.caps.parked_dispatch_yield &= !nested_owner;").unwrap();
    let receipt = entry.find("if channel.caps.nested_acknowledged_wait_yield && nested_owner {").unwrap();
    let scope = entry.find("ComponentSchedulerScope::enter()").unwrap();
    assert!(flags < receipt && receipt < scope);
    assert!(entry[receipt..scope].contains("trace_nested_file_wait_retainer(&channel, route, parent.as_ref(), observed_owner.is_some())"));
    let trace = function(SCHEDULER, "unsafe fn trace_nested_file_wait_retainer(");
    let bounded = trace.find("if n > 8 && !n.is_power_of_two() { return; }").unwrap();
    for observation in ["runtime::dispatch(route)", "runtime::current_reply(route)",
        "service_continuation::continuing_service_ticket()", "parent.ticket()",
        "runtime::nested::print_file_wait_retainer_ticket(ticket)"] {
        assert!(trace[bounded..].contains(observation), "missing sampled owner observation {observation}");
    }
    assert!(trace.contains("route.identity().lane"));
    for effect in ["park_current(", "restore(", "admit_named(", "ComponentSchedulerScope::enter()", "store("] {
        assert!(!trace.contains(effect), "diagnostic may not mutate scheduler state: {effect}");
    }
    let getter = function(SERVICE, "pub(super) unsafe fn continuing_service_ticket(");
    assert!(getter.contains("continuing()"));
    assert!(!getter.contains("addr_of_mut!"));
    let parent = function(NESTED, "pub(crate) unsafe fn print_file_wait_retainer_ticket(");
    for observation in ["pending_ticket_refusal_snapshot(ticket, row)", "row.filter(|_| facts.is_some())",
        "identity.sequence()", "exact.map_or(0, |row| row.reply)", "services.awaiting(ticket)",
        "services.drivable_tails().any(|key| key == ticket)"] {
        assert!(parent.contains(observation), "missing exact parent observation {observation}");
    }
    assert!(!parent.contains("addr_of_mut!"));
    assert!(!parent.contains("fetch_add("), "one caller counter bounds the whole receipt");
}
