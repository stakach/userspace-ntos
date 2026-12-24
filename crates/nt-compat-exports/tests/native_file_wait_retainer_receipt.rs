//! #853: observe an unresolved external continuing-service wait before scope entry.

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native receipt boundary");
    let end = source[start..].find("\n}").expect("receipt terminator") + start + 2;
    &source[start..end]
}

#[test]
fn external_wait_receipt_precedes_entry_binding_and_scheduler_scope() {
    let entry = function(SCHEDULER, "unsafe fn hosted_component_pump_inner(");
    let narrowed = entry.find("channel.caps.parked_dispatch_yield = nt_component_suspension::may_yield_at_root(").unwrap();
    let guard = entry.find("channel.caps.nested_acknowledged_wait_yield && parent.is_none()").unwrap();
    let receipt = entry.find("trace_external_wait_retainer(&channel, route, ticket)").unwrap();
    let bind = entry.find("channel.caps.entry_file_wait =").unwrap();
    let scope = entry.find("ComponentSchedulerScope::enter()").unwrap();
    assert!(narrowed < guard && guard < receipt && receipt < bind && bind < scope);
    assert!(entry[guard..receipt].contains("service_continuation::continuing_service_ticket()"));

    let trace = function(SCHEDULER, "unsafe fn trace_external_wait_retainer(");
    let bounded = trace.find("if n > 8 && !n.is_power_of_two() { return; }").unwrap();
    for observation in ["runtime::dispatch(route)", "runtime::current_reply(route)",
        "channel.caps.entry_file_wait.as_ref()", "candidate.trace_candidate()", "b\"unknown\"",
        "runtime::nested::print_file_wait_retainer_ticket(ticket)"] {
        assert!(trace[bounded..].contains(observation), "missing sampled observation {observation}");
    }
    for effect in ["park_current(", "restore(", "admit_named(", "ComponentSchedulerScope::enter()",
        "addr_of_mut!", "store("] {
        assert!(!trace.contains(effect), "diagnostic may not mutate scheduler state: {effect}");
    }

    let candidate = function(DRIVER, "pub(super) fn trace_candidate(");
    assert!(candidate.contains("self.owner.trace_identity()"));
    let getter = function(SERVICE, "pub(super) unsafe fn continuing_service_ticket(");
    assert!(getter.contains("continuing()"));
    assert!(!getter.contains("addr_of_mut!"));

    let parent = function(NESTED, "pub(crate) unsafe fn print_file_wait_retainer_ticket(");
    for observation in ["pending_ticket_refusal_snapshot(ticket, row)", "row.filter(|_| facts.is_some())",
        "identity.sequence()", "exact.map_or(0, |row| row.reply)", "services.awaiting(ticket)",
        "services.drivable_tails().any(|key| key == ticket)"] {
        assert!(parent.contains(observation), "missing exact continuing-owner observation {observation}");
    }
    assert!(!parent.contains("addr_of_mut!"));
    assert!(!parent.contains("fetch_add("), "one caller counter bounds the whole receipt");
}
