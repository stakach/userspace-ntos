//! The #573 delay-route census observes finished root delay wakes. It sits after the
//! existing wake decision, gates nothing, and sends no Reply or scheduling effect.

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const CENSUS: &str = include_str!("../../../components/ntos-executive/src/delay_route_census.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source.split(start).nth(1).unwrap_or_else(|| panic!("missing {start}"))
        .split(end).next().unwrap()
}

#[test]
fn census_follows_the_finished_wake_and_gates_nothing() {
    let wake = between(MAIN, "unsafe fn delay_wake_due(", "unsafe fn io_completion_wake_due(");
    assert_eq!(wake.matches("delay_route_census::").count(), 1);
    let decision = wake.find("if queue.finish_due_exact(due, replied).is_some() {").unwrap();
    let woken = wake.find("woken += 1;").unwrap();
    let census = wake.find("delay_route_census::observe_woken(").unwrap();
    assert!(decision < woken && woken < census,
        "census must follow the exact finish and the wake count");
    // The census is the last statement of the finished-wake block.
    let tail = wake[census..].split(");").nth(1).unwrap();
    assert!(tail.trim_start().starts_with('}'), "census must not precede wake effects");
    assert!(!wake.contains("if delay_route_census") && !wake.contains("= delay_route_census"),
        "census result must not gate the wake");
}

#[test]
fn census_module_is_read_only() {
    assert!(CENSUS.is_ascii());
    assert!(CENSUS.contains("pub(crate) fn observe_woken(pid: u64, tid: u64, badge: u64) {"),
        "observe_woken must return nothing a caller could branch on");
    for effect in ["reply", "syscall", "thread_wait_state", "queue", "unsafe", "Error"] {
        assert!(!CENSUS.contains(effect), "census must not reach {effect}");
    }
    assert!(CENSUS.contains("NESTED_EVENT_LIMIT: u64 = 32"));
    assert!(CENSUS.contains("[delay-route] due-deferred-nested pid="));
    assert!(CENSUS.contains("[delay-route] due-top-level n="));
    let summary = between(MAIN, "fn print_timer_deadline_census()", "\n}\n");
    assert!(summary.contains("delay_route_census::print_summary();"));
}

#[test]
fn nested_scope_wraps_only_the_existing_delivery() {
    let drain = between(SERVICE, "pub(crate) unsafe fn drain_nested_pump_timer_delivery(",
        "unsafe fn prepare_service_receive(");
    let ticks = drain.find("if ticks == 0 {").unwrap();
    let scope = drain.find("NestedScope::enter(context);").unwrap();
    let delivery = drain.find("delay_timer_interrupt_claimed(").unwrap();
    assert!(ticks < scope && scope < delivery,
        "the scope must open after the existing delivery decision");
    let scoped = &drain[scope..];
    assert!(scoped.contains("&delivery);\n    }\n"),
        "the scope must close right after the delivery");
    assert_eq!(drain.matches("delay_route_census").count(), 2);
}
