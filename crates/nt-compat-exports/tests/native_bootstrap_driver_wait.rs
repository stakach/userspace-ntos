//! A driver thread can wait with a timeout before the runtime service loop exists. The wait must
//! park on bootstrap's timer: a refusal reads as an elapsed timeout, and the thread spins.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BOOT: &str = include_str!("../../../components/ntos-executive/src/dispatcher_bootstrap.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("{name} is missing"));
    let end = source[start..].find("\n}\n").expect("the function ends");
    &source[start..start + end]
}

#[test]
fn a_timed_wait_uses_whichever_timer_owner_is_live() {
    let arm = function(LAUNCH, "arm_hosted_driver_wait_deadline");
    let bootstrap = arm.find("dispatcher_bootstrap::request_receive_checkpoint()").unwrap();
    let runtime = arm.find("rearm_registered_delay_timer()").unwrap();
    assert!(bootstrap < runtime);
    let park = function(LAUNCH, "park_hosted_driver_wait");
    assert!(park.contains("arm_hosted_driver_wait_deadline()"));
    let refusal = &park[..park.find("let dispatch =").unwrap()];
    assert!(refusal.contains("!crate::dispatcher_bootstrap::is_owned()"));
}

#[test]
fn bootstrap_advances_the_shared_clocks_before_it_wakes_a_waiter() {
    let service = function(BOOT, "service_hosted_timer_work");
    let publish = service.find("publish_kuser_clocks()").expect("the clocks are published");
    assert!(publish < service.find("timer_hosted_driver_wake_due(").unwrap());
}

#[test]
fn the_autonomous_receive_trace_starts_once() {
    assert!(PUMP.contains("PS_CREATE_AFTER_AUTONOMOUS_TRACE.compare_exchange(0, 1"));
    assert!(!PUMP.contains("PS_CREATE_AFTER_AUTONOMOUS_TRACE.store(1"));
}
