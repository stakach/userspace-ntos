//! A lane that waits for a lock of its own driver may run above the holder. Yielding is then
//! not enough: root has to run the holder (KVM run 52352714922).

const POOL: &str = include_str!("../../../components/ntos-executive/src/hosted_pool_lock.rs");
const SPIN: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_spin_wait.rs");
const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("missing {name}"));
    &source[start..start + source[start..].find("\n}\n").unwrap()]
}

#[test]
fn a_waiter_for_the_pool_lock_asks_root_to_run_the_holder() {
    let wait = function(POOL, "component_pool_lock");
    assert!(wait.contains("acquire_as_component(lock, holder, crate::yield_now"));
    assert!(wait.contains("hosted_source_retirement::let_holder_run(stack_pointer)"));
}

#[test]
fn an_interrupt_lane_that_waits_for_a_spin_lock_asks_too() {
    let park = function(SPIN, "park");
    let lane = park.split_once("hosted_irq_lane_context() }.is_some() {").unwrap().1
        .split_once("return;").unwrap().0;
    assert!(lane.contains("let_holder_run(holder)"), "{lane}");
}

#[test]
fn root_runs_only_a_thread_it_knows_and_retires_nothing() {
    let turn = function(POOL, "let_holder_run");
    assert!(turn.contains("hand_off_to_pool_holder(inst.exec_pool_va, stack_pointer)"));
    let ordinary = function(LEDGER, "service").split_once("LET_HOLDER_RUN").unwrap().1;
    assert!(ordinary[..220].contains("hosted_pool_lock::let_holder_run(inst, component_address)"));
    let interrupt = function(DRIVER, "service_hosted_irq_lane_pool_retirement");
    let asked = interrupt.find("hosted_pool_lock::let_holder_run(inst, address)").unwrap();
    assert!(interrupt.find("instance_domain_identity(*inst) == Some(domain)").unwrap() < asked);
    assert!(asked < interrupt.find("retire_allocation(").unwrap());
}
