//! A yielded nested AddDevice receive returns to its retained root owner after one service pass.

const SCHEDULER: &str = include_str!(
    "../../../components/ntos-executive/src/component_scheduler.rs"
);
const SHARED_PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/component_shared_pump.rs"
);
const SPAWN_HOSTS: &str = include_str!(
    "../../../components/ntos-executive/src/spawn_hosts.rs"
);

#[test]
fn repeated_scheduler_yields_retain_the_exact_receive_instead_of_spinning_inside_child_work() {
    let body = SCHEDULER
        .split_once("unsafe fn resume_pending_child_work(")
        .expect("retained child-work resume")
        .1
        .split_once("unsafe fn retain_uncertain_receive(")
        .expect("end of child-work resume")
        .0;
    assert!(body.contains("PendingReceiveMode::SchedulerYield"),
        "a resumed scheduler yield must skip the already consumed child receive");
    assert!(!body.contains("while result.scheduler_yielded"),
        "the nested receive may not monopolize its retained parent while timer demand renews");
    assert!(body.contains("component_pump_continue_retained_scheduler_receive"));
    assert!(body.contains("pending.result = result") && body.contains("pending.channel = channel"),
        "retain the latest receive result and physical channel across the root turn");
    assert!(body.contains("HostedPumpRestore::ChildWorkPending(pending)"),
        "a second yield must return to the exact AddDevice owner");
}

#[test]
fn scheduler_yielded_child_defers_receive_behind_another_execution_owner() {
    // KVM 46991860899 boot 2: the START child on lane 39 kept Reply 79865, but the
    // continuation received while lane 1 still ran and turned a Busy owner into a wall.
    let resume = SCHEDULER
        .split_once("unsafe fn resume_pending_child_work(")
        .expect("retained child-work resume")
        .1
        .split_once("unsafe fn retain_uncertain_receive(")
        .expect("end of child-work resume")
        .0;
    let yielded = resume
        .split_once("if result.scheduler_yielded {")
        .expect("child scheduler-yield branch")
        .1;
    let before_receive = yielded
        .split_once("component_pump_continue_retained_scheduler_receive(")
        .expect("child receive continuation")
        .0;
    assert!(before_receive.contains("runtime::receive_owner_for_retry(route)"),
        "the exact execution owner must be checked again after scheduler work before receive");
    assert!(before_receive.contains("PendingReceiveMode::SchedulerServiced"),
        "a deferred post-service receive must retain that scheduler work was already done");
    let pending = SCHEDULER
        .split_once("impl PendingChildWorkRestore {")
        .expect("retained child state")
        .1
        .split_once("impl HostedPumpRestore {")
        .expect("end of retained child state")
        .0;
    assert!(pending.contains("waiting_on_execution"),
        "an owner held by another lane must remain parked instead of being selected repeatedly");
    assert!(pending.contains("self.retryable\n"),
        "a temporary Busy must preserve durable retryability for the PnP owner");
    assert!(SHARED_PUMP.contains("runtime::receive_owner_for_retry(route)")
        && SHARED_PUMP.contains("PumpMessage::receive_owner_busy()"),
        "late physical admission Busy must be typed after pump work, not a transport wall");
    assert!(SPAWN_HOSTS.contains("if first.as_ref().is_some_and(|message| message.receive_owner_busy)"),
        "the receive half must return typed Busy before treating the message as a guest Call");
}
