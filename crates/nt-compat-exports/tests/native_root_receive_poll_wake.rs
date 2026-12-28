//! What the root's own receive depends on: an unexecuted Call returns to its owner with its
//! Reply, a retained callback is never hidden from the syscall's caller, and a blocking receive
//! always has a queue poll that wakes it.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const INGRESS: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const TIMER: &str = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
const RECEIVE_ARM: &str =
    include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing boundary: {start}"))
        .1
        .split_once(end)
        .unwrap_or_else(|| panic!("missing boundary: {end}"))
        .0
}

fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
    between(source, signature, "\n}\n")
}

#[test]
fn a_deferred_call_returns_to_its_owner_with_its_original_reply() {
    let owner = function_body(INGRESS, "unsafe fn defer_hosted_delivery_inner(");
    assert!(
        owner.contains("proof.is_exact()")
            && owner.contains("call.reply() == reply && call.can_park()")
            && owner.contains("query_component_reply_binding(binding.tcb, reply)")
            && owner.contains(".delivered = false"),
        "the unexecuted Call must return to its existing owner with its bound Reply"
    );
}

#[test]
fn post_syscall_redrive_cannot_hide_a_suspended_callback_from_its_caller() {
    let post = function_body(
        SERVICE,
        "unsafe fn redrive_global_post_syscall_work(",
    );
    assert!(
        !post.contains("CallbackSuspended"),
        "returning from post-syscall redrive without reporting its retained callback leaves the current Reply and provider continuation without a root barrier"
    );
}

#[test]
fn root_receive_has_a_physical_queue_wake_after_an_empty_scan() {
    let receive = function_body(SERVICE, "unsafe fn prepare_service_receive(");
    assert!(
        receive.contains("arm_root_receive(handler, ReceiveArm::Idle)"),
        "an enqueue after the root's empty queue scan must still wake a blocking Receive"
    );
    let poll = RECEIVE_ARM.split_once("ReceiveArm::Idle => {").expect("idle arm").1
        .split_once("ReceiveArm::Parked").expect("parked arm").0;
    assert!(
        poll.contains("delay_timer_rearm(") && !poll.contains("peek_ready()"),
        "the physical receive poll must be armed regardless of observed queue readiness"
    );
    assert!(
        TIMER.contains("queued_work_receive_poll_deadline(), DELAY_TIMER_SOURCE_QUEUED_WORK_RECEIVE_POLL")
            && MAIN.contains("timer_deadline::queued_work_receive_poll_wake_due(now_100ns)"),
        "the poll needs one canonical timer selector and a due transition before root rescans the queue"
    );
}
