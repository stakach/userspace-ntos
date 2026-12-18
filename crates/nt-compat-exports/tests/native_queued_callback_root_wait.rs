//! A queued callback can await a local File child without an AddDevice parent.
//! The original callback selector and Reply stay parked while root handles the
//! current notification or returns its selected Receive child before another Receive.
//! An unrelated Call is admitted instead (#382; native_queued_callback_turn_call).

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const QUEUE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_work_queue_owner.rs");
const INGRESS: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const TIMER: &str = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
const RECEIVE_ARM: &str =
    include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
const PARKED_TURNS: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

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

fn early_callback_wait() -> &'static str {
    SERVICE
        .split_once("// A callback reached by the preceding AddDevice child")
        .expect("early callback settlement")
        .1
        .split_once("ConnectPumpSettlement::Retained | ConnectPumpSettlement::Blocked")
        .expect("end of retryable child branch")
        .0
}

#[test]
fn no_ready_child_keeps_the_exact_callback_selector_and_reply_parked() {
    let deposit = QUEUE
        .split_once("pub(crate) unsafe fn record_queued_callback_child_step(")
        .expect("exact queued callback child deposit")
        .1
        .split_once("pub(crate) unsafe fn unsettled_queued_callback()")
        .expect("end of exact child deposit")
        .0;
    let no_ready = deposit
        .split_once("if !step.ran_child() {")
        .expect("empty child observation")
        .1
        .split_once("row.child_step = Some(step);")
        .expect("recorded child effect boundary")
        .0;
    assert!(no_ready.contains("QueuedCallbackProgress::AwaitingLocalChild"));
    assert!(
        !no_ready.contains("row.pump.take()")
            && !no_ready.contains("row.claim.take()")
            && !no_ready.contains("reply"),
        "an empty observation cannot release or replay the callback's physical owner"
    );
}

#[test]
fn queued_wait_revalidates_the_newest_generation_and_physical_reply() {
    let selector = between(
        QUEUE,
        "unsafe fn exact_physical_identity(",
        "fn selector_for(",
    );
    assert!(
        selector.contains("runtime::dispatch(identity.route).ok() != Some(identity.dispatch)")
            && selector.contains(
                "runtime::current_reply(identity.route).ok() != Some(identity.reply_cap)"
            ),
        "the callback selector must authenticate the live physical dispatch and Reply"
    );
    let permit = between(
        SERVICE,
        "impl ParkedRootQueuedCallbackPermit {",
        "fn ready_flat_root_add_device(",
    );
    assert!(
        permit.contains("Action::NeedsChild(selector)")
            && permit.contains("Action::RetryRestore(selector)")
            && permit.contains("if selector == self.0")
            && permit.contains("queued_callback_root_action()")
            && permit.contains("queued_callback_file_floor(self.0)"),
        "a park permit must reselect the same live queue generation before any ingress effect"
    );
}

#[test]
fn queued_wait_returns_its_selected_child_with_its_original_reply() {
    let defer = between(
        INGRESS,
        "pub(crate) unsafe fn defer_hosted_delivery_for_queued_callback(",
        "unsafe fn defer_hosted_delivery_inner(",
    );
    assert!(
        defer.contains("ParkedRootParentProof::QueuedCallback(permit)"),
        "queued ingress must carry a typed callback permit"
    );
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
fn queued_wait_acks_the_current_notification_and_arms_no_timer_before_receive() {
    let notify = function_body(
        SERVICE,
        "unsafe fn service_parked_queued_callback_notification(",
    );
    assert!(
        notify.contains("ack_parked_queued_callback_timer(badge)"),
        "the current timer badge must be ACKed before another blocking Receive"
    );
    // The turn wakes on its child's Call or an exact epoch, never a retry shot (#382).
    let ack = function_body(MAIN, "unsafe fn ack_parked_queued_callback_timer(");
    assert!(ack.contains("delay_timer_ack_irq()") && !ack.contains("wake_due"));
    assert!(!MAIN.contains("DELAY_TIMER_SOURCE_ROOT_QUEUED_CALLBACK_RETRY"));
}

/// #818: ACKing a timer can resume the callback and park the same claim with a new Reply.
/// Both paths that finish notification service must reselect that claim before using it.
#[test]
fn serviced_notification_refreshes_the_owned_turn_before_credit_or_scheduler_service() {
    let refresh = function_body(
        PARKED_TURNS,
        "pub(super) unsafe fn refresh_queued_callback_after_notification(",
    );
    assert!(refresh.contains("queued_callback_top()")
        && refresh.contains("ParkedRootQueuedCallbackPermit::retained()")
        && refresh.contains("permit.is_exact()")
        && refresh.contains("permit.0.refreshes(expected)"));

    let maintenance = function_body(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let service = maintenance.find("service_parked_queued_callback_notification(lp.msg.badge)").unwrap();
    let refreshed = maintenance.find("refresh_queued_callback_after_notification(selector)").unwrap();
    let credited = maintenance.find("record_queued_callback_notification(").unwrap();
    assert!(service < refreshed && refreshed < credited,
        "credit the authenticated current Reply after service");
    assert!(maintenance[service..refreshed].contains(".is_err()")
        && maintenance[service..refreshed].contains("return ControlFlow::Break(Turn::Exit)"),
        "uncertain notification ACK must never reach credit");
    assert!(maintenance[credited..].starts_with("record_queued_callback_notification(permit.0)"),
        "credit the refreshed permit, never the stale selector");

    let flow = function_body(FLOW, "pub(super) unsafe fn park_queued_callback_root_receive(");
    let service = flow.find("service_parked_queued_callback_notification(msg.badge)").unwrap();
    let refreshed = flow.find("refresh_queued_callback_after_notification(permit.0)").unwrap();
    let recorded = flow.find("record_queued_callback_notification(permit.0)").unwrap();
    let scheduled = flow.find("service_parked_queued_callback_scheduler(&permit").unwrap();
    assert!(service < refreshed && refreshed < recorded && recorded < scheduled,
        "a completed ACK must retain exact credit through a refused scheduler service");
    assert!(flow[service..refreshed].contains(".is_err()")
        && flow[service..refreshed].contains("return QueuedCallbackPark::Turn(Turn::Exit)"),
        "uncertain notification ACK must never reach scheduler service");
    assert!(flow[refreshed..scheduled].contains("permit = current"),
        "scheduler service must use the refreshed physical Reply");
}

#[test]
fn outer_io_pump_cannot_discard_a_suspended_callback_owner() {
    let pump = function_body(
        DRIVER,
        "pub(crate) fn pump_hosted_io_completions() -> usize {",
    );
    assert!(
        !pump.contains("drain_hosted_work_queues_at_passive_level")
            && !pump.contains("drain_hosted_queued_callbacks_at_root"),
        "ordinary I/O pumping may be ignored only when callback admission and its physical Reply are reserved for the root"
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

#[test]
fn productive_queue_budget_yields_without_disabling_its_provider() {
    let outer = function_body(
        DRIVER,
        "unsafe fn drain_hosted_work_queues_at_passive_level(",
    );
    assert!(
        outer.trim_end().ends_with("Ok(HostedWorkQueueDrainProgress::Drained(total))"),
        "a bounded productive sweep must yield to root, retaining later queue entries for the next turn"
    );
    let instance = function_body(
        DRIVER,
        "unsafe fn drain_hosted_work_queue_for_instance(",
    );
    assert!(
        !instance.contains("drops != 0 || (!io_only && hosted_work_queue_admission(shared).peek_ready().is_some())"),
        "a ready next item after a productive per-instance budget is not proof of an overflow or failed provider"
    );
}

// Behaviour of the owner advance and claim-keyed retirement is proven on the host by
// nt-component-suspension's queued_callback_selector_advance tests, and the root turn's
// refresh by native_parked_turn_owner. This fixes only the queue's native wiring: what the
// watch storage can be keyed on and which identity may replace a witness.
#[test]
fn refreshed_reply_continues_the_claims_root_turn_and_retirement_watch() {
    assert!(
        QUEUE.contains(
            "static mut ROOT_RETIREMENT_WATCHES: RootChildRetirementWatches<QueuedCallbackClaim>"
        ),
        "a retirement receipt must be keyed by the queue claim, which carries no Reply"
    );
    let ack = function_body(QUEUE, "unsafe fn acknowledge_resumed_return(");
    assert!(
        ack.contains("!row.continuation.is_resuming()")
            && ack.contains(".acknowledge(claim)"),
        "only the claim's own resuming row is acknowledged; the claim seals its root receipt"
    );
    let finish = function_body(QUEUE, "unsafe fn finish_returned_callback(");
    assert!(
        finish.find("terminal_physical_bound(selector, inst)").unwrap()
            < finish.find("acknowledge_resumed_return(selector)").unwrap(),
        "the exact terminal source authenticates the return before the queue ACK"
    );
    let refreshed = function_body(
        QUEUE,
        "pub(crate) unsafe fn queued_callback_refreshed_selector(",
    );
    assert!(
        refreshed.contains("exact_physical_identity(index, row).ok()?")
            && refreshed.contains("physical != owner.physical")
            && refreshed.contains("claim: owner.claim"),
        "only the same row generation's authenticated current identity may replace a witness"
    );
}
