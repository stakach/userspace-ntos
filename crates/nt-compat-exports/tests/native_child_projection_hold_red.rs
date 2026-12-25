//! A nested child may restore its tickets while its primary route's physical
//! projection is still held by another exact owner. The retained child cannot
//! rebind that projection or discard the Reply on this no-effects wait.

const SCHEDULER: &str =
    include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

#[test]
fn retained_child_waits_for_its_exact_projection_owner() {
    let pending = SCHEDULER.split_once("impl PendingChildWorkRestore {")
        .expect("retained child owner").1
        .split_once("/// A component result remains owned")
        .expect("retained child owner boundary").0;
    let wait = pending.split_once("fn waiting_on_projection(&self) -> bool {")
        .expect("exact physical owner wait").1
        .split_once("pub(super) fn retryable(&self)")
        .expect("wait boundary").0;
    assert!(wait.contains("exact_projection_blocked"),
        "the root must not select this child while its exact physical projection is held");
    assert!(wait.contains("self.inner_restored")
        && wait.contains("self.outer_restored"),
        "unrestored parent tickets must remain eligible so their exact owner can restore them");
    let retryable = pending.split_once("pub(super) fn retryable(&self) -> bool {")
        .expect("durable child retryability").1
        .split_once("/// The child's receive yielded")
        .expect("retryability boundary").0;
    assert!(retryable.contains("self.retryable")
        && !retryable.contains("waiting_on_projection"),
        "a known physical hold must preserve durable retryability for PnP liveness");

    let resume = SCHEDULER.split_once("unsafe fn resume_pending_child_work(")
        .expect("retained child resume").1
        .split_once("let scope = ComponentSchedulerScope::enter()")
        .expect("native receive boundary").0;
    let restored = resume.find("restore_outer_parent(&mut pending)")
        .expect("outer ticket restore precedes the projection check");
    let guard = resume.find("exact_projection_blocked")
        .expect("physical projection check before rebind");
    let rebind = resume.find("driver_thread_projection::enter(")
        .expect("primary projection rebind");
    assert!(restored < guard && guard < rebind,
        "the hold check belongs after ticket restoration but before provider rebind");
    let wait = &resume[guard..rebind];
    assert!(wait.contains("HostedPumpRestore::ChildWorkPending(pending)"),
        "a held projection retains the exact child continuation and Reply");
    assert!(!wait.contains("pending.retryable = false"),
        "a known held projection is a wait, not an uncertain identity refusal");
}

#[test]
fn held_child_is_an_owner_wait_not_a_fence_or_runnable_yield() {
    let file = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
    assert!(file.contains("continuation.retry_without_new_child(), continuation.awaiting_own_wake()"),
        "File rows classify a blocked child using both readiness and owner-wait evidence");

    let owner = SCHEDULER.split_once("pub(crate) fn awaiting_own_wake(&self) -> bool {")
        .expect("retained owner wait classifier").1
        .split_once("pub(super) fn scheduler_yield_pending(&self)")
        .expect("wait classifier boundary").0;
    assert!(owner.contains("Self::ChildWorkPending(pending)")
        && owner.contains("pending.waiting_on_projection()"),
        "a held child must classify as AwaitWake so the File row retains its owner");

    let pending = SCHEDULER.split_once("impl PendingChildWorkRestore {")
        .expect("retained child owner").1
        .split_once("/// A component result remains owned")
        .expect("retained child owner boundary").0;
    let yield_state = pending.split_once("fn scheduler_yield_pending(&self) -> bool {")
        .expect("child yield signal").1;
    assert!(yield_state.contains("self.retryable")
        && yield_state.contains("!self.waiting_on_projection()")
        && yield_state.contains("!self.waiting_on_execution()"),
        "a held child stays durable but must not advertise a runnable receive yield");
}
