//! #382 T3 C': a driver-turn member never becomes a second root.
//!
//! KVM 48267466955: a provider step's pump received with no lane executing, so its member
//! parked on an idle wait and ran whatever root received next, until a VM fault on its stack.
//! Under C' a member's blocking idle receive ends the turn with the pump's existing scheduler
//! yield. Root owns the root-global work beside a parked provider: it runs the scheduler service
//! and the nested root progress pass, then advances a published service epoch. A member's owed
//! scheduler service completes only once that epoch has advanced since its yield.

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const PASS: &str =
    include_str!("../../../components/ntos-executive/src/nested_root_progress.rs");
const SCHED: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const SPAWN: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const TURN: &str =
    include_str!("../../../components/ntos-executive/src/executor/native_pump_turn.rs");
const TABLE: &str = include_str!("../../nt-component-suspension/src/executor_table.rs");

fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source
        .find(declaration)
        .unwrap_or_else(|| panic!("`{declaration}`"));
    let indent = &declaration[..declaration.len() - declaration.trim_start().len()];
    let close = format!("\n{indent}}}\n");
    let end = source[start..].find(&close).expect("end of item") + start;
    &source[start..end]
}

fn ordered(body: &str, steps: &[&str]) {
    let mut last = 0;
    for step in steps {
        let at = body[last..]
            .find(step)
            .unwrap_or_else(|| panic!("`{step}` after its predecessor"));
        last += at + step.len();
    }
}

#[test]
fn one_progress_pass_runs_on_the_pump_off_members_and_beside_a_parked_provider() {
    assert!(!PASS.contains("trait NestedProgressHost"), "one host struct, no trait");
    assert!(PASS.contains("pub(super) struct NestedProgressHost<'a>"));
    assert!(PASS.contains("pump: Option<(&'a PumpChannel, PeerRoute)>"));
    assert_eq!(PASS.matches("unsafe fn nested_root_progress_pass(").count(), 1);
    let receive = body_of(PUMP, "pub(super) unsafe fn receive(");
    // A member's status is read once per receive; every root-global step is gated on it.
    assert_eq!(receive.matches("on_turn_member()").count(), 1);
    assert!(receive.contains("let off_member = !crate::executor::on_turn_member();"));
    ordered(
        receive,
        &[
            "let off_member = !crate::executor::on_turn_member();",
            // The inline IRQ/timer/DPC checkpoint (root's scheduler service covers it).
            "let mut irq_checkpoint = inline_irq_checkpoint && off_member && inline_irq_work_pending();",
            // The nested root progress pass (moved to root's park).
            "let nested_room = off_member && crate::root_stack_room::admits_nested_work();",
            "if nested_room {",
            "nested_root_progress_pass(&NestedProgressHost::pump(ch, route))",
            // Nested hosted File work: a member takes only the RetainForRoot yield, never Inline.
            "nested_file_ready && (nested_room || ch.child_work_capable), ch.child_work_capable,",
            // Its own Call comes first when it can be taken (#1196).
            "nested_file_ready && ch.child_work_capable && own_call_takeable(ch, route));",
            "if nested_file_path == NestedFileWorkPath::RetainForRoot {",
            "crate::service_sec_image::redrive_nested_hosted_file_work()",
            // Acknowledged retained services: root's pump only, which then drives the lane.
            "let retained = if off_member {",
            "runtime::resume_acknowledged_retained_services()",
            // Autonomous system-thread Calls (moved to root's park).
            "if off_member && !crate::writable_fs::volume_owner::owns_volume() {",
            "runtime::next_autonomous()",
            // The timer checkpoint (root's scheduler service covers it).
            "let timer_checkpoint = !retained_seh && off_member",
            // The registry retry timer (root's park arms its own receive).
            "if blocking && off_member && !crate::arm_nested_registry_retry_before_receive() {",
            "receive_or_park(route, execution, ch.tcb, blocking, trace_enclosed,",
        ],
    );
    for step in [
        "service_inline_irq_checkpoint(ch, route)",
        "nested_root_progress_pass(",
        "redrive_nested_hosted_file_work()",
        "resume_acknowledged_retained_services()",
        "next_autonomous()",
        "service_autonomous_scoped(",
        "arm_nested_registry_retry_before_receive()",
    ] {
        assert_eq!(receive.matches(step).count(), 1, "`{step}` has one gated site");
    }
    // Root runs the same pass, with no pump, beside a parked provider.
    let progress = body_of(SPAWN, "pub(crate) unsafe fn service_parked_provider_progress(");
    ordered(progress, &[
        "nested_root_progress::nested_root_progress_pass(",
        "nested_root_progress::NestedProgressHost::root(scope)",
    ]);
    assert!(MAINTENANCE.contains("crate::spawn_hosts::service_parked_provider_progress("));
    let callers = [PUMP, SPAWN, FLOW, SCHED, SERVICE]
        .iter()
        .map(|source| source.matches("nested_root_progress_pass(").count())
        .sum::<usize>();
    assert_eq!(callers, 2, "the pump and parked root providers share one progress pass");
}

#[test]
fn a_members_blocking_idle_receive_yields_instead_of_parking() {
    let receive = body_of(PUMP, "pub(super) unsafe fn receive(");
    ordered(
        receive,
        &[
            "runtime::receive_owner_for_retry(route)",
            "if blocking && execution == nt_component_suspension::IngressExecutionOwner::Idle",
            "&& !off_member && ch.child_work_capable",
            "return PumpMessage::scheduler_yield();",
            "receive_or_park(route, execution, ch.tcb, blocking, trace_enclosed,",
        ],
    );
}

#[test]
fn only_roots_parked_provider_pass_advances_the_service_epoch() {
    for source in [PUMP, SPAWN, SCHED, SERVICE, FLOW] {
        assert!(!source.contains("note_root_scheduler_service();"));
    }
    assert_eq!(MAINTENANCE.matches("note_root_scheduler_service();").count(), 1);
}

#[test]
fn a_members_owed_service_completes_only_after_root_serviced() {
    // A member never runs root's timer, IRQ or DPC work.
    let once = body_of(SCHED, "unsafe fn drive_scheduler_receive_once(");
    ordered(
        once,
        &[
            "if !step.may_receive() {",
            "if crate::executor::on_turn_member() {",
            "return member_service_owed(EnteredPump {",
            "scope.service_irq_yield(channel.shared_va)",
        ],
    );
    let owed = body_of(SCHED, "unsafe fn member_service_owed(");
    let park = body_of(SCHED, "unsafe fn park_member_scheduler_service(");
    assert!(park.contains("runtime::nested::park_current_service()"));
    ordered(owed, &["park_member_scheduler_service()", "service_epoch: if origin == SchedulerYieldOrigin::PhysicalParkRetained {"]);
    assert!(!owed.contains("service_irq_yield"));
    // The retry completes the owed step only once root's epoch moved past the yield. A
    // root-retained yield owes nothing: the member's turn owes its Service step afresh.
    let resume = body_of(SCHED, "unsafe fn resume_scheduler_yield_with_page(");
    ordered(
        resume,
        &[
            "if crate::executor::on_turn_member() && pending.service_epoch.is_some() {",
            "if pending.awaits_root_service() {",
            "return HostedPumpRestore::SchedulerYieldRetained(pending);",
            "pending.entered.step = SchedulerYieldStep::Receive;",
            "pending.entered.step = retry_scheduler_yield_restore(pending.entered.step);",
        ],
    );
    let awaits = body_of(SCHED, "    pub(crate) fn awaits_root_service(");
    assert!(awaits.contains("Self::SchedulerYieldRetained(pending) => pending.awaits_root_service()"));
    assert!(awaits.contains("Self::ChildWorkPending(pending) => pending.awaits_root_service()"));
    let deferred = body_of(SCHED, "unsafe fn defer_member_child_scheduler_service(");
    assert!(deferred.contains("pending.service_epoch = Some(scheduler_service_epoch())"));
    let source_yields = SCHED.matches("PendingSchedulerYield {").count();
    // Both PendingChildWorkRestore constructors also begin with no scheduler debt.
    let empty_yields = SCHED.matches("service_epoch: None,").count() - 2;
    assert_eq!(source_yields, empty_yields + 4,
        "the struct, impl, member-owned yield, and destructure contain no explicit None");
}

#[test]
fn a_retained_member_park_quarantines_the_exact_pump_without_receive_or_replay() {
    let owed = body_of(SCHED, "unsafe fn member_service_owed(");
    let park = body_of(SCHED, "unsafe fn park_member_scheduler_service(");
    ordered(park, &[
        "runtime::nested::park_current_service()",
        "ServiceParkOutcome::Retained(_) =>",
        "(SchedulerYieldStep::Service, SchedulerYieldOrigin::PhysicalParkRetained)",
    ]);
    ordered(owed, &["park_member_scheduler_service()", "PendingSchedulerYield {", "entered,", "origin,"]);
    assert!(!park.contains("runtime::nested::park_current()"),
        "the lossy park API cannot distinguish no-effect from retained");
    let pending = body_of(SCHED, "impl PendingSchedulerYield {");
    assert!(pending.contains("!matches!(self.origin, SchedulerYieldOrigin::PhysicalParkRetained)"));
    let resume = body_of(SCHED, "unsafe fn resume_scheduler_yield_with_page(");
    assert!(resume.contains("if pending.origin == SchedulerYieldOrigin::PhysicalParkRetained"));
    let retry = body_of(SCHED, "pub(crate) fn retryable_continuation(&self) -> bool {");
    assert!(retry.contains("Self::SchedulerYieldRetained(pending) => pending.retryable()"));
    let owner = body_of(SCHED, "pub(crate) unsafe fn retry_refusal_owner(&self) -> RetryRefusalOwner {");
    assert!(owner.contains("Self::SchedulerYieldRetained(pending) if !pending.retryable()"));
    assert!(owner.contains("Owner::Unretryable"));
}

#[test]
fn a_member_never_parks_on_an_idle_receive() {
    // The wait a member parks on always names one exact dispatch: an idle receive, which would
    // take whatever root receives next, is not representable as a wait.
    assert!(TABLE.contains("    dispatch: LaneDispatchIdentity,\n}"));
    assert!(!TABLE.contains("dispatch: None") && !TABLE.contains("Option<LaneDispatchIdentity>"));
    let for_receive = body_of(TABLE, "    pub fn for_receive(");
    ordered(for_receive, &[
        "IngressExecutionOwner::Dispatch(dispatch) => Self::new(route, dispatch)",
        "IngressExecutionOwner::Idle | IngressExecutionOwner::Startup(_) => None",
    ]);
    // The member's park refuses an idle receive, blocking or not, before any post or Reply.
    let park = body_of(TURN, "pub(crate) unsafe fn park_receive(");
    ordered(park, &[
        "if ExecutorWait::for_receive(request.route, request.execution).is_none() {",
        "if request.execution == IngressExecutionOwner::Idle {",
        "crate::spawn_hosts::trace_member_idle_park_refused(",
        "request.kind, request.child_work, request.route);",
        "return Ok(ParkedReceiveOutcome::Pump(Err(runtime::Error::Receive)));",
        "post_request(nonce, request)",
        "private_transport::reply_receive_turn(",
    ]);
    let refuse = body_of(SPAWN, "pub(crate) fn trace_member_idle_park_refused(");
    ordered(refuse, &[
        "n > 8 && !n.is_power_of_two()",
        "[executor-turn] idle-park-refused kind=",
        " child-work=",
        " route=",
    ]);
    // The pump passes its channel kind and child-work capability with the receive.
    assert!(TURN.contains("    pub(crate) kind: crate::spawn_hosts::ReqKind,"));
    assert!(TURN.contains("    pub(crate) child_work: bool,"));
    let receive = body_of(PUMP, "pub(super) unsafe fn receive(");
    assert!(receive.contains(
        "receive_or_park(route, execution, ch.tcb, blocking, trace_enclosed,\n            ch.caps.kind, ch.child_work_capable)"));
    // On a member a child-work pump yields before its park; any other idle receive reaches
    // the park's refusal and walls ("physical receive failed"). Dispatch-owned parks are
    // unchanged. A member's receive is always blocking: its timer probe is root's.
    ordered(receive, &[
        "let timer_checkpoint = !retained_seh && off_member",
        "let blocking = serviced_scheduler_yield || !timer_checkpoint;",
        "&& !off_member && ch.child_work_capable",
        "return PumpMessage::scheduler_yield();",
        "receive_or_park(route, execution, ch.tcb, blocking, trace_enclosed,",
        "[pump-ingress] physical receive failed",
        "return PumpMessage::transport_wall();",
    ]);
    assert!(!TURN.contains("idle receive (no lane executing) that"),
        "the member idle park is retired");
}
