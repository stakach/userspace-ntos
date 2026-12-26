//! #619: distinguish an enclosed PnP wait's admission, physical receive, and provider readiness.

const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");
const RUNTIME: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
const INGRESS: &str =
    include_str!("../../../components/ntos-executive/src/component_shared_ingress.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LOWER: &str = include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs");
const NESTED: &str =
    include_str!("../../../components/ntos-executive/src/component_ingress_nested.rs");

#[test]
fn enclosed_wait_separates_owner_admission_from_receive_return() {
    let receive = PUMP
        .split("let owner_result = {")
        .nth(1)
        .expect("receive owner admission")
        .split("match arrival {")
        .next()
        .expect("receive return boundary");
    let admitted = receive
        .find("trace_enclosed_physical_receive(b\"owner-admitted\"")
        .expect("exact retained wait admitted before physical receive");
    let physical = receive
        .find("receive_or_park(route, execution, ch.tcb, blocking, trace_enclosed,")
        .expect("the exact diagnostic selector reaches the native receiver");
    let returned = receive
        .find("trace_enclosed_physical_receive(b\"runtime-return\"")
        .expect("native receiver return is distinct from the later arrival classification");
    assert!(admitted < physical && physical < returned);
    assert!(PUMP.contains("trace_enclosed_lower_pnp_wait_readiness("));
}

#[test]
fn native_receive_marks_syscall_entry_and_return_for_the_selected_wait_only() {
    assert!(
        RUNTIME.contains("owner.receive(lanes, execution, probe_tcb, blocking, trace_enclosed)")
    );
    let receive = INGRESS
        .split("pub(crate) unsafe fn receive<C, R, T>(")
        .nth(1)
        .expect("shared native receiver")
        .split("/// Resolve only after complete capture.")
        .next()
        .unwrap();
    let entered = receive
        .find("trace_enclosed_native_receive(b\"syscall-enter\"")
        .expect("native syscall entry trace");
    let syscall = receive
        .find("core::arch::asm!(")
        .expect("native receive syscall");
    let returned = receive
        .find("trace_enclosed_native_receive(b\"syscall-return\"")
        .expect("native syscall return trace");
    assert!(entered < syscall && syscall < returned);
    assert!(receive.contains("if trace_enclosed"));
    assert!(
        !receive.contains("static TRACE_ENCLOSED"),
        "the budget comes from the exact wait selector"
    );
}

#[test]
fn lower_pnp_readiness_samples_only_the_exact_retained_work_without_driving_it() {
    assert!(DRIVER.contains("hosted_lower_pnp_work::trace_enclosed_wait_readiness("));
    let trace = LOWER
        .split("pub(super) unsafe fn trace_enclosed_wait_readiness(")
        .nth(1)
        .expect("lower PnP exact wait receipt")
        .split("pub(super) unsafe fn trace_lower_pnp_owners_for_start(")
        .next()
        .unwrap();
    for required in [
        "work.route == route",
        "work.dispatch == dispatch",
        "work.reply == reply",
        "work.token == token",
        "work.provider_dispatch_ready()",
        "work.initial_status.is_some()",
    ] {
        assert!(
            trace.contains(required),
            "missing exact lower PnP evidence: {required}"
        );
    }
    for effect in [
        "work.advance(",
        "wake_query_path_service(",
        "work.terminal.take()",
    ] {
        assert!(
            !trace.contains(effect),
            "diagnostic entered an effect: {effect}"
        );
    }
}

#[test]
fn enclosed_lower_pnp_receipt_explains_primary_and_worker_admission() {
    let trace = LOWER
        .split("pub(super) unsafe fn trace_enclosed_wait_readiness(")
        .nth(1)
        .expect("lower PnP exact wait receipt")
        .split("pub(super) unsafe fn trace_lower_pnp_owners_for_start(")
        .next()
        .unwrap();
    for required in [
        "runtime::admission_readiness(route)",
        "runtime::primary_dispatch_service_wait_divertible(route)",
        "runtime::nested::retained_child_work_census(route)",
        "runtime::nested::retained_child_work_divertible(route)",
        "hosted_class_irp_lane::ordinary_pool_census(index)",
    ] {
        assert!(trace.contains(required), "missing exact provider admission receipt: {required}");
    }
}

#[test]
fn transient_parent_witness_uses_the_exact_native_row_and_scope() {
    let witness = NESTED
        .split("pub(crate) unsafe fn transient_nested_parent(")
        .nth(1)
        .expect("transient native parent witness")
        .split("/// Snapshot the current route")
        .next()
        .unwrap();
    for required in [
        "physical_source(route)",
        "PhysicalSourceKind::Primary",
        "source.tcb != route.identity().executor",
        "parent.route == route",
        "parents.next().is_some()",
        "parent.dispatch != dispatch",
        "parent.reply != reply",
        "parent.phase != ParentPhase::Parked",
        "parent.physical.held()",
        "parent.physical.canonical_pending()",
        "scope.identity()",
        "scope.is_consumed()",
        "LanePhase::NestedExecution(sequence)",
    ] {
        assert!(witness.contains(required), "missing exact parked parent proof: {required}");
    }
    assert!(!witness.contains("receive_trace"), "diagnostic stack cannot authorize a worker");
    assert!(!witness.contains("park_current("), "witness must not enter a native effect");
}

#[test]
fn lower_pnp_nested_work_prepares_an_independent_worker_before_provider_entry() {
    let ready = LOWER
        .split("unsafe fn ready_for_nested_step(&self) -> bool {")
        .nth(1)
        .expect("lower PnP nested readiness")
        .split("unsafe fn dispatch_provider(&mut self")
        .next()
        .unwrap();
    let observation = LOWER
        .split("unsafe fn worker_preparation_observation(&self)")
        .nth(1)
        .expect("lower Work's exact parent observation")
        .split("fn nested_progress_state(&self)")
        .next()
        .unwrap();
    assert!(observation.contains("runtime::nested::transient_nested_parent("),
        "a worker attempt requires the exact parked primary");
    assert!(ready.contains("self.worker_preparation_observation()"),
        "an exact parked primary must make its lower Work eligible for a worker attempt");

    let advance = LOWER
        .split("unsafe fn advance(&mut self, handler: *mut ExecNtHandler, slot: usize) -> bool {")
        .nth(1)
        .expect("retained lower PnP owner")
        .split("pub(super) unsafe fn redrive_nested_ready(")
        .next()
        .unwrap();
    let prepare = advance.find("hosted_class_irp_lane::prepare_available(")
        .expect("the owner prepares an independent provider worker");
    let dispatch = advance.find("self.dispatch_provider(handler, slot)")
        .expect("provider dispatch entry");
    assert!(prepare < dispatch,
        "worker preparation must precede source payload consumption and provider entry");
    assert!(advance[prepare..dispatch].contains("return false"),
        "pending worker startup must retain the Work, source, actor, and parked Reply");
}

#[test]
fn provider_projected_irp_uses_only_an_exact_independent_worker() {
    let dispatch = DRIVER
        .split("unsafe fn dispatch_irp_for_instance_exact_inner(")
        .nth(1)
        .expect("projected IRP dispatch")
        .split("\nimpl FileIrpPumpContinuation {")
        .next()
        .unwrap();
    assert!(dispatch.contains(
        "hosted_class_irp_lane::select_nested_primary_worker(dispatch_index).ok()"),
        "provider projection needs the shared nested-worker selection");
    let select = LANE
        .split("pub(super) unsafe fn select_nested_primary_worker(")
        .nth(1)
        .expect("nested worker selection")
        .split("\n}\n")
        .next()
        .unwrap();
    assert!(select.contains("transient_nested_primary_worker("),
        "the selection needs the typed parent and independent-worker contract");
    assert!(select.contains("runtime::nested::transient_nested_parent("),
        "the selection must recheck the exact native parent");
    assert!(!dispatch.contains("if provider_route.is_some() {\n            return Some(HostedIrpTransportResult::NotDispatched {\n                status: nt_status::NtStatus::INVALID_DEVICE_REQUEST,"),
        "an authenticated provider worker must not hit the blanket projection rejection");
    assert!(dispatch.contains("selection.cnode"),
        "selected worker projection must use its own capability space");
}

const LANE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");

/// #850: readiness promised a worker that the dispatcher gave only to projected IRPs. The row
/// stayed ready and refused, and every other START pump yielded to it forever. #1196: it still
/// promised one when the dispatcher's stricter proof of the worker failed.
#[test]
fn readiness_and_dispatch_ask_one_rule_for_a_nested_primary() {
    const LOWER_PNP: &str =
        include_str!("../../../components/ntos-executive/src/hosted_lower_pnp_work.rs");
    let body = |source: &'static str, declaration: &str, end: &str| {
        let at = source.find(declaration).unwrap_or_else(|| panic!("{declaration}"));
        &source[at..at + source[at..].find(end).unwrap()]
    };
    let rule = body(LANE, "pub(super) unsafe fn nested_primary_uses_worker(", "\n}\n");
    for part in ["ready_for_admission(route), Ok(false)", "transient_nested_parent(route)",
        "OrdinaryPrimaryDisposition::ParkedUnderChild",
        "select_nested_primary_worker(instance_index)"]
    {
        assert!(rule.contains(part), "{part}");
    }
    let ready = body(LOWER_PNP, "unsafe fn provider_dispatch_ready(&self) -> bool {", "\n    }\n");
    assert!(ready.contains("hosted_class_irp_lane::nested_primary_uses_worker(index)"));
    assert!(!ready.contains("ordinary_ready("), "no second copy of the rule");
    assert!(!rule.contains("ordinary_ready("), "an idle worker alone is not enough");
    let dispatch = body(DRIVER, "unsafe fn dispatch_irp_for_instance_exact_inner(",
        "\nimpl FileIrpPumpContinuation {");
    assert!(dispatch.contains("hosted_class_irp_lane::nested_primary_uses_worker(dispatch_index)"));
    assert!(dispatch.contains("(provider_route.is_some() || nested_primary_worker)"));
    assert!(dispatch.contains("ordinary_worker: divertible_primary_worker || nested_primary_worker"),
        "the worker is released when the IRP returns");
}
