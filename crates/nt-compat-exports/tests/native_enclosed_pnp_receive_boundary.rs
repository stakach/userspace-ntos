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
        .find("runtime::receive(execution, ch.tcb, blocking, trace_enclosed)")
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
        "parent.root_admission.is_some()",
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
