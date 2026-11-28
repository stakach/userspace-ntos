//! ReactOS class START synchronously opens its own registered interface.
//! The CREATE must use a physically independent class lane while START owns
//! the primary Reply and request bank, then retain that lane through ACK.

#[test]
fn class_start_can_dispatch_nested_interface_create() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let dispatch_start = launch
        .find("unsafe fn dispatch_irp_for_instance_exact(")
        .expect("missing native dispatch");
    let dispatch = &launch[dispatch_start..];
    let selection = &dispatch[..dispatch
        .find("let ingress_route = match class_selection.as_ref()")
        .expect("missing independent class route selection")];
    assert!(selection.contains("major::IRP_MJ_CREATE"));
    assert!(selection.contains("hosted_class_irp_lane::select_new"));
    assert!(selection.contains("hosted_class_irp_lane::owns_irp"));

    let lane = include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let execute = &lane[lane.find("unsafe fn execute(").expect("missing class lane executor")..];
    assert!(execute.contains("run_irp_with_bank"));
}

/// A reservation failure before any worker effect must not publish an Uncertain lane. Such a
/// row fences new construction even though it owns no TCB, Reply, route, or request bank.
#[test]
fn worker_runtime_capacity_is_reserved_before_lane_publication() {
    let lane = include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let construct_new = lane.split("unsafe fn construct_new(").nth(1).unwrap()
        .split("/// The startup's state after one slice").next().unwrap();
    let reserve = construct_new.find("hosted_driver_thread_runtimes_mut().try_reserve(1)")
        .expect("worker runtime storage must be reserved before native construction");
    let publish = construct_new.find("rows.push(Lane")
        .expect("the preparing lane must be published after preflight");
    assert!(reserve < publish, "pre-effect OOM must not leave a fenced lane row");
    let construct = lane.split("unsafe fn construct(index:").nth(1).unwrap();
    assert!(!construct.contains("hosted_driver_thread_runtimes_mut().try_reserve(1)"),
        "a second fallible reservation after lane publication can still leave a false fence");
}
