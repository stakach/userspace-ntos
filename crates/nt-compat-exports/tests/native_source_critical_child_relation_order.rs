//! A terminal bus START must enumerate its children before a sibling START can hold the
//! global PnP lifecycle dispatch gate.

#[test]
fn queued_initial_bus_relations_precede_new_critical_child_start() {
    let start = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
    let schedule = start
        .split("unsafe fn schedule_initial_bus_relations(")
        .nth(1)
        .expect("successful START must schedule its initial bus relation");
    let schedule = &schedule[..schedule.find("unsafe fn apply_devnode_progress(").unwrap()];
    assert!(schedule.contains("enqueue_hosted_initial_bus_relations(device_id)"));

    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let outer = service
        .split("unsafe fn pump_hosted_io_and_redrive_driver_starts(")
        .nth(1)
        .expect("missing outer PnP scheduler");
    let outer = &outer[..outer.find("fn pending_driver_start_redrive_needed(").unwrap()];
    let redrive = outer
        .find("pending_driver_start_redrive_all(nt_handler)")
        .expect("missing terminal START redrive");
    let critical = outer
        .find("start_committed_critical_children(nt_handler)")
        .expect("missing critical child admission");
    assert!(redrive < critical, "the PCI START may queue relations in redrive");

    let admission = service
        .split("unsafe fn start_committed_critical_children(")
        .nth(1)
        .expect("missing critical child scheduler");
    let admission = &admission[..admission
        .find("unsafe fn pump_hosted_io_and_redrive_driver_starts(")
        .unwrap()];
    let relation_guard = admission
        .find("driver_launch::hosted_bus_relation_pending()")
        .expect("a queued PCI BusRelations request must defer new critical child STARTs");
    let claim = admission
        .find("driver_launch::claim_hosted_critical_child_start_ready(")
        .expect("missing critical child claim");
    assert!(
        relation_guard < claim,
        "relation admission must run before claiming and dispatching a child START"
    );
}

#[test]
fn an_existing_exact_start_owner_is_skipped_before_claiming_the_child() {
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let admission = service
        .split("unsafe fn start_committed_critical_children(")
        .nth(1)
        .unwrap();
    let admission = &admission[..admission
        .find("unsafe fn pump_hosted_io_and_redrive_driver_starts(")
        .unwrap()];
    let claim = admission.find("claim_hosted_critical_child_start_ready(")
        .expect("pending START owner must be checked by the queue before minting a claim");
    let owner = admission.find("owns_current_bus_child(")
        .expect("exact pending bus child ownership must gate the claim");
    let print = admission.find("[pnp-critical-start] instance=").unwrap();
    assert!(claim < owner && owner < print);
    assert!(!admission.contains("defer_hosted_critical_child_start(claim)"));
}

/// A device without a driver whose bus can run it alone is started by the kernel too, on the
/// bus driver's device, under the same guard as every other child.
#[test]
fn a_raw_child_is_queued_and_started_without_user_mode() {
    let launch = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let inputs = launch.split("unsafe fn collect_hosted_relation_registry_inputs(").nth(1).unwrap()
        .split("\n}").next().unwrap();
    assert!(inputs.contains("KernelStart::select(has_service, raw_device_ok).is_some()"));
    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let admission = service.split("unsafe fn start_committed_critical_children(").nth(1).unwrap()
        .split("\n}").next().unwrap();
    let guard = admission.find("CriticalChildLoadProgressGuard::enter()").unwrap();
    let drive = admission.find("nt_handler.critical_raw_starts").unwrap();
    let begin = admission.find("critical_raw_starts.begin(claim, instance)").unwrap();
    assert!(guard < drive && drive < begin);
    let wake = service.split("fn pending_driver_start_redrive_needed(").nth(1).unwrap()
        .split("\n}").next().unwrap();
    assert!(wake.contains("nt_handler.critical_raw_starts.needs_redrive()"));
}
