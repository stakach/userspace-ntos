//! #382: the root-global storage progress a pump receive runs before its physical receive
//! (SYSTEM WAL fold ACK and due fold, the provider registry redrive, registry header recheck,
//! registry and hive WAL I/O, and the background snapshot holder) is one authoritative pass.
//!
//! The pump supplies only how a step brackets its global service call (park and restore its
//! parent) and its diagnostics; the step list, its order and its predicates live in the pass.

const PASS: &str =
    include_str!("../../../components/ntos-executive/src/nested_root_progress.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/component_shared_pump.rs");

const SERVICES: [&str; 7] = [
    "crate::writable_fs::redrive_retained_system_wal_fold_after_native_completion(",
    "crate::service_sec_image::service_due_system_wal_fold(",
    "crate::registry_mutation_work::redrive_provider(",
    "crate::driver_launch::service_mounted_native_registry_recheck(",
    "crate::driver_launch::service_mounted_native_registry_wal(",
    "crate::driver_launch::service_mounted_native_mutable_hive_wal(",
    "crate::driver_launch::service_mounted_native_background_holder(",
];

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
fn the_pass_runs_every_root_global_step_in_order() {
    let root_pass = body_of(PASS, "pub(super) unsafe fn nested_root_progress_pass(");
    assert!(root_pass.trim_end().ends_with("nested_background_holder_pass(host, BackgroundHolderScope::YieldToOuter)"));
    let holder = body_of(PASS, "pub(super) unsafe fn nested_background_holder_pass(");
    let pass = format!("{root_pass}\n{holder}");
    ordered(&pass, &SERVICES);
    // Each step keeps its readiness predicate ahead of its service call.
    ordered(
        &pass,
        &[
            "crate::writable_fs::system_wal_fold_ack_pending()",
            "redrive_retained_system_wal_fold_after_native_completion(",
            "crate::service_sec_image::system_wal_fold_work_pending()",
            "service_due_system_wal_fold(",
            "crate::mutable_hive_mutation_work::redrive_nested()",
            "crate::registry_mutation_work::wake_due(",
            "crate::registry_mutation_work::pending_provider_header_recheck()",
            "service_mounted_native_registry_recheck(",
            "crate::registry_mutation_work::pending_provider_native_wal_io()",
            "service_mounted_native_registry_wal(",
            "crate::mutable_hive_mutation_work::pending_nested_hive_wal_io()",
            "service_mounted_native_mutable_hive_wal(",
            "crate::driver_launch::mounted_native_background_holder_ready(scope)",
            "service_mounted_native_background_holder(",
        ],
    );
    // Every global service except the registry redrive runs inside the host's bracket.
    assert_eq!(pass.matches("host.bracket(").count(), 6);
}

#[test]
fn the_pump_receive_delegates_to_the_pass_exactly_once() {
    let receive = body_of(PUMP, "pub(super) unsafe fn receive(");
    assert_eq!(receive.matches("nested_root_progress_pass(").count(), 1);
    for service in SERVICES {
        let name = service.rsplit("::").next().unwrap_or(service);
        assert!(!receive.contains(name), "`{name}` belongs to the nested root progress pass");
    }
    // The pass runs before the nested hosted File work and the physical receive.
    ordered(
        receive,
        &[
            "nested_root_progress_pass(",
            "crate::service_sec_image::nested_hosted_file_work_ready()",
            "receive_or_park(",
        ],
    );
    // Every host keeps the exact park/restore bracket.
    let bracket = body_of(PASS, "    unsafe fn bracket<R>(");
    ordered(
        bracket,
        &[
            "runtime::nested::park_current()",
            "Err(_) => return Err(NestedRootStop::Wall)",
            "service()",
            "runtime::nested::restore_or_retain(&mut parent).is_err()",
            "runtime::nested::claim_refused(&mut parent)",
        ],
    );
}
