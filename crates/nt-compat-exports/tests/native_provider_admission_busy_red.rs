//! #601: a no-entry provider Busy must expose the exact failed gate before any policy change.
//!
//! The boot observation has a retained START, repeated SYSTEM WAL and mounted CREATE claims,
//! and no provider entry. Both claims share this native dispatch path. Until its Busy gate is
//! identified, a scheduling fix would guess at which physical owner is blocking admission.

const DISPATCH: &str =
    include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const FILE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("native start boundary");
    let end = source[start..].find(end).expect("native end boundary") + start;
    &source[start..end]
}

#[test]
fn system_and_mounted_file_busy_retains_the_exact_unentered_invocation() {
    let execute = &FILE[FILE.find("fn execute_retaining(")
        .expect("native retained File dispatch")..];
    assert!(execute.contains("dispatch_irp_for_instance_exact_retaining(")
        && execute.contains("FileExecuteProgress::Returned(tail.finish(result))"),
        "SYSTEM batch and mounted CREATE must retain the same exact dispatch result");

    let finish = between(FILE, "fn finish_invoke_result(", "fn follow_tail(");
    assert!(finish.contains("HostedIrpTransportResult::NotDispatched { status: nt_status::NtStatus::DEVICE_BUSY }")
        && finish.contains("conclude(invocation, capture, ExternalFileIrpOutcome::NotAdmitted)"),
        "no-entry Busy must retain the File invocation for a later exact retry");
}

#[test]
fn each_provider_busy_gate_has_a_bounded_exact_route_receipt() {
    let dispatch = between(DISPATCH,
        "unsafe fn dispatch_irp_for_instance_exact_inner(",
        "// Wake the component (plain Send)");
    let ingress = between(dispatch,
        "let ingress_readiness = crate::spawn_hosts::shared_ingress::owner::runtime::local_admission_readiness(ingress_route)",
        "// Claim the exact physical request page");
    assert!(ingress.contains("trace_provider_irp_admission_busy(")
        && ingress.contains("ingress_route")
        && ingress.contains("canonical_irp_id")
        && ingress.contains("dispatch_index")
        && ingress.contains("b\"ingress\"")
        && ingress.contains("Some(refusal)"),
        "route readiness Busy lacks a bounded exact route/IRP/provider/refusal receipt");

    let transfer = between(dispatch,
        "let transfer_guard = match enter_active_hosted_irp_transfer(",
        "if let Some(binding) = provider_binding {");
    assert!(transfer.contains("trace_provider_irp_admission_busy(")
        && transfer.contains("ingress_route")
        && transfer.contains("canonical_irp_id")
        && transfer.contains("dispatch_index")
        && transfer.contains("b\"transfer\"")
        && transfer.contains("provider_route.is_some(), None"),
        "transfer reservation Busy lacks a bounded exact route/IRP/provider receipt");

    let receipt = between(DISPATCH,
        "fn trace_provider_irp_admission_busy(",
        "\n}");
    assert!(receipt.contains("AtomicU64") || receipt.contains("fetch_add("),
        "the receipt must count repeated no-entry attempts");
    assert!(receipt.contains("is_power_of_two()"),
        "a repeated Busy plateau must not flood serial output");
    assert!(receipt.contains("refusal.map_or(0, |reason| reason as u64)"),
        "the receipt must emit the typed refusal code");
    for identity in ["route", "irp", "provider", "stage", "domain_generation", "lane.generation", "refusal"] {
        assert!(receipt.contains(identity), "receipt omits {identity} identity");
    }
}
