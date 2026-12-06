//! #601: worker selection must be observable before a no-entry Busy can return.
//!
//! The historical fixed-epoch plateau could not distinguish a missing worker from
//! ingress admission refusal. This fixture does not authorize a worker or a Reply.

const DISPATCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const KEPT: &str = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("start boundary");
    let end = source[start..].find(end).expect("end boundary") + start;
    &source[start..end]
}

#[test]
fn selection_none_and_selected_route_have_bounded_exact_owner_receipts() {
    let dispatch = between(
        DISPATCH,
        "unsafe fn dispatch_irp_for_instance_exact_inner(",
        "// Wake the component (plain Send)",
    );
    let selection = between(dispatch,
        "let class_selection = if class_hook_request",
        "let ingress_readiness = crate::spawn_hosts::shared_ingress::owner::runtime::local_admission_readiness(ingress_route)");
    let refused = between(
        selection,
        "None => {",
        "status: nt_status::NtStatus::DEVICE_BUSY",
    );
    assert!(
        refused.contains("trace_provider_irp_selection(")
            && refused.contains("canonical_irp_id")
            && refused.contains("b\"selection-none\""),
        "selection-none Busy returns without an exact read-only receipt"
    );
    let selected = between(
        selection,
        "let ingress_route = match class_selection.as_ref()",
        "let trace_connect_pump",
    );
    assert!(
        selected.contains("trace_provider_irp_selection(")
            && selected.contains("ingress_route")
            && selected.contains("canonical_irp_id"),
        "the selected physical route must be captured before admission"
    );
    let trace = between(DISPATCH, "fn trace_provider_irp_selection(", "\n}");
    for field in [
        "[provider-irp-selection]",
        "is_power_of_two()",
        "retained_start_route_snapshot",
        "domain_generation",
        "lane.generation",
        "dispatch",
        "reply",
        "parent",
        "worker",
    ] {
        assert!(trace.contains(field), "selection receipt omits {field}");
    }
    assert!(
        KEPT.contains("fn retained_start_route_snapshot(") && KEPT.contains("start_irp_id"),
        "the START parent must be read from its retained native owner"
    );
}
