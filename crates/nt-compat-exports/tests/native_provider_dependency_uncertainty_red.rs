//! #382: a dependency setup failure after IRQ-lane work cannot become a terminal Reply.
//!
//! `ensure_hosted_irq_lane` may allocate, enroll, start a TCB, or leave a quarantined lane.
//! A status alone cannot prove that all of those effects were undone. The retained hosted
//! provider-export service must keep its parent and Reply when cleanup is unproved.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("native start boundary");
    let end = source[start..].find(end).expect("native end boundary") + start;
    &source[start..end]
}

#[test]
fn dependency_error_api_separates_pre_effect_refusal_from_retained_uncertainty() {
    let api = between(DRIVER, "enum HostedProviderDependencyError {",
        "unsafe fn ensure_hosted_provider_domain_dependency(");
    assert!(api.contains("RefusedNoEffect(i32)"),
        "invalid arguments, stale identity and reserve refusal may return a known status");
    assert!(api.contains("RetainedUncertain"),
        "an entered IRQ-lane or dependency effect needs an explicit retained result");

    let ensure = between(DRIVER, "unsafe fn ensure_hosted_provider_domain_dependency(",
        "struct HostedProviderDependencyDispatchLease {");
    assert!(ensure.contains("Result<HostedProviderDomainDependency, HostedProviderDependencyError>"),
        "a plain i32 cannot distinguish no-effect refusal from uncertain native work");
    let preflight = between(ensure, "if provider_instance == dependent_instance",
        "let provider_lane_generation = ensure_hosted_irq_lane(");
    assert!(preflight.contains("RefusedNoEffect("),
        "validation before the first IRQ lane can report a real refusal");
    let entered = between(ensure, "let provider_lane_generation = ensure_hosted_irq_lane(",
        "let dependency = HostedProviderDomainDependency {");
    assert!(entered.contains("RetainedUncertain"),
        "failures after the first IRQ-lane attempt must retain uncertain effects");
    assert!(!entered.contains("return Err(status.raw())"),
        "dependent IRQ-lane failure cannot discard an unproved provider-lane rollback");
    assert!(!entered.contains("let _ = retire_hosted_irq_lane_if_unreferenced"),
        "ignored cleanup results cannot prove a no-effect terminal status");
}

#[test]
fn retained_export_maps_uncertain_dependency_to_fence_without_reply() {
    let export = between(DRIVER, "unsafe fn service_hosted_provider_export_with_dispatch<F>(",
        "/// A provider export whose dispatch always returns in place");
    let ensure = export.find("ensure_hosted_provider_domain_dependency(")
        .expect("effectful dependency preparation");
    let owner = &export[ensure..];
    assert!(owner.contains("HostedProviderDependencyError::RetainedUncertain"),
        "the retained export must classify an uncertain dependency effect");
    assert!(owner.contains("ProviderExportService::Fenced"),
        "an uncertain dependency effect must keep the original parent and Reply");
    assert!(!owner.contains("if let Err(status) = ensure_hosted_provider_domain_dependency("),
        "a status-only error arm can reply after an uncertain entered effect");
}
