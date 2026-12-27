//! #1281: an NDIS call such as `NdisAllocateBuffer` returns nothing and reports through its
//! `Status` argument. A call root refuses must say so there, and a call refused only because a
//! driver's pool is held for a moment must wait for the pool, as NT's allocator does.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function<'a>(name: &str) -> &'a str {
    let start = DRIVER.find(&format!("unsafe fn {name}"))
        .unwrap_or_else(|| panic!("missing {name}"));
    &DRIVER[start..start + DRIVER[start..].find("\n}\n").unwrap()]
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    &source[start..start + source[start..].find(end).unwrap_or_else(|| panic!("missing {end}"))]
}

#[test]
fn a_held_pool_keeps_the_caller_before_anything_is_prepared() {
    let prepare = function("prepare_hosted_provider_export_call(");
    let held = prepare.find("return Err(ProviderExportService::WaitingPool)").expect("a wait");
    let admission = &prepare[..held];
    // Both pools: arguments are copied into the provider's, results into the caller's.
    assert!(admission.contains("hosted_instance_pool_quiescent(provider_inst.exec_pool_va)"));
    assert!(admission.contains("hosted_instance_pool_quiescent(dependent_inst.exec_pool_va)"));
    // An interrupt-lane call has no kept caller to try again with.
    assert!(admission[admission.len() - 300..].contains("worker_lane"));
    for effect in ["ensure_hosted_provider_domain_dependency(", "hosted_provider_export_lane::prepare(",
        "prepare_provider_export_marshal("]
    {
        assert!(held < prepare.find(effect).unwrap(), "the pools are asked before {effect}");
    }
}

#[test]
fn the_same_admission_is_tried_again_on_the_same_route() {
    let enter = between(DRIVER, "unsafe fn enter(mut self) -> ProviderExportProgress {",
        "/// One provider-export dispatch as the service");
    let arm = between(enter, "ProviderExportService::WaitingPool => {", "ProviderExportService::Fenced");
    assert!(arm.contains("ProviderExportProgress::Retry(ProviderExportStep::Admission(self))"));
    assert!(!arm.contains("force_worker = true"), "a held pool says nothing about the lane");
    // Nothing else may wake an idle root for the retry.
    assert!(arm.contains("expedite_queued_work_receive_poll("));
}

#[test]
fn every_refusal_reports_through_the_status_argument() {
    let write = function("write_refused_provider_status(");
    assert!(write.contains("provider_policy_status_arg(policy)"));
    assert!(write.contains("provider_marshal_source_to_exec("));
    assert!(write.contains("as *mut i32, status)"));

    let prepare = function("prepare_hosted_provider_export(");
    assert!(prepare.contains("prepare_hosted_provider_export_call("));
    assert!(prepare.contains("Err(ProviderExportService::Replied("));
    assert!(prepare.contains("report_refused_provider_export("));

    // Before the caller is parked, root also refuses for its own reasons.
    let service = function("service_hosted_provider_export_explicit(");
    assert!(service.contains("report_refused_provider_export("));
    assert!(!service.contains("return Some(hosted_provider_export_failure("));

    let tail = between(DRIVER, "impl ProviderExportTail {", "let provider_inst = instance(singleton.instance)");
    let before = between(tail, "unsafe fn refuse_before_dispatch(", "unsafe fn finish(");
    assert!(before.contains("write_refused_provider_status("));
    let failed = &tail[tail.find("abort_provider_export_marshal_after_possible_dispatch(").unwrap()..];
    assert!(failed.contains("write_refused_provider_status("), "a stopped provider reports too");
}
