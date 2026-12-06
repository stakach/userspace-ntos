//! #623: the pre-seal Explorer stall needs the physical callback and Reply owner.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

#[test]
fn periodic_census_at_ordinary_preseal_tick_names_each_deferred_reply() {
    assert!(MAINTENANCE.contains("trace_deferred_callback_owner_census(&nt_handler)"));
    let body = SERVICE
        .split("fn trace_deferred_callback_owner_census(")
        .nth(1)
        .unwrap();
    let body = body.split("\n}").next().unwrap();
    for evidence in [
        "DEFERRED_CALLBACK_RETURNS",
        "hosted_thread_tcb_for_badge",
        "capture_provider_logical_caller",
        "reply_cap",
        "user_callback_return_readiness",
        "callback_owner_for_client",
    ] {
        assert!(
            body.contains(evidence),
            "missing exact owner evidence: {evidence}"
        );
    }
    assert!(GLUE.contains("active_callback_owner_for_client"));
}

#[test]
fn accepted_callback_wait_transfer_is_reported_before_deferred_row_retirement() {
    let body = SERVICE
        .split("unsafe fn drain_deferred_user_callback_returns(")
        .nth(1)
        .unwrap();
    let transfer = body.find("trace_deferred_callback_wait_transfer(").unwrap();
    let retire = body
        .find("retire_deferred_user_callback_return(slot);")
        .unwrap();
    assert!(transfer < retire);
    assert!(body.contains("retained_kind"));
}
