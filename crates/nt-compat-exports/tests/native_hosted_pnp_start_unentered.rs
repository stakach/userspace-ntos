//! A provider refusal before detached START entry must release the exact PnP and I/O owners.
//! The PnP Manager and I/O Manager separately test their exact abort/discard contracts; this
//! regression binds those contracts to the native provider-resolution failure seen in KVM #590.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn function(signature: &str) -> &'static str {
    let start = DRIVER.find(signature).expect("native START function");
    let end = DRIVER[start..].find("\n}\n").expect("native START function end") + start + 2;
    &DRIVER[start..end]
}

#[test]
fn missing_provider_aborts_a_definitely_unentered_start() {
    let dispatch = function("unsafe fn dispatch_prepared_hosted_pnp_start(");
    let missing_provider = dispatch.split("let Some(provider) = provider else {").nth(1)
        .expect("provider resolution guard").split("\n    let lease =").next().unwrap();
    assert!(missing_provider.contains("abort_hosted_start_before_entry(irp_id, prepared, status)"),
        "an unentered START must be discarded and its exact PnP token aborted");
    assert!(!missing_provider.contains("set_hosted_pnp_indeterminate(irp_id, status)"),
        "a definitely unentered provider refusal must not become a permanent relation barrier");
    let missing_lease = dispatch.split("if provider.publication_cookie != 0 && lease.is_none() {")
        .nth(1).expect("dependency lease guard")
        .split("\n    {\n        let transaction").next().unwrap();
    assert!(missing_lease.contains("abort_hosted_start_before_entry(irp_id, prepared, status)"),
        "the same no-entry cleanup applies when the exact dependency lease is unavailable");
}

#[test]
fn abort_keeps_a_barrier_if_either_exact_owner_cannot_be_released() {
    let abort = function("unsafe fn abort_hosted_start_before_entry(");
    for required in [
        "abort_pnp_dispatch(token, irp_id.raw())",
        "discard_prepared_external_pnp(prepared)",
        "retain_hosted_detached_pnp_owner",
        "remove_hosted_pnp_transaction(irp_id)",
    ] {
        assert!(abort.contains(required), "missing no-entry ownership step: {required}");
    }
}
