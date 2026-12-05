//! Source contract for the root's exact retained AddDevice own-wake decision (#618).

const BATCH: &str = include_str!("../../../components/ntos-executive/src/hosted_pnp_start.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

#[test]
fn source_routes_the_exact_own_wake_before_the_uncertain_failure_path() {
    assert!(BATCH.contains("pub(crate) fn root_add_device_disposition(&self)"));
    assert!(BATCH.contains("pending.continuation.awaiting_own_wake()"));
    let fail = BATCH
        .split("pub(crate) fn fail_uncertain_add_device(&mut self)")
        .nth(1)
        .expect("AddDevice failure boundary");
    assert!(fail.contains("ParkedAddDeviceDisposition::Uncertain"));
    assert!(ROOT.contains("fn root_add_device_disposition("));
    assert!(MAINTENANCE.contains("root_add_device_disposition(&nt_handler, reservation)"));
    assert!(MAINTENANCE.contains("trace_add_device_failure_decision("));
    assert!(ROOT.contains("print_root_add_device_owner(handler, owner);"));
    assert!(ROOT.contains("reservation.diagnostic_generation()"));
}
