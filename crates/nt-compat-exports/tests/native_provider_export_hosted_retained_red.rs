//! #382: a hosted dependent's Reply must be retained before worker startup effects.
//!
//! The first reentrant provider export can create IRQ lanes and dependency grants before
//! its worker is queued. A nested caller therefore needs a service tail before that work.

const DRIVER: &str =
    include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SERVICE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_service_continuation.rs");
const PUMP: &str =
    include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("native start boundary");
    let end = source[start..].find(end).expect("native end boundary") + start;
    &source[start..end]
}

#[test]
fn hosted_worker_caller_is_parked_and_registered_before_dependency_effects() {
    let caller = between(DRIVER, "unsafe fn service_hosted_provider_export_explicit(",
        "/// The service owns the original hosted Call");
    let park = caller.find("park_current_service()")
        .expect("park exact hosted caller before worker effects");
    let registered = caller.find("register_parked_tail(")
        .expect("register exact parent, Reply and admission tail");
    assert!(park < registered,
        "the exact physical parent must be parked before its Reply is registered");
    assert!(!caller.contains("service_hosted_provider_export_with_dispatch("),
        "effectful dependency and worker setup must run only from the retained tail");
    assert!(caller.contains("ServiceStep::ProviderExport(ProviderExportStep::Admission("),
        "the registered tail must carry the original hosted request, not a synthetic result");
    assert!(caller.contains("fence_unregistered_tail("),
        "a refused tail registration cannot release or reply to an uncertain parent");
    let admission = between(DRIVER, "unsafe fn enter(mut self) -> ProviderExportProgress {",
        "/// One provider-export dispatch as the service");
    let checked = admission.find("identity_is_live()")
        .expect("exact provider, dependent, publication and route revalidation");
    let effectful = admission.find("service_hosted_provider_export_with_dispatch(")
        .expect("authoritative marshal and dispatch path");
    assert!(checked < effectful, "do not run effects after identity reuse");
    let pump = between(PUMP, "label == crate::driver_launch::FSD_SERVICE_PROVIDER_EXPORT_LABEL",
        "label == crate::driver_launch::FSD_SERVICE_PROVIDER_CALLBACK_LABEL");
    assert!(pump.contains("if let Some(result) = result"),
        "retained or fenced caller must not synthesize a PENDING Reply");
    assert!(pump.contains("outcome.provider_wait_suspended = true;"),
        "a held Reply must yield its pump without another receive");
}

#[test]
fn hosted_admission_tail_waits_for_exact_worker_and_keeps_full_result() {
    let step = between(DRIVER, "pub(crate) enum ProviderExportStep {",
        "/// Everything after the dispatch:");
    assert!(step.contains("Admission("), "a parked caller needs a typed admission state");
    assert!(step.contains("Awaiting"), "an entered pump needs its own continuation state");
    let admission = between(DRIVER, "unsafe fn enter(mut self) -> ProviderExportProgress {",
        "/// One provider-export dispatch as the service");
    assert!(admission.contains("into_continuing_pump()"),
        "an unfinished provider pump must remain with the same service row");
    let drive = between(SERVICE, "if services().drivable_tails().next().is_some() {",
        "let fenced = &mut *core::ptr::addr_of_mut!(FENCED);");
    assert!(drive.contains("ServiceStep::ProviderExport(step)"),
        "the root tail driver must retry a queued worker without replying");
    assert!(drive.contains("TailCompletion::Again("),
        "an entered unfinished export must keep the original parent and Reply");
    let completion = between(SERVICE, "pub(crate) unsafe fn complete(self, result:",
        "type Services = ServiceContinuations<");
    assert!(!completion.contains("step.complete(result) as u32 as i32"),
        "provider export result is a 64-bit value, not a status-only reply");
}
