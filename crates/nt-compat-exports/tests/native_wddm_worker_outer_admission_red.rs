//! #382: a WDDM bridge caller owns its Reply before provider-worker startup.
//!
//! The old bridge constructed and selected a worker before parking its win32k caller. That
//! entered a nested startup pump on the root's already deep stack and returned Busy as a
//! terminal guest result. The retained admission must carry the exact caller through startup.

const BRIDGE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_dxg_registration/wddm_bridge.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("native start boundary");
    let end = source[start..].find(end).expect("native end boundary") + start;
    &source[start..end]
}

#[test]
fn wddm_registers_the_exact_caller_before_worker_admission() {
    let service = between(BRIDGE, "pub(crate) unsafe fn service(",
        "pub(crate) enum WddmBridgeStep");
    let parked = service.find("park_current_service()").expect("park the live caller");
    let registered = service.find("register_parked_tail(").expect("retain Reply and parent");
    assert!(parked < registered, "registration needs the physical parked parent");
    assert!(service.contains("WddmBridgeStep::Admission(WddmAdmission"));
    assert!(!service.contains("hosted_provider_export_lane::prepare("),
        "worker startup may only be requested by the retained tail");
    assert!(!service.contains("hosted_provider_export_lane::select("),
        "worker selection may only happen after the Reply has an owner");
    assert!(!service.contains("HostedProviderMarshalWindow::new("),
        "the worker bank is unavailable until startup settles");
}

#[test]
fn retained_wddm_admission_retries_pending_and_fences_uncertain_startup() {
    let admission = between(BRIDGE, "impl WddmAdmission {", "struct BridgeTail {");
    let startup = between(admission, "match hosted_provider_export_lane::prepare(",
        "let Some(selection) = hosted_provider_export_lane::select(");
    assert!(startup.contains("PrepareState::Pending")
        && startup.contains("WddmBridgeProgress::Retry(WddmBridgeStep::Admission(self))"),
        "queued startup retains the same unentered admission row");
    assert!(startup.contains("PrepareState::Fenced")
        && startup.contains("WddmBridgeProgress::Fence(WddmBridgeStep::Admission(self))"),
        "uncertain startup retains the same Reply and parent without replay");
    assert!(admission.contains("live_singleton(self.provider_binding)"),
        "the parked caller must recheck its exact provider publication");
}
