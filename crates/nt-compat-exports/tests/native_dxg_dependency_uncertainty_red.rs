//! #382: a DXG registration bridge retains its source IRP and Reply on uncertain setup.
//!
//! The provider IRP can complete before dependency setup. If that setup began an IRQ-lane
//! effect and cannot prove cleanup, the internal-control Work must not turn it into an NTSTATUS
//! or replay the bridge on the next poll.

const BRIDGE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_dxg_registration.rs");
const WORK: &str =
    include_str!("../../../components/ntos-executive/src/hosted_internal_control_work.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start = source.find(start).expect("native start boundary");
    let end = source[start..].find(end).expect("native end boundary") + start;
    &source[start..end]
}

#[test]
fn bridge_carries_uncertain_dependency_without_status_conversion() {
    let bridge = between(BRIDGE, "pub(crate) unsafe fn bridge_dxg_registration_entry(",
        "let owner = hosted_provider_object_owner_for_pair(");
    assert!(bridge.contains("Result<u64, BridgeEntryError>"),
        "a plain i32 error would erase an entered dependency effect");
    assert!(bridge.contains("HostedProviderDependencyError::RetainedUncertain"),
        "bridge must preserve the dependency owner's uncertain result");
    assert!(bridge.contains("BridgeEntryError::RetainedUncertain"),
        "uncertainty cannot be recast as a terminal status");
    let entered = between(BRIDGE, "let owner = hosted_provider_object_owner_for_pair(",
        "/// Called only after clear_instance has quiesced file ownership");
    assert!(entered.contains("BridgeEntryError::RetainedUncertain"),
        "thunk reservation, marshal registration and commit also need a retained failure");
    assert!(entered.contains("post_dependency.map_err(|_| BridgeEntryError::RetainedUncertain)"),
        "all post-dependency thunk errors must lose their status before reaching Work");
}

#[test]
fn internal_control_fences_its_exact_work_row_without_replaying_bridge() {
    let fields = between(WORK, "struct Work {", "struct RetainedAck {");
    assert!(fields.contains("bridge_uncertain: bool"),
        "the exact source, Reply and actor need a durable no-replay latch");
    let terminal = between(WORK, "unsafe fn observe_terminal(&mut self,",
        "unsafe fn poll_provider(&mut self)");
    let bridge = terminal.find("bridge_dxg_registration_entry(")
        .expect("the typed bridge is observed after provider completion");
    let uncertain = terminal.find("BridgeEntryError::RetainedUncertain")
        .expect("entered dependency effects are retained by this Work");
    assert!(bridge < uncertain);
    assert!(terminal.contains("self.bridge_uncertain = true"));
    assert!(terminal.contains("InternalControlOutcome::Uncertain"));
    let recorded = terminal.find("InternalControlOutcome::Terminal {")
        .expect("true provider terminal remains in the typed progress model");
    assert!(uncertain < recorded,
        "marking Terminal before bridge classification prevents an Uncertain transition");
    let poll = between(WORK, "unsafe fn poll_provider(&mut self)",
        "unsafe fn publish_source_terminal(&mut self)");
    assert!(poll.contains("if self.bridge_uncertain { return; }"),
        "a completed provider IRP must not cause bridge setup to replay");
    let advance = between(WORK, "unsafe fn advance(&mut self,", "unsafe fn redrive_one(");
    assert!(advance.contains("if self.bridge_uncertain { return false; }"),
        "cancel, source retirement and Reply publication must stop at the uncertain row");
}
