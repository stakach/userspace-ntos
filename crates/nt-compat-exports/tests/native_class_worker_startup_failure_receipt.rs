//! A failed independent class worker names the exact construction/settlement boundary.

#[test]
fn class_startup_failure_receipt_retains_stage_and_owner() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let start = source.find("unsafe fn construct(index:").unwrap();
    let end = source[start..].find("unsafe fn channel(").unwrap() + start;
    let construct = &source[start..end];
    for stage in ["Slot", "Shared", "Table", "Create", "Spawn", "Bank", "BankShape",
        "Attach", "Enroll", "Bootstrap", "Caller", "Channel", "Pump"] {
        assert!(construct.contains(&format!("StartupFailureStage::{stage}")),
            "missing exact {stage} failure boundary");
    }
    let trace = source.find("fn trace_startup_return(").unwrap();
    let trace_end = source[trace..].find("unsafe fn construct(").unwrap() + trace;
    let receipt = &source[trace..trace_end];
    assert!(receipt.contains("startup_failure_stage"));
    assert!(receipt.contains("row.domain.domain_id.raw()"));
    assert!(receipt.contains("row.domain.cookie"));
    assert!(receipt.contains("row.handle"));
    assert!(receipt.contains("row.tcb"));
    assert!(receipt.contains("row.reply_cap"));
    assert!(receipt.contains("row.route"));
    assert!(receipt.contains("route.badge()"));
    assert!(receipt.contains("route.identity().lane.generation"));

    let runtime = include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
    let start = runtime.find("pub(crate) unsafe fn start_bootstrap(").unwrap();
    let end = runtime[start..].find("/// Startup admission can fail").unwrap() + start;
    let bootstrap = &runtime[start..end];
    assert!(bootstrap.contains("PeerStartupError::Startup(StartupError::Lane(LaneError::Busy))"));
    assert!(bootstrap.contains("PeerStartupError::Resume(_)"));
    assert!(bootstrap.contains("let running = lanes.running()"));
    assert!(bootstrap.contains("reply_before"));
}

#[test]
fn typed_busy_keeps_the_exact_stopped_worker_for_a_global_clear_retry() {
    let lane = include_str!("../../../components/ntos-executive/src/hosted_class_irp_lane.rs");
    let runtime = include_str!("../../../components/ntos-executive/src/component_ingress_runtime.rs");
    let file = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
    assert!(runtime.contains("BootstrapStartFailure::Busy"));
    assert!(runtime.contains("row.bootstrap = false"));
    assert!(lane.contains("Startup::BootstrapBusy"));
    assert!(lane.contains("row.bootstrap_busy = true"));
    assert!(lane.contains("retry_bootstrap_busy(index)"));
    assert!(lane.contains("if runtime::bootstrap_retry_ready_edge().is_none()"));
    assert!(runtime.contains("if table.execution_busy() { return None; }"));
    assert!(file.contains("bootstrap_retry_ready_edge()"));
    assert!(file.contains("bootstrap_busy_for_instance"));
}
