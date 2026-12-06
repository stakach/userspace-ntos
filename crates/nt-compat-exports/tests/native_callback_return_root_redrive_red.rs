//! A parked NtCallbackReturn must be retried on a later ordinary root turn.

const MAINTENANCE: &str = include_str!(
    "../../../components/ntos-executive/src/executor/maintenance.rs"
);
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs"
);

#[test]
fn ordinary_root_turn_retries_ready_return_after_receive_restore_and_paging_checkpoint() {
    let restore = MAINTENANCE.find("if let Some(boundary) = lp.ingress.receive_boundary.take()")
        .expect("the claimed Receive parent restores before ordinary work");
    let capture = MAINTENANCE.find("let native_ingress_request = nt_syscall_abi::NativeSyscallRequest::capture(")
        .expect("the current ingress tail is captured before deferred work");
    let checkpoint = MAINTENANCE.find("// Checkpoint the previous admitted process before canonical callback completion.")
        .expect("callback root pass uses canonical process paging state");
    let drain = MAINTENANCE.find("drain_deferred_user_callback_returns(&mut nt_handler, None, procs, pfilled)")
        .expect("ordinary root turn retries deferred NtCallbackReturn rows");
    let child_gate = MAINTENANCE.find("// A nested provider can select a Receive child after the early guard was sampled.")
        .expect("a newly selected Receive child runs before other providers");
    assert!(restore < capture && capture < checkpoint && checkpoint < drain && drain < child_gate);
    let pass = &MAINTENANCE[checkpoint..child_gate];
    assert!(pass.contains("SavedMessageBuffer::capture()"),
        "callback completion can invoke capabilities without replacing the current ingress");
    assert!(pass.contains("lp.ingress.receive_boundary.is_none()")
        && pass.contains("receive_child_pending()")
        && pass.contains("root_add_device_exclusive_pending()")
        && pass.contains("root_queued_callback_exclusive_pending()")
        && pass.contains("unsettled_queued_callback()"),
        "the root pass must respect exact held parent and exclusive callback owners");
}

#[test]
fn maintenance_uses_canonical_completion_state_without_a_stale_current_caller() {
    let drain = SERVICE.split_once("unsafe fn drain_deferred_user_callback_returns(")
        .expect("deferred return drain").1
        .split_once("fn win32k_callback_transport_idle()")
        .expect("drain boundary").0;
    assert!(drain.contains("Option<CurrentCallbackPaging<'_>>"),
        "in-event paging must be explicit and absent on ordinary root turns");
    assert!(drain.contains("procs[completion_pi].faults")
        && drain.contains("&mut pfilled[completion_pi]"),
        "maintenance completion uses the exact completed process's canonical state");
    assert!(drain.contains("current.is_none()")
        && drain.contains("receive_child_pending()")
        && drain.find("receive_child_pending()") < drain.find("take_ready_deferred_user_callback_return()"),
        "a root pass must service a selected Receive child before taking another callback row");
    assert!(drain.contains("retire_deferred_user_callback_return(slot)"),
        "a successful return still retires only its exact row");
}
