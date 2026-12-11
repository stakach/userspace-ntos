//! #608: a keyboard-class edge is not an Explorer message-loop receipt.
//! Both native routes may observe WM_KEYDOWN only after exact client copyout.

const IMMEDIATE: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const RETAINED: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/explorer_key_route_trace.rs");
const EXEC: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn ordered(source: &str, stages: &[&str]) {
    let mut remaining = source;
    for stage in stages {
        let offset = remaining.find(stage).unwrap_or_else(|| panic!("missing stage: {stage}"));
        remaining = &remaining[offset + stage.len()..];
    }
}

#[test]
fn immediate_publication_follows_exact_copyout() {
    let arm = IMMEDIATE.split("if ok && !sc.redirected_user_callback && msg_returns_to_client {")
        .nth(1).expect("immediate MSG copyout");
    ordered(arm, &["direct_provider_output_len as usize == WIN32K_MSG_BYTES",
        "img_spawn::client_copyout_mapped(", "} else if explorer_gui_client {",
        "published_keydown_message(", "explorer_key_route_trace::published("]);
    assert!(arm.contains("dispatch_client.logical_caller, pi, dispatch_id"));
}

#[test]
fn retained_publication_follows_exact_copyout_and_original_dispatch() {
    let arm = RETAINED.split("unsafe fn process_completed_user_callback_outer_dispatch(")
        .nth(1).expect("retained MSG copyout");
    ordered(arm, &["message_dispatch_output_length_matches_result(",
        "img_spawn::client_copyout_mapped(",
        "output_len == win32k_glue::COMPLETED_MSG_SNAPSHOT_BYTES",
        "published_keydown_message(", "explorer_key_route_trace::published("]);
    assert!(arm.contains("dispatch.logical_caller, completion_pi, context.dispatch_id"));
}

#[test]
fn route_receipt_requires_live_physical_shell_owner_and_is_bounded() {
    assert!(EXEC.contains("mod explorer_key_route_trace;"));
    ordered(TRACE, &["caller.pi() != pi",
        "handler.validate_provider_logical_caller(caller)",
        "handler.live_execution_role(pi)",
        "RECEIPTS.fetch_add(1, Ordering::Relaxed)",
        "n > MAX_RECEIPTS"]);
    for field in ["process.generation", "caller.thread().generation()",
                  "caller.badge()", "caller.tcb()", "dispatch", "message.hwnd", "message.time"] {
        assert!(TRACE.contains(field), "missing physical receipt field: {field}");
    }
    assert!(!TRACE.contains("message.wparam"));
    assert!(IMMEDIATE.contains("message_wparam_is_private(message)"));
    assert!(RETAINED.contains("message.is_some_and(nt_user_callback::message_wparam_is_private)"));
}
