//! The diagnostic must follow real client copyback and retained completion, never a
//! provider result alone. These source contracts accompany the pure trace state tests.

const IMMEDIATE: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const PARKED: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const CALLBACK: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/explorer_text_paint_trace.rs");
const EXEC: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn ordered(source: &str, steps: &[&str]) {
    let mut cursor = 0;
    for step in steps {
        let at = source[cursor..].find(step).unwrap_or_else(|| panic!("missing stage: {step}"));
        cursor += at + step.len();
    }
}

#[test]
fn immediate_char_arm_follows_exact_successful_client_copyback_and_arg_settlement() {
    let copyback = IMMEDIATE.split("if ok && !sc.redirected_user_callback && msg_returns_to_client {")
        .nth(1).expect("direct MSG copyback");
    ordered(copyback, &["direct_provider_output_len as usize == WIN32K_MSG_BYTES",
        "img_spawn::client_copyout_mapped(", "} else if explorer_gui_client {",
        "published_char_message(", "published_char_code_unit("]);
    ordered(IMMEDIATE, &["published_char_message(",
        "crate::win32k_arg_capture::complete_dispatch(",
        "if ok && direct_outputs_settled && !sc.redirected_user_callback",
        "authenticated_handler_result == Some(st)",
        "if let Some(message) = published_char_output {",
        "explorer_text_paint_trace::arm("]);
    assert!(IMMEDIATE.contains("message, published_char_unit, dispatch_id"));
    assert!(IMMEDIATE.contains("wParam=<private>"));
}

#[test]
fn parked_char_arm_follows_all_copyouts_and_only_the_settled_return() {
    let completion = PARKED.split("unsafe fn process_completed_user_callback_outer_dispatch(")
        .nth(1).expect("parked completion");
    ordered(completion, &["message_dispatch_output_length_matches_result(",
        "img_spawn::client_copyout_mapped(", "published_char_message(",
        "published_char_code_unit(",
        "win32k_staged_output::copy_back_completed(",
        "if output_effect != CompletedEffect::Settled {",
        "explorer_text_paint_trace::arm_retained(", "CompletedEffect::Settled"]);
    assert!(PARKED.contains("wParam=<private>"));
}

#[test]
fn callback_batch_uses_its_retained_dispatch_and_never_claims_pixels() {
    assert!(CALLBACK.contains("frame.dispatch_context().dispatch_id != request.dispatch_id"));
    assert!(CALLBACK.contains("observe_returned_user_callback_gdi_batch(completed_client, request.dispatch_id)"));
    assert!(TRACE.contains("An HDC is not an HWND"));
    assert!(TRACE.contains("phase=pre-dispatch kind=batch"));
    assert!(TRACE.contains("phase=pre-dispatch-geometry"));
    assert!(TRACE.contains("paint.viewport_origin"));
    assert!(TRACE.contains("paint.pdy_advances"));
    assert!(EXEC.contains("record.text.and_then(|(chars, start)|"));
    assert!(EXEC.contains("records.get(start as usize..end)"));
    assert!(TRACE.contains("phase=pre-dispatch-fidelity scope=same-caller-candidate"));
    assert!(TRACE.contains("fidelity.as_str()"));
    assert!(TRACE.contains("phase=pre-dispatch kind=direct"));
    assert!(TRACE.contains("phase=settled-result"));
    assert!(TRACE.contains("compare_exchange(false, true"));
}
