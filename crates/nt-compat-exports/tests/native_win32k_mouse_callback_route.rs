//! A class read is not a window click. The bounded callback receipt must name the
//! exact selected window and process lifetime after callback ownership is checked.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");

#[test]
fn mouse_activation_receipt_follows_owned_callback_selection() {
    let service = GLUE
        .split("pub(crate) unsafe fn service_user_callback(")
        .nth(1)
        .unwrap();
    let selected = service.split("if suspend_component {").next().unwrap();
    let admission = selected
        .find("begin_controlled_continuation(request, client)")
        .unwrap();
    let binding = selected.find("bind_client_callback_window(").unwrap();
    let receipt = selected.find("[user-callback-mouse-route]").unwrap();

    assert!(selected.contains("!owner_mismatch"));
    assert!(admission < binding && binding < receipt);
    let record = &selected[binding..selected.find("if callback_trace {").unwrap()];
    for field in [
        "request.dispatch_id",
        "request.callback_id",
        "client.pi",
        "client.pid",
        "client.generation",
        "client.tid",
        "window_hwnd",
        "window_owner_pi",
        "window_message",
        "callback_payload_u64(frame, 0x20)",
        "callback_payload_u64(frame, 0x28)",
    ] {
        assert!(
            record.contains(field),
            "missing exact route identity: {field}"
        );
    }
    assert!(record.contains("USER_CALLBACK_MOUSE_ROUTE_SELECTED_TRACES"));
    assert!(record.contains("< 64"));
}

#[test]
fn mouse_activation_result_receipt_follows_exact_reply_publication() {
    let completed = GLUE.split("let request_window_message =").nth(1).unwrap();
    let copied = GLUE.find("if !copy_callback_result_to_shared(").unwrap();
    let published = completed.find("if !publish_callback_reply(").unwrap();
    let unwound = completed
        .find("if !unwind_controlled_callback(request)")
        .unwrap();
    let receipt = completed
        .find("[user-callback-mouse-route] phase=returned")
        .unwrap();
    assert!(copied < GLUE.find("let request_window_message =").unwrap());
    assert!(published < unwound && unwound < receipt);
    let record = &completed[unwound..completed.find("if sas_sequence_matches(&request)").unwrap()];
    for field in [
        "request.dispatch_id",
        "request.callback_id",
        "completed_client.pi",
        "completed_client.pid",
        "completed_client.generation",
        "request_window",
        "request_window_message",
        "callback_payload_u64(frame, 0x38)",
        "callback_status",
    ] {
        assert!(
            record.contains(field),
            "missing terminal route identity: {field}"
        );
    }
    assert!(record.contains("result_length >= 0x40"));
    assert!(record.contains("USER_CALLBACK_MOUSE_ROUTE_RETURN_TRACES"));
    assert!(record.contains("< 64"));
}
