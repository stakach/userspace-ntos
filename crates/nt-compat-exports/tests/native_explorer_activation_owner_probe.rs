//! #627: a visible Start edit can disappear when another window activates.
//!
//! The failed boot already proved Explorer received the query. A process parent or selected
//! callback is not proof that StartMenu2 handled WA_INACTIVE; retain exact return evidence.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const USER: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const SPAWN: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const CALLBACK: &str = include_str!("../../nt-user-callback/src/lib.rs");

fn activation_trace_source() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/win32k_activation_trace.rs");
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn activation_receipts_follow_authenticated_callback_selection_and_return() {
    let selected = GLUE.split("pub(crate) unsafe fn service_user_callback(").nth(1).unwrap();
    let bound = selected.find("bind_client_callback_window(").unwrap();
    let selected_trace = selected.find("trace_explorer_activation_selected(").unwrap();
    assert!(bound < selected_trace, "selection trace precedes exact window binding");

    let returned = GLUE.split("pub(crate) unsafe fn complete_controlled_user_callback(").nth(1).unwrap();
    let unwound = returned.find("unwind_controlled_callback(request)").unwrap();
    let returned_trace = returned.find("trace_explorer_activation_returned(").unwrap();
    assert!(unwound < returned_trace, "return trace precedes continuation unwind");
    for field in ["request.dispatch_id", "request.callback_id", "completed_client",
        "active_frame.window_activation()"] {
        assert!(returned.contains(field), "returned activation loses {field}");
    }
    assert!(CALLBACK.contains("record_window_activation("),
        "selected activation is not retained by the authenticated callback owner");
    assert!(selected.contains("record_window_activation("),
        "selection trace lacks a retained input snapshot");
    assert!(!returned[returned_trace.saturating_sub(280)..returned_trace]
        .contains("request_window_message == 0x0006"),
        "returned activation is classified from mutable client output");
}

#[test]
fn activation_owner_resolves_live_handle_and_process_generation() {
    let owner = USER.split("pub(crate) unsafe fn win32k_window_owner_identity(").nth(1)
        .expect("no generation checked window owner resolver");
    for field in ["resolve_user_handle_entry(hwnd)", "entry.object_type == 1",
        "entry.canonical", "thread_ctx_pid", "thread_ctx_pi",
        "thread_ctx_generation", "process_ctx_pid", "process_ctx_pi",
        "process_ctx_generation"] {
        assert!(owner.contains(field), "window owner resolver omits {field}");
    }
    assert!(GLUE.contains("window_message == 0x0006"), "WM_ACTIVATE is not traced");
    let trace = activation_trace_source();
    for field in ["phase=", "request.dispatch_id", "request.callback_id", "client.generation",
        "owner.canonical_hwnd", "owner.generation", "other.map_or(0, |owner| owner.generation)",
        "WM_ACTIVATE_TRACE_LIMIT", "diagnostic limit reached"] {
        assert!(trace.contains(field), "activation receipt omits {field}");
    }
}

#[test]
fn published_child_receipt_keeps_creator_request_and_child_distinct() {
    let spawn = SPAWN.split("unsafe fn spawn_requested_hosted_exe(").nth(1).unwrap()
        .split("/// The provider retains").next().unwrap();
    let published = spawn.find("exe_images.publish(request, process_handle)").unwrap();
    let trace = spawn.find("trace_published_process_owner(").unwrap();
    assert!(published < trace, "a reserved child must not be reported as published");
    for field in ["request.creator_pi", "request.slot", "request.target",
        "creator_pid", "child_pid", "child_identity.generation", "image.generation",
        "child-pi/pid/kind/gen/pid-match/tid/badge/image-gen=",
        "spec.image.leaf",
        "route-kind=unavailable"] {
        assert!(spawn.contains(field), "spawn receipt omits {field}");
    }
}
