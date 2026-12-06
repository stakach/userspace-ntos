//! #605: a WAIT cursor must be attributed to an exact live USER queue and copied MSG.

use std::fs;
use std::path::Path;

fn executive(name: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../components/ntos-executive/src");
    fs::read_to_string(root.join(name)).unwrap()
}

#[test]
fn get_peek_probe_names_exact_caller_before_and_after_provider_dispatch() {
    let root = executive("executor/syscall_win32k.rs");
    let provider = executive("win32k_cursor_probe.rs");
    let retained = executive("service_sec_image.rs");

    let ingress = root
        .split("let Some(dispatch_id) = win32k_glue::next_win32k_dispatch_id()")
        .nth(1)
        .expect("dispatch identity");
    let request = ingress.find("trace_message_pump_ingress(").expect("Get/Peek ingress receipt");
    let stage = ingress.find("let msg_syscall =").expect("MSG staging");
    assert!(request < stage, "ingress receipt must precede provider staging");

    let handler = provider
        .split("pub(super) unsafe fn trace_message_handler_return(")
        .nth(1)
        .expect("provider return probe");
    let receipt = handler.find("trace_message_pump_handler_return(")
        .expect("every Get/Peek handler result must be attributed");
    let mouse_only = handler.find("if output_length !=").expect("mouse-only filter");
    assert!(receipt < mouse_only, "zero-output and nonmouse results must be visible");

    assert!(root.contains("trace_message_pump_direct_completion("));
    assert!(retained.contains("trace_message_pump_retained_completion("));
    for source in [&root, &retained] {
        assert!(source.contains("trace_copied_mouse_move("));
    }
}

#[test]
fn cursor_probe_samples_both_authoritative_message_copyout_paths() {
    let direct = executive("executor/syscall_win32k.rs");
    let retained = executive("service_sec_image.rs");
    let direct_copy = direct.find("if !img_spawn::client_copyout_mapped(\n                pi as u64,\n                a0,\n                output,").unwrap();
    let direct_tail = &direct[direct_copy..];
    assert!(direct_tail
        .find("trace_copied_mouse_move(")
        .is_some_and(|at| at < 1200));
    let retained_copy = retained
        .find("if output_len != 0\n            && !img_spawn::client_copyout_mapped(")
        .unwrap();
    let retained_tail = &retained[retained_copy..];
    assert!(retained_tail
        .find("trace_copied_mouse_move(")
        .is_some_and(|at| at < 2000));
}

#[test]
fn cursor_probe_requires_exact_window_queue_generation_and_completed_callback() {
    let provider = executive("win32k_subsystem.rs");
    let probe = executive("win32k_cursor_probe.rs");
    assert!(provider.contains("cursor_probe::trace_set_cursor"));
    assert!(provider.contains("cursor_probe::trace_set_cursor_callback"));
    for requirement in [
        "pin_containing",
        "THREADINFO_MESSAGE_QUEUE_OFF",
        "CURSOR_OBJECT_OFF",
        "entry.canonical",
        "thread_ctx_generation",
        "process_ctx_generation",
        "release_provider_allocation_pin_or_park",
    ] {
        assert!(
            probe.contains(requirement),
            "missing exact cursor owner condition: {requirement}"
        );
    }
    let callback = executive("win32k_glue.rs");
    assert!(callback.contains("trace_cursor_set_callback_selected"));
    assert!(callback.contains("trace_cursor_set_callback_returned"));
}

#[test]
fn cursor_probe_pins_handle_table_and_entry_before_any_resolver_read() {
    let probe = executive("win32k_cursor_probe.rs");
    let body = probe
        .split("unsafe fn sample_window_queue(")
        .nth(1)
        .unwrap()
        .split("fn admit_trace()")
        .next()
        .unwrap();
    let table_pin = body.find("catalog.pin_containing(table, 0x18)").unwrap();
    let entries_read = body
        .find("let entries = read_volatile(table as *const u64)")
        .unwrap();
    let entry_pin = body
        .find("catalog.pin_containing(address, USER_HANDLE_ENTRY_SIZE)")
        .unwrap();
    let entry_read = body
        .find("read_pinned_window_entry(address, hwnd)")
        .unwrap();
    assert!(table_pin < entries_read && entry_pin < entry_read);
    assert!(
        !body.contains("resolve_user_handle_entry("),
        "the generic resolver can switch to an unpinned table or entry"
    );
    assert!(
        body.contains("Some(tid)"),
        "callback owner must match the exact thread"
    );
    assert!(body.contains("release_provider_allocation_pin_or_park(entry_pin)"));
    assert!(body.contains("release_provider_allocation_pin_or_park(table_pin)"));
}

#[test]
fn provider_samples_message_owner_at_handler_return_but_root_tracks_copyout() {
    let provider = executive("win32k_subsystem.rs");
    let probe = executive("win32k_cursor_probe.rs");
    let ledger = executive("cursor_owner_ledger.rs");
    assert!(provider.contains("cursor_probe::trace_message_handler_return("));
    assert!(probe.contains("handler_returned_mouse_move_message("));
    assert!(probe.contains("sample_window_queue(mouse.hwnd, pi, pid, generation, tid)"));
    assert!(probe.contains("CursorProbeStage::HandlerGetMove"));
    assert!(probe.contains("CursorProbeStage::HandlerPeekMove"));
    assert!(probe.contains("cursor: sample.map_or(0, |sample| sample.cursor)"));
    assert!(ledger.contains("periodic_census"));
    assert!(ledger.contains("snapshot.coverage_lost()"));
    assert!(ledger.contains("row.event.cursor"));
}

#[test]
fn postseal_pump_return_samples_exact_live_queue_before_mouse_filter() {
    let probe = executive("win32k_cursor_probe.rs");
    let handler = probe
        .split("pub(super) unsafe fn trace_message_handler_return(")
        .nth(1)
        .expect("Get/Peek provider return probe")
        .split("unsafe fn trace_message_pump_handler_return(")
        .next()
        .unwrap();
    let pump = handler.find("trace_message_pump_handler_return(").unwrap();
    let queue = handler.find("trace_pump_queue_state(").expect("pinned queue snapshot");
    let mouse_only = handler.find("if output_length !=").unwrap();
    assert!(pump < queue && queue < mouse_only,
        "record the live queue even when Get/Peek returns a nonmouse or no MSG");

    let queue_probe = probe
        .split("unsafe fn trace_pump_queue_state(")
        .nth(1)
        .expect("queue-only diagnostic")
        .split("pub(super) unsafe fn trace_message_handler_return(")
        .next()
        .unwrap();
    for guard in [
        "boot_progress_sealed()",
        "current_w32thread()",
        "sample_queue(pti, pi, pid, generation, Some(tid)",
        "CursorProbeStage::PumpHandler",
        "n > 64 && !n.is_power_of_two()",
    ] {
        assert!(queue_probe.contains(guard), "missing queue-only guard: {guard}");
    }
    assert!(queue_probe.contains("print_sample("));
    assert!(queue_probe.contains("0, // No window identity"),
        "a queue snapshot cannot assert the Start hit-test window");
}
