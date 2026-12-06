//! Read-only provenance for Explorer's `WM_ACTIVATE/WA_INACTIVE` callbacks (#627).
//!
//! A selected callback is not a completed WndProc, and a process spawn is not proof of a USER
//! foreground transfer. These receipts retain the exact callback and live window owners.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::{print_hex_u64, print_str, spawn_hosts, win32k_subsystem};

const WM_ACTIVATE_TRACE_LIMIT: u64 = 512;
static WM_ACTIVATE_TRACES: AtomicU64 = AtomicU64::new(0);

fn trace(
    phase: &[u8], request: nt_user_callback::CallbackHeader,
    client: spawn_hosts::UserCallbackClient, hwnd: u64, proc: u64,
    wparam: u64, other_hwnd: u64, result: Option<(u64, u64)>,
) {
    // StartMenu2 hides on WA_INACTIVE. The other window's activation is a separate event.
    if wparam & 0xffff != 0 { return; }
    let ordinal = WM_ACTIVATE_TRACES.fetch_add(1, Ordering::Relaxed);
    if ordinal >= WM_ACTIVATE_TRACE_LIMIT {
        if ordinal == WM_ACTIVATE_TRACE_LIMIT {
            print_str(b"[explorer-activate] diagnostic limit reached; later activation unknown\n");
        }
        return;
    }
    let window = unsafe { win32k_subsystem::win32k_window_owner_identity(hwnd) };
    let other = if other_hwnd == 0 { None } else {
        unsafe { win32k_subsystem::win32k_window_owner_identity(other_hwnd) }
    };
    print_str(b"[explorer-activate] phase=");
    print_str(phase);
    print_str(b" dispatch/callback/client-pi/pid/gen/tid/hwnd/canonical/window-known/owner-pi/pid/gen/tid/proc/wparam/other-hwnd/other-canonical/other-known/other-pi/pid/gen/tid/result-known/result/status=");
    let fields = [
        request.dispatch_id, request.callback_id as u64,
        client.pi as u64, client.pid, client.generation, client.tid,
        hwnd, window.map_or(0, |owner| owner.canonical_hwnd), u64::from(window.is_some()),
        window.map_or(0, |owner| owner.pi as u64),
        window.map_or(0, |owner| owner.pid),
        window.map_or(0, |owner| owner.generation),
        window.map_or(0, |owner| owner.tid),
        proc, wparam, other_hwnd,
        other.map_or(0, |owner| owner.canonical_hwnd), u64::from(other.is_some()),
        other.map_or(0, |owner| owner.pi as u64),
        other.map_or(0, |owner| owner.pid),
        other.map_or(0, |owner| owner.generation),
        other.map_or(0, |owner| owner.tid),
        u64::from(result.is_some()), result.map_or(0, |result| result.0),
        result.map_or(0, |result| result.1),
    ];
    for (index, field) in fields.into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_hex_u64(field);
    }
    print_str(b"\n");
}

pub(crate) fn trace_explorer_activation_selected(
    request: nt_user_callback::CallbackHeader,
    client: spawn_hosts::UserCallbackClient,
    hwnd: u64, proc: u64, wparam: u64, other_hwnd: u64,
) {
    trace(b"selected", request, client, hwnd, proc, wparam, other_hwnd, None);
}

pub(crate) fn trace_explorer_activation_returned(
    request: nt_user_callback::CallbackHeader,
    client: spawn_hosts::UserCallbackClient,
    hwnd: u64, proc: u64, wparam: u64, other_hwnd: u64,
    result: u64, status: u64,
) {
    trace(b"returned", request, client, hwnd, proc, wparam, other_hwnd,
        Some((result, status)));
}
