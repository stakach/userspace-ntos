//! Bounded, read-only receipt for a copied Explorer WM_KEYDOWN.
//!
//! Keyboard-class consumption does not prove delivery to the shell message
//! loop. This trace runs only after exact client MSG copyout, and names the
//! authenticated physical caller; it does not claim translation, dequeue or
//! receipt by an edit control. No key value or text is sent to serial.

use core::sync::atomic::{AtomicU64, Ordering};
use nt_user_callback::PublishedKeydownMessage;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

use crate::{print_hex_u64, print_str, print_u64, ExecNtHandler};

const MAX_RECEIPTS: u64 = 512;
static RECEIPTS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
pub(crate) enum Route {
    Immediate,
    Retained,
}

pub(crate) fn published(
    handler: &ExecNtHandler,
    caller: Option<ProviderLogicalCaller>,
    pi: usize,
    dispatch: u64,
    ssn: u64,
    message: PublishedKeydownMessage,
    route: Route,
) {
    let Some(caller) = caller else { return; };
    if dispatch == 0 || caller.pi() != pi
        || !handler.validate_provider_logical_caller(caller)
        || handler.live_execution_role(pi)
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell)
    {
        return;
    }
    let source = match ssn {
        nt_user_callback::NTUSER_GET_MESSAGE_SSN => b"get" as &[u8],
        nt_user_callback::NTUSER_PEEK_MESSAGE_SSN => b"peek" as &[u8],
        _ => return,
    };
    let n = RECEIPTS.fetch_add(1, Ordering::Relaxed) + 1;
    if n > MAX_RECEIPTS {
        if n == MAX_RECEIPTS + 1 {
            print_str(b"[explorer-key-route] limit-reached; later publication is unobserved\n");
        }
        return;
    }
    let process = caller.process();
    let (generation_kind, generation) = match process.generation {
        nt_types::ProcessGeneration::Hosted(value) => (b"hosted" as &[u8], value),
        nt_types::ProcessGeneration::Temporary(value) => (b"temporary" as &[u8], value),
    };
    let route_name: &[u8] = match route {
        Route::Immediate => b"immediate",
        Route::Retained => b"retained",
    };
    print_str(b"[explorer-key-route] phase=published n=");
    print_u64(n);
    print_str(b" route=");
    print_str(route_name);
    print_str(b" source=");
    print_str(source);
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" pid=");
    print_u64(process.pid as u64);
    print_str(b" pgen-kind=");
    print_str(generation_kind);
    print_str(b" pgen=");
    print_u64(generation);
    print_str(b" tid=");
    print_u64(u64::from(caller.thread().thread_id()));
    print_str(b" tgen=");
    print_u64(caller.thread().generation());
    print_str(b" badge=");
    print_hex_u64(caller.badge());
    print_str(b" tcb=");
    print_hex_u64(caller.tcb());
    print_str(b" dispatch=");
    print_u64(dispatch);
    print_str(b" hwnd=");
    print_hex_u64(message.hwnd);
    print_str(b" time=");
    print_u64(u64::from(message.time));
    print_str(b"\n");
}
