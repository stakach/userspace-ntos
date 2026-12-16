//! Bounded, observational GUI keyboard delivery after authenticated MSG copyout.
//! A class read does not identify the consuming GUI client or prove console input.

use core::{cell::UnsafeCell, sync::atomic::{AtomicBool, AtomicU64, Ordering}};
use nt_user_callback::{GuiKeyboardOwner, GuiKeyboardReceipt, GuiKeyboardTrace,
    KeyboardSettlement, PublishedKeyboardMessage};
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

use crate::{print_hex_u64, print_str, print_u64, win32k_glue::Win32kClientContext,
    ExecNtHandler};

struct TraceState {
    busy: AtomicBool,
    trace: UnsafeCell<GuiKeyboardTrace>,
}

// A missed diagnostic leaves the guest unaffected and gets its own refusal count.
unsafe impl Sync for TraceState {}
static TRACE: TraceState = TraceState {
    busy: AtomicBool::new(false), trace: UnsafeCell::new(GuiKeyboardTrace::new()),
};
static BUSY_DROPS: AtomicU64 = AtomicU64::new(0);
static OWNER_DROPS: AtomicU64 = AtomicU64::new(0);

fn owner(caller: ProviderLogicalCaller) -> Option<GuiKeyboardOwner> {
    let process = caller.process();
    let nt_types::ProcessGeneration::Hosted(process_generation) = process.generation else {
        return None;
    };
    let thread = caller.thread();
    Some(GuiKeyboardOwner {
        pi: u32::try_from(caller.pi()).ok()?,
        pid: process.pid,
        process_generation,
        tid: u64::from(thread.thread_id()),
        thread_generation: thread.generation(),
        badge: caller.badge(),
        tcb: caller.tcb(),
    })
}

fn live_owner(handler: &ExecNtHandler, caller: ProviderLogicalCaller) -> Option<GuiKeyboardOwner> {
    if !handler.validate_provider_logical_caller(caller) { return None; }
    let current = handler.capture_provider_logical_caller(
        caller.pi(), u64::from(caller.thread().thread_id()), caller.badge(), caller.tcb(),
    )?;
    owner(current)
}

fn report_drop(kind: &[u8], count: u64) {
    if count <= 8 || count.is_power_of_two() {
        print_str(b"[gui-keyboard-published] refused=");
        print_str(kind);
        print_str(b" total=");
        print_u64(count);
        print_str(b"\n");
    }
}

fn emit(receipt: GuiKeyboardReceipt) {
    let owner = receipt.owner;
    let message = receipt.message;
    print_str(b"[gui-keyboard-published] n="); print_u64(receipt.ordinal as u64);
    print_str(b" phase=");
    print_str(match receipt.settlement {
        KeyboardSettlement::ImmediateCopied => b"immediate" as &[u8],
        KeyboardSettlement::RetainedCopied => b"retained",
        KeyboardSettlement::Provisional => b"provisional",
    });
    print_str(b" pi="); print_u64(u64::from(owner.pi));
    print_str(b" pid="); print_u64(u64::from(owner.pid));
    print_str(b" pgen="); print_u64(owner.process_generation);
    print_str(b" tid="); print_u64(owner.tid);
    print_str(b" tgen="); print_u64(owner.thread_generation);
    print_str(b" badge="); print_hex_u64(owner.badge);
    print_str(b" tcb="); print_hex_u64(owner.tcb);
    print_str(b" dispatch="); print_u64(receipt.dispatch);
    print_str(b" hwnd="); print_hex_u64(message.hwnd);
    print_str(b" message="); print_hex_u64(u64::from(message.message));
    print_str(b" time="); print_u64(u64::from(message.time));
    print_str(b" get-consumed="); print_u64(u64::from(message.consumed));
    print_str(b"\n");
}

fn record(
    handler: &ExecNtHandler,
    caller: ProviderLogicalCaller,
    dispatch: u64,
    settlement: KeyboardSettlement,
    message: PublishedKeyboardMessage,
) {
    let captured = owner(caller);
    let live = live_owner(handler, caller);
    let (Some(captured), Some(live)) = (captured, live) else {
        report_drop(b"owner", OWNER_DROPS.fetch_add(1, Ordering::Relaxed) + 1);
        return;
    };
    if TRACE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        report_drop(b"busy", BUSY_DROPS.fetch_add(1, Ordering::Relaxed) + 1);
        return;
    }
    let trace = unsafe { &mut *TRACE.trace.get() };
    let before = trace.dropped();
    let receipt = trace.record(captured, live, dispatch, settlement, message);
    let after = trace.dropped();
    TRACE.busy.store(false, Ordering::Release);
    if let Some(receipt) = receipt { emit(receipt); }
    if after > before { report_drop(b"capacity", after); }
}

pub(crate) fn immediate(
    handler: &ExecNtHandler,
    client: Win32kClientContext,
    dispatch: u64,
    message: PublishedKeyboardMessage,
) {
    let Some(caller) = client.logical_caller else {
        report_drop(b"owner", OWNER_DROPS.fetch_add(1, Ordering::Relaxed) + 1);
        return;
    };
    let Some(captured) = owner(caller) else { return; };
    if (client.pi, client.pid, client.generation, client.tid, client.badge, client.tcb)
        != (captured.pi, u64::from(captured.pid), captured.process_generation,
            captured.tid, captured.badge, captured.tcb)
    {
        report_drop(b"owner", OWNER_DROPS.fetch_add(1, Ordering::Relaxed) + 1);
        return;
    }
    record(handler, caller, dispatch, KeyboardSettlement::ImmediateCopied, message);
}

pub(crate) fn retained(
    handler: &ExecNtHandler,
    caller: ProviderLogicalCaller,
    dispatch: u64,
    message: PublishedKeyboardMessage,
) {
    record(handler, caller, dispatch, KeyboardSettlement::RetainedCopied, message);
}
