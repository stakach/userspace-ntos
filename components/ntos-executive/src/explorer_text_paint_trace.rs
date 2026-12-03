//! Diagnostic-only WM_CHAR -> same-caller text draw correlation. An HDC is not an HWND;
//! these bounded records are candidates, never visible-pixel or provider-completion proof.

use core::{cell::UnsafeCell, fmt::{self, Write}, sync::atomic::{AtomicBool, AtomicU64, Ordering}};
use nt_user_callback::{GdiBatchFlushReceipt, GdiTextPaintMetadata, PublishedCharMessage,
    TextPaintTrace, TextTraceCaller, TextTraceCandidate};
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

use crate::{monotonic_time_100ns, print_str, win32k_glue::Win32kClientContext,
    ExecNtHandler};

const MAX_SERIAL_BYTES: u64 = 32 * 1024;
const SUMMARY_RESERVE: u64 = 256;

struct TraceState {
    busy: AtomicBool,
    trace: UnsafeCell<TextPaintTrace>,
}
// Only the successful try-lock holder may access the cell; a busy diagnostic is dropped.
unsafe impl Sync for TraceState {}
static TRACE: TraceState = TraceState {
    busy: AtomicBool::new(false), trace: UnsafeCell::new(TextPaintTrace::new()),
};
static SERIAL_BYTES: AtomicU64 = AtomicU64::new(0);
static DROPPED_PRINTED: AtomicBool = AtomicBool::new(false);

fn with_trace<R>(work: impl FnOnce(&mut TextPaintTrace) -> R) -> Option<R> {
    TRACE.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok()?;
    let result = work(unsafe { &mut *TRACE.trace.get() });
    TRACE.busy.store(false, Ordering::Release);
    Some(result)
}

struct Line { bytes: [u8; 512], len: usize }
impl Line { const fn new() -> Self { Self { bytes: [0; 512], len: 0 } } }
impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(fmt::Error)?;
        if end > self.bytes.len() { return Err(fmt::Error); }
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn emit(args: fmt::Arguments<'_>) {
    let mut line = Line::new();
    if line.write_fmt(args).is_err() || line.write_str("\n").is_err() { return; }
    let len = line.len as u64;
    let mut used = SERIAL_BYTES.load(Ordering::Relaxed);
    loop {
        if used.saturating_add(len) > MAX_SERIAL_BYTES - SUMMARY_RESERVE {
            if !DROPPED_PRINTED.swap(true, Ordering::Relaxed) {
                print_str(b"[explorer-text-paint] phase=dropped serial-budget\n");
            }
            return;
        }
        match SERIAL_BYTES.compare_exchange_weak(
            used, used + len, Ordering::AcqRel, Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(next) => used = next,
        }
    }
    print_str(&line.bytes[..line.len]);
}

fn key(caller: ProviderLogicalCaller) -> Option<TextTraceCaller> {
    let process = caller.process();
    let nt_types::ProcessGeneration::Hosted(process_generation) = process.generation else {
        return None;
    };
    let thread = caller.thread();
    Some(TextTraceCaller { pi: caller.pi().try_into().ok()?, pid: process.pid,
        process_generation, tid: u64::from(thread.thread_id()),
        thread_generation: thread.generation(), badge: caller.badge(), tcb: caller.tcb() })
}

fn client_key(client: Win32kClientContext) -> Option<TextTraceCaller> {
    if client.process_role != Some(nt_exe_image::HostedProcessRole::InteractiveShell) {
        return None;
    }
    let caller = client.logical_caller?;
    let key = key(caller)?;
    (client.pi == key.pi && client.pid == u64::from(key.pid)
        && client.generation == key.process_generation && client.tid == key.tid
        && client.badge == key.badge && client.tcb == key.tcb).then_some(key)
}

fn capture(key: TextTraceCaller, dispatch: u64, now: u64) -> Option<TextTraceCandidate> {
    let (candidate, dropped) = with_trace(|trace| {
        let before = trace.dropped_candidates();
        let candidate = trace.capture(key, dispatch, now);
        (candidate, (trace.dropped_candidates() != before)
            .then_some(trace.dropped_candidates()))
    })?;
    if let Some(dropped) = dropped {
        if dropped.is_power_of_two() {
            emit(format_args!("[explorer-text-paint] phase=dropped reason=candidate-capacity total={}", dropped));
        }
    }
    candidate
}

pub(crate) fn arm(
    handler: &ExecNtHandler, client: Win32kClientContext,
    message: PublishedCharMessage, dispatch: u64,
) {
    let Some(caller) = client.logical_caller else { return; };
    if !handler.validate_provider_logical_caller(caller)
        || handler.live_execution_role(caller.pi())
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell) { return; }
    let Some(key) = client_key(client) else { return; };
    let now = monotonic_time_100ns();
    let Some(Some(arm)) = with_trace(|trace| trace.arm(key, message, now)) else { return; };
    emit(format_args!("[explorer-text-paint] phase=char-published epoch={} pi={} pid={} pgen={} tid={} tgen={} badge={:#x} tcb={:#x} hwnd={:#x} time={} dispatch={} now={}",
        arm.epoch, key.pi, key.pid, key.process_generation, key.tid,
        key.thread_generation, key.badge, key.tcb, arm.hwnd,
        arm.message_time, dispatch, now));
}

pub(crate) fn arm_retained(
    handler: &ExecNtHandler, caller: ProviderLogicalCaller,
    message: PublishedCharMessage, dispatch: u64,
) {
    if !handler.validate_provider_logical_caller(caller)
        || handler.live_execution_role(caller.pi())
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell) { return; }
    let Some(key) = key(caller) else { return; };
    let now = monotonic_time_100ns();
    let Some(Some(arm)) = with_trace(|trace| trace.arm(key, message, now)) else { return; };
    emit(format_args!("[explorer-text-paint] phase=char-published route=parked epoch={} pi={} pid={} pgen={} tid={} tgen={} badge={:#x} tcb={:#x} hwnd={:#x} time={} dispatch={} now={}",
        arm.epoch, key.pi, key.pid, key.process_generation, key.tid,
        key.thread_generation, key.badge, key.tcb, arm.hwnd,
        arm.message_time, dispatch, now));
}

pub(crate) fn batch_pre(
    client: Win32kClientContext, dispatch: u64, hdc: u64,
    paint: GdiTextPaintMetadata, source: &'static str,
) {
    let Some(key) = client_key(client) else { return; };
    let now = monotonic_time_100ns();
    let Some(candidate) = capture(key, dispatch, now) else {
        return;
    };
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch kind=batch source={} epoch={} ordinal={} pi={} tid={} dispatch={} hwnd-candidate={:#x} hdc={:#x} count={} x={} y={} options={:#x} rect={:?} dx-bytes={} now={}",
        source, candidate.epoch, candidate.ordinal, key.pi, key.tid,
        dispatch, candidate.hwnd, hdc, paint.chars, paint.x, paint.y,
        paint.options, paint.rect, paint.dx_bytes, now));
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch-geometry epoch={} ordinal={} dispatch={} viewport-origin={:?} pdy={:?}",
        candidate.epoch, candidate.ordinal, dispatch, paint.viewport_origin,
        paint.pdy_advances));
}

pub(crate) fn direct_pre(
    client: Win32kClientContext, dispatch: u64, hdc: u64,
    count: u32, x: i32, y: i32, options: u32,
    rect: Option<[i32; 4]>, dx_bytes: u64,
) {
    let Some(key) = client_key(client) else { return; };
    let now = monotonic_time_100ns();
    let Some(candidate) = capture(key, dispatch, now) else {
        return;
    };
    emit(format_args!("[explorer-text-paint] phase=pre-dispatch kind=direct epoch={} ordinal={} pi={} tid={} dispatch={} hwnd-candidate={:#x} hdc={:#x} count={} x={} y={} options={:#x} rect={:?} dx-bytes={} now={}",
        candidate.epoch, candidate.ordinal, key.pi, key.tid, dispatch,
        candidate.hwnd, hdc, count, x, y, options, rect, dx_bytes, now));
}

pub(crate) fn settle(
    handler: &ExecNtHandler, caller: Option<ProviderLogicalCaller>,
    dispatch: u64, receipt: GdiBatchFlushReceipt, status: u64,
) {
    let Some(caller) = caller else { return; };
    if !handler.validate_provider_logical_caller(caller)
        || handler.live_execution_role(caller.pi())
            != Some(nt_exe_image::HostedProcessRole::InteractiveShell) { return; }
    let Some(key) = key(caller) else { return; };
    let now = monotonic_time_100ns();
    let Some(Some(settled)) = with_trace(|trace| trace.settle(key, dispatch, now, receipt)) else {
        return;
    };
    emit(format_args!("[explorer-text-paint] phase=settled-result epoch={} pi={} tid={} dispatch={} candidates={} batch-records={} failed-flushes={} status={:#x} now={}",
        settled.epoch, key.pi, key.tid, dispatch, settled.candidates,
        receipt.records, receipt.failed_flushes, status, now));
}
