//! Bounded, read-only timing from Explorer's copied-back Start request to its first
//! successful window positioning call. The caller is generation checked at both ends;
//! the observed HWNDs are evidence, never authority for a window action.

use crate::*;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_hosted_runtime::{
    RuntimeSample, SpanOwner, StartMenuPhase, StartMenuPositionCompletion, StartMenuPositionEvent,
    StartMenuPositionObservation, StartMenuRequest,
};

const RUNTIME_ROWS: usize = 4;
const RUNTIME_READ_LIMIT: u64 = 2 * RUNTIME_ROWS as u64;

#[derive(Clone, Copy)]
struct RuntimeStamp {
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    sample: RuntimeSample,
    at_100ns: u64,
}

#[derive(Clone, Copy)]
struct RuntimeRow {
    owner: SpanOwner,
    badge: u64,
    request_dispatch_id: u64,
    baseline_attempted: bool,
    baseline_sample: Option<RuntimeStamp>,
    baseline_failure: Option<&'static [u8]>,
    completion: Option<StartMenuPositionObservation>,
}

// The executive's root event loop is the sole owner. Neither observation invokes a
// provider, retains a Reply, or holds a borrow across a nested callback.
static mut PHASES: StartMenuPhase<RUNTIME_ROWS> = StartMenuPhase::new();
static mut RUNTIME: [Option<RuntimeRow>; RUNTIME_ROWS] = [None; RUNTIME_ROWS];
static RUNTIME_READS_USED: AtomicU64 = AtomicU64::new(0);
static POSITION_REFUSALS: AtomicU64 = AtomicU64::new(0);

/// Only outer root maintenance calls this: a native debug IPC inside a win32k
/// callback could fault the provider while it owns the shared page.
fn read_sched_runtime(
    handler: &ExecNtHandler,
    owner: SpanOwner,
    badge: u64,
) -> Result<RuntimeStamp, &'static [u8]> {
    if handler.observed_span_owner(owner.process_index, owner.thread_id, badge) != Some(owner) {
        return Err(b"changed-owner");
    }
    let binding = handler
        .thread_runtime
        .executable_by_tid(owner.thread_id)
        .map(|runtime| runtime.binding())
        .ok_or(b"missing-binding".as_slice())?;
    if binding.pi != owner.process_index || binding.badge != badge {
        return Err(b"changed-binding");
    }
    let sched_context = handler
        .observed_sched_context_for_binding(binding)
        .filter(|sc| *sc != 0)
        .ok_or(b"missing-sc".as_slice())?;
    if RUNTIME_READS_USED.fetch_add(1, Ordering::Relaxed) >= RUNTIME_READ_LIMIT {
        return Err(b"read-budget");
    }
    let read = {
        let _message = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
        sel4_rt::sched_context_read_runtime(sched_context)
    };
    if handler.observed_span_owner(owner.process_index, owner.thread_id, badge) != Some(owner) {
        return Err(b"changed-owner");
    }
    if handler.observed_sched_context_for_binding(binding) != Some(sched_context) {
        return Err(b"changed-context");
    }
    let read = read.map_err(|status| {
        print_str(b"[start-menu-runtime] sc-read-error status=");
        print_u64(status);
        print_str(b"\n");
        b"read-error".as_slice()
    })?;
    Ok(RuntimeStamp {
        binding,
        sample: RuntimeSample {
            sched_context,
            bound_us: read.bound_time_us,
            donated_us: read.donated_time_us,
        },
        at_100ns: monotonic_time_100ns(),
    })
}

/// Read at most one baseline and one final cumulative SC sample per admitted
/// request. An absent baseline never becomes a whole-request CPU attribution.
pub(crate) fn outer_runtime_sample(handler: &ExecNtHandler) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    for slot in 0..RUNTIME_ROWS {
        let Some(row) = (unsafe { (&*core::ptr::addr_of!(RUNTIME))[slot] }) else {
            continue;
        };
        if let Some(completion) = row.completion {
            let result = if let Some(baseline) = row.baseline_sample {
                match read_sched_runtime(handler, row.owner, row.badge) {
                    Ok(end) if end.at_100ns < baseline.at_100ns => {
                        Err(b"clock-regression".as_slice())
                    }
                    Ok(end) if end.binding != baseline.binding => {
                        Err(b"changed-binding".as_slice())
                    }
                    Ok(end) => match nt_hosted_runtime::classify_runtime_delta(
                        Some(baseline.sample),
                        Some(end.sample),
                    ) {
                        nt_hosted_runtime::RootRuntimeDelta::Classified {
                            bound_us,
                            donated_us,
                        } => Ok((bound_us, donated_us, end)),
                        nt_hosted_runtime::RootRuntimeDelta::ChangedContext => {
                            Err(b"changed-context".as_slice())
                        }
                        nt_hosted_runtime::RootRuntimeDelta::CounterRegression => {
                            Err(b"counter-regression".as_slice())
                        }
                        nt_hosted_runtime::RootRuntimeDelta::Unavailable => {
                            Err(b"unavailable".as_slice())
                        }
                    },
                    Err(reason) => Err(reason),
                }
            } else {
                Err(row.baseline_failure.unwrap_or(b"missing-baseline"))
            };
            print_str(b"[start-menu-runtime] phase=final pi/pgen/tid/tgen/request-dispatch/request-to-position-ms/baseline-delay-ms/position-to-final-ms/covered-ms/sc/bound-us/donated-us/reason=");
            for value in [
                row.owner.process_index as u64,
                row.owner.process_generation,
                row.owner.thread_id,
                row.owner.thread_generation,
                row.request_dispatch_id,
                completion.elapsed_100ns / 10_000,
            ] {
                print_u64(value);
                print_str(b"/");
            }
            match (row.baseline_sample, result) {
                (Some(start), Ok((bound_us, donated_us, end))) => {
                    print_u64(start.at_100ns.saturating_sub(completion.request_at_100ns) / 10_000);
                    print_str(b"/");
                    print_u64(end.at_100ns.saturating_sub(completion.position_at_100ns) / 10_000);
                    print_str(b"/");
                    print_u64(end.at_100ns.saturating_sub(start.at_100ns) / 10_000);
                    print_str(b"/");
                    print_u64(start.sample.sched_context);
                    print_str(b"/");
                    print_u64(bound_us);
                    print_str(b"/");
                    print_u64(donated_us);
                    print_str(b"/classified\n");
                }
                (_, Err(reason)) => {
                    print_str(b"0/0/0/0/0/0/");
                    print_str(reason);
                    print_str(b"\n");
                }
                _ => {}
            }
            unsafe {
                (&mut *core::ptr::addr_of_mut!(RUNTIME))[slot] = None;
            }
        } else if !row.baseline_attempted {
            let sample = read_sched_runtime(handler, row.owner, row.badge);
            let current = unsafe { &mut (&mut *core::ptr::addr_of_mut!(RUNTIME))[slot] };
            if let Some(current) = current.as_mut().filter(|current| {
                current.owner == row.owner && current.request_dispatch_id == row.request_dispatch_id
            }) {
                current.baseline_attempted = true;
                current.baseline_failure = sample.as_ref().err().copied();
                current.baseline_sample = sample.ok();
            }
        }
    }
}

pub(crate) fn copied_back_request(
    handler: &ExecNtHandler,
    pi: usize,
    tid: u64,
    badge: u64,
    source_hwnd: u64,
    dispatch_id: u64,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let Some(owner) = handler.observed_span_owner(pi, tid, badge) else {
        return;
    };
    let now = monotonic_time_100ns();
    let Some(request) = StartMenuRequest::from_copied_back_message(
        owner,
        source_hwnd,
        nt_hosted_runtime::OPEN_START_MENU_MESSAGE,
        dispatch_id,
        now,
        true,
    ) else {
        return;
    };
    if !unsafe { (&mut *core::ptr::addr_of_mut!(PHASES)).arm(request) } {
        return;
    }
    if let Some(slot) = unsafe {
        (&*core::ptr::addr_of!(RUNTIME))
            .iter()
            .position(Option::is_none)
    } {
        unsafe {
            (&mut *core::ptr::addr_of_mut!(RUNTIME))[slot] = Some(RuntimeRow {
                owner,
                badge,
                request_dispatch_id: dispatch_id,
                baseline_attempted: false,
                baseline_sample: None,
                baseline_failure: None,
                completion: None,
            });
        }
    }
    print_str(b"[start-menu-phase] request pi/pgen/tid/tgen/badge/hwnd/dispatch/now-100ns=");
    for (index, value) in [
        pi as u64,
        owner.process_generation,
        tid,
        owner.thread_generation,
        badge,
        source_hwnd,
        dispatch_id,
        now,
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            print_str(b"/");
        }
        print_u64(value);
    }
    print_str(b"\n");
}

/// A refusal receipt is bounded and only names a currently admitted Start request.
/// It reads no client state and does not mutate the window or callback lifetime.
pub(crate) fn position_refusal(
    pi: usize,
    tid: u64,
    badge: u64,
    dispatch_id: u64,
    reason: &'static [u8],
) {
    if !crate::serial_records::is_root_executor()
        || !unsafe {
            (&*core::ptr::addr_of!(RUNTIME))
                .iter()
                .flatten()
                .any(|row| {
                    row.owner.process_index == pi
                        && row.owner.thread_id == tid
                        && row.badge == badge
                        && row.completion.is_none()
                })
        }
        || POSITION_REFUSALS.fetch_add(1, Ordering::Relaxed) >= 24
    {
        return;
    }
    print_str(b"[start-menu-phase] refusal pi/tid/badge/dispatch/reason=");
    for value in [pi as u64, tid, badge, dispatch_id] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(reason);
    print_str(b"\n");
}

pub(crate) fn positioned_window(
    handler: &ExecNtHandler,
    logical_caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    pi: usize,
    tid: u64,
    badge: u64,
    positioned_hwnd: u64,
    dispatch_id: u64,
    completion: StartMenuPositionCompletion,
) {
    if !crate::serial_records::is_root_executor() {
        return;
    }
    let Some(caller) = logical_caller else {
        position_refusal(pi, tid, badge, dispatch_id, b"missing-logical-caller");
        return;
    };
    if caller.pi() != pi
        || u64::from(caller.thread().thread_id()) != tid
        || caller.badge() != badge
        || !handler.validate_provider_logical_caller(caller)
        || handler.capture_process_identity(pi) != Some(caller.process())
    {
        position_refusal(pi, tid, badge, dispatch_id, b"changed-logical-caller");
        return;
    }
    let Some(owner) = handler.observed_span_owner(pi, tid, badge) else {
        position_refusal(pi, tid, badge, dispatch_id, b"missing-exact-owner");
        return;
    };
    if caller.process().generation
        != nt_user_host::process_identity::ProcessGeneration::Hosted(owner.process_generation)
        || caller.thread().generation() != owner.thread_generation
    {
        position_refusal(pi, tid, badge, dispatch_id, b"changed-owner-generation");
        return;
    }
    let at_100ns = monotonic_time_100ns();
    let Some(observation) = (unsafe {
        (&mut *core::ptr::addr_of_mut!(PHASES)).observe_position(StartMenuPositionEvent {
            owner,
            positioned_hwnd,
            position_dispatch_id: dispatch_id,
            at_100ns,
            completion,
        })
    }) else {
        if matches!(
            completion,
            StartMenuPositionCompletion::SettledRetained { .. }
        ) {
            position_refusal(pi, tid, badge, dispatch_id, b"retained-phase-refused");
        } else if matches!(
            completion,
            StartMenuPositionCompletion::SettledImmediate { .. }
        ) {
            position_refusal(pi, tid, badge, dispatch_id, b"immediate-phase-refused");
        }
        return;
    };
    if let Some(row) = unsafe {
        (&mut *core::ptr::addr_of_mut!(RUNTIME))
            .iter_mut()
            .flatten()
            .find(|row| {
                row.owner == owner && row.request_dispatch_id == observation.request_dispatch_id
            })
    } {
        row.completion = Some(observation);
    }
    print_str(b"[start-menu-phase] position pi/pgen/tid/tgen/source-hwnd/positioned-hwnd/request-dispatch/position-dispatch/request-100ns/position-100ns/elapsed-ms=");
    for (index, value) in [
        pi as u64,
        owner.process_generation,
        tid,
        owner.thread_generation,
        observation.source_hwnd,
        positioned_hwnd,
        observation.request_dispatch_id,
        dispatch_id,
        observation.request_at_100ns,
        observation.position_at_100ns,
        observation.elapsed_100ns / 10_000,
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            print_str(b"/");
        }
        print_u64(value);
    }
    print_str(b"\n");
}
