//! Shared receiver routing for a currently entered component invocation.

use super::shared_ingress::owner::runtime;
use super::file_pump_diagnostic::{note_nested_progress, Stage, StageScope};
use super::nested_root_progress::{
    nested_root_progress_pass, NestedProgressHost, NestedRootProgress, NestedRootStop,
};
use super::*;
use nt_component_suspension::{
    InlineIrqCheckpoint, InlineIrqCheckpointError, InlineIrqCheckpointMismatch,
    InlineIrqCheckpointObservation, IngressExecutionOwner, NestedFileWorkPath,
    nested_file_work_path,
};
use nt_component_suspension::peer_registry::PeerRoute;

#[path = "autonomous_continuation.rs"]
mod autonomous_continuation;
pub(crate) use autonomous_continuation::{
    autonomous_continuation_next_deadline, autonomous_continuation_wake_due,
    autonomous_continuation_due, autonomous_continuation_parent_current,
    autonomous_continuation_parent_due, autonomous_continuation_parent_turn,
    autonomous_continuation_parent_fenced, autonomous_root_chain_fenced,
    redrive_autonomous_continuation, redrive_autonomous_roots,
};

// Counts only entered receive scopes and observed IRQ notifications. Periodic census reads these
// atomics without walking the hosted ingress table or changing receive ownership.
static ACTIVE_IRP_RECEIVES: AtomicU64 = AtomicU64::new(0);
static ACTIVE_SYSCALL_RECEIVES: AtomicU64 = AtomicU64::new(0);
static ACTIVE_RETAINED_SEH_RECEIVES: AtomicU64 = AtomicU64::new(0);
static HOOK_NESTED_RETURN_PROBES: AtomicU64 = AtomicU64::new(0);
static NESTED_REGISTRY_WAKE_GAP_TRACE_N: AtomicU64 = AtomicU64::new(0);
static INLINE_SOURCE_WORK_TRACE_N: AtomicU64 = AtomicU64::new(0);
static CONFINED_SERVICE_WAIT_TRACE_N: AtomicU64 = AtomicU64::new(0);
static PARKED_DISPATCH_PREFLIGHT_TRACE_N: [AtomicU64; 64] =
    [const { AtomicU64::new(0) }; 64];
static ENCLOSED_ACK_CHECKPOINTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// Read-only evidence for an ACK that arrives while a nested receive still owns its frame.
/// A copied ACK is not permission to adopt a Call or resume the service wait.
unsafe fn trace_enclosed_ack_checkpoint(
    checkpoint: usize, ch: &PumpChannel, route: PeerRoute,
) {
    if !PumpReceiveScope::enclosed() || ch.caps.kind != ReqKind::Irp
        || !(ch.caps.parked_dispatch_yield || ch.caps.nested_acknowledged_wait_yield) { return; }
    let Ok(dispatch) = runtime::dispatch(route) else { return };
    let Ok(Some((reply, token))) =
        runtime::acknowledged_service_wait_identity(route, dispatch) else { return };
    let sample = ENCLOSED_ACK_CHECKPOINTS[checkpoint].fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    let witness = runtime::service_wait_page_holder_witness(route, dispatch, reply, token);
    crate::print_str(b"[enclosed-ack-checkpoint] stage/sample/route/lane/gen/epoch/reply/token/channel-reply/current-reply/parked-cap/nested-cap/rows/phase/resumable/next/readiness=");
    for value in [checkpoint as u64, sample, route.badge(),
        u64::from(dispatch.lane().index), dispatch.lane().generation, dispatch.epoch(),
        reply, token, ch.reply_cap, runtime::current_reply(route).ok().unwrap_or(0),
        u64::from(ch.caps.parked_dispatch_yield),
        u64::from(ch.caps.nested_acknowledged_wait_yield), witness.exact_rows, witness.phase,
        witness.can_resume.map_or(2, u64::from), witness.next_call.map_or(2, u64::from),
        u64::from(witness.readiness as u8)] {
        crate::print_str(b"/"); crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

/// Observation only: this pump's provider is parked in its own service Call, the pump took no
/// yield, and its inline child pass could not progress. Root stays in this receive until
/// that service settles, so name the dispatch and the yield capabilities it was entered with.
unsafe fn trace_confined_service_wait(ch: &PumpChannel, route: PeerRoute) {
    let Ok(dispatch) = runtime::dispatch(route) else { return };
    let Ok(Some((reply, token))) = runtime::parked_service_wait_identity(route, dispatch) else {
        return;
    };
    let sample = CONFINED_SERVICE_WAIT_TRACE_N.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 8 && !sample.is_power_of_two() { return; }
    let [dispatch_id, ssn, callback_depth] = crate::win32k_glue::confined_pump_dispatch_trace();
    crate::print_str(b"[pump-service-wait-confined] sample/lane/lane-gen/epoch/reply/token/client-pi/kernel-caller/receive-yield-cap/nested-service-yield-cap/source-ready/dispatch/ssn/callback-depth=");
    for value in [sample, u64::from(dispatch.lane().index), dispatch.lane().generation,
        dispatch.epoch(), reply, token, ch.client_pi, u64::from(ch.kernel_caller.is_some()),
        u64::from(ch.caps.hosted_receive_yield), u64::from(ch.caps.nested_service_wait_yield),
        u64::from(crate::driver_launch::nested_win32k_source_work_ready()),
        dispatch_id, ssn, callback_depth] {
        crate::print_str(b"/");
        crate::print_hex_u64(value);
    }
    crate::print_str(b"\n");
}

/// Observation only: a nested physical Receive bypasses the root's outer
/// preflight, so retain evidence if a live registry retry is not covered.
fn trace_nested_registry_wake_gap(
    ch: &PumpChannel, route: PeerRoute, blocking: bool, clock: &mut nt_time::PhaseClock,
) {
    if !blocking { return; }
    let Some(deadline) = crate::registry_mutation_work::next_deadline() else { return; };
    let now = clock.now(|| crate::monotonic_time_100ns());
    if crate::LAST_REARM_AUTHORITY.covers(now, deadline)
        || NESTED_REGISTRY_WAKE_GAP_TRACE_N.fetch_add(1, Ordering::Relaxed) >= 16
    {
        return;
    }
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[nested-registry-wake-gap] route={:?} tcb={} now={} retry={} shot={}/{} last={}/{} irq={} pending={}",
        route, ch.tcb, now, deadline,
        u8::from(crate::LAST_REARM_AUTHORITY.is_armed()),
        crate::LAST_REARM_AUTHORITY.physical_wake_100ns(),
        crate::LAST_REARM_SOURCE.load(Ordering::Relaxed),
        crate::LAST_REARM_DEADLINE.load(Ordering::Relaxed),
        crate::DELAY_TIMER_IRQ_STATE.load(Ordering::Acquire),
        crate::DELAY_TIMER_TICKS_PENDING.load(Ordering::Acquire));
    sel4_rt::print_record(if record.overflowed() {
        b"[nested-registry-wake-gap] record-truncated\n"
    } else {
        record.bytes()
    });
}

fn trace_hook_nested_receive(stage: u64, ch: &PumpChannel, detail: u64) {
    if !crate::driver_launch::hosted_hook_port_waiting()
        || !crate::driver_launch::generic_file_pump_unsettled()
        || HOOK_NESTED_RETURN_PROBES.fetch_add(1, Ordering::Relaxed) >= 12
    { return; }
    crate::print_str(b"[hook-nested-receive] stage/tcb/reply/child-capable/file-pump/detail=");
    crate::print_u64(stage); crate::print_str(b"/");
    crate::print_u64(ch.tcb); crate::print_str(b"/");
    crate::print_u64(ch.reply_cap); crate::print_str(b"/");
    crate::print_u64(u64::from(ch.child_work_capable)); crate::print_str(b"/");
    crate::print_u64(u64::from(crate::driver_launch::generic_file_pump_unsettled()));
    crate::print_str(b"/"); crate::print_u64(detail); crate::print_str(b"\n");
}
const ACTIVE_IRP_SNAPSHOT_SLOTS: usize = 8;
const SNAPSHOT_CLAIMED: u64 = u64::MAX;
static NEXT_IRP_SNAPSHOT: AtomicU64 = AtomicU64::new(1);
static ACTIVE_IRP_SNAPSHOT_OVERFLOW: AtomicU64 = AtomicU64::new(0);

// The receive scope owns the shared mapping. Publish only copied numeric values so a periodic
// census never dereferences a component mapping after its scope or instance has retired.
struct ActiveIrpSnapshot {
    sequence: AtomicU64,
    domain: AtomicU64,
    cookie: AtomicU64,
    route: AtomicU64,
    tcb: AtomicU64,
    shared_va: AtomicU64,
    reply: AtomicU64,
    source_irp: AtomicU64,
    control_id: AtomicU64,
    major: AtomicU64,
    minor: AtomicU64,
}

impl ActiveIrpSnapshot {
    const fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            domain: AtomicU64::new(0),
            cookie: AtomicU64::new(0),
            route: AtomicU64::new(0),
            tcb: AtomicU64::new(0),
            shared_va: AtomicU64::new(0),
            reply: AtomicU64::new(0),
            source_irp: AtomicU64::new(0),
            control_id: AtomicU64::new(0),
            major: AtomicU64::new(0),
            minor: AtomicU64::new(0),
        }
    }
}

static ACTIVE_IRP_SNAPSHOTS: [ActiveIrpSnapshot; ACTIVE_IRP_SNAPSHOT_SLOTS] =
    [const { ActiveIrpSnapshot::new() }; ACTIVE_IRP_SNAPSHOT_SLOTS];

/// A root-owned service can select a diagnostic receipt while a PnP START receive is live.
/// The copied receive fields belong to this pump; no File, PnP, or wait-owner heap is read here.
pub(super) fn active_pnp_start_receive() -> bool {
    ACTIVE_IRP_SNAPSHOTS.iter().any(|slot| {
        let sequence = slot.sequence.load(Ordering::Acquire);
        sequence != 0 && sequence != SNAPSHOT_CLAIMED
            && slot.major.load(Ordering::Relaxed) == 27
            && slot.minor.load(Ordering::Relaxed) == 0
            && slot.sequence.load(Ordering::Acquire) == sequence
    })
}

// The nested Syscall receiver can hold the root service loop while timer notifications keep
// arriving. Copy the exact entered owner and count only non-timer arrivals. The periodic reader
// never follows a route, touches the shared mapping, or changes receive ownership.
const ACTIVE_SYSCALL_SNAPSHOT_SLOTS: usize = 8;
// Phase values in the serial census: 1 pump work, 2 physical wait, 3 hosted arrival,
// 4 Call arrival, 5 notification. Only phases 3 and 4 advance provider progress.
const SYSCALL_PHASE_PUMP_WORK: u64 = 1;
const SYSCALL_PHASE_PHYSICAL_WAIT: u64 = 2;
const SYSCALL_PHASE_HOSTED: u64 = 3;
const SYSCALL_PHASE_CALL: u64 = 4;
const SYSCALL_PHASE_NOTIFICATION: u64 = 5;
static NEXT_SYSCALL_SNAPSHOT: AtomicU64 = AtomicU64::new(1);
static ACTIVE_SYSCALL_SNAPSHOT_OVERFLOW: AtomicU64 = AtomicU64::new(0);
static STALE_SYSCALL_TCB_DEBUG_SAMPLES: AtomicU64 = AtomicU64::new(0);

struct ActiveSyscallSnapshot {
    sequence: AtomicU64,
    observation_epoch: AtomicU64,
    started_100ns: AtomicU64,
    domain: AtomicU64,
    cookie: AtomicU64,
    route: AtomicU64,
    route_domain: AtomicU64,
    route_generation: AtomicU64,
    lane_index: AtomicU64,
    lane_generation: AtomicU64,
    tcb: AtomicU64,
    reply: AtomicU64,
    ssn: AtomicU64,
    client_pi: AtomicU64,
    client_generation: AtomicU64,
    provider_arrivals: AtomicU64,
    last_provider_at_100ns: AtomicU64,
    last_arrival_kind: AtomicU64,
    last_arrival_route: AtomicU64,
    last_arrival_reply: AtomicU64,
    last_arrival_info: AtomicU64,
    phase: AtomicU64,
    last_transition_at_100ns: AtomicU64,
    reply_binding: AtomicU64,
    last_binding_at_100ns: AtomicU64,
    notification_badge: AtomicU64,
    notification_info: AtomicU64,
    notification_timer_probe: AtomicU64,
    notification_at_100ns: AtomicU64,
    debugged_sequence: AtomicU64,
}

impl ActiveSyscallSnapshot {
    const fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            observation_epoch: AtomicU64::new(0),
            started_100ns: AtomicU64::new(0),
            domain: AtomicU64::new(0),
            cookie: AtomicU64::new(0),
            route: AtomicU64::new(0),
            route_domain: AtomicU64::new(0),
            route_generation: AtomicU64::new(0),
            lane_index: AtomicU64::new(0),
            lane_generation: AtomicU64::new(0),
            tcb: AtomicU64::new(0),
            reply: AtomicU64::new(0),
            ssn: AtomicU64::new(0),
            client_pi: AtomicU64::new(0),
            client_generation: AtomicU64::new(0),
            provider_arrivals: AtomicU64::new(0),
            last_provider_at_100ns: AtomicU64::new(0),
            last_arrival_kind: AtomicU64::new(0),
            last_arrival_route: AtomicU64::new(0),
            last_arrival_reply: AtomicU64::new(0),
            last_arrival_info: AtomicU64::new(0),
            phase: AtomicU64::new(0),
            last_transition_at_100ns: AtomicU64::new(0),
            reply_binding: AtomicU64::new(0),
            last_binding_at_100ns: AtomicU64::new(0),
            notification_badge: AtomicU64::new(0),
            notification_info: AtomicU64::new(0),
            notification_timer_probe: AtomicU64::new(0),
            notification_at_100ns: AtomicU64::new(0),
            debugged_sequence: AtomicU64::new(0),
        }
    }

    // Only the entered receive scope writes this slot. An odd epoch means a pair of diagnostic
    // fields is being replaced; readers skip it rather than reporting a mixed observation.
    fn begin_update(&self) { self.observation_epoch.fetch_add(1, Ordering::AcqRel); }
    fn end_update(&self) { self.observation_epoch.fetch_add(1, Ordering::Release); }
}

static ACTIVE_SYSCALL_SNAPSHOTS: [ActiveSyscallSnapshot; ACTIVE_SYSCALL_SNAPSHOT_SLOTS] =
    [const { ActiveSyscallSnapshot::new() }; ACTIVE_SYSCALL_SNAPSHOT_SLOTS];

fn capture_active_syscall_snapshot(ch: &PumpChannel, route: PeerRoute) -> Option<(usize, u64)> {
    let sequence = NEXT_SYSCALL_SNAPSHOT.fetch_add(1, Ordering::Relaxed);
    if sequence == 0 || sequence == SNAPSHOT_CLAIMED {
        ACTIVE_SYSCALL_SNAPSHOT_OVERFLOW.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let Some((index, slot)) = ACTIVE_SYSCALL_SNAPSHOTS.iter().enumerate().find(|(_, slot)| {
        slot.sequence.compare_exchange(0, SNAPSHOT_CLAIMED,
            Ordering::AcqRel, Ordering::Relaxed).is_ok()
    }) else {
        ACTIVE_SYSCALL_SNAPSHOT_OVERFLOW.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let domain = ch.physical_domain;
    slot.started_100ns.store(crate::monotonic_time_100ns(), Ordering::Relaxed);
    slot.domain.store(domain.map_or(0, |id| id.domain_id.raw()), Ordering::Relaxed);
    slot.cookie.store(domain.map_or(0, |id| id.cookie), Ordering::Relaxed);
    slot.route.store(route.badge(), Ordering::Relaxed);
    let route_identity = route.identity();
    slot.route_domain.store(route_identity.domain, Ordering::Relaxed);
    slot.route_generation.store(route_identity.domain_generation, Ordering::Relaxed);
    slot.lane_index.store(route_identity.lane.index as u64, Ordering::Relaxed);
    slot.lane_generation.store(route_identity.lane.generation, Ordering::Relaxed);
    slot.tcb.store(ch.tcb, Ordering::Relaxed);
    slot.reply.store(unsafe { runtime::current_reply(route).unwrap_or(0) }, Ordering::Relaxed);
    slot.ssn.store(if ch.shared_va == 0 { 0 } else {
        unsafe { core::ptr::read_volatile((ch.shared_va + crate::win32k_subsystem::SH_REQ_SSN) as *const u64) }
    }, Ordering::Relaxed);
    slot.client_pi.store(ch.client_pi, Ordering::Relaxed);
    slot.client_generation.store(ch.client_generation, Ordering::Relaxed);
    slot.provider_arrivals.store(0, Ordering::Relaxed);
    slot.last_provider_at_100ns.store(0, Ordering::Relaxed);
    slot.last_arrival_kind.store(0, Ordering::Relaxed);
    slot.last_arrival_route.store(0, Ordering::Relaxed);
    slot.last_arrival_reply.store(0, Ordering::Relaxed);
    slot.last_arrival_info.store(0, Ordering::Relaxed);
    slot.observation_epoch.store(0, Ordering::Relaxed);
    slot.phase.store(SYSCALL_PHASE_PUMP_WORK, Ordering::Relaxed);
    slot.last_transition_at_100ns.store(slot.started_100ns.load(Ordering::Relaxed), Ordering::Relaxed);
    slot.reply_binding.store(0, Ordering::Relaxed);
    slot.last_binding_at_100ns.store(0, Ordering::Relaxed);
    slot.notification_badge.store(0, Ordering::Relaxed);
    slot.notification_info.store(0, Ordering::Relaxed);
    slot.notification_timer_probe.store(0, Ordering::Relaxed);
    slot.notification_at_100ns.store(0, Ordering::Relaxed);
    slot.debugged_sequence.store(0, Ordering::Relaxed);
    slot.sequence.store(sequence, Ordering::Release);
    Some((index, sequence))
}

pub(super) fn print_active_syscall_receive_census() {
    for (index, slot) in ACTIVE_SYSCALL_SNAPSHOTS.iter().enumerate() {
        let sequence = slot.sequence.load(Ordering::Acquire);
        if sequence == 0 || sequence == SNAPSHOT_CLAIMED { continue; }
        let epoch = slot.observation_epoch.load(Ordering::Acquire);
        if epoch & 1 != 0 { continue; }
        let values = [
            slot.started_100ns.load(Ordering::Relaxed),
            slot.domain.load(Ordering::Relaxed), slot.cookie.load(Ordering::Relaxed),
            slot.route.load(Ordering::Relaxed),
            slot.route_domain.load(Ordering::Relaxed),
            slot.route_generation.load(Ordering::Relaxed),
            slot.lane_index.load(Ordering::Relaxed),
            slot.lane_generation.load(Ordering::Relaxed),
            slot.tcb.load(Ordering::Relaxed),
            slot.reply.load(Ordering::Relaxed), slot.ssn.load(Ordering::Relaxed),
            slot.client_pi.load(Ordering::Relaxed),
            slot.client_generation.load(Ordering::Relaxed),
            slot.provider_arrivals.load(Ordering::Relaxed),
            slot.last_provider_at_100ns.load(Ordering::Relaxed),
            slot.phase.load(Ordering::Relaxed),
            slot.last_transition_at_100ns.load(Ordering::Relaxed),
            slot.reply_binding.load(Ordering::Relaxed),
            slot.last_binding_at_100ns.load(Ordering::Relaxed),
            slot.notification_badge.load(Ordering::Relaxed),
            slot.notification_info.load(Ordering::Relaxed),
            slot.notification_timer_probe.load(Ordering::Relaxed),
            slot.notification_at_100ns.load(Ordering::Relaxed),
        ];
        let arrival = [
            slot.last_arrival_kind.load(Ordering::Relaxed),
            slot.last_arrival_route.load(Ordering::Relaxed),
            slot.last_arrival_reply.load(Ordering::Relaxed),
            slot.last_arrival_info.load(Ordering::Relaxed),
        ];
        core::sync::atomic::fence(Ordering::Acquire);
        if slot.observation_epoch.load(Ordering::Acquire) != epoch { continue; }
        if slot.sequence.load(Ordering::Acquire) != sequence { continue; }
        crate::print_str(b"[pump-active-syscall] slot/sequence/start-100ns/domain/cookie/route/route-domain/route-gen/lane/lane-gen/tcb/reply/ssn/client-pi/client-gen/provider-arrivals/last-provider-100ns/phase/last-transition-100ns/pre-recv-reply-binding/pre-recv-binding-sampled-100ns/notification-badge/info/timer-probe/at-100ns=");
        crate::print_u64(index as u64);
        crate::print_str(b"/"); crate::print_u64(sequence);
        for value in values {
            crate::print_str(b"/"); crate::print_u64(value);
        }
        crate::print_str(b"\n");
        crate::print_str(b"[pump-last-provider-arrival] kind/route/reply/info=");
        crate::print_u64(arrival[0]);
        crate::print_str(b"/"); crate::print_u64(arrival[1]);
        crate::print_str(b"/"); crate::print_u64(arrival[2]);
        crate::print_str(b"/"); crate::print_u64(arrival[3]);
        crate::print_str(b"\n");
        let last_provider = values[14].max(values[0]);
        let now = crate::monotonic_time_100ns();
        if values[8] != 0 && values[9] != 0
            && now.saturating_sub(last_provider) >= 300_000_000
            && slot.sequence.load(Ordering::Acquire) == sequence
            && slot.debugged_sequence.compare_exchange(
                0, sequence, Ordering::AcqRel, Ordering::Relaxed,
            ).is_ok()
            && STALE_SYSCALL_TCB_DEBUG_SAMPLES.fetch_add(1, Ordering::Relaxed) < 8
        {
            // The microkernel query overwrites IPC MRs. Preserve the in-flight
            // message; this is an observation, never authority to reuse Reply.
            let _saved = unsafe { crate::ipc_message::SavedMessageBuffer::capture() };
            if slot.sequence.load(Ordering::Acquire) != sequence { continue; }
            unsafe {
                crate::win32k_glue::trace_hosted_tcb_debug_state(
                    b"pump-stale-provider", values[8], values[9],
                );
                if let Some(client_tcb) = crate::win32k_glue::active_callback_client_tcb(
                    values[11], values[6], values[7],
                ) {
                    crate::service_sec_image::trace_stale_suspension_frames(values[6], values[7]);
                    crate::win32k_glue::trace_stale_callback_chain(
                        values[11], values[6], values[7],
                    );
                    crate::win32k_glue::trace_hosted_tcb_debug_state(
                        b"pump-stale-client", client_tcb, 0,
                    );
                }
            }
        }
    }
    let overflow = ACTIVE_SYSCALL_SNAPSHOT_OVERFLOW.load(Ordering::Relaxed);
    if overflow != 0 {
        crate::print_str(b"[pump-active-syscall] snapshot-overflow=");
        crate::print_u64(overflow);
        crate::print_str(b"\n");
    }
}

fn capture_active_irp_snapshot(ch: &PumpChannel, route: PeerRoute) -> Option<(usize, u64)> {
    let sequence = NEXT_IRP_SNAPSHOT.fetch_add(1, Ordering::Relaxed);
    if sequence == 0 || sequence == SNAPSHOT_CLAIMED {
        ACTIVE_IRP_SNAPSHOT_OVERFLOW.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let Some((index, slot)) = ACTIVE_IRP_SNAPSHOTS.iter().enumerate().find(|(_, slot)| {
        slot.sequence.compare_exchange(0, SNAPSHOT_CLAIMED,
            Ordering::AcqRel, Ordering::Relaxed).is_ok()
    }) else {
        ACTIVE_IRP_SNAPSHOT_OVERFLOW.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let domain = ch.physical_domain;
    slot.domain.store(domain.map_or(0, |id| id.domain_id.raw()), Ordering::Relaxed);
    slot.cookie.store(domain.map_or(0, |id| id.cookie), Ordering::Relaxed);
    slot.route.store(route.badge(), Ordering::Relaxed);
    slot.tcb.store(ch.tcb, Ordering::Relaxed);
    slot.shared_va.store(ch.shared_va, Ordering::Relaxed);
    slot.reply.store(unsafe { runtime::current_reply(route).unwrap_or(0) }, Ordering::Relaxed);
    if ch.shared_va != 0 {
        let read = |offset| unsafe { core::ptr::read_volatile((ch.shared_va + offset) as *const u64) };
        slot.source_irp.store(read(crate::driver_launch::SH_ACTIVE_IRP), Ordering::Relaxed);
        slot.control_id.store(read(crate::driver_launch::SH_REQ_CONTROL_ID), Ordering::Relaxed);
        slot.major.store(read(crate::driver_launch::SH_REQ_MAJOR), Ordering::Relaxed);
        slot.minor.store(read(crate::driver_launch::SH_REQ_MINOR), Ordering::Relaxed);
    }
    slot.sequence.store(sequence, Ordering::Release);
    Some((index, sequence))
}

pub(super) fn print_active_irp_receive_census() {
    for (index, slot) in ACTIVE_IRP_SNAPSHOTS.iter().enumerate() {
        let sequence = slot.sequence.load(Ordering::Acquire);
        if sequence == 0 || sequence == SNAPSHOT_CLAIMED { continue; }
        let values = [
            slot.domain.load(Ordering::Relaxed), slot.cookie.load(Ordering::Relaxed),
            slot.route.load(Ordering::Relaxed), slot.tcb.load(Ordering::Relaxed),
            slot.shared_va.load(Ordering::Relaxed), slot.reply.load(Ordering::Relaxed),
            slot.source_irp.load(Ordering::Relaxed), slot.control_id.load(Ordering::Relaxed),
            slot.major.load(Ordering::Relaxed), slot.minor.load(Ordering::Relaxed),
        ];
        if slot.sequence.load(Ordering::Acquire) != sequence { continue; }
        crate::print_str(b"[pump-active-irp] slot/sequence/domain/cookie/route/tcb/shared/reply/source-irp/control-id/major/minor=");
        crate::print_u64(index as u64);
        crate::print_str(b"/"); crate::print_u64(sequence);
        for value in values {
            crate::print_str(b"/"); crate::print_u64(value);
        }
        crate::print_str(b"\n");
    }
    let overflow = ACTIVE_IRP_SNAPSHOT_OVERFLOW.load(Ordering::Relaxed);
    if overflow != 0 {
        crate::print_str(b"[pump-active-irp] snapshot-overflow=");
        crate::print_u64(overflow);
        crate::print_str(b"\n");
    }
}
static IRQ_IRP_RECEIVES: AtomicU64 = AtomicU64::new(0);
static IRQ_SYSCALL_RECEIVES: AtomicU64 = AtomicU64::new(0);
static IRQ_RETAINED_SEH_RECEIVES: AtomicU64 = AtomicU64::new(0);
// Route-scoped File READ/WRITE receive observations. The physical transport and retained File IRP
// are checked at the point of measurement; these counters are never used to make a routing choice.
static FILE_RECEIVE_CALLS: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_TICKS: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_HOSTED: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_CALL: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_TIMER: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_OTHER_NOTIFICATION: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_ERROR: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_SCHEDULER_YIELD: AtomicU64 = AtomicU64::new(0);
static FILE_RECEIVE_AUTONOMOUS: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_RECEIVE_TRACE: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_RECEIVE_EVENTS: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_AUTONOMOUS_EVENTS: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_AFTER_AUTONOMOUS_TRACE: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_AFTER_AUTONOMOUS_SELECT: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_FOLD_EVENTS: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_PARENT_MESSAGES: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_LAST_PARENT_INFO: AtomicU64 = AtomicU64::new(0);
static PS_CREATE_LAST_PARENT_OP: AtomicU64 = AtomicU64::new(0);

pub(super) fn begin_ps_create_receive_trace() {
    PS_CREATE_RECEIVE_TRACE.store(1, Ordering::Relaxed);
    PS_CREATE_RECEIVE_EVENTS.store(0, Ordering::Relaxed);
    PS_CREATE_AUTONOMOUS_EVENTS.store(0, Ordering::Relaxed);
    PS_CREATE_AFTER_AUTONOMOUS_TRACE.store(0, Ordering::Relaxed);
    PS_CREATE_AFTER_AUTONOMOUS_SELECT.store(0, Ordering::Relaxed);
    PS_CREATE_FOLD_EVENTS.store(0, Ordering::Relaxed);
    PS_CREATE_PARENT_MESSAGES.store(0, Ordering::Relaxed);
    PS_CREATE_LAST_PARENT_INFO.store(0, Ordering::Relaxed);
    PS_CREATE_LAST_PARENT_OP.store(0, Ordering::Relaxed);
}

pub(super) fn ps_create_parent_progress() -> (u64, u64, u64) {
    (
        PS_CREATE_PARENT_MESSAGES.load(Ordering::Relaxed),
        PS_CREATE_LAST_PARENT_INFO.load(Ordering::Relaxed),
        PS_CREATE_LAST_PARENT_OP.load(Ordering::Relaxed),
    )
}

pub(super) fn trace_ps_create_event(stage: &[u8], route: PeerRoute, reply: u64, info: u64) {
    if PS_CREATE_RECEIVE_TRACE.load(Ordering::Relaxed) == 0 {
        return;
    }
    let counter = if stage.starts_with(b"autonomous-") {
        &PS_CREATE_AUTONOMOUS_EVENTS
    } else if stage.starts_with(b"fold-") {
        &PS_CREATE_FOLD_EVENTS
    } else {
        &PS_CREATE_RECEIVE_EVENTS
    };
    let sequence = counter.fetch_add(1, Ordering::Relaxed) + 1;
    let initial = if stage.starts_with(b"autonomous-") || stage.starts_with(b"fold-") {
        32
    } else {
        8
    };
    if sequence > initial && !sequence.is_power_of_two() {
        return;
    }
    crate::print_str(b"[ps-create-event] #");
    crate::print_u64(sequence);
    crate::print_str(b" stage=");
    crate::print_str(stage);
    crate::print_str(b" route=");
    crate::print_u64(route.badge());
    crate::print_str(b" reply=");
    crate::print_u64(reply);
    crate::print_str(b" label=");
    crate::print_u64(info >> 12);
    crate::print_str(b"\n");
}

fn trace_ps_create_receive(ch: &PumpChannel, stage: &[u8], route: Option<PeerRoute>) {
    let sequence = PS_CREATE_RECEIVE_TRACE.load(Ordering::Relaxed);
    if sequence == 0 {
        return;
    }
    let (prefix, ordinal) = if sequence <= 64 {
        PS_CREATE_RECEIVE_TRACE.store(sequence + 1, Ordering::Relaxed);
        (&b"[ps-create-receive] #"[..], sequence)
    } else {
        let after = PS_CREATE_AFTER_AUTONOMOUS_TRACE.load(Ordering::Relaxed);
        if after == 0 {
            return;
        }
        PS_CREATE_AFTER_AUTONOMOUS_TRACE.store(after + 1, Ordering::Relaxed);
        if after > 48 && !after.is_power_of_two() {
            return;
        }
        (&b"[ps-create-after-autonomous] #"[..], after)
    };
    crate::print_str(prefix);
    crate::print_u64(ordinal);
    crate::print_str(b" stage=");
    crate::print_str(stage);
    crate::print_str(b" tcb=");
    crate::print_u64(ch.tcb);
    crate::print_str(b" route=");
    crate::print_u64(route.map_or(0, |route| route.badge()));
    crate::print_str(b"\n");
}

struct ReceiveCensusScope {
    kind: ReqKind,
    retained_seh: bool,
    irp_snapshot: Option<(usize, u64)>,
    syscall_snapshot: Option<(usize, u64)>,
}

impl ReceiveCensusScope {
    fn enter(ch: &PumpChannel, route: PeerRoute, retained_seh: bool) -> Self {
        let kind = ch.caps.kind;
        let irp_snapshot = if kind == ReqKind::Irp {
            capture_active_irp_snapshot(ch, route)
        } else { None };
        let syscall_snapshot = if kind == ReqKind::Syscall {
            capture_active_syscall_snapshot(ch, route)
        } else { None };
        match kind {
            ReqKind::Irp => { ACTIVE_IRP_RECEIVES.fetch_add(1, Ordering::Relaxed); }
            ReqKind::Syscall => { ACTIVE_SYSCALL_RECEIVES.fetch_add(1, Ordering::Relaxed); }
        }
        if retained_seh {
            ACTIVE_RETAINED_SEH_RECEIVES.fetch_add(1, Ordering::Relaxed);
        }
        Self { kind, retained_seh, irp_snapshot, syscall_snapshot }
    }
}

fn record_active_syscall_provider_arrival(
    scope: &ReceiveCensusScope, kind: u64, route: u64, reply: u64, info: u64,
    clock: &mut nt_time::PhaseClock,
) {
    let Some((index, sequence)) = scope.syscall_snapshot else { return; };
    let slot = &ACTIVE_SYSCALL_SNAPSHOTS[index];
    if slot.sequence.load(Ordering::Acquire) != sequence { return; }
    slot.begin_update();
    slot.provider_arrivals.fetch_add(1, Ordering::Relaxed);
    slot.last_provider_at_100ns.store(
        clock.now(|| crate::monotonic_time_100ns()), Ordering::Relaxed);
    slot.last_arrival_kind.store(kind, Ordering::Relaxed);
    slot.last_arrival_route.store(route, Ordering::Relaxed);
    slot.last_arrival_reply.store(reply, Ordering::Relaxed);
    slot.last_arrival_info.store(info, Ordering::Relaxed);
    slot.end_update();
}

fn record_active_syscall_notification(
    scope: &ReceiveCensusScope, badge: u64, info: u64, timer_probe: bool,
    clock: &mut nt_time::PhaseClock,
) {
    let Some((index, sequence)) = scope.syscall_snapshot else { return; };
    let slot = &ACTIVE_SYSCALL_SNAPSHOTS[index];
    if slot.sequence.load(Ordering::Acquire) != sequence { return; }
    slot.begin_update();
    slot.notification_badge.store(badge, Ordering::Relaxed);
    slot.notification_info.store(info, Ordering::Relaxed);
    slot.notification_timer_probe.store(u64::from(timer_probe), Ordering::Relaxed);
    slot.notification_at_100ns.store(
        clock.now(|| crate::monotonic_time_100ns()), Ordering::Relaxed);
    slot.end_update();
}

fn record_active_syscall_transition(
    scope: &ReceiveCensusScope, phase: u64, clock: &mut nt_time::PhaseClock,
) {
    let Some((index, sequence)) = scope.syscall_snapshot else { return; };
    let slot = &ACTIVE_SYSCALL_SNAPSHOTS[index];
    if slot.sequence.load(Ordering::Acquire) != sequence { return; }
    if slot.phase.load(Ordering::Relaxed) == phase { return; }
    slot.begin_update();
    slot.last_transition_at_100ns.store(
        clock.now(|| crate::monotonic_time_100ns()), Ordering::Relaxed);
    slot.phase.store(phase, Ordering::Release);
    slot.end_update();
}

fn record_active_syscall_physical_owner(
    scope: &ReceiveCensusScope, route: PeerRoute, tcb: u64, clock: &mut nt_time::PhaseClock,
) {
    let Some((index, sequence)) = scope.syscall_snapshot else { return; };
    let slot = &ACTIVE_SYSCALL_SNAPSHOTS[index];
    if slot.sequence.load(Ordering::Acquire) != sequence { return; }
    let now = clock.now(|| crate::monotonic_time_100ns());
    let last = slot.last_binding_at_100ns.load(Ordering::Relaxed);
    // This samples the binding before Recv; Recv can change it while blocked. The kernel query
    // can be expensive, so refresh at most once per five seconds and print the sample's age.
    if last != 0 && now.wrapping_sub(last) < 50_000_000 { return; }
    let route_identity = route.identity();
    let route_domain = slot.route_domain.load(Ordering::Relaxed);
    let route_generation = slot.route_generation.load(Ordering::Relaxed);
    let lane_index = slot.lane_index.load(Ordering::Relaxed);
    let lane_generation = slot.lane_generation.load(Ordering::Relaxed);
    let reply = slot.reply.load(Ordering::Relaxed);
    let observation = if slot.route.load(Ordering::Relaxed) != route.badge()
        || route_identity.domain != route_domain
        || route_identity.domain_generation != route_generation
        || route_identity.lane.index as u64 != lane_index
        || route_identity.lane.generation != lane_generation
        || route_identity.executor != tcb
        || slot.tcb.load(Ordering::Relaxed) != tcb
    {
        runtime::ActiveReplyObservation::RouteMismatch
    } else {
        unsafe { runtime::observe_active_reply(
            route, route_domain, route_generation, lane_index, lane_generation, tcb, reply,
        ) }
    };
    // The kernel query above is not back-to-back bookkeeping: time the sample after it.
    clock.end_phase();
    slot.begin_update();
    slot.reply_binding.store(observation as u64, Ordering::Relaxed);
    slot.last_binding_at_100ns.store(
        clock.now(|| crate::monotonic_time_100ns()), Ordering::Release);
    slot.end_update();
}

impl Drop for ReceiveCensusScope {
    fn drop(&mut self) {
        if let Some((index, sequence)) = self.irp_snapshot {
            let _ = ACTIVE_IRP_SNAPSHOTS[index].sequence.compare_exchange(
                sequence, 0, Ordering::AcqRel, Ordering::Relaxed,
            );
        }
        if let Some((index, sequence)) = self.syscall_snapshot {
            let _ = ACTIVE_SYSCALL_SNAPSHOTS[index].sequence.compare_exchange(
                sequence, 0, Ordering::AcqRel, Ordering::Relaxed,
            );
        }
        match self.kind {
            ReqKind::Irp => { ACTIVE_IRP_RECEIVES.fetch_sub(1, Ordering::Relaxed); }
            ReqKind::Syscall => { ACTIVE_SYSCALL_RECEIVES.fetch_sub(1, Ordering::Relaxed); }
        }
        if self.retained_seh {
            ACTIVE_RETAINED_SEH_RECEIVES.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub(super) fn receive_census() -> (u64, u64, u64, u64, u64, u64) {
    (
        ACTIVE_IRP_RECEIVES.load(Ordering::Relaxed),
        ACTIVE_SYSCALL_RECEIVES.load(Ordering::Relaxed),
        ACTIVE_RETAINED_SEH_RECEIVES.load(Ordering::Relaxed),
        IRQ_IRP_RECEIVES.load(Ordering::Relaxed),
        IRQ_SYSCALL_RECEIVES.load(Ordering::Relaxed),
        IRQ_RETAINED_SEH_RECEIVES.load(Ordering::Relaxed),
    )
}

pub(super) fn file_receive_census() -> [u64; 9] {
    [
        FILE_RECEIVE_CALLS.load(Ordering::Relaxed),
        FILE_RECEIVE_TICKS.load(Ordering::Relaxed),
        FILE_RECEIVE_HOSTED.load(Ordering::Relaxed),
        FILE_RECEIVE_CALL.load(Ordering::Relaxed),
        FILE_RECEIVE_TIMER.load(Ordering::Relaxed),
        FILE_RECEIVE_OTHER_NOTIFICATION.load(Ordering::Relaxed),
        FILE_RECEIVE_ERROR.load(Ordering::Relaxed),
        FILE_RECEIVE_SCHEDULER_YIELD.load(Ordering::Relaxed),
        FILE_RECEIVE_AUTONOMOUS.load(Ordering::Relaxed),
    ]
}

/// Run the established bounded IRQ/DPC scheduler for an exact dispatch or an idle receiver.
/// A dispatch is parked and restored by the scheduler; an idle receiver has no parent to park.
/// Neither case sends or replays the retained Reply.
unsafe fn inline_irq_observation(
    ch: &PumpChannel, route: PeerRoute,
) -> InlineIrqCheckpointObservation {
    InlineIrqCheckpointObservation {
        route: runtime::channel_route(ch).ok().flatten(),
        dispatch: runtime::dispatch(route).ok(),
        reply: runtime::current_reply(route).ok(),
        execution: runtime::receive_owner(route).ok(),
    }
}

unsafe fn trace_inline_irq_checkpoint_failure(
    ch: &PumpChannel,
    error: InlineIrqCheckpointError,
    expected_route: PeerRoute,
    expected_dispatch: Option<nt_component_suspension::LaneDispatchIdentity>,
    expected_reply: Option<u64>,
    observed: InlineIrqCheckpointObservation,
) {
    let (phase, mismatch) = match error {
        InlineIrqCheckpointError::Preflight(mismatch) => (b"preflight".as_slice(), mismatch),
        InlineIrqCheckpointError::PostRestore(mismatch) => (b"post-restore".as_slice(), mismatch),
        InlineIrqCheckpointError::Consumed => (b"consumed".as_slice(), InlineIrqCheckpointMismatch::ExecutionOwner),
    };
    let mismatch = match mismatch {
        InlineIrqCheckpointMismatch::Route => b"route".as_slice(),
        InlineIrqCheckpointMismatch::Dispatch => b"dispatch".as_slice(),
        InlineIrqCheckpointMismatch::Reply => b"reply".as_slice(),
        InlineIrqCheckpointMismatch::ExecutionOwner => b"execution-owner".as_slice(),
    };
    let (owner_kind, owner_epoch) = match observed.execution {
        Some(IngressExecutionOwner::Dispatch(dispatch)) => (1, dispatch.epoch()),
        Some(IngressExecutionOwner::Idle) => (2, 0),
        Some(IngressExecutionOwner::Startup(_)) => (3, 0),
        None => (0, 0),
    };
    crate::print_str(b"[inline-irq-checkpoint] phase=");
    crate::print_str(phase);
    crate::print_str(b" mismatch=");
    crate::print_str(mismatch);
    crate::print_str(b" route-status=");
    let route_status: &[u8] = match runtime::channel_route(ch) {
        Ok(Some(_)) => b"resolved",
        Ok(None) => b"absent",
        Err(runtime::Error::PhysicalIdentity) => b"physical-identity",
        Err(runtime::Error::UnknownPeer) => b"unknown-peer",
        Err(runtime::Error::Admission) => b"admission",
        Err(runtime::Error::Initialization) => b"initialization",
        Err(_) => b"other",
    };
    crate::print_str(route_status);
    crate::print_str(b" raw-channel/badge/domain/gen/executor/tcb/pml4/physical-domain/cookie/fault-ep=");
    crate::print_u64(ch.ingress_route.map_or(0, |route| route.badge()));
    crate::print_str(b"/"); crate::print_u64(ch.ingress_route.map_or(0, |route| route.identity().domain));
    crate::print_str(b"/"); crate::print_u64(ch.ingress_route.map_or(0, |route| route.identity().domain_generation));
    crate::print_str(b"/"); crate::print_u64(ch.ingress_route.map_or(0, |route| route.identity().executor));
    crate::print_str(b"/"); crate::print_u64(ch.tcb);
    crate::print_str(b"/"); crate::print_u64(ch.pml4);
    crate::print_str(b"/"); crate::print_u64(ch.physical_domain.map_or(0, |domain| domain.domain_id.raw()));
    crate::print_str(b"/"); crate::print_u64(ch.physical_domain.map_or(0, |domain| domain.cookie));
    crate::print_str(b"/"); crate::print_u64(ch.fault_ep);
    crate::print_str(b" expected-badge/domain/gen/tcb/dispatch/reply=");
    crate::print_u64(expected_route.badge());
    crate::print_str(b"/"); crate::print_u64(expected_route.identity().domain);
    crate::print_str(b"/"); crate::print_u64(expected_route.identity().domain_generation);
    crate::print_str(b"/"); crate::print_u64(expected_route.identity().executor);
    crate::print_str(b"/"); crate::print_u64(expected_dispatch.map_or(0, |dispatch| dispatch.epoch()));
    crate::print_str(b"/"); crate::print_u64(expected_reply.unwrap_or(0));
    crate::print_str(b" actual-route/badge/domain/gen/tcb/dispatch/reply/owner-kind/owner-epoch=");
    crate::print_u64(observed.route.map_or(0, |route| route.badge()));
    crate::print_str(b"/"); crate::print_u64(observed.route.map_or(0, |route| route.identity().domain));
    crate::print_str(b"/"); crate::print_u64(observed.route.map_or(0, |route| route.identity().domain_generation));
    crate::print_str(b"/"); crate::print_u64(observed.route.map_or(0, |route| route.identity().executor));
    crate::print_str(b"/"); crate::print_u64(observed.dispatch.map_or(0, |dispatch| dispatch.epoch()));
    crate::print_str(b"/"); crate::print_u64(observed.reply.unwrap_or(0));
    crate::print_str(b"/"); crate::print_u64(owner_kind);
    crate::print_str(b"/"); crate::print_u64(owner_epoch);
    let running = runtime::hold_snapshot().running;
    crate::print_str(b" running-lane/index/gen/badge/dispatch/reply/tcb/quarantined=");
    crate::print_u64(running.map_or(0, |row| u64::from(row.lane.index)));
    crate::print_str(b"/"); crate::print_u64(running.map_or(0, |row| row.lane.generation));
    crate::print_str(b"/"); crate::print_u64(running.and_then(|row| row.route).map_or(0, |route| route.badge()));
    crate::print_str(b"/"); crate::print_u64(running.and_then(|row| row.dispatch).map_or(0, |dispatch| dispatch.epoch()));
    crate::print_str(b"/"); crate::print_u64(running.and_then(|row| row.binding).map_or(0, |binding| binding.reply_object));
    crate::print_str(b"/"); crate::print_u64(running.and_then(|row| row.physical).map_or(0, |source| source.tcb));
    crate::print_str(b"/"); crate::print_u64(running.and_then(|row| row.quarantined).map_or(2, u64::from));
    crate::print_str(b"\n");
}

/// Why an inline IRQ checkpoint did not return the exact receiver.
enum InlineIrqRefusal {
    /// The checkpoint observed a different route, dispatch or Reply.
    Lost,
    /// The parent could not be parked; no scheduler work ran and the receive is intact.
    NotServiced,
    /// The work ran and this receiver's parent is still held: it is owed its restore first.
    ParentRetained(runtime::nested::NestedRestoreTicket),
}

unsafe fn service_inline_irq_checkpoint(
    ch: &PumpChannel,
    route: PeerRoute,
) -> Result<(), InlineIrqRefusal> {
    let before = inline_irq_observation(ch, route);
    let Some(dispatch) = before.dispatch else {
        trace_inline_irq_checkpoint_failure(ch, InlineIrqCheckpointError::Preflight(
            InlineIrqCheckpointMismatch::Dispatch), route, None, before.reply, before);
        return Err(InlineIrqRefusal::Lost);
    };
    let Some(reply) = before.reply else {
        trace_inline_irq_checkpoint_failure(ch, InlineIrqCheckpointError::Preflight(
            InlineIrqCheckpointMismatch::Reply), route, Some(dispatch), None, before);
        return Err(InlineIrqRefusal::Lost);
    };
    let mut checkpoint = match InlineIrqCheckpoint::begin(route, dispatch, reply, before) {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            trace_inline_irq_checkpoint_failure(ch, error, route, Some(dispatch), Some(reply), before);
            return Err(InlineIrqRefusal::Lost);
        }
    };
    // The ticket preserves whether this entry had a parent. In the idle case
    // service_irq_yield parks nothing and must return the same idle receiver.
    let scope = crate::driver_launch::ComponentSchedulerScope::enter();
    match scope.service_irq_yield(ch.shared_va) {
        Ok(_) => {}
        Err(crate::driver_launch::SchedulerServiceRefusal::Park) =>
            return Err(InlineIrqRefusal::NotServiced),
        Err(crate::driver_launch::SchedulerServiceRefusal::ParentRetained(parent)) =>
            return Err(InlineIrqRefusal::ParentRetained(parent.into_ticket())),
    }
    let after = inline_irq_observation(ch, route);
    if let Err(error) = checkpoint.verify_after(after) {
        trace_inline_irq_checkpoint_failure(ch, error, route, Some(dispatch), Some(reply), after);
        return Err(InlineIrqRefusal::Lost);
    }
    Ok(())
}

/// A physical IRQ bit is independent of the ordinary request kind and kernel-yield capability.
unsafe fn inline_irq_work_pending() -> bool {
    crate::driver_launch::hosted_irq_work_due()
        || crate::driver_launch::hosted_driver_dpc_activation_pending()
        || crate::dispatcher_bootstrap::timer_work_pending()
}

/// Bounded evidence for the in-frame background holder service, with the three gates that
/// would otherwise have had to fire for the outer loop to drive it.
pub(super) fn trace_background_holder_service(
    ch: &PumpChannel,
    gates: (bool, bool, bool, bool),
    serviced: usize,
) {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() {
        return;
    }
    crate::print_str(b"[background-snapshot-nested] n=");
    crate::print_u64(n);
    crate::print_str(b" kind-irp=");
    crate::print_u64(u64::from(ch.caps.kind == ReqKind::Irp));
    crate::print_str(b" scheduler-yield=");
    crate::print_u64(u64::from(gates.0));
    crate::print_str(b" nested-ready=");
    crate::print_u64(u64::from(gates.1));
    crate::print_str(b" outer-io-queued=");
    crate::print_u64(u64::from(gates.2));
    crate::print_str(b" sector-queued=");
    crate::print_u64(u64::from(gates.3));
    crate::print_str(b" serviced=");
    crate::print_u64(serviced as u64);
    crate::print_str(b"\n");
}

pub(super) unsafe fn nested_restore_refusal(
    ticket: Option<runtime::nested::NestedRestoreTicket>,
) -> PumpMessage {
    let Some(ticket) = ticket else { return PumpMessage::transport_wall(); };
    if runtime::nested::pending_ticket(ticket) {
        PumpMessage::nested_restore_yield(ticket)
    } else {
        // The owner keeps an uncertain physical release fenced. It must never be retried or
        // converted into an ordinary wall that panics the root pump.
        PumpMessage::nested_restore_quarantined(ticket)
    }
}

/// Observe a classified arrival only after the shared receive borrow has ended.
unsafe fn observe_pump_receive_return(
    ch: &PumpChannel,
    observed_nested_file: bool,
    file_receive: bool,
    receive_started: u64,
    counter: &AtomicU64,
    success: bool,
) {
    if observed_nested_file {
        crate::driver_launch::trace_port_connect_outer_probe(46, ch, u64::from(success));
    }
    if file_receive {
        FILE_RECEIVE_CALLS.fetch_add(1, Ordering::Relaxed);
        FILE_RECEIVE_TICKS.fetch_add(
            crate::disk_census_ticks().wrapping_sub(receive_started), Ordering::Relaxed);
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// A copied, diagnostic-only identity for one enclosed receive iteration.
struct EnclosedDispatchWait {
    route: PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    reply: u64,
    token: u64,
    sample: u64,
}

enum ParkedDispatchWaitDecision {
    NoWait,
    YieldToRoot(crate::win32k_glue::ServiceWaitYield),
    TransferEnclosed(crate::win32k_glue::ServiceWaitYield),
    ContinueEnclosed(EnclosedDispatchWait),
}

/// Read-only receipt before this pump decides whether its own parked service wait can
/// leave the physical Receive. In particular, a nested File owner may have a durable
/// retainer while this receive is only depth one; the live path must establish that
/// scope before any policy change (#785).
unsafe fn trace_parked_dispatch_preflight(ch: &PumpChannel, route: PeerRoute) {
    if ch.caps.kind != ReqKind::Irp { return; }
    let dispatch = runtime::dispatch(route).ok();
    let parked = dispatch.and_then(|dispatch|
        runtime::parked_service_wait_identity(route, dispatch).ok().flatten());
    let Some((wait_reply, token)) = parked else { return; };
    let lane = dispatch.map_or(63, |dispatch|
        usize::try_from(dispatch.lane().index).unwrap_or(63).min(63));
    let sample = PARKED_DISPATCH_PREFLIGHT_TRACE_N[lane].fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 8 && !sample.is_power_of_two() { return; }
    let depth = crate::executor::local().receive_depth.load(Ordering::Acquire);
    crate::print_str(b"[parked-dispatch-preflight] n/route/tcb/channel-reply/depth/enclosed/parked-cap/nested-cap/kernel/volume/running/lane/gen/epoch/wait-reply/token/current-reply=");
    for value in [sample, route.badge(), ch.tcb, ch.reply_cap, depth,
        u64::from(PumpReceiveScope::enclosed()),
        u64::from(ch.caps.parked_dispatch_yield),
        u64::from(ch.caps.nested_acknowledged_wait_yield),
        u64::from(ch.kernel_caller.is_some()),
        u64::from(crate::writable_fs::volume_owner::owns_volume()),
        u64::from(runtime::hold_snapshot().running.is_some()),
        dispatch.map_or(0, |dispatch| u64::from(dispatch.lane().index)),
        dispatch.map_or(0, |dispatch| dispatch.lane().generation),
        dispatch.map_or(0, |dispatch| dispatch.epoch()),
        wait_reply, token,
        runtime::current_reply(route).ok().unwrap_or(0)] {
        crate::print_str(b"/"); crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

/// The exact parked service wait of this pump's own lane, when its File owner can keep the
/// receive half. An enclosed receive transfers before it can block across a later ACK.
unsafe fn parked_dispatch_wait_yield(
    ch: &PumpChannel, route: PeerRoute,
) -> ParkedDispatchWaitDecision {
    trace_parked_dispatch_preflight(ch, route);
    let enclosed = PumpReceiveScope::enclosed();
    let enclosed_retainer = enclosed && ch.caps.nested_acknowledged_wait_yield;
    let entry_parent_retainer = !enclosed && ch.caps.nested_acknowledged_wait_yield
        && ch.caps.entry_file_wait.is_some();
    if !(ch.caps.parked_dispatch_yield || enclosed_retainer || entry_parent_retainer)
        || ch.caps.kind != ReqKind::Irp
        || ch.kernel_caller.is_some()
        || crate::writable_fs::volume_owner::owns_volume()
    {
        return ParkedDispatchWaitDecision::NoWait;
    }
    let Ok(dispatch) = runtime::dispatch(route) else {
        return ParkedDispatchWaitDecision::NoWait;
    };
    let parked = runtime::parked_service_wait_identity(route, dispatch).ok().flatten();
    if entry_parent_retainer {
        let Some((reply, token)) = parked else { return ParkedDispatchWaitDecision::NoWait; };
        let Some(owner) = ch.caps.entry_file_wait else { return ParkedDispatchWaitDecision::NoWait; };
        if owner.current_child(route, dispatch) && runtime::current_reply(route).ok() == Some(reply) {
            // The physical receive is still depth one. Only this File's exact parked
            // entry parent can keep it through the existing nested ACK continuation.
            owner.trace_transfer(reply, token);
            runtime::trace_enclosed_service_wait_transfer(route, dispatch, reply, token);
            return ParkedDispatchWaitDecision::TransferEnclosed(
                crate::win32k_glue::ServiceWaitYield { route, dispatch, reply, token });
        }
        return ParkedDispatchWaitDecision::NoWait;
    }
    let decision = nt_component_suspension::parked_dispatch_receive(
        nt_component_suspension::ParkedDispatch {
            own_wait_parked: parked.is_some(),
            owner_keeps_continuation: ch.caps.parked_dispatch_yield || enclosed_retainer,
            nested_in_lane: runtime::hold_snapshot().running.is_some(),
            enclosing_receive: enclosed,
            enclosed_receive_retainer: enclosed_retainer,
        });
    match decision {
        nt_component_suspension::ParkedDispatchReceive::YieldToRoot => {
            let Some((reply, token)) = parked else {
                return ParkedDispatchWaitDecision::NoWait;
            };
            ParkedDispatchWaitDecision::YieldToRoot(
                crate::win32k_glue::ServiceWaitYield { route, dispatch, reply, token })
        }
        nt_component_suspension::ParkedDispatchReceive::TransferEnclosed => {
            let Some((reply, token)) = parked else {
                return ParkedDispatchWaitDecision::NoWait;
            };
            if runtime::current_reply(route).ok() != Some(reply) {
                return ParkedDispatchWaitDecision::NoWait;
            }
            runtime::trace_enclosed_service_wait_transfer(route, dispatch, reply, token);
            ParkedDispatchWaitDecision::TransferEnclosed(
                crate::win32k_glue::ServiceWaitYield { route, dispatch, reply, token })
        }
        nt_component_suspension::ParkedDispatchReceive::Continue => {
            if let Some(wait) = parked.filter(|_| PumpReceiveScope::enclosed()) {
                let sample = trace_enclosed_dispatch_wait(ch, route, dispatch, wait);
                // A copied observation for this receive iteration only. It grants no right to
                // resume the parked Reply and does not replace the receive owner's identity.
                return ParkedDispatchWaitDecision::ContinueEnclosed(EnclosedDispatchWait {
                    route, dispatch, reply: wait.0, token: wait.1, sample,
                });
            }
            ParkedDispatchWaitDecision::NoWait
        }
    }
}

/// One live shared receive on this executor's stack (see `ExecutorLocal::receive_depth`).
struct PumpReceiveScope {
    trace_index: Option<usize>,
}

impl PumpReceiveScope {
    fn enter(ch: &PumpChannel, route: PeerRoute) -> Self {
        let local = crate::executor::local();
        let depth = local.receive_depth.fetch_add(1, Ordering::AcqRel);
        let trace_index = usize::try_from(depth).ok()
            .filter(|index| *index < crate::executor::RECEIVE_TRACE_DEPTH);
        if let Some(index) = trace_index {
            let frame = &local.receive_trace[index];
            frame.tcb.store(ch.tcb, Ordering::Relaxed);
            frame.reply.store(ch.reply_cap, Ordering::Relaxed);
            frame.route.store(route.badge(), Ordering::Release);
        }
        Self { trace_index }
    }

    /// Called from inside a receive: another pump's receive encloses it.
    fn enclosed() -> bool {
        crate::executor::local().receive_depth.load(Ordering::Acquire) > 1
    }
}

impl Drop for PumpReceiveScope {
    fn drop(&mut self) {
        let local = crate::executor::local();
        if let Some(index) = self.trace_index {
            local.receive_trace[index].route.store(0, Ordering::Release);
        }
        local.receive_depth.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Bounded evidence that a parked File dispatch kept receiving because another pump's receive
/// encloses it: its own receive services the wake (#420, #427 A).
unsafe fn trace_enclosed_dispatch_wait(
    ch: &PumpChannel,
    route: PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    parked: (u64, u64),
) -> u64 {
    static TRACED: AtomicU64 = AtomicU64::new(0);
    let n = TRACED.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return n; }
    crate::print_str(b"[parked-dispatch] stage=enclosed n/route/lane/epoch/depth/reply/token/tcb/cap/lane-gen=");
    for value in [n, route.badge(), u64::from(dispatch.lane().index), dispatch.epoch(),
        crate::executor::local().receive_depth.load(Ordering::Relaxed),
        parked.0, parked.1, ch.tcb, ch.reply_cap, dispatch.lane().generation] {
        crate::print_str(b"/");
        crate::print_u64(value);
    }
    crate::print_str(b"\n");
    let local = crate::executor::local();
    let depth = local.receive_depth.load(Ordering::Acquire);
    for (index, frame) in local.receive_trace.iter().enumerate().take(depth as usize) {
        let frame_route = frame.route.load(Ordering::Acquire);
        if frame_route == 0 { continue; }
        let tcb = frame.tcb.load(Ordering::Relaxed);
        let reply = frame.reply.load(Ordering::Relaxed);
        if frame.route.load(Ordering::Acquire) != frame_route { continue; }
        crate::print_str(b"[parked-dispatch-stack] sample/depth/route/tcb/reply=");
        for value in [n, index as u64 + 1, frame_route, tcb, reply] {
            crate::print_str(b"/"); crate::print_u64(value);
        }
        crate::print_str(b"\n");
    }
    let running = runtime::hold_snapshot().running;
    crate::print_str(b"[parked-dispatch-owner] sample/running-route/lane/lane-gen/epoch/reply/tcb=");
    for value in [n,
        running.and_then(|row| row.route).map_or(0, |route| route.badge()),
        running.map_or(0, |row| u64::from(row.lane.index)),
        running.map_or(0, |row| row.lane.generation),
        running.and_then(|row| row.dispatch).map_or(0, |dispatch| dispatch.epoch()),
        running.and_then(|row| row.binding).map_or(0, |binding| binding.reply_object),
        running.and_then(|row| row.physical).map_or(0, |source| source.tcb)] {
        crate::print_str(b"/");
        crate::print_u64(value);
    }
    crate::print_str(b"\n");
    trace_enclosed_receive_candidates(n);
    // An IRQ line cannot be inferred from a parked PnP stack. This atomic census is safe
    // inside the enclosed pump and distinguishes a latched event from a pre-registration
    // provider stall without reading the root-owned IRQ line table.
    let (received, pending, serviced, deferred, acknowledged) =
        crate::driver_launch::hosted_irq_delivery_census();
    crate::print_str(b"[parked-dispatch-irq] sample/received/pending/serviced/deferred/acknowledged=");
    for value in [n, received, pending, serviced, deferred, acknowledged] {
        crate::print_str(b"/");
        crate::print_u64(value);
    }
    crate::print_str(b"\n");
    n
}

/// Correlate one enclosed parked wait with this same pump iteration's physical Receive. The
/// sample and wait identity were copied at the Continue decision; neither is receive authority.
unsafe fn trace_enclosed_physical_receive(
    stage: &[u8], wait: &EnclosedDispatchWait, ch: &PumpChannel, route: PeerRoute,
    blocking: bool, arrival_route: u64, arrival_reply: u64,
) {
    if wait.sample > 16 && !wait.sample.is_power_of_two() { return; }
    crate::print_str(b"[enclosed-physical-receive] stage=");
    crate::print_str(stage);
    crate::print_str(b" sample/current-route/wait-route/lane/lane-gen/epoch/wait-reply/token/tcb/channel-reply/blocking/arrival-route/arrival-reply=");
    for value in [wait.sample, route.badge(), wait.route.badge(),
        u64::from(wait.dispatch.lane().index), wait.dispatch.lane().generation,
        wait.dispatch.epoch(), wait.reply, wait.token, ch.tcb, ch.reply_cap,
        u64::from(blocking), arrival_route, arrival_reply] {
        crate::print_str(b"/");
        crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

/// These copied active receive rows identify the enclosing candidate without following a
/// component mapping. A row is diagnostic context, never authority to resume its Reply.
fn trace_enclosed_receive_candidates(sample: u64) {
    for (index, slot) in ACTIVE_IRP_SNAPSHOTS.iter().enumerate() {
        let sequence = slot.sequence.load(Ordering::Acquire);
        if sequence == 0 || sequence == SNAPSHOT_CLAIMED { continue; }
        let values = [slot.domain.load(Ordering::Relaxed),
            slot.cookie.load(Ordering::Relaxed), slot.route.load(Ordering::Relaxed),
            slot.tcb.load(Ordering::Relaxed), slot.reply.load(Ordering::Relaxed),
            slot.source_irp.load(Ordering::Relaxed), slot.control_id.load(Ordering::Relaxed),
            slot.major.load(Ordering::Relaxed), slot.minor.load(Ordering::Relaxed)];
        if slot.sequence.load(Ordering::Acquire) != sequence { continue; }
        crate::print_str(b"[parked-dispatch-receive] sample/kind/slot/sequence/domain/cookie/route/tcb/reply/irp/control-id/major/minor=");
        for value in [sample, 1, index as u64, sequence].into_iter().chain(values) {
            crate::print_str(b"/"); crate::print_u64(value);
        }
        crate::print_str(b"\n");
    }
    for (index, slot) in ACTIVE_SYSCALL_SNAPSHOTS.iter().enumerate() {
        let sequence = slot.sequence.load(Ordering::Acquire);
        if sequence == 0 || sequence == SNAPSHOT_CLAIMED { continue; }
        let values = [slot.route.load(Ordering::Relaxed),
            slot.lane_index.load(Ordering::Relaxed), slot.lane_generation.load(Ordering::Relaxed),
            slot.tcb.load(Ordering::Relaxed), slot.reply.load(Ordering::Relaxed),
            slot.ssn.load(Ordering::Relaxed)];
        if slot.sequence.load(Ordering::Acquire) != sequence { continue; }
        crate::print_str(b"[parked-dispatch-receive] sample/kind/slot/sequence/route/lane/lane-gen/tcb/reply/ssn=");
        for value in [sample, 2, index as u64, sequence].into_iter().chain(values) {
            crate::print_str(b"/"); crate::print_u64(value);
        }
        crate::print_str(b"\n");
    }
}

static PARKED_DISPATCH_YIELDS: AtomicU64 = AtomicU64::new(0);

/// Bounded evidence that a parked ordinary dispatch left the root loop running.
fn trace_parked_dispatch_yield(yielded: crate::win32k_glue::ServiceWaitYield) {
    let n = PARKED_DISPATCH_YIELDS.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 16 && !n.is_power_of_two() { return; }
    crate::print_str(b"[parked-dispatch] stage=yield n/route/lane/epoch/reply/token=");
    for value in [n, yielded.route.badge(), u64::from(yielded.dispatch.lane().index),
        yielded.dispatch.epoch(), yielded.reply, yielded.token] {
        crate::print_str(b"/");
        crate::print_u64(value);
    }
    crate::print_str(b"\n");
}

/// The pump's physical receive. On a pool member running a root turn this is its park point:
/// root performs the receive and resumes the member with the arrival, or with an executive
/// event's remainder after handling the event itself (#382 step 2c). On root it is the receive.
unsafe fn receive_or_park(
    route: PeerRoute,
    execution: nt_component_suspension::IngressExecutionOwner,
    probe_tcb: u64,
    blocking: bool,
    trace_enclosed: bool,
    kind: ReqKind,
    child_work: bool,
) -> (
    Result<runtime::Arrival, runtime::Error>,
    Option<Option<nt_component_suspension::ExecutiveEventSeen>>,
) {
    #[cfg(feature = "executor-processor-number-route")]
    {
        use crate::executor::{ParkedReceive, ParkedReceiveOutcome};
        let request = ParkedReceive {
            route, execution, probe_tcb, blocking, trace_enclosed, kind, child_work,
        };
        match crate::executor::park_receive(request) {
            Ok(ParkedReceiveOutcome::Pump(arrival)) => (arrival, None),
            Ok(ParkedReceiveOutcome::Executive { message, seen }) =>
                (Ok(runtime::Arrival::Notification(message)), Some(seen)),
            Err(request) => (runtime::receive(
                request.execution, request.probe_tcb, request.blocking, request.trace_enclosed,
            ), None),
        }
    }
    #[cfg(not(feature = "executor-processor-number-route"))]
    {
        let _ = (route, kind, child_work);
        (runtime::receive(execution, probe_tcb, blocking, trace_enclosed), None)
    }
}

/// Deliver a timer tick that this pass's nested work only recorded. An interrupt-lane exchange
/// acknowledges a tick without arming the next shot, so a receive that then blocked would have no
/// timer to wake it. Root does this for a driver turn. True if timers ran: look for work again.
unsafe fn deliver_recorded_timer_tick(blocking: bool, off_member: bool) -> bool {
    blocking && off_member && crate::drain_nested_pump_timer_delivery()
}

/// Whether this pump's own next Call is held and `receive` would take it now: a completion, a
/// Call after a service wait that may resume, or an interim Call of a running dispatch. Reads
/// only; `receive` repeats every check when it takes the Call.
#[inline(never)]
unsafe fn own_call_takeable(ch: &PumpChannel, route: PeerRoute) -> bool {
    let Ok(Some((reply, info))) = runtime::pending_route_snapshot(route) else { return false; };
    if info >> 12 == ch.dispatch_label { return true; }
    let Ok(dispatch) = runtime::dispatch(route) else { return false; };
    if let Ok(Some((waiting, token))) =
        runtime::acknowledged_service_wait_identity(route, dispatch)
    {
        return matches!(
            runtime::service_wait_resume_ready_exact(route, dispatch, waiting, token), Ok(true));
    }
    matches!(runtime::select_interim_call(route, reply),
        Ok(nt_component_suspension::InterimCallSelection::Adopt))
}

/// Take this pump's own next Call if one is held: resume the route's acknowledged service wait,
/// then adopt an interim Call or hand over the completion. A refusal is a wall; None means that
/// no Call of this route is held.
#[inline(never)]
unsafe fn take_own_call(ch: &PumpChannel, route: PeerRoute) -> Option<PumpMessage> {
    trace_ps_create_receive(ch, b"resume-service", Some(route));
    let resumed = {
        let _stage = StageScope::enter(ch, Stage::RouteResume);
        runtime::resume_service(route)
    };
    let resumed = match resumed {
        Ok(resumed) => resumed,
        Err(_) => {
            crate::print_str(b"[pump-ingress] route resume failed\n");
            return Some(PumpMessage::transport_wall());
        }
    };
    trace_ps_create_receive(ch, b"route-next", Some(route));
    let next_result = {
        let _stage = StageScope::enter(ch, Stage::NextMessage);
        runtime::next_message(route)
    };
    let next = match next_result {
        Ok(next) => next,
        Err(_) => {
            crate::print_str(b"[pump-ingress] next-message failed\n");
            return Some(PumpMessage::transport_wall());
        }
    };
    if let Some((reply, message)) = next {
        if PS_CREATE_RECEIVE_TRACE.load(Ordering::Relaxed) != 0 {
            PS_CREATE_LAST_PARENT_INFO.store(message.info(), Ordering::Relaxed);
            PS_CREATE_LAST_PARENT_OP.store(message.word(0).unwrap_or(0), Ordering::Relaxed);
            PS_CREATE_PARENT_MESSAGES.fetch_add(1, Ordering::Relaxed);
        }
        trace_ps_create_event(b"parent-message", route, reply, message.info());
        let completion = message.info() >> 12 == ch.dispatch_label;
        if !completion && !resumed
            && matches!(runtime::select_interim_call(route, reply),
                Ok(nt_component_suspension::InterimCallSelection::Defer))
        {
            // The old service Call is ACKed, but an enclosing lane still owns execution.
            // Keep both Calls and transfer this exact receive half to the File owner.
            let wait = runtime::dispatch(route).ok().and_then(|dispatch| {
                runtime::acknowledged_service_wait_identity(route, dispatch)
                    .ok().flatten().map(|(old_reply, token)|
                        crate::win32k_glue::ServiceWaitYield {
                            route, dispatch, reply: old_reply, token,
                        })
            });
            let Some(wait) = wait.filter(|_| ch.caps.nested_acknowledged_wait_yield)
            else {
                crate::print_str(b"[pump-ingress] nested ACKed wait has no retained owner\n");
                return Some(PumpMessage::transport_wall());
            };
            return Some(PumpMessage::hosted_nested_acknowledged_wait_yield(wait));
        }
        {
            let _stage = StageScope::enter(ch, Stage::CallAdoption);
            if !completion && runtime::adopt(route, reply).is_err() {
                crate::print_str(b"[pump-ingress] Call adoption failed\n");
                return Some(PumpMessage::transport_wall());
            }
        }
        let mut message = PumpMessage::from_received(message);
        if !completion {
            message.shared_reply = Some(reply);
        }
        return Some(message);
    }
    None
}

pub(super) unsafe fn receive(
    ch: &PumpChannel, route: PeerRoute, retained_seh: bool, serviced_scheduler_yield: bool,
    retain_busy: bool,
) -> PumpMessage {
    let census_scope = ReceiveCensusScope::enter(ch, route, retained_seh);
    let _receive_scope = PumpReceiveScope::enter(ch, route);
    // A retained exception walk and an ordinary syscall channel without kernel IRQ yield cannot
    // return a scheduler continuation. Give already-latched work one isolated pass here instead.
    let inline_irq_checkpoint =
        retained_seh || (ch.caps.kind == ReqKind::Syscall && !ch.caps.kernel_irq_yield);
    // A driver-turn member runs none of root's global work (#382 C'): the scheduler/IRQ and
    // timer checkpoints, the nested root progress pass, inline nested File work, retained and
    // autonomous services, and the registry retry timer. Root runs them beside the parked turn.
    let off_member = !crate::executor::on_turn_member();
    let mut irq_checkpoint = inline_irq_checkpoint && off_member && inline_irq_work_pending();
    let mut timer_probe_consumed = false;
    let mut observed_nested_file = false;
    // Census timestamps only. One reading covers the bookkeeping before a physical Receive
    // and one covers the bookkeeping after it; the pump work in between ends each phase.
    let mut census_clock = nt_time::PhaseClock::new();
    loop {
        let mut enclosed_wait = None;
        trace_enclosed_ack_checkpoint(0, ch, route);
        record_active_syscall_transition(
            &census_scope, SYSCALL_PHASE_PUMP_WORK, &mut census_clock);
        trace_ps_create_receive(ch, b"loop", Some(route));
        if !retained_seh {
            let _stage = StageScope::enter(ch, Stage::YieldPreflight);
            match crate::win32k_glue::prepare_receive_yield(ch) {
                Ok(Some(yielded)) => {
                    trace_ps_create_receive(ch, b"receive-yield", Some(route));
                    return PumpMessage::hosted_receive_yield(yielded);
                }
                Ok(None) => {}
                Err(error) => {
                    crate::print_str(b"[receive-yield-failure] propagated-error=");
                    crate::print_str(match error {
                        runtime::Error::PhysicalIdentity => b"physical",
                        runtime::Error::Admission => b"admission",
                        runtime::Error::Capacity => b"capacity",
                        runtime::Error::Receive => b"receive",
                        _ => b"other",
                    });
                    crate::print_str(b"\n");
                    panic!("receive-yield preparation retains exact ingress ownership");
                }
            }
            match crate::win32k_glue::prepare_service_wait_yield(ch) {
                Ok(Some(yielded)) => {
                    trace_ps_create_receive(ch, b"service-wait-yield", Some(route));
                    return PumpMessage::hosted_service_wait_yield(yielded);
                }
                Ok(None) => {}
                Err(_) => panic!("service-wait yield lost its exact physical ownership"),
            }
            // An ordinary File dispatch whose own wait is parked leaves the root loop running;
            // its File owner keeps this receive half until the wait's wake (#420, #427 A).
            match parked_dispatch_wait_yield(ch, route) {
                ParkedDispatchWaitDecision::YieldToRoot(yielded) => {
                    trace_ps_create_receive(ch, b"dispatch-wait-yield", Some(route));
                    trace_parked_dispatch_yield(yielded);
                    return PumpMessage::hosted_service_wait_yield(yielded);
                }
                ParkedDispatchWaitDecision::TransferEnclosed(yielded) => {
                    trace_ps_create_receive(ch, b"enclosed-dispatch-wait-transfer", Some(route));
                    return PumpMessage::hosted_nested_acknowledged_wait_yield(yielded);
                }
                ParkedDispatchWaitDecision::ContinueEnclosed(wait) => {
                    enclosed_wait = Some(wait);
                }
                ParkedDispatchWaitDecision::NoWait => {}
            }
            // A kernel job has no hosted Reply to leave at the root, so it cannot take the
            // yield above. Its own retained activation owns the same stop when the parked
            // service is an inline source terminal that must re-enter this provider.
            if let Some(yielded) =
                crate::service_sec_image::kernel_provider_activation::source_work_yield(ch)
            {
                trace_ps_create_receive(ch, b"kernel-source-work-yield", Some(route));
                return PumpMessage::hosted_service_wait_yield(yielded);
            }
            match crate::win32k_glue::prepare_root_maintenance_yield(ch) {
                Ok(Some(yielded)) => {
                    trace_ps_create_receive(ch, b"root-maintenance-yield", Some(route));
                    return PumpMessage::hosted_root_maintenance_yield(yielded);
                }
                Ok(None) => {}
                // Maintenance is optional independent work. No native effects have entered at
                // this preflight, so a refused checkpoint leaves the current Receive intact.
                Err(_) => trace_ps_create_receive(ch, b"root-maintenance-refused", Some(route)),
            }
        }
        // Root-global storage progress this receive's frame must drive while it retains its
        // parent: one authoritative pass, with this pump parking its exact parent per step.
        // A driver-turn member never runs it: root does, beside the parked turn (#382 C').
        // It can wait in place again, so it also needs stack to be left (#1192). A child-work
        // channel's yield below unwinds this stack and needs none.
        let nested_room = off_member && crate::root_stack_room::admits_nested_work();
        if nested_room {
            match nested_root_progress_pass(&NestedProgressHost::pump(ch, route)) {
                NestedRootProgress::Progressed => {
                    trace_enclosed_ack_checkpoint(1, ch, route);
                    continue;
                }
                NestedRootProgress::Idle => {}
                NestedRootProgress::Stopped(NestedRootStop::Wall) => {
                    return PumpMessage::transport_wall();
                }
                NestedRootProgress::Stopped(NestedRootStop::RestoreRefused(ticket)) => {
                    return nested_restore_refusal(ticket);
                }
            }
        }
        let nested_file_ready = {
            let _stage = StageScope::enter(ch, Stage::NestedFileReady);
            crate::service_sec_image::nested_hosted_file_work_ready()
        };
        // On a member only a child-work channel's RetainForRoot yield takes nested File work;
        // root's own settlement runs it, never this member inline.
        let nested_file_path = nested_file_work_path(
            nested_file_ready && (nested_room || ch.child_work_capable), ch.child_work_capable,
            nested_file_ready && ch.child_work_capable && own_call_takeable(ch, route));
        if nested_file_path != NestedFileWorkPath::NoWork {
            let source_ready = crate::driver_launch::nested_win32k_source_work_ready();
            let source_sample = source_ready && {
                let count = INLINE_SOURCE_WORK_TRACE_N.fetch_add(1, Ordering::Relaxed) + 1;
                count <= 8 || count.is_power_of_two()
            };
            if source_sample {
                crate::print_str(b"[inline-source-work] stage/path/child-capable=before-park/");
                crate::print_u64(nested_file_path as u64);
                crate::print_str(b"/");
                crate::print_u64(u64::from(ch.child_work_capable));
                crate::print_str(b"\n");
            }
            let _stage = StageScope::enter(ch, Stage::NestedFileWork);
            let _message = crate::ipc_message::SavedMessageBuffer::capture();
            let mut parent = match runtime::nested::park_current() {
                Ok(parent) => parent,
                Err(_) => return PumpMessage::transport_wall(),
            };
            if nested_file_path == NestedFileWorkPath::RetainForRoot {
                // The File owner has already retained the move-only invocation and native bank.
                // Keep this exact physical parent in its durable row before unwinding every
                // pump/dispatch frame; root will run one certified child step outside them.
                let ticket = match runtime::nested::retain_child_work_parent(&mut parent) {
                    Ok(ticket) => ticket,
                    Err(_) => {
                        // Retention made no child effect. Restore this attempt before reporting
                        // the real transport refusal; an uncertain restore remains fenced.
                        if runtime::nested::restore_or_retain(&mut parent).is_err() {
                            return nested_restore_refusal(
                                runtime::nested::claim_refused(&mut parent));
                        }
                        return PumpMessage::transport_wall();
                    }
                };
                return PumpMessage::nested_child_work_yield(ticket);
            }
            observed_nested_file = true;
            crate::driver_launch::trace_port_connect_outer_probe(40, ch, u64::from(parent.is_some()));
            let progressed = crate::service_sec_image::redrive_nested_hosted_file_work().1;
            note_nested_progress(ch, Stage::NestedFileWork, progressed);
            if source_sample {
                crate::print_str(b"[inline-source-work] stage/parked/progressed=after-child/");
                crate::print_u64(u64::from(parent.is_some()));
                crate::print_str(b"/");
                crate::print_u64(u64::from(progressed));
                crate::print_str(b"\n");
            }
            trace_hook_nested_receive(41, ch, u64::from(progressed));
            crate::driver_launch::trace_port_connect_outer_probe(41, ch, u64::from(progressed));
            let ticket = parent.as_ref().map(|parent| parent.ticket());
            crate::driver_launch::trace_port_connect_outer_probe(42, ch, u64::from(ticket.is_some()));
            if runtime::nested::restore_or_retain(&mut parent).is_err() {
                if source_sample { crate::print_str(b"[inline-source-work] stage=restore-refused\n"); }
                trace_hook_nested_receive(44, ch, u64::from(parent.is_some()));
                crate::driver_launch::trace_port_connect_outer_probe(44, ch, 0);
                return nested_restore_refusal(runtime::nested::claim_refused(&mut parent));
            }
            if source_sample { crate::print_str(b"[inline-source-work] stage=restored\n"); }
            if !progressed && ticket.is_none() {
                trace_confined_service_wait(ch, route);
            }
            trace_hook_nested_receive(43, ch, u64::from(parent.is_some()));
            crate::driver_launch::trace_port_connect_outer_probe(43, ch, u64::from(progressed));
            if progressed { continue; }
        }
        trace_ps_create_receive(ch, b"retained-services", Some(route));
        let retained = if off_member {
            let _stage = StageScope::enter(ch, Stage::RetainedService);
            runtime::resume_acknowledged_retained_services()
        } else {
            Ok(false)
        };
        match retained {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => {
                crate::print_str(b"[pump-ingress] retained-service resume failed\n");
                return PumpMessage::transport_wall();
            }
        }
        if observed_nested_file {
            trace_hook_nested_receive(50, ch, 1);
        }
        if let Some(message) = take_own_call(ch, route) {
            return message;
        }
        trace_enclosed_ack_checkpoint(2, ch, route);
        // The registry journal has moved the mounted volume into its own transaction.
        // Leave autonomous Calls in the retained receiver until that owner releases it.
        if off_member && !crate::writable_fs::volume_owner::owns_volume() {
            trace_ps_create_receive(ch, b"autonomous-select", Some(route));
            if PS_CREATE_AFTER_AUTONOMOUS_TRACE.load(Ordering::Relaxed) != 0 {
                let selected = PS_CREATE_AFTER_AUTONOMOUS_SELECT.fetch_add(1, Ordering::Relaxed) + 1;
                if selected <= 8 || selected.is_power_of_two() {
                    runtime::trace_autonomous_candidates();
                }
            }
            let autonomous = {
                let _stage = StageScope::enter(ch, Stage::AutonomousSelect);
                runtime::next_autonomous()
            };
            match autonomous {
                Ok(Some(sender)) => {
                    if crate::driver_launch::file_rpc_pump_for_diagnostic(ch) {
                        FILE_RECEIVE_AUTONOMOUS.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Ok(Some((reply, info))) = runtime::pending_route_snapshot(sender) {
                        trace_ps_create_event(b"autonomous-message", sender, reply, info);
                    }
                    trace_ps_create_receive(ch, b"autonomous-found", Some(sender));
                    let progressed = {
                        use crate::executive_ingress::AutonomousServiceProgress as Progress;
                        let _stage = StageScope::enter(ch, Stage::AutonomousService);
                        let parent_hint = runtime::dispatch(route).ok().and_then(|dispatch|
                            runtime::current_reply(route).ok().map(|reply| (route, dispatch, reply)));
                        match service_autonomous_scoped(sender, false, parent_hint) {
                            Ok(Progress::Progressed | Progress::RootRetained) => true,
                            Ok(Progress::Idle) => false,
                            Ok(Progress::ParentRetained(ticket)) =>
                                return PumpMessage::nested_restore_yield(ticket),
                            Ok(Progress::ParentQuarantined(ticket)) =>
                                return PumpMessage::nested_restore_quarantined(ticket),
                            // Retained acquisition may have no canonical restore ticket. Keep
                            // the enclosing pump's exact channel/Reply through its existing
                            // quarantined child-work outcome; do not finalize a parent wall.
                            _ => return PumpMessage::nested_child_work_quarantined(),
                        }
                    };
                    trace_ps_create_event(b"autonomous-return", sender, 0, 0);
                    trace_ps_create_receive(ch, b"autonomous-return", Some(sender));
                    if progressed {
                        // Once per create: a busy driver thread is served here without end.
                        let _ = PS_CREATE_AFTER_AUTONOMOUS_TRACE.compare_exchange(0, 1,
                            Ordering::Relaxed, Ordering::Relaxed);
                        continue;
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    crate::print_str(b"[pump-ingress] autonomous selection failed\n");
                    return PumpMessage::transport_wall();
                }
            }
        }
        let timer_irq_stage = StageScope::enter(ch, Stage::TimerIrqPreflight);
        let timer_checkpoint = !retained_seh && off_member
            && (ch.caps.kind == ReqKind::Irp || ch.caps.kernel_irq_yield)
            && crate::dispatcher_bootstrap::timer_work_pending();
        if timer_checkpoint && timer_probe_consumed {
            crate::driver_launch::trace_connect_child_receive_yield(
                ch.reply_cap, 1, timer_checkpoint, serviced_scheduler_yield, 0, 0, 0,
            );
            if crate::driver_launch::file_rpc_pump_for_diagnostic(ch) {
                FILE_RECEIVE_SCHEDULER_YIELD.fetch_add(1, Ordering::Relaxed);
            }
            trace_ps_create_receive(ch, b"timer-yield", Some(route));
            return PumpMessage::scheduler_yield();
        }
        // A pending timer still gets its scheduler pass, but first give a newly arrived Call
        // one nonblocking physical receive through the exact retained ingress owner. Otherwise
        // continuously republished timer demand can starve a worker's READY Call forever.
        timer_probe_consumed = timer_checkpoint;
        if inline_irq_checkpoint && irq_checkpoint {
            match service_inline_irq_checkpoint(ch, route) {
                Ok(()) => {}
                Err(InlineIrqRefusal::Lost) => {
                    crate::print_str(b"[pump-ingress] inline IRQ checkpoint lost its route\n");
                    return PumpMessage::transport_wall();
                }
                // Nothing ran: keep the IRQ bits for a later checkpoint and receive as before.
                Err(InlineIrqRefusal::NotServiced) => {
                    irq_checkpoint = false;
                    continue;
                }
                // The held receiver must not be received from; its owner restores it first.
                Err(InlineIrqRefusal::ParentRetained(ticket)) =>
                    return nested_restore_refusal(Some(ticket)),
            }
            // The checkpoint restored the exact route and Reply. A timer notification can
            // keep this higher-priority receiver runnable indefinitely while its provider
            // is already enqueued. Grant only that provider one dispatch opportunity.
            let _ = crate::driver_launch::handoff_exact_component_once(ch.tcb);
            // Deferred IRQ bits may remain set. This pass belongs to the observed arrival only;
            // inspect new Calls before waiting, then await another notification to retry.
            irq_checkpoint = false;
            continue;
        }
        drop(timer_irq_stage);
        let blocking = serviced_scheduler_yield || !timer_checkpoint;
        if deliver_recorded_timer_tick(blocking, off_member) {
            continue;
        }
        let file_receive = crate::driver_launch::file_rpc_pump_for_diagnostic(ch);
        let receive_started = if file_receive { crate::disk_census_ticks() } else { 0 };
        census_clock.end_phase();
        if observed_nested_file {
            crate::driver_launch::trace_port_connect_outer_probe(45, ch, 0);
        }
        trace_enclosed_ack_checkpoint(3, ch, route);
        let trace_enclosed = enclosed_wait.as_ref().is_some_and(|wait|
            wait.sample <= 16 || wait.sample.is_power_of_two());
        if let Some(wait) = &enclosed_wait {
            trace_enclosed_physical_receive(b"preflight", wait, ch, route, blocking, 0, 0);
            if trace_enclosed {
                crate::driver_launch::trace_enclosed_lower_pnp_wait_readiness(
                    wait.route, wait.dispatch, wait.reply, wait.token, wait.sample);
            }
        }
        if blocking && off_member && !crate::arm_nested_registry_retry_before_receive() {
            if let Some(wait) = &enclosed_wait {
                trace_enclosed_physical_receive(
                    b"timer-refused", wait, ch, route, blocking, 0, 0);
            }
            crate::print_str(b"[pump-ingress] registry retry timer unavailable\n");
            return PumpMessage::transport_wall();
        }
        trace_nested_registry_wake_gap(ch, route, blocking, &mut census_clock);
        // The Receive below can block: nothing after it may reuse a reading taken before it.
        census_clock.end_phase();
        if let Some(wait) = &enclosed_wait {
            trace_enclosed_physical_receive(b"enter", wait, ch, route, blocking, 0, 0);
        }
        // This is the final admission before the physical Receive. Pump bookkeeping and
        // registry retry arming can run another lane after the scheduler's earlier preflight.
        let owner_result = {
            let _stage = StageScope::enter(ch, Stage::ReceiveOwner);
            runtime::receive_owner_for_retry(route)
        };
        use nt_component_suspension::{nested_child_scheduler_turn,
            NestedChildSchedulerPhase as Phase, NestedChildSchedulerTurn as Turn};
        let admission = nested_child_scheduler_turn(
            Phase::ReceiveOwed, matches!(&owner_result, Ok(None)), owner_result.is_err());
        let execution = match (admission, owner_result) {
            (Turn::Receive, Ok(Some(execution))) => execution,
            (Turn::Defer(Phase::ReceiveOwed), Ok(None)) if retain_busy =>
                return PumpMessage::receive_owner_busy(),
            _ => {
                if let Some(wait) = &enclosed_wait {
                    trace_enclosed_physical_receive(
                        b"owner-refused", wait, ch, route, false, 0, 0);
                }
                crate::print_str(b"[pump-ingress] receive owner failed\n");
                return PumpMessage::transport_wall();
            }
        };
        // A driver-turn member never receives as root (#382 C'). With no lane executing, root's
        // own receive would take whatever arrives next. A child-work channel (a queued
        // callback's step) ends its turn with the scheduler yield instead: root's queued-
        // callback park runs the root-global work and retries the step on a member once it has
        // serviced. Any other channel took its own yield above if it had one; its idle receive
        // is refused at the member's park and walls.
        if blocking && execution == nt_component_suspension::IngressExecutionOwner::Idle
            && !off_member && ch.child_work_capable
        {
            return PumpMessage::scheduler_yield();
        }
        if trace_enclosed {
            if let Some(wait) = &enclosed_wait {
                trace_enclosed_physical_receive(b"owner-admitted", wait, ch, route, blocking, 0, 0);
            }
        }
        trace_ps_create_receive(ch, b"physical-receive", Some(route));
        record_active_syscall_physical_owner(&census_scope, route, ch.tcb, &mut census_clock);
        record_active_syscall_transition(
            &census_scope, SYSCALL_PHASE_PHYSICAL_WAIT, &mut census_clock);
        let (arrival, root_handled) =
            receive_or_park(route, execution, ch.tcb, blocking, trace_enclosed,
            ch.caps.kind, ch.child_work_capable);
        if trace_enclosed {
            if let Some(wait) = &enclosed_wait {
                trace_enclosed_physical_receive(b"runtime-return", wait, ch, route, blocking, 0, 0);
            }
        }
        match arrival {
            Ok(runtime::Arrival::Hosted) => {
                if let Some(wait) = &enclosed_wait {
                    trace_enclosed_physical_receive(
                        b"arrival-hosted", wait, ch, route, blocking, 0, 0);
                }
                observe_pump_receive_return(ch, observed_nested_file, file_receive,
                    receive_started, &FILE_RECEIVE_HOSTED, true);
                record_active_syscall_transition(
                    &census_scope, SYSCALL_PHASE_HOSTED, &mut census_clock);
                record_active_syscall_provider_arrival(
                    &census_scope, 1, 0, 0, 0, &mut census_clock);
                trace_ps_create_receive(ch, b"hosted-arrival", Some(route));
                trace_ps_create_event(b"hosted-arrival", route, 0, 0);
            }
            Ok(runtime::Arrival::Call { route: sender, reply }) => {
                if let Some(wait) = &enclosed_wait {
                    trace_enclosed_physical_receive(
                        b"arrival-call", wait, ch, route, blocking, sender.badge(), reply);
                }
                observe_pump_receive_return(ch, observed_nested_file, file_receive,
                    receive_started, &FILE_RECEIVE_CALL, true);
                record_active_syscall_transition(
                    &census_scope, SYSCALL_PHASE_CALL, &mut census_clock);
                let info = runtime::pending_route_snapshot(sender)
                    .ok().flatten().filter(|(held_reply, _)| *held_reply == reply)
                    .map_or(0, |(_, info)| info);
                record_active_syscall_provider_arrival(
                    &census_scope, 2, sender.badge(), reply, info, &mut census_clock,
                );
                trace_ps_create_receive(ch, b"call-arrival", Some(sender));
                trace_ps_create_event(b"call-arrival", sender, reply, 0);
                // This pass's root-wide work ran just before the Receive and runs again before
                // the next one. The driver that called waits for nothing but its answer.
                if sender == route && enclosed_wait.is_none() {
                    if let Some(message) = take_own_call(ch, route) {
                        return message;
                    }
                }
                // The coordinator retains unrelated Calls for their exact source. Inspect only
                // this invocation's stored arrival on the next pass.
            }
            Ok(runtime::Arrival::Notification(message)) => {
                if let Some(wait) = &enclosed_wait {
                    trace_enclosed_physical_receive(
                        b"arrival-notification", wait, ch, route, blocking,
                        message.badge(), 0);
                }
                let counter = if crate::badge_has_delay_timer(message.badge()) {
                    &FILE_RECEIVE_TIMER
                } else {
                    &FILE_RECEIVE_OTHER_NOTIFICATION
                };
                observe_pump_receive_return(ch, observed_nested_file, file_receive,
                    receive_started, counter, true);
                record_active_syscall_transition(
                    &census_scope, SYSCALL_PHASE_NOTIFICATION, &mut census_clock);
                record_active_syscall_notification(
                    &census_scope, message.badge(), message.info(), timer_checkpoint,
                    &mut census_clock,
                );
                trace_ps_create_receive(ch, b"notification", Some(route));
                // The shared ingress has already proven NoCall with a free Reply. An empty
                // nonblocking probe has no sender: it is neither an executive event nor
                // watchdog progress, so it never reaches the event handling below.
                if message.badge() == 0 && message.info() == 0 {
                    if !timer_checkpoint {
                        continue;
                    }
                    crate::driver_launch::trace_connect_child_receive_yield(
                        ch.reply_cap, 2, timer_checkpoint, serviced_scheduler_yield,
                        message.badge(), message.info(), 0,
                    );
                    if file_receive {
                        FILE_RECEIVE_SCHEDULER_YIELD.fetch_add(1, Ordering::Relaxed);
                    }
                    return PumpMessage::scheduler_yield();
                }
                // Root owns executive events. On a parked member root has already handled
                // this one and passed only its remainder (#382 step 2c).
                let (event, irq) = match root_handled {
                    Some(seen) => seen.map_or((false, false),
                        |seen| (seen.timer || seen.irq, seen.irq)),
                    None => {
                        {
                            let _stage = StageScope::enter(ch, Stage::CensusTick);
                            crate::census_tick_static(
                                census_clock.now(|| crate::monotonic_time_100ns()));
                        }
                        let _stage = StageScope::enter(ch, Stage::EventBadge);
                        let (event, _, irq) = pump_handle_executive_event_badge(message.badge());
                        (event, irq)
                    }
                };
                if irq {
                    match ch.caps.kind {
                        ReqKind::Irp => { IRQ_IRP_RECEIVES.fetch_add(1, Ordering::Relaxed); }
                        ReqKind::Syscall => { IRQ_SYSCALL_RECEIVES.fetch_add(1, Ordering::Relaxed); }
                    }
                    if retained_seh {
                        IRQ_RETAINED_SEH_RECEIVES.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if !event {
                    continue;
                }
                if pump_deadman_tripped() {
                    return PumpMessage::deadman_wall();
                }
                if inline_irq_checkpoint && (irq || inline_irq_work_pending()) {
                    irq_checkpoint = true;
                }
                let scheduler_demand = if inline_irq_checkpoint { 0 }
                    else { pump_scheduler_work_bits(ch, irq) };
                if scheduler_demand != 0 {
                    crate::driver_launch::trace_connect_child_receive_yield(
                        ch.reply_cap, 3, timer_checkpoint, serviced_scheduler_yield,
                        message.badge(), message.info(), scheduler_demand,
                    );
                    if file_receive {
                        FILE_RECEIVE_SCHEDULER_YIELD.fetch_add(1, Ordering::Relaxed);
                    }
                    trace_ps_create_receive(ch, b"scheduler-yield", Some(route));
                    return PumpMessage::scheduler_yield();
                }
            }
            Err(_) => {
                if let Some(wait) = &enclosed_wait {
                    trace_enclosed_physical_receive(
                        b"arrival-error", wait, ch, route, blocking, 0, 0);
                }
                observe_pump_receive_return(ch, observed_nested_file, file_receive,
                    receive_started, &FILE_RECEIVE_ERROR, false);
                crate::print_str(b"[pump-ingress] physical receive failed\n");
                return PumpMessage::transport_wall();
            }
        }
    }
}

pub(super) unsafe fn autonomous(ch: &PumpChannel) -> bool {
    matches!(runtime::channel_route(ch).and_then(|route| route.ok_or(runtime::Error::UnknownPeer))
        .and_then(|route| runtime::physical_source(route)),
        Ok(source) if matches!(source.kind, runtime::PhysicalSourceKind::SystemThread { .. }))
}

/// Persistent dispatch workers retain their invocation across a service wait; unlike autonomous
/// threads, the service ACK cannot finish their enclosing dispatch.
#[track_caller]
pub(super) unsafe fn service_wait_yields(ch: &PumpChannel) -> bool {
    if autonomous(ch) { return true; }
    if ch.caps.kind != ReqKind::Irp { return false; }
    // The exact class source has already parked its CONNECT Call. Its retained owner must
    // redrive the port provider before this receiver can deliver the first service Reply.
    if crate::driver_launch::parked_hosted_connect_source_channel(ch) { return false; }
    // An entered CONNECT may synchronously call its exact class HOOK worker. That worker's
    // physical dispatch must finish before the provider can return to the parked source.
    if crate::driver_launch::entered_hosted_connect_hook_channel(ch) { return false; }
    let yields = matches!(runtime::channel_route(ch).and_then(|route| route.ok_or(runtime::Error::UnknownPeer))
        .and_then(|route| runtime::physical_source(route)),
        Ok(source) if matches!(source.domain, runtime::PhysicalDomain::Hosted(_))
            && matches!(source.kind, runtime::PhysicalSourceKind::DispatchWorker { .. }));
    if active_pnp_start_receive()
        && crate::driver_launch::hosted_class_irp_lane::is_channel(ch)
    {
        static CLASS_WAIT_TRACE: AtomicU64 = AtomicU64::new(0);
        if CLASS_WAIT_TRACE.fetch_add(1, Ordering::Relaxed) < 32 {
            crate::print_str(b"[nested-pnp-class-wait] caller-line/tcb/reply/route/yields=");
            for value in [core::panic::Location::caller().line() as u64, ch.tcb,
                ch.reply_cap, ch.ingress_route.map_or(0, |route| route.badge()),
                u64::from(yields)] {
                crate::print_str(b"/");
                crate::print_u64(value);
            }
            crate::print_str(b"\n");
        }
    }
    if crate::driver_launch::hosted_connect_pending_reply_published() {
        static TRACE_COUNT: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(0);
        if TRACE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 48 {
            crate::print_str(b"[connect-service-wait] caller/tcb/reply/yields=");
            crate::print_u64(core::panic::Location::caller().line() as u64);
            crate::print_str(b"/"); crate::print_u64(ch.tcb);
            crate::print_str(b"/"); crate::print_u64(ch.reply_cap);
            crate::print_str(b"/"); crate::print_u64(u64::from(yields));
            crate::print_str(b"\n");
        }
    }
    yields
}

pub(super) unsafe fn service_autonomous(route: PeerRoute)
    -> Result<crate::executive_ingress::AutonomousServiceProgress, runtime::Error> {
    service_autonomous_scoped(route, false, None)
}

pub(super) unsafe fn service_autonomous_at_root(
    route: PeerRoute,
) -> Result<crate::executive_ingress::AutonomousServiceProgress, runtime::Error> {
    use crate::executive_ingress::{ordinary_autonomous_retirement_scope, AutonomousServiceProgress as Progress};
    if !ordinary_autonomous_retirement_scope() {
        return service_autonomous_scoped(route, false, None);
    }
    let selector = crate::root_reply_park::observe_root_selector();
    let result = service_autonomous_scoped(route, true, None)?;
    if result == Progress::RootContained && (!ordinary_autonomous_retirement_scope()
        || crate::root_reply_park::observe_root_selector() != selector)
    {
        return Err(runtime::Error::Retirement);
    }
    Ok(result)
}

unsafe fn autonomous_result_finished(route: PeerRoute, result: &PumpResult) -> bool {
    (result.completed && crate::service_sec_image::component_execution_lane_is_idle(route.identity().lane))
        || result.provider_wait_suspended()
}

fn autonomous_result_retained(result: &PumpResult) -> bool {
    result.nested_restore_yield.is_some() || result.nested_restore_quarantined.is_some()
        || result.nested_child_work.is_some() || result.callback_suspended
        || result.provider_wait_capture_refusal.is_some() || result.lpc_wait_suspended
        || result.scheduler_yielded || result.receive_yield().is_some()
        || result.service_wait_yield.is_some() || result.maintenance_yield.is_some()
        || result.gui_copyout_reply.is_some() || result.gui_copyout_pending.is_some()
}

unsafe fn service_autonomous_scoped(
    route: PeerRoute, root_origin: bool,
    parent_hint: Option<(PeerRoute, nt_component_suspension::LaneDispatchIdentity, u64)>,
) -> Result<crate::executive_ingress::AutonomousServiceProgress, runtime::Error> {
    use crate::executive_ingress::AutonomousServiceProgress as Progress;
    use crate::driver_launch::{AutonomousRetirementOutcome, HeldAutonomousRetirement};
    use autonomous_continuation as retained;
    // A running autonomous lane (including an already-resumed wait) belongs to
    // its current continuation. Do not park it to admit itself as a new Call.
    if runtime::running_lane() == Some(route.identity().lane) {
        return Ok(Progress::Idle);
    }
    // Stopped inside a short internal lock, the running lane would keep every newer lane of its
    // component waiting, and it could go on only after they had finished (#1282). The call stays
    // retained, unentered, until the lane's next event.
    if runtime::running_lane_holds_short_lock() {
        return Ok(Progress::Idle);
    }
    // Served now, the call might have to be kept, and then the running lane needs an owner that
    // takes it back later.
    if runtime::running_lane_may_not_pause() {
        return Ok(Progress::Idle);
    }
    let Ok(owner) = retained::reserve(route) else { return Ok(Progress::Idle); };
    runtime::note_autonomous_attempt(route);
    use runtime::nested::ServiceParkOutcome;
    match runtime::nested::park_current_service() {
        ServiceParkOutcome::NoRunningLane => retained::attach_parent(owner, None),
        ServiceParkOutcome::Parked(parent) => retained::attach_parent(owner, Some(parent)),
        ServiceParkOutcome::RefusedNoEffect(_) => {
            let _ = retained::release(owner);
            return Ok(Progress::Idle);
        }
        ServiceParkOutcome::Retained(_) => {
            let parent = parent_hint.and_then(|(route, dispatch, reply)|
                runtime::nested::retained_autonomous_park_failure(route, dispatch, reply));
            return Ok(retained::fence_acquisition(owner, parent));
        }
    }
    let parent_ticket = retained::parent_ticket(owner);
    let root_containment = root_origin && parent_ticket.is_none();
    let mut retained_progress = None;
    let serviced = (|| {
        driver_client_fault::enter_unknown();
        let resumed = match runtime::autonomous_acknowledged_wait_identity(route)? {
            Some((dispatch, reply, token)) =>
                runtime::resume_service_exact(route, dispatch, reply, token)?,
            None => false,
        };
        match runtime::admit_named(route) {
            Ok(_) => {}
            // The ledger certifies no entry. Leave the Call where it was retained,
            // restore the exact parent, and report only actual predecessor progress.
            Err(Some(_)) => return Ok(resumed),
            Err(None) => return Err(runtime::Error::PhysicalIdentity),
        }
        let channel = crate::driver_launch::autonomous_pump_channel(route)
            .ok_or(runtime::Error::PhysicalIdentity)?;
        let message = runtime::stored_current_message(route)?;
        let mut reply = channel.reply_cap;
        let mut seh = hosted_seh_pump::SehLease::claim(&channel, reply, true)
            .ok_or(runtime::Error::PhysicalIdentity)?;
        let outcome = component_pump_loop(
            &channel,
            PumpMessage::from_received(message),
            &mut reply,
            nt_user_host::component_pump::ComponentPumpAccounting::new(false),
            &mut seh.pump,
            false,
        );
        driver_client_fault::leave(&channel);
        let suspended = outcome.callback_suspended
            || outcome.provider_wait_suspended
            || outcome.lpc_wait_suspended;
        trace_ps_create_event(b"autonomous-pump-exit", route, reply, u64::from(suspended) << 12);
        let seh_finished = seh.finish(&channel, reply, suspended);
        trace_ps_create_event(b"autonomous-seh-finish", route, reply, u64::from(seh_finished) << 12);
        // A typed nested exit is never a wall of the enclosing autonomous thread. Capture
        // every exact retained field before unwinding its pump frame, even if SEH settlement
        // refused. The admission slot was reserved before the child could enter.
        if outcome.nested_restore_yield.is_some() || outcome.nested_restore_quarantined.is_some()
            || outcome.nested_child_work.is_some() || outcome.callback_suspended
            || outcome.provider_wait_capture_refusal.is_some() || outcome.lpc_wait_suspended
            || outcome.scheduler_yielded || outcome.receive_yield().is_some()
            || outcome.service_wait_yield.is_some() || outcome.maintenance_yield.is_some()
            || outcome.gui_copyout_reply.is_some() || outcome.gui_copyout_pending.is_some()
        {
            let result = pump_result_from_outcome_scoped(&channel, outcome, reply, true);
            retained_progress = Some(retained::retain_result(owner, channel, result, seh_finished));
            return Ok(false);
        }
        if !seh_finished { return Err(runtime::Error::PhysicalIdentity); }
        // The autonomous thread does not speak the dispatch-worker completion protocol.
        if outcome.completed
            && crate::service_sec_image::component_execution_lane_is_idle(route.identity().lane)
            || outcome.provider_wait_suspended
        {
            Ok(true)
        } else {
            pump_wall_state_diag(&channel, outcome);
            Err(runtime::Error::Protocol)
        }
    })();
    if let Some(progress) = retained_progress { return Ok(progress); }
    trace_ps_create_event(b"autonomous-serviced", route, 0,
        u64::from(matches!(serviced, Ok(true))) << 12);
    let progressed = match serviced {
        Ok(progressed) => progressed,
        Err(_) => {
            autonomous_failure_diag(route, b"terminate/drain");
            if let Some(parent) = parent_ticket {
                match crate::driver_launch::terminate_failed_autonomous_service_held(route, parent) {
                    HeldAutonomousRetirement::SharedRetired => true,
                    retirement => return Ok(retained::retain_retirement(owner, retirement)),
                }
            } else {
                match crate::driver_launch::terminate_failed_autonomous_service_scoped(route, root_containment) {
                    AutonomousRetirementOutcome::SharedRetired => true,
                    AutonomousRetirementOutcome::RootContained if root_containment => {
                        let _ = retained::release(owner);
                        return Ok(Progress::RootContained);
                    }
                    _ => {
                        autonomous_failure_diag(route, b"uncertain; parent retained");
                        let _ = retained::fence(owner);
                        return Err(runtime::Error::Retirement);
                    }
                }
            }
        }
    };
    trace_ps_create_event(b"autonomous-restore-enter", route, 0, 0);
    let mut parent = retained::release(owner);
    if let Err(error) = runtime::nested::restore(&mut parent) {
        autonomous_failure_diag(route, b"parent restoration retained");
        if let Some(ticket) = runtime::nested::claim_refused(&mut parent) {
            return Ok(if runtime::nested::pending_ticket(ticket) {
                Progress::ParentRetained(ticket)
            } else { Progress::ParentQuarantined(ticket) });
        }
        return Err(error);
    }
    trace_ps_create_event(b"autonomous-restore-return", route, 0, 0);
    Ok(if progressed { Progress::Progressed } else { Progress::Idle })
}

unsafe fn autonomous_failure_diag(route: PeerRoute, stage: &[u8]) {
    crate::print_str(b"[autonomous-ingress] ");
    crate::print_str(stage);
    crate::print_str(b" badge=");
    crate::print_u64(route.badge());
    crate::print_str(b" tcb=");
    crate::print_u64(route.identity().executor);
    crate::print_str(b"\n");
}

pub(super) unsafe fn reply(ch: &PumpChannel, reply: u64, info: u64, words: [u64; 4]) -> bool {
    reply_with_info(ch, reply, info, words, false)
}

pub(super) unsafe fn reply_seh(ch: &PumpChannel, reply: u64, info: u64, words: [u64; 4]) -> bool {
    if nt_unwind::seh_transport::SehCommand::parse(info, words).is_none() {
        crate::print_str(b"[fsd-seh] malformed command reply\n");
        PUMP_REPLY_ERRORS.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    reply_with_info(ch, reply, info, words, true)
}

unsafe fn reply_with_info(ch: &PumpChannel, reply: u64, info: u64, words: [u64; 4], labeled: bool) -> bool {
    // Capture the entire IPC bank before any
    // binding probe can overwrite MR4+, then pass an owned payload to the retained reply owner.
    if info & 0xf80 != 0 || (info >> 12 != 0 && !labeled) || (info & 0x7f) > 120 {
        if labeled { crate::print_str(b"[fsd-seh] reply info refused\n"); }
        PUMP_REPLY_ERRORS.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    let captured = crate::ipc_message::capture_received(0, info, words);
    let len = (info & 0x7f) as usize;
    let mut payload = [0u64; 120];
    for (index, word) in payload[..len].iter_mut().enumerate() {
        *word = captured.word(index).expect("validated Reply length");
    }
    match runtime::channel_route(ch) {
        Ok(Some(route)) => {
            // The durable Construction and its actual owned create Call name this receipt.
            // Numeric Reply words alone can never infer a prepared system-thread owner. The
            // same check runs when a deferred Reply finally reaches the shared transport.
            let prepared = match crate::driver_launch::prepared_system_thread_reply_at(ch, reply) {
                Ok(prepared) => prepared,
                Err(()) => return false,
            };
            if let Some(words) = prepared {
                if info != 4 || payload[..len] != words {
                    return false;
                }
            }
            let result = runtime::reply_with_info(route, reply, info, &payload[..len]);
            if labeled && result.is_err() { crate::print_str(b"[fsd-seh] retained reply refused\n"); }
            if result.is_err() { return false; }
            if let Some(words) = prepared {
                // The actual shared Reply has acknowledged. Record the exact owner before
                // autonomous completion or adoption can replace its dispatch/Reply witness.
                return crate::driver_launch::acknowledge_prepared_system_thread_reply(
                    ch, reply, words,
                );
            }
            true
        }
        Ok(None) | Err(_) => {
            if labeled { crate::print_str(b"[fsd-seh] reply route refused\n"); }
            PUMP_REPLY_ERRORS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

pub(super) unsafe fn authenticated_badge(ch: &PumpChannel, badge: u64) -> bool {
    matches!(runtime::channel_route(ch), Ok(Some(route)) if route.badge() == badge)
}
