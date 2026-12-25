//! Retained provider results and callback handoffs through client delivery and reply retirement.

use super::*;
use core::fmt::Write;
use nt_component_suspension::{LaneDispatchIdentity, TerminalIdentity, TerminalPhase, TerminalStage, TerminalStageOutcome};
use nt_component_suspension::peer_registry::PeerRoute;
use nt_user_host::hosted_return_target::HostedReply;
use alloc::boxed::Box;

#[derive(Clone, Copy)]
enum NativeReturn {
    Hosted(win32k_glue::CompletedWin32kDispatch),
    Kernel { caller: nt_user_host::provider_kernel_activation::KernelProviderCaller, status: u32 },
    Incomplete,
}

pub(crate) struct NativeTerminal {
    returned: NativeReturn,
    status: u64,
    /// Cold quarantine evidence lives in its own heap owner, so every terminal move along
    /// the delivery path copies a handle, not the retained pump (#703).
    evidence: Option<Box<RetainedEvidence>>,
    callback: Option<component_callback_transfer::CallbackTransfer>,
}

/// The native authority a blocked terminal keeps instead of a provider result. A terminal
/// holds at most one: the rejected new wait or the returned pump. Neither is delivered,
/// replayed or reused, and the Indeterminate terminal that owns it never retires.
#[allow(dead_code)] // Retained for exact-owner diagnostics; never executed again.
#[derive(Clone, Copy)]
enum RetainedEvidence {
    RejectedRepark(PendingComponentDispatch),
    Pump(RetainedPump),
}

/// Durable storage for the evidence one resume may have to retain, reserved before its pump
/// enters the provider. Heap exhaustion is then a no-effect refusal, never a panic after the
/// pump's effects; an unused reservation is released when dropped.
pub(super) struct EvidenceReservation(Box<core::mem::MaybeUninit<RetainedEvidence>>);

impl EvidenceReservation {
    pub(super) fn reserve() -> Option<Self> {
        // The terminal that keeps this evidence never retires; it outlives transient scopes.
        let _durable = allocator::enter_durable();
        let layout = core::alloc::Layout::new::<RetainedEvidence>();
        let pointer = unsafe { alloc::alloc::alloc(layout) };
        if pointer.is_null() { return None; }
        Some(Self(unsafe {
            Box::from_raw(pointer.cast::<core::mem::MaybeUninit<RetainedEvidence>>())
        }))
    }

    fn retain(self, evidence: RetainedEvidence) -> Box<RetainedEvidence> {
        Box::write(self.0, evidence)
    }
}

/// The old suspension and the returned pump stay under one terminal owner: a refused
/// labelled Call, or a pause with no owner yet. Neither the provider's missing request, an
/// invalid badge nor an unowned pause can authorize a replay.
#[allow(dead_code)] // Retained for exact-owner diagnostics; never executed again.
#[derive(Clone, Copy)]
struct RetainedPump {
    previous: PendingComponentDispatch,
    pump: spawn_hosts::PumpResult,
    channel: spawn_hosts::PumpChannel,
    pause: nt_user_host::pump_pause::PumpPause,
}

impl NativeTerminal {
    pub(super) fn nested_callback(
        callback: component_callback_transfer::CallbackTransfer,
    ) -> Self {
        let mut payload = Self::blocked(0);
        payload.callback = Some(callback);
        payload
    }

    pub(super) fn take_callback(&mut self) -> Option<component_callback_transfer::CallbackTransfer> {
        self.callback.take()
    }

    pub(super) const fn completed(dispatch: win32k_glue::CompletedWin32kDispatch) -> Self {
        Self {
            returned: NativeReturn::Hosted(dispatch),
            status: dispatch.status,
            evidence: None,
            callback: None,
        }
    }

    const fn blocked(status: u32) -> Self {
        Self {
            returned: NativeReturn::Incomplete,
            status: status as u64,
            evidence: None,
            callback: None,
        }
    }

    pub(super) const fn kernel_return(
        caller: nt_user_host::provider_kernel_activation::KernelProviderCaller,
        status: u32,
    ) -> Self {
        let mut payload = Self::blocked(status);
        payload.returned = NativeReturn::Kernel { caller, status };
        payload
    }

    pub(super) fn kernel_result(
        &self,
    ) -> Option<(nt_user_host::provider_kernel_activation::KernelProviderCaller, u32)> {
        match self.returned {
            NativeReturn::Kernel { caller, status }
                if self.status == status as u64
                    && self.evidence.is_none()
                    && self.callback.is_none() => Some((caller, status)),
            _ => None,
        }
    }

}

#[inline(never)]
pub(super) unsafe fn retain_callback_transfer(
    lane: nt_component_suspension::LaneHandle,
    reply_object: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
    callback: component_callback_transfer::CallbackTransfer,
    captured: Result<u64, u32>,
) {
    let mut payload = NativeTerminal::blocked(0);
    payload.callback = Some(callback);
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let (identity, failure) = match captured {
        Ok(token) => match lanes.retain_external_terminal_running(
            lane, reply_object, key, owner, token, payload,
        ) {
            Ok(identity) => (identity, None),
            Err((_error, payload)) => (
                lanes.retain_terminal_running(lane, reply_object, key, owner, payload)
                    .unwrap_or_else(|(error, _)| panic!("callback handoff rejection lost its source owner: {:?}", error)),
                Some(0xC000_000D),
            ),
        },
        Err(status) => (
            lanes.retain_terminal_running(lane, reply_object, key, owner, payload)
                .unwrap_or_else(|(error, _)| panic!("callback capture failure lost its source owner: {:?}", error)),
            Some(status),
        ),
    };
    if let Some(status) = failure {
        let mut attempt = lanes.begin_terminal_stage(identity, reply_object, TerminalStage::Output)
            .expect("callback failure lost its delivery stage");
        lanes.record_terminal_stage(&mut attempt, reply_object, TerminalStageOutcome::Indeterminate(status))
            .expect("callback failure lost its retained payload");
        report_retained_failure(lane, b"callback-capture", Some(TerminalStage::Output), None, true);
    }
}

/// Transfer a captured maintenance callback from its durable physical owner into a typed
/// shared terminal. A rejected terminal admission restores the callback to the same ticket.
pub(super) unsafe fn retain_maintenance_callback_transfer(
    ticket: root_maintenance_owner::RootMaintenanceTicket,
    key: nt_component_suspension::SuspensionKey,
    token: u64,
) -> Result<TerminalIdentity, nt_component_suspension::LaneError> {
    let Some(callback) = root_maintenance_owner::take_callback(ticket) else {
        return Err(nt_component_suspension::LaneError::InvalidPhase);
    };
    let mut payload = NativeTerminal::blocked(0);
    payload.callback = Some(callback);
    match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .retain_shared_root_maintenance_external_terminal_running(
            ticket.route, ticket.dispatch, ticket.dispatch.lane(), ticket.reply,
            key, ticket.owner, token, payload,
        ) {
        Ok(identity) => Ok(identity),
        Err((error, mut payload)) => {
            if let Some(callback) = payload.callback.take() {
                let _ = root_maintenance_owner::store_callback(ticket, callback);
            }
            Err(error)
        }
    }
}

pub(super) unsafe fn retain_incomplete_provider(
    lane: nt_component_suspension::LaneHandle,
    reply_object: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
    next: Option<PendingComponentDispatch>,
    status: u32,
    evidence: EvidenceReservation,
) {
    // A rejected new wait is not a provider return. Keep both the previous native authority and
    // the newly parked physical continuation; neither the lane nor the client reply is reusable.
    let mut payload = NativeTerminal::blocked(status);
    payload.evidence = next.map(|next| evidence.retain(RetainedEvidence::RejectedRepark(next)));
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let identity = lanes
        .retain_terminal_running(lane, reply_object, key, owner, payload)
        .unwrap_or_else(|(error, _)| panic!("rejected component re-wait lost its retained authority: {:?}", error));
    let mut attempt = lanes
        .begin_terminal_stage(identity, reply_object, TerminalStage::Output)
        .expect("rejected component re-wait lost its uncertainty owner");
    lanes
        .record_terminal_stage(
            &mut attempt,
            reply_object,
            TerminalStageOutcome::Indeterminate(status),
        )
        .expect("rejected component re-wait uncertainty publication failed");
    report_retained_failure(lane, b"repark-rejected", Some(TerminalStage::Output), None, false);
}

/// A refused labelled Call retains the old Running suspension and the full returned pump in
/// the same terminal row. The indeterminate output stage forbids delivery or lane retirement.
pub(super) unsafe fn retain_capture_refused(
    lane: nt_component_suspension::LaneHandle,
    reply_object: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
    previous: PendingComponentDispatch,
    pump: spawn_hosts::PumpResult,
    channel: spawn_hosts::PumpChannel,
    status: u32,
    evidence: EvidenceReservation,
) {
    assert!(pump.provider_wait_capture_refusal.is_some(),
        "capture refusal requires the exact observed labelled Call");
    let pause = pump.pause();
    retain_pump(lane, reply_object, key, owner, RetainedPump { previous, pump, channel, pause },
        status, b"provider-capture-refused", evidence);
}

/// #671: a resumed pump whose raw pump and Reply stay in the same indeterminate terminal row
/// as a refused capture: no delivery, replay or reuse. A Wall is retained for good, because
/// whether its Reply was delivered is unknown, and so is a deferred service with no request
/// to repark. The other pauses here wait for their owner:
/// nested restore and child work (#628).
pub(super) unsafe fn retain_paused_pump(
    lane: nt_component_suspension::LaneHandle,
    reply_object: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
    previous: PendingComponentDispatch,
    pump: spawn_hosts::PumpResult,
    channel: spawn_hosts::PumpChannel,
    pause: nt_user_host::pump_pause::ResumePumpPause,
    evidence: EvidenceReservation,
) {
    use nt_user_host::pump_pause::ResumePumpPause;
    assert!(pump.pause() == pause.pause(), "a retained pause keeps its exact returned pump");
    let reason: &[u8] = match pause {
        ResumePumpPause::Wall => b"pump-wall",
        ResumePumpPause::ServiceDeferred => b"pump-service-deferred",
        _ => b"pump-pause-retained",
    };
    let status = pump.status as u32;
    retain_pump(lane, reply_object, key, owner,
        RetainedPump { previous, pump, channel, pause: pause.pause() }, status, reason, evidence);
}

unsafe fn retain_pump(
    lane: nt_component_suspension::LaneHandle,
    reply_object: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
    retained: RetainedPump,
    status: u32,
    reason: &[u8],
    evidence: EvidenceReservation,
) {
    let mut payload = NativeTerminal::blocked(status);
    payload.evidence = Some(evidence.retain(RetainedEvidence::Pump(retained)));
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let identity = lanes
        .retain_terminal_running(lane, reply_object, key, owner, payload)
        .unwrap_or_else(|(error, payload)| {
            trace_rejected_pump_owner(lanes, lane, reply_object, key, owner, reason, error, &payload);
            panic!("retained provider pump lost its authority: {:?}", error);
        });
    let mut attempt = lanes
        .begin_terminal_stage(identity, reply_object, TerminalStage::Output)
        .expect("retained provider pump lost its uncertainty owner");
    lanes
        .record_terminal_stage(
            &mut attempt,
            reply_object,
            TerminalStageOutcome::Indeterminate(status),
        )
        .expect("retained provider pump uncertainty publication failed");
    report_retained_failure(lane, reason, Some(TerminalStage::Output), None, false);
}

/// Capture the original stop and current lane before the panic handler parks the root.
#[inline(never)]
fn trace_rejected_pump_owner(
    lanes: &ComponentLanes,
    lane: nt_component_suspension::LaneHandle,
    reply: u64,
    key: nt_component_suspension::SuspensionKey,
    owner: nt_component_suspension::SuspensionOwner,
    reason: &[u8],
    error: nt_component_suspension::LaneError,
    payload: &NativeTerminal,
) {
    use nt_component_suspension::SuspensionPhase;
    let top = lanes.top(lane).ok().flatten().map(|frame| {
        let phase = match &frame.phase {
            SuspensionPhase::Waiting => "Waiting",
            SuspensionPhase::Selected { .. } => "Selected",
            SuspensionPhase::Resuming { .. } => "Resuming",
            SuspensionPhase::ResumingChildParked { .. } => "ResumingChildParked",
            SuspensionPhase::ResumingChildQuarantined { .. } => "ResumingChildQuarantined",
            SuspensionPhase::ResumeRefused { .. } => "ResumeRefused",
            SuspensionPhase::Cancelled { .. } => "Cancelled",
            SuspensionPhase::MaintenanceWaiting { .. } => "MaintenanceWaiting",
            SuspensionPhase::MaintenanceReady { .. } => "MaintenanceReady",
            SuspensionPhase::MaintenanceResuming { .. } => "MaintenanceResuming",
            SuspensionPhase::NestedTerminal => "NestedTerminal",
        };
        (frame.key, frame.owner.dispatch_id, frame.owner == owner, phase)
    });
    let mut record = nt_printf::record::RecordBuffer::<768>::new();
    let _ = writeln!(record,
        "[retained-pump-owner-refused] reason={} error={:?} lane={}/{} key={:?} owner-dispatch={} reply={} live-reply={:?} epoch={:?} running={:?} lane-phase={:?} top={:?}",
        core::str::from_utf8(reason).unwrap_or("unknown"), error, lane.index, lane.generation,
        key, owner.dispatch_id, reply, lanes.binding(lane).ok().map(|binding| binding.reply_object),
        lanes.active_dispatch_identity(lane).ok().flatten().map(|dispatch| dispatch.epoch()),
        lanes.running(), lanes.phase(lane), top);
    if let Some(RetainedEvidence::Pump(retained)) = payload.evidence.as_deref() {
        let pump = &retained.pump;
        let _ = writeln!(record,
            "[retained-pump-stop] pause={:?} tcb={} pump-reply={} status={:#x} wall-label={:#x} wall-ip={:#x} wall-address={:#x} capture={:?}",
            retained.pause, retained.channel.tcb, pump.reply_cap, pump.status as u32,
            pump.wall_label, pump.wall_ip, pump.wall_addr,
            pump.provider_wait_capture_refusal.map(|refusal| (refusal.reason, refusal.label, refusal.observed_badge)));
    }
    sel4_rt::print_record(if record.overflowed() {
        b"[retained-pump-owner-refused] trace truncated\n"
    } else { record.bytes() });
}

static DELIVERY_FAILURES: AtomicU64 = AtomicU64::new(0);
static HOSTED_OUTPUT_FAILURE_TRACES: AtomicU64 = AtomicU64::new(0);
static SHARED_RETURN_FAILURE_TRACES: AtomicU64 = AtomicU64::new(0);
static WINLOGON_BITBLT_OUTPUT_TRACES: AtomicU64 = AtomicU64::new(0);
static RETIRED: AtomicU64 = AtomicU64::new(0);
static CALLBACK_HANDOFFS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SharedReturn {
    Complete,
    ContinueAndRepark(u64),
    Repark(u64),
}

struct PendingSharedReturn {
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    action: SharedReturn,
    entered: bool,
    ready: bool,
    maintenance_ticket: Option<root_maintenance_owner::RootMaintenanceTicket>,
    nested_ticket: Option<nested_restore_owner::NestedRestoreOwnerTicket>,
    gui_ticket: Option<win32k_glue::ordinary_gui_copyout_owner::Ticket>,
    continue_repark: Option<nt_component_suspension::SharedContinueRepark>,
}

impl PendingSharedReturn {
    /// Prepare the two-stage owner before semantic retirement can transfer its authority here.
    fn new(
        route: PeerRoute,
        dispatch: LaneDispatchIdentity,
        reply: u64,
        action: SharedReturn,
        ready: bool,
        maintenance_ticket: Option<root_maintenance_owner::RootMaintenanceTicket>,
        nested_ticket: Option<nested_restore_owner::NestedRestoreOwnerTicket>,
        gui_ticket: Option<win32k_glue::ordinary_gui_copyout_owner::Ticket>,
    ) -> Option<Self> {
        let continue_repark = match action {
            SharedReturn::ContinueAndRepark(token) => Some(
                nt_component_suspension::SharedContinueRepark::new(
                    route, dispatch, reply, token,
                ).ok()?,
            ),
            _ => None,
        };
        Some(Self {
            route, dispatch, reply, action, entered: false, ready,
            maintenance_ticket, nested_ticket, continue_repark,
            gui_ticket,
        })
    }
}

// A successful semantic retirement transfers the exact physical dispatch to this row. A
// refused final Call leaves it ready; an entered but failed completion remains owned and is never
// replayed. Index alone is not authority: every attempt also carries its lane generation/epoch.
static mut PENDING_SHARED_RETURNS: [Option<PendingSharedReturn>; COMPONENT_EXECUTION_LANE_CAPACITY] =
    [const { None }; COMPONENT_EXECUTION_LANE_CAPACITY];
// Local Reply retirement may succeed before a later shared semantic finish refuses. Retain the
// exact terminal identity so a retry cannot release the same Reply twice.
static mut SHARED_RETIRED_REPLIES: [Option<TerminalIdentity>; COMPONENT_EXECUTION_LANE_CAPACITY] =
    [None; COMPONENT_EXECUTION_LANE_CAPACITY];

unsafe fn reserve_root_maintenance_shared_return(
    identity: TerminalIdentity,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    action: SharedReturn,
    ticket: root_maintenance_owner::RootMaintenanceTicket,
) -> bool {
    let index = identity.lane().index as usize;
    if index >= COMPONENT_EXECUTION_LANE_CAPACITY
        || ticket.route != route || ticket.dispatch != dispatch || ticket.reply != reply
        || (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index].is_some()
    {
        return false;
    }
    let Some(pending) = PendingSharedReturn::new(
        route, dispatch, reply, action, false, Some(ticket), None, None,
    ) else { return false; };
    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index] = Some(pending);
    true
}

/// The key's parent Reply names the displaced parent, not this terminal: the dispatch may have
/// adopted a new Reply since (#1091). The terminal's own identity binds the current one.
unsafe fn reserve_nested_restore_shared_return(
    identity: TerminalIdentity,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    action: SharedReturn,
    ticket: nested_restore_owner::NestedRestoreOwnerTicket,
) -> bool {
    let index = identity.lane().index as usize;
    let key = ticket.key();
    if index >= COMPONENT_EXECUTION_LANE_CAPACITY
        || key.scope().route() != route || key.scope().dispatch() != dispatch
        || !nested_restore_owner::can_retire_terminal(ticket, identity)
        || (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index].is_some()
    { return false; }
    let Some(pending) = PendingSharedReturn::new(
        route, dispatch, reply, action, false, None, Some(ticket), None,
    ) else { return false; };
    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index] = Some(pending);
    true
}

unsafe fn reserve_ordinary_gui_shared_return(
    identity: TerminalIdentity,
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    action: SharedReturn,
    ticket: win32k_glue::ordinary_gui_copyout_owner::Ticket,
) -> bool {
    let index = identity.lane().index as usize;
    let Some(snapshot) = win32k_glue::ordinary_gui_copyout_owner::pending(ticket) else {
        return false;
    };
    if index >= COMPONENT_EXECUTION_LANE_CAPACITY
        || snapshot.channel.ingress_route != Some(route)
        || snapshot.dispatch.lane != dispatch.lane()
        || snapshot.pump.reply_cap != reply
        || !win32k_glue::ordinary_gui_copyout_owner::can_retire_terminal(ticket, identity)
        || (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index].is_some()
    { return false; }
    let Some(pending) = PendingSharedReturn::new(
        route, dispatch, reply, action, false, None, None, Some(ticket),
    ) else { return false; };
    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index] = Some(pending);
    true
}

unsafe fn publish_root_maintenance_shared_return(
    identity: TerminalIdentity,
    ticket: root_maintenance_owner::RootMaintenanceTicket,
) -> bool {
    let index = identity.lane().index as usize;
    let Some(pending) = (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))
        .get_mut(index).and_then(Option::as_mut) else { return false; };
    if pending.ready || pending.entered || pending.maintenance_ticket != Some(ticket)
        || pending.route != ticket.route || pending.dispatch != ticket.dispatch
        || pending.reply != ticket.reply
    {
        return false;
    }
    pending.ready = true;
    pending.maintenance_ticket = None;
    true
}

pub(super) unsafe fn drain_shared_returns() -> u64 {
    drain_shared_returns_for(None)
}

/// When a Receive child is retained, only its exact blocking lane may make progress.
unsafe fn drain_shared_returns_for(exact: Option<(LaneDispatchIdentity, u64)>) -> u64 {
    let mut completed = 0;
    for index in 0..COMPONENT_EXECUTION_LANE_CAPACITY {
        let Some(pending) = (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index].as_ref()
        else { continue };
        if exact.is_some_and(|(dispatch, reply)|
            pending.dispatch != dispatch || pending.reply != reply) { continue; }
        if !pending.ready {
            let maintenance_ticket = pending.maintenance_ticket;
            let nested_ticket = pending.nested_ticket;
            let gui_ticket = pending.gui_ticket;
            if let Some(ticket) = maintenance_ticket {
                // Pure terminal retirement may already have succeeded when a physical owner
                // retirement refused. Keep this reservation fenced until the exact row retires.
                if root_maintenance_owner::retire(ticket).is_none() { continue; }
            } else if let Some(ticket) = nested_ticket {
                if !nested_restore_owner::retire_terminal(ticket) { continue; }
                (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))[index] = None;
            } else if let Some(ticket) = gui_ticket {
                if !win32k_glue::ordinary_gui_copyout_owner::retire_terminal(ticket) { continue; }
                (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))[index] = None;
            } else { continue; }
            let Some(pending) = (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                .as_mut() else { continue };
            if pending.ready || pending.maintenance_ticket != maintenance_ticket
                || pending.nested_ticket != nested_ticket
                || pending.gui_ticket != gui_ticket
            { continue; }
            pending.ready = true;
            pending.maintenance_ticket = None;
            pending.nested_ticket = None;
            pending.gui_ticket = None;
        }
        let Some(pending) = (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index].as_ref()
        else { continue };
        let (route, dispatch, reply, action, entered, continue_phase) = (
            pending.route, pending.dispatch, pending.reply, pending.action, pending.entered,
            pending.continue_repark.as_ref().map(|owner| owner.phase()),
        );
        if entered { continue; }
        let needs_call = matches!(action, SharedReturn::Complete)
            || matches!(continue_phase, Some(nt_component_suspension::ContinueReparkPhase::Ready));
        if needs_call {
            let ready = spawn_hosts::shared_ingress::owner::runtime::next_message(route)
                .ok()
                .flatten()
                .is_some_and(|(_, message)| {
                    message.badge() == route.badge()
                        && message.info() == win32k_subsystem::W32_DISPATCH_LABEL << 12
                });
            if !ready { continue; }
        }
        let mut native_error = None;
        let mut repark_error = None;
        let result = match action {
            SharedReturn::Complete => {
                // Publish the entered fence before the native completion Call.
                let Some(pending) = (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                    .as_mut() else { continue };
                pending.entered = true;
                let completion = spawn_hosts::shared_ingress::owner::runtime::complete(
                    route, dispatch, reply,
                    win32k_subsystem::W32_DISPATCH_LABEL,
                );
                if let Err(error) = completion { native_error = Some(error); false }
                else { true }
            }
            SharedReturn::ContinueAndRepark(token) => {
                use nt_component_suspension::{ContinueReparkOutcome, ContinueReparkPhase};
                if continue_phase == Some(ContinueReparkPhase::Ready) {
                    // The owner enters before the Call. An uncertain native result can never
                    // retry this branch, while an acknowledged result may retry only repark.
                    let attempt = (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                        .as_mut().and_then(|pending| pending.continue_repark.as_mut())
                        .and_then(|owner| owner.begin_continue(route, dispatch, reply, token).ok());
                    let Some(attempt) = attempt else { continue };
                    let continued = spawn_hosts::shared_ingress::owner::runtime::continue_after_subcall(
                        route, dispatch, reply, win32k_subsystem::W32_DISPATCH_LABEL,
                    );
                    let outcome = match continued {
                        Ok(next_reply) => ContinueReparkOutcome::Acknowledged { next_reply },
                        Err(error) => {
                            native_error = Some(error);
                            ContinueReparkOutcome::Indeterminate
                        }
                    };
                    let recorded = (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                        .as_mut().and_then(|pending| pending.continue_repark.as_mut())
                        .is_some_and(|owner| owner.record_continue(attempt, outcome).is_ok());
                    if !recorded || matches!(outcome, ContinueReparkOutcome::Indeterminate) {
                        trace_failed_shared_return(route, dispatch, reply, action,
                            continue_phase, native_error.as_ref(), None, false);
                        report_retained_failure(dispatch.lane(), b"shared-continue",
                            None, None, false);
                        continue;
                    }
                } else if continue_phase != Some(ContinueReparkPhase::ContinueAcknowledged) {
                    continue;
                }
                let repark = (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                    .as_mut().and_then(|pending| pending.continue_repark.as_mut())
                    .map(|owner| owner.repark_exact(
                        route, dispatch, reply, token,
                        &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS),
                    ));
                match repark {
                    Some(Ok(())) => true,
                    Some(Err(error)) => { repark_error = Some(error); false },
                    None => false,
                }
            }
            SharedReturn::Repark(token) => {
                crate::service_sec_image::repark_external_component_execution_lane(
                    dispatch.lane(), token,
                )
            }
        };
        // A native Call may reenter the service. Never retire a replacement row merely because
        // it reused the same lane index while this exact return was entered.
        let exact_row = result && (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index]
            .as_ref().is_some_and(|pending| {
                pending.ready && pending.route == route && pending.dispatch == dispatch
                    && pending.reply == reply && pending.action == action
                    && match action {
                        SharedReturn::Complete => pending.entered,
                        SharedReturn::ContinueAndRepark(_) => pending.continue_repark.as_ref()
                            .is_some_and(|owner| owner.phase()
                                == nt_component_suspension::ContinueReparkPhase::Done),
                        SharedReturn::Repark(_) => true,
                    }
            });
        if exact_row {
            (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index] = None;
            completed += 1;
        } else {
            trace_failed_shared_return(route, dispatch, reply, action, continue_phase,
                native_error.as_ref(), repark_error, result);
            let failure: &[u8] = if result {
                b"shared-return-owner-changed"
            } else {
                b"shared-return"
            };
            report_retained_failure(
                dispatch.lane(), failure, None, None,
                matches!(action, SharedReturn::Repark(_)),
            );
        }
    }
    completed
}

/// Failure-only evidence. Independent copied snapshots are diagnostic; they do not
/// grant completion authority or change the retained shared-return row.
unsafe fn trace_failed_shared_return(
    route: PeerRoute,
    dispatch: LaneDispatchIdentity,
    reply: u64,
    action: SharedReturn,
    phase: Option<nt_component_suspension::ContinueReparkPhase>,
    native_error: Option<&spawn_hosts::shared_ingress::owner::runtime::Error>,
    repark_error: Option<nt_component_suspension::LaneError>,
    native_succeeded: bool,
) {
    if SHARED_RETURN_FAILURE_TRACES.fetch_add(1, Ordering::Relaxed) >= 8 { return; }
    let running = spawn_hosts::shared_ingress::owner::runtime::hold_snapshot().running;
    let mut record = nt_printf::record::RecordBuffer::<512>::new();
    let _ = writeln!(record,
        "[shared-return-failure] action={:?} phase={:?} lane={}/{} epoch={} route={} reply={} native={:?} repark={:?} native-succeeded={} running={:?}",
        action, phase, dispatch.lane().index, dispatch.lane().generation,
        dispatch.epoch(), route.badge(), reply, native_error, repark_error,
        native_succeeded,
        running.map(|row| (row.lane.index, row.lane.generation,
            row.dispatch.map(|dispatch| dispatch.epoch()),
            row.route.map(|route| route.badge()), row.quarantined)),
    );
    sel4_rt::print_record(if record.overflowed() {
        b"[shared-return-failure] trace truncated\n"
    } else { record.bytes() });
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Stats {
    pub ready: u64,
    pub invoking: u64,
    pub indeterminate: u64,
    pub acknowledged: u64,
    pub retired: u64,
    pub rejected_reparks: u64,
    pub callback_transfers: u64,
    pub callback_handoffs: u64,
}

pub(super) unsafe fn stats() -> Stats {
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let mut stats = Stats {
        retired: RETIRED.load(Ordering::Relaxed),
        callback_handoffs: CALLBACK_HANDOFFS.load(Ordering::Relaxed),
        ..Stats::default()
    };
    for identity in lanes.terminal_identities() {
        let reply = lanes
            .binding(identity.lane())
            .expect("terminal binding")
            .reply_object;
        let terminal = lanes.terminal(identity, reply).expect("terminal inventory");
        stats.rejected_reparks += matches!(terminal.payload.evidence.as_deref(),
            Some(RetainedEvidence::RejectedRepark(_))) as u64;
        stats.callback_transfers += (identity.external_token().is_some()
            || terminal.payload.callback.is_some()) as u64;
        match terminal.phase {
            TerminalPhase::Ready { .. } => stats.ready += 1,
            TerminalPhase::Invoking { .. } => stats.invoking += 1,
            TerminalPhase::Indeterminate { .. } => stats.indeterminate += 1,
            TerminalPhase::Acknowledged { .. } => stats.acknowledged += 1,
        }
    }
    stats
}

fn report_retained_failure(
    lane: nt_component_suspension::LaneHandle,
    reason: &[u8],
    stage: Option<TerminalStage>,
    phase: Option<TerminalPhase>,
    callback_owned: bool,
) {
    if DELIVERY_FAILURES.fetch_add(1, Ordering::Relaxed) < 8 {
        print_str(b"[component-terminal] delivery retained after failure lane=");
        print_u64(lane.index as u64);
        print_str(b" generation=");
        print_u64(lane.generation);
        print_str(b" reason=");
        print_str(reason);
        print_str(b" stage=");
        print_str(match stage {
            Some(TerminalStage::LocalDelivery) => b"local-delivery",
            Some(TerminalStage::Output) => b"output",
            Some(TerminalStage::Context) => b"context",
            Some(TerminalStage::Publication) => b"publication",
            Some(TerminalStage::Reply) => b"reply",
            None => b"none",
        });
        print_str(b" phase=");
        print_str(match phase {
            Some(TerminalPhase::Ready { .. }) => b"ready",
            Some(TerminalPhase::Invoking { .. }) => b"invoking",
            Some(TerminalPhase::Indeterminate { .. }) => b"indeterminate",
            Some(TerminalPhase::Acknowledged { .. }) => b"acknowledged",
            None => b"none",
        });
        print_str(b" callback-owned=");
        print_u64(u64::from(callback_owned));
        print_str(b"\n");
    }
}

/// Fail the one client whose resume authority was refused, with the refusal status, exactly
/// once. The lane was already quarantined with no provider effect; this is the client's only
/// native effect, recorded before it is entered and never retried if uncertain.
#[inline(never)]
pub(super) unsafe fn fail_refused_client(
    lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey,
    continuation: HostedNativeContinuation,
) {
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    if continuation.return_target.is_abandoned()
        || !matches!(continuation.destination, HostedContinuationDestination::Win32k)
    {
        // No live client Reply to fail; the quarantined frame keeps its exact owner.
        report_retained_failure(lane, b"resume-refused-no-client", None, None, false);
        return;
    }
    let Some(reply) = continuation.return_target.delivery() else {
        report_retained_failure(lane, b"resume-refused-no-client", None, None, false);
        return;
    };
    let status = lanes.begin_refused_client_delivery(lane, key)
        .expect("refused resume lost its client delivery owner");
    let delivered = match reply {
        HostedReply::Syscall { reply_cap } => reply_parked_syscall(reply_cap, u64::from(status)),
        HostedReply::Callback { reply_cap, context } => {
            win32k_glue::complete_staged_user_callback_context(context, u64::from(status))
                && win32k_glue::restart_staged_user_callback_context(context, reply_cap)
        }
    };
    let outcome = if delivered { retire_reply(continuation) } else { Err(0xC000_0001) };
    lanes.record_refused_client_delivery(lane, key, outcome)
        .expect("refused resume lost its client delivery record");
    print_str(b"[component-terminal] resume refused lane=");
    print_u64(lane.index as u64);
    print_str(b" generation=");
    print_u64(lane.generation);
    print_str(b" client-status=0x");
    print_hex(status);
    print_str(if outcome.is_ok() { b" client=failed\n" } else { b" client=indeterminate\n" });
}

unsafe fn process_output(
    nt_handler: &mut ExecNtHandler,
    continuation: HostedNativeContinuation,
    terminal: &mut NativeTerminal,
    procs: &mut [ProcExec],
    completion_effect: &mut Option<nt_user_callback::CompletedEffect>,
) -> Result<(), u32> {
    if continuation.return_target.is_abandoned()
        && !matches!(continuation.destination, HostedContinuationDestination::InitialThread(_)) {
        if let NativeReturn::Hosted(dispatch) = terminal.returned {
            let client = continuation.pending.client();
            let Some(context) = dispatch.dispatch_context else {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            };
            let exact = dispatch.arg_lease();
            if terminal.status != dispatch.status
                || terminal.evidence.is_some()
                || terminal.callback.is_some()
                || exact.is_none_or(|identity| identity.client !=
                win32k_glue::shared_page_client_identity(client))
                || !dispatch.dispatch_return
                    .is_some_and(|returned| returned.completes(dispatch.status))
                || !win32k_staged_output::can_discard_abandoned(context.dispatch_id)
                || win32k_arg_capture::can_complete_dispatch(
                    context.dispatch_id, exact, dispatch.dispatch_return, dispatch.status,
                ).is_err()
            {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
            if !win32k_bulk_mapping::complete_dispatch(
                context, client.pi, client.generation,
                dispatch.dispatch_return, dispatch.status,
            ) {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
            win32k_staged_output::discard_abandoned(context.dispatch_id);
            if win32k_arg_capture::complete_dispatch(
                context.dispatch_id, exact, dispatch.dispatch_return, dispatch.status, true,
            ).is_err() {
                return Err(nt_process::STATUS_INVALID_HANDLE);
            }
        }
        return Ok(());
    }
    assert!(continuation.return_target.can_resume(), "retiring target cannot deliver output");
    let NativeReturn::Hosted(mut dispatch) = terminal.returned else {
        return Ok(());
    };
    let client = continuation.pending.client();
    if let HostedContinuationDestination::InitialThread(origin) = continuation.destination {
        let binding = origin.target();
        let exact_client = binding.pi == client.pi as usize
            && binding.tid == client.tid
            && binding.badge == client.badge
            && u64::from(binding.process.pid) == client.pid
            && matches!(binding.process.generation,
                nt_user_host::process_identity::ProcessGeneration::Hosted(generation)
                    if generation == client.generation)
            && client.logical_caller.is_some_and(|caller| {
                caller.pi() == binding.pi
                    && caller.process() == binding.process
                    && u64::from(caller.thread().thread_id()) == binding.tid
                    && caller.badge() == binding.badge
                    && caller.tcb() == binding.tcb
            })
            && nt_handler.capture_process_identity(binding.pi) == Some(binding.process)
            && dispatch.ssn == 0;
        let status = if exact_client {
            crate::exec_handler::initial_thread_creation::finish_suspended_initial_creation(
                nt_handler, binding, dispatch.status as u32, true,
                continuation.return_target.is_abandoned(),
            )
        } else {
            nt_process::STATUS_INVALID_HANDLE
        };
        if status != 0 { return Err(status); }
        terminal.status = 0;
        return Ok(());
    }
    if dispatch.logical_caller != client.logical_caller {
        // Identity disagreement removes evidence only, not retained output/Reply ownership.
        dispatch.logical_caller = None;
    }
    let pi = client.pi as usize;
    let class_identity = class_output_receipts::authenticated_class_output(
        dispatch, client, terminal.status,
    );
    if let Some(identity) = class_identity {
        class_output_receipt(identity,
            ClassOutputReceiptStage::HandlerReturn { result: dispatch.status });
    }
    let class_capture = class_identity.and_then(|identity| {
        let context = dispatch.dispatch_context?;
        let (bytes, hash) = win32k_staged_output::class_output_capture_receipt(
            nt_handler, context.dispatch_id, pi, dispatch.status,
        )?;
        class_output_receipt(identity, ClassOutputReceiptStage::Capture { bytes, hash });
        Some((bytes, hash))
    });
    let effect = match procs.get(pi) {
        Some(process) if process.pml4 != 0 => {
            process_completed_user_callback_outer_dispatch(
                nt_handler,
                pi,
                process.pml4,
                client.badge,
                client.tid,
                dispatch,
                process.scratch_base,
            )
        }
        _ => nt_user_callback::CompletedEffect::Uncertain,
    };
    *completion_effect = Some(effect);
    if effect != nt_user_callback::CompletedEffect::Settled
        && win32k_staged_output::trace_retained_output_failure(dispatch.ssn)
        && win32k_staged_output::allow_retained_output_failure_trace(
            dispatch.ssn, win32k_staged_output::FailureTraceSite::Terminal)
    {
        let mut record = nt_printf::record::RecordBuffer::<256>::new();
        let label = if dispatch.ssn == win32k_subsystem::SSN_NT_USER_INITIALIZE_REAL {
            "ntuser-real-output"
        } else {
            "win32k-output-refusal"
        };
        let _ = writeln!(record,
            "[{label}] dispatch={} ssn=0x{:x} status=0x{:x} return={:?} effect={:?} arg-lease={}",
            dispatch.dispatch_context.map_or(0, |context| context.dispatch_id),
            dispatch.ssn, dispatch.status, dispatch.dispatch_return, effect,
            dispatch.arg_lease().is_some(),
        );
        sel4_rt::print_record(record.bytes());
    }
    let action = nt_user_callback::decide_completed_callback(
        dispatch.ssn, dispatch.status, dispatch.dispatch_return, effect,
    );
    if action == nt_user_callback::CompletedCallbackAction::Quarantine
        && dispatch.ssn == 0x1008
        && client.process_role == Some(nt_exe_image::HostedProcessRole::InteractiveLogon)
        && client.role == Some(HostedThreadRole::WinlogonWorker { slot: 1 })
        && WINLOGON_BITBLT_OUTPUT_TRACES.fetch_add(1, Ordering::Relaxed) < 32
    {
        let mut record = nt_printf::record::RecordBuffer::<384>::new();
        let _ = writeln!(record,
            "[winlogon-bitblt-output] pi/pid/gen/tid/badge/tcb={}/{}/{}/{}/{}/{} dispatch={:?} effect={:?} status=0x{:x} return={:?}",
            client.pi, client.pid, client.generation, client.tid, client.badge, client.tcb,
            dispatch.dispatch_context.map(|context| (context.dispatch_id, context.lane)),
            effect, dispatch.status, dispatch.dispatch_return,
        );
        sel4_rt::print_record(record.bytes());
    }
    match action {
        nt_user_callback::CompletedCallbackAction::RestartUnchanged => {}
        nt_user_callback::CompletedCallbackAction::RestartWithZero => terminal.status = 0,
        nt_user_callback::CompletedCallbackAction::Quarantine => {
            // An entered write or another uncertain effect cannot be converted to a fresh
            // Win32 failure result. Keep this terminal and its bound Reply for review.
            return Err(nt_process::STATUS_UNSUCCESSFUL);
        }
    }
    let dispatch_id = dispatch.dispatch_context.map(|context| context.dispatch_id).unwrap_or(0);
    if let Err(error) = crate::win32k_arg_capture::complete_dispatch(
        dispatch_id, dispatch.arg_lease(), dispatch.dispatch_return,
        dispatch.status, true,
    ) {
        print_str(b"[win32k-arg-capture] retained terminal dispatch/error=");
        print_u64(dispatch_id);
        print_str(b"/");
        print_u64(error as u64);
        print_str(b"\n");
        return Err(nt_process::STATUS_UNSUCCESSFUL);
    }
    if effect == nt_user_callback::CompletedEffect::Settled {
        if let (Some(identity), Some((bytes, hash))) = (class_identity, class_capture) {
            class_output_receipt(identity, ClassOutputReceiptStage::Copyback {
                result: dispatch.status, bytes, hash,
            });
        }
    }
    Ok(())
}

unsafe fn retire_reply(continuation: HostedNativeContinuation) -> Result<(), u32> {
    if continuation.return_target.is_abandoned() {
        return Ok(());
    }
    let reply = continuation
        .return_target
        .delivery()
        .ok_or(0xC000_0008u32)?;
    // This local mutation and finish_terminal below perform no IPC or allocation. The reply
    // remains reserved until its mechanism ACK, and the terminal row is the sole retiring owner.
    parked_reply::retire_sent(reply.reply_cap())
}

pub(super) unsafe fn drain(
    nt_handler: &mut ExecNtHandler,
    procs: &mut [ProcExec],
) -> u64 {
    drain_for(nt_handler, procs, None)
}

pub(super) unsafe fn drain_exact_page_holder(
    nt_handler: &mut ExecNtHandler,
    procs: &mut [ProcExec],
    page: nt_user_callback::SharedPageLeaseIdentity,
    dispatch: LaneDispatchIdentity,
) -> u64 {
    drain_for(nt_handler, procs, Some((page, dispatch)))
}

unsafe fn drain_for(
    nt_handler: &mut ExecNtHandler,
    procs: &mut [ProcExec],
    exact: Option<(nt_user_callback::SharedPageLeaseIdentity, LaneDispatchIdentity)>,
) -> u64 {
    // A preexisting shared-return row has no page/client identity, so an exact Receive
    // blocker may not infer its ownership from a lane epoch alone.
    let mut retired = if exact.is_some() { 0 } else { drain_shared_returns_for(None) };
    let mut cursor = None;
    while let Some(identity) =
        (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).next_terminal_if(|identity, terminal| {
            terminal.frame.continuation.hosted().is_some_and(|hosted| {
                hosted.return_target.can_resume()
            })
                && exact.is_none_or(|(page, dispatch)| {
                    identity.lane() == page.dispatch.lane
                        && (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
                            .active_dispatch_identity(identity.lane()) == Ok(Some(dispatch))
                        && terminal.frame.owner.dispatch_id == page.dispatch.dispatch_id
                        && terminal.frame.continuation.hosted().is_some_and(|hosted| {
                            crate::component_resume::pending_is_page_holder(hosted.pending, page)
                        })
                })
                && cursor.is_none_or(|cursor| {
                    (terminal.frame.admission_sequence, identity.lane().index) > cursor
                })
        })
    {
        let reply_object = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .binding(identity.lane())
            .expect("terminal lane binding disappeared")
            .reply_object;
        let (hosted, phase, order, callback_owned) = {
            let terminal = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
                .terminal(identity, reply_object)
                .expect("selected terminal owner disappeared");
            (
                matches!(terminal.frame.continuation, ComponentNativeContinuation::Hosted(_)),
                terminal.phase,
                (terminal.frame.admission_sequence, identity.lane().index),
                identity.external_token().is_some() || terminal.payload.callback.is_some(),
            )
        };
        if !hosted {
            // Kernel terminals are not delivered to a hosted recipient.
            cursor = Some(order);
            continue;
        }
        // Each phase runs in its own frame and copies the retained continuation and payload
        // only for the step that needs them, never across the whole drain (#703).
        let step = HostedTerminalStep { identity, reply_object, phase, callback_owned };
        let advance = match phase {
            TerminalPhase::Ready { stage, .. } => {
                hosted_terminal_admissible(step);
                assert_ne!(stage, TerminalStage::LocalDelivery, "hosted terminal cannot acknowledge local delivery");
                let attempt = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                    .begin_terminal_stage(identity, reply_object, stage)
                    .expect("terminal stage changed before entry");
                use nt_user_host::terminal_delivery::{stage_route, StageRoute};
                match stage_route(hosted_terminal_shape(step), stage == TerminalStage::Output) {
                    StageRoute::Callback => deliver_callback_stage(step, attempt, stage),
                    StageRoute::Output =>
                        deliver_output_stage(nt_handler, procs, step, attempt, stage),
                    StageRoute::Mechanism => deliver_mechanism_stage(step, attempt, stage),
                }
            }
            TerminalPhase::Acknowledged { .. } => {
                hosted_terminal_admissible(step);
                retired += retire_acknowledged(step, exact);
                true
            }
            _ => unreachable!("in-flight or uncertain terminal selected for replay"),
        };
        if advance {
            cursor = Some(order);
        }
    }
    retired
}

/// One selected hosted terminal and the snapshot the drain selected it with.
#[derive(Clone, Copy)]
struct HostedTerminalStep {
    identity: TerminalIdentity,
    reply_object: u64,
    phase: TerminalPhase,
    callback_owned: bool,
}

/// Read one selected hosted terminal's retained continuation and payload. Each phase copies
/// only what it needs into its own frame; nothing mutates the row between selection and phase.
unsafe fn with_hosted_terminal<R>(
    step: HostedTerminalStep,
    read: impl FnOnce(&HostedNativeContinuation, &NativeTerminal) -> R,
) -> R {
    let terminal = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .terminal(step.identity, step.reply_object)
        .expect("selected terminal owner disappeared");
    let ComponentNativeContinuation::Hosted(continuation) = &terminal.frame.continuation else {
        unreachable!("the drain selected a hosted terminal");
    };
    read(continuation, &terminal.payload)
}

/// The delivered result of a terminal payload, without its retained repark or pump.
#[derive(Clone, Copy)]
struct TerminalResult {
    returned: NativeReturn,
    status: u64,
}

unsafe fn hosted_terminal_result(step: HostedTerminalStep) -> (HostedNativeContinuation, TerminalResult) {
    with_hosted_terminal(step, |continuation, payload| {
        (*continuation, TerminalResult { returned: payload.returned, status: payload.status })
    })
}

/// What this terminal holds, for the one delivery and retirement policy.
unsafe fn hosted_terminal_shape(step: HostedTerminalStep) -> nt_user_host::terminal_delivery::TerminalShape {
    with_hosted_terminal(step, |_, payload| nt_user_host::terminal_delivery::TerminalShape {
        external_token: step.identity.external_token(),
        callback_attached: payload.callback.is_some(),
        hosted_return: matches!(payload.returned, NativeReturn::Hosted(_)),
    })
}

/// A hosted recipient never receives a kernel return.
unsafe fn hosted_terminal_admissible(step: HostedTerminalStep) {
    with_hosted_terminal(step, |_, payload| assert!(
        !matches!(payload.returned, NativeReturn::Kernel { .. }),
        "kernel return cannot be delivered to a hosted recipient"
    ));
}

/// Enter one callback stage. Returns whether the drain must step past this terminal.
#[inline(never)]
unsafe fn deliver_callback_stage(
    step: HostedTerminalStep,
    mut attempt: nt_component_suspension::TerminalAttempt,
    stage: TerminalStage,
) -> bool {
    let HostedTerminalStep { identity, reply_object, phase, .. } = step;
    let continuation = with_hosted_terminal(step, |continuation, _| *continuation);
    let mut callback = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .with_terminal_payload(&attempt, reply_object, |payload| payload.callback.take())
        .expect("callback stage lost its owner")
        .expect("callback stage lost its owned payload");
    // Only local payload ownership crosses IPC; the coordinator's Invoking
    // phase fences new execution and teardown without retaining a global borrow.
    let result = if continuation.return_target.is_abandoned() {
        // Logical cancellation is not proof that the parked callback completed.
        // Retain it for acknowledged cancellation/quiescence, never fake a Reply.
        Err(0xC000_0120)
    } else {
        let reply = continuation.return_target.delivery()
            .expect("retiring target cannot transfer a callback");
        match stage {
            TerminalStage::LocalDelivery => unreachable!("hosted callback cannot use kernel-local delivery"),
            TerminalStage::Output => callback.prepare(),
            TerminalStage::Context => callback.install(),
            TerminalStage::Publication => callback.publish(),
            TerminalStage::Reply => {
                if callback.phase() != component_callback_transfer::TransferPhase::Published {
                    Err(0xC000_000D)
                } else if callback.restart(reply.reply_cap()) {
                    Ok(())
                } else {
                    Err(0xC000_0001)
                }
            }
        }
    };
    (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .with_terminal_payload(&attempt, reply_object, |payload| {
            assert!(payload.callback.is_none());
            payload.callback = Some(callback);
        })
        .expect("callback stage could not retain its entered outcome");
    let outcome = match result {
        Ok(()) => TerminalStageOutcome::Acknowledged,
        Err(status) => TerminalStageOutcome::Indeterminate(status),
    };
    (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .record_terminal_stage(&mut attempt, reply_object, outcome)
        .expect("callback stage ACK lost its original suspension");
    if result.is_err() {
        report_retained_failure(
            identity.lane(), b"callback-stage", Some(stage), Some(phase), true,
        );
    }
    result.is_err()
}

/// Copy one terminal's output to its client. Returns whether the drain must step past it.
#[inline(never)]
unsafe fn deliver_output_stage(
    nt_handler: &mut ExecNtHandler,
    procs: &mut [ProcExec],
    step: HostedTerminalStep,
    mut attempt: nt_component_suspension::TerminalAttempt,
    stage: TerminalStage,
) -> bool {
    let HostedTerminalStep { identity, reply_object, phase, callback_owned } = step;
    let continuation = with_hosted_terminal(step, |continuation, _| *continuation);
    // The payload leaves its row only under the exact Invoking attempt and always returns:
    // with the acknowledgement, or as the retained indeterminate result.
    let mut payload = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .with_terminal_payload(&attempt, reply_object,
            |payload| core::mem::replace(payload, NativeTerminal::blocked(0)))
        .expect("terminal output lost its retained payload");
    let mut completion_effect = None;
    let result = process_output(nt_handler, continuation, &mut payload,
        procs, &mut completion_effect);
    if let Err(status) = result {
        let trace = HOSTED_OUTPUT_FAILURE_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
        if trace <= 16 || trace.is_power_of_two() {
            let mut record = nt_printf::record::RecordBuffer::<512>::new();
            let client = continuation.pending.client();
            let (dispatch_id, ssn, provider_status, returned, arg_lease) =
                match payload.returned {
                    NativeReturn::Hosted(dispatch) => (
                        dispatch.dispatch_context.map_or(0, |context| context.dispatch_id),
                        dispatch.ssn, dispatch.status,
                        dispatch.dispatch_return.and_then(nt_user_callback::DispatchReturn::handler_value),
                        dispatch.arg_lease().is_some(),
                    ),
                    _ => (0, 0, 0, None, false),
                };
            let _ = writeln!(record,
                "[component-terminal-output-refused] sample={} lane/gen={}/{} dispatch={} ssn=0x{:x} pi/tid/tcb={}/{}/{} lane-reply={} client-reply={} status=0x{:x} provider-status=0x{:x} returned={:?} effect={:?} arg-lease={}",
                trace, identity.lane().index, identity.lane().generation,
                dispatch_id, ssn, client.pi, client.tid, client.tcb,
                reply_object,
                continuation.return_target.delivery().map_or(0, |reply| reply.reply_cap()),
                status, provider_status, returned, completion_effect, arg_lease,
            );
            sel4_rt::print_record(record.bytes());
        }
        let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
        lanes.with_terminal_payload(&attempt, reply_object, |retained| *retained = payload)
            .expect("terminal output lost its retained payload");
        lanes.record_terminal_stage(&mut attempt, reply_object,
            TerminalStageOutcome::Indeterminate(status))
            .expect("uncertain initial-thread completion lost its owner");
        report_retained_failure(identity.lane(), b"initial-output",
            Some(stage), Some(phase), callback_owned);
        true
    } else {
        (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .record_terminal_stage_with_payload(&mut attempt, reply_object, payload)
            .expect("terminal output ACK lost its owner");
        false
    }
}

/// Enter one context, Reply or publication stage. Returns whether the drain must step past it.
#[inline(never)]
unsafe fn deliver_mechanism_stage(
    step: HostedTerminalStep,
    mut attempt: nt_component_suspension::TerminalAttempt,
    stage: TerminalStage,
) -> bool {
    let HostedTerminalStep { identity, reply_object, phase, callback_owned } = step;
    let (continuation, payload) = hosted_terminal_result(step);
    let accepted = if continuation.return_target.is_abandoned() {
        true
    } else {
        let reply = continuation.return_target.delivery()
            .expect("retiring target cannot deliver a terminal result");
        match stage {
            TerminalStage::LocalDelivery => unreachable!("hosted return cannot use kernel-local delivery"),
            TerminalStage::Context => match reply {
                HostedReply::Syscall { .. } => true,
                HostedReply::Callback { context, .. } => {
                    win32k_glue::complete_staged_user_callback_context(
                        context,
                        payload.status,
                    )
                }
            },
            TerminalStage::Reply => match reply {
                HostedReply::Callback { reply_cap, context } => {
                    win32k_glue::restart_staged_user_callback_context(context, reply_cap)
                }
                HostedReply::Syscall { reply_cap } => {
                    reply_parked_syscall(reply_cap, payload.status)
                }
            },
            TerminalStage::Publication => true,
            TerminalStage::Output => unreachable!(),
        }
    };
    // These legacy bool adapters do not distinguish pre-entry rejection from an
    // uncertain entered operation. Preserve uncertainty rather than retrying effects.
    let outcome = if accepted {
        TerminalStageOutcome::Acknowledged
    } else {
        TerminalStageOutcome::Indeterminate(0xC000_0001)
    };
    (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .record_terminal_stage(&mut attempt, reply_object, outcome)
        .expect("terminal mechanism outcome lost its owner");
    if stage == TerminalStage::Reply && accepted
        && !continuation.return_target.is_abandoned()
    {
        if let NativeReturn::Hosted(dispatch) = payload.returned {
            if let Some(identity) = class_output_receipts::authenticated_class_output(
                dispatch, continuation.pending.client(), payload.status,
            ) {
                class_output_receipt(identity,
                    ClassOutputReceiptStage::Reply { result: payload.status });
            }
        }
    }
    if !accepted {
        report_retained_failure(
            identity.lane(), b"delivery-stage", Some(stage), Some(phase), callback_owned,
        );
    }
    !accepted
}

static EXTERNAL_RETIRE_TRACES: AtomicU64 = AtomicU64::new(0);

/// #671: KVM receipt for the shared action a terminal naming an external token retires with.
fn trace_external_retire(
    identity: TerminalIdentity,
    pending: &PendingComponentDispatch,
    action: Option<SharedReturn>,
) {
    let Some(token) = identity.external_token() else { return; };
    if EXTERNAL_RETIRE_TRACES.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    print_str(b"[terminal-external-retire] lane=");
    print_u64(u64::from(identity.lane().index)); print_str(b"/");
    print_u64(identity.lane().generation);
    print_str(b" token="); print_hex_u64(token);
    print_str(b" pending=");
    print_str(match pending {
        PendingComponentDispatch::NestedRestore(_) => b"nested-restore",
        PendingComponentDispatch::GuiCopyout(_) => b"gui-copyout",
        PendingComponentDispatch::RootMaintenance(_) => b"root-maintenance",
        _ => b"other",
    });
    print_str(b" action=");
    print_str(match action {
        Some(SharedReturn::Repark(_)) => b"repark",
        Some(SharedReturn::ContinueAndRepark(_)) => b"continue-repark",
        Some(SharedReturn::Complete) => b"complete",
        None => b"none",
    });
    print_str(b"\n");
}

/// Retire one acknowledged terminal. Returns the rows retired, including the shared returns it
/// published; the drain steps past this terminal either way.
#[inline(never)]
unsafe fn retire_acknowledged(
    step: HostedTerminalStep,
    exact: Option<(nt_user_callback::SharedPageLeaseIdentity, LaneDispatchIdentity)>,
) -> u64 {
    let HostedTerminalStep { identity, reply_object, phase, callback_owned } = step;
    let (continuation, payload) = hosted_terminal_result(step);
    let shape = hosted_terminal_shape(step);
    let shared = {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        lanes.peer_route(identity.lane()).ok().flatten().and_then(|route| {
            let dispatch = lanes.active_dispatch_identity(identity.lane()).ok().flatten()?;
            use nt_user_host::terminal_delivery::{external_return, ExternalReturn};
            let action = if let Some(external) = external_return(shape) {
                match external {
                    ExternalReturn::Repark(token) => SharedReturn::Repark(token),
                    ExternalReturn::ContinueAndRepark(token) =>
                        SharedReturn::ContinueAndRepark(token),
                }
            } else if !matches!(payload.returned, NativeReturn::Hosted(_)) {
                return None;
            } else if let Some(token) = lanes.external_top(identity.lane()).ok().flatten() {
                SharedReturn::ContinueAndRepark(token)
            } else if lanes.suspension_count(identity.lane()) == Ok(1) {
                SharedReturn::Complete
            } else {
                return None;
            };
            Some((route, dispatch, action))
        })
    };
    trace_external_retire(identity, &continuation.pending, shared.map(|(_, _, action)| action));
    let is_shared = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .peer_route(identity.lane()).ok().flatten().is_some();
    if is_shared && shared.is_none() {
        report_retained_failure(
            identity.lane(), b"shared-action-missing", None, Some(phase), callback_owned,
        );
        return 0;
    }
    if let Some((route, dispatch, _)) = shared {
        let index = identity.lane().index as usize;
        if index >= COMPONENT_EXECUTION_LANE_CAPACITY
            || (&*core::ptr::addr_of!(PENDING_SHARED_RETURNS))[index].is_some()
            || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).execution_busy()
        {
            report_retained_failure(
                identity.lane(), b"shared-retirement-busy", None, Some(phase), callback_owned,
            );
            return 0;
        }
        debug_assert_eq!(route.identity().lane, dispatch.lane());
    }
    let local = if shared.is_some() {
        let index = identity.lane().index as usize;
        match (&*core::ptr::addr_of!(SHARED_RETIRED_REPLIES))[index] {
            Some(saved) if saved == identity => Ok(()),
            Some(_) => {
                report_retained_failure(
                    identity.lane(), b"retired-reply-identity", None, Some(phase), callback_owned,
                );
                return 0;
            }
            None => {
                let result = retire_reply(continuation);
                if result.is_ok() {
                    (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))[index] =
                        Some(identity);
                }
                result
            }
        }
    } else {
        retire_reply(continuation)
    };
    let maintenance_ticket = match continuation.pending {
        PendingComponentDispatch::RootMaintenance(pending) =>
            root_maintenance_owner::ticket_for(pending),
        _ => None,
    };
    let nested_ticket = match continuation.pending {
        PendingComponentDispatch::NestedRestore(pending) => Some(pending.ticket),
        _ => None,
    };
    let gui_ticket = match continuation.pending {
        PendingComponentDispatch::GuiCopyout(pending) => Some(pending.ticket),
        _ => None,
    };
    if matches!(continuation.pending, PendingComponentDispatch::RootMaintenance(_))
        && (!matches!(shared, Some((_, _, SharedReturn::Complete | SharedReturn::Repark(_))))
            || !maintenance_ticket.is_some_and(|ticket| root_maintenance_owner::can_retire(ticket)))
    {
        report_retained_failure(identity.lane(), b"maintenance-owner-missing",
            None, Some(phase), callback_owned);
        return 0;
    }
    if let (Some(ticket), Some((route, dispatch, action))) = (maintenance_ticket, shared) {
        if !reserve_root_maintenance_shared_return(
            identity, route, dispatch, reply_object, action, ticket,
        ) {
            report_retained_failure(identity.lane(), b"maintenance-reservation",
                None, Some(phase), callback_owned);
            return 0;
        }
    }
    if matches!(continuation.pending, PendingComponentDispatch::NestedRestore(_))
        && (!matches!(shared, Some((_, _, SharedReturn::Complete
            | SharedReturn::ContinueAndRepark(_) | SharedReturn::Repark(_))))
            || !nested_ticket.is_some_and(|ticket| {
                nested_restore_owner::can_retire_terminal(ticket, identity)
            }))
    {
        report_retained_failure(identity.lane(), b"nested-owner-missing",
            None, Some(phase), callback_owned);
        return 0;
    }
    if let (Some(ticket), Some((route, dispatch, action))) = (nested_ticket, shared) {
        if !reserve_nested_restore_shared_return(
            identity, route, dispatch, reply_object, action, ticket,
        ) {
            report_retained_failure(identity.lane(), b"nested-reservation",
                None, Some(phase), callback_owned);
            return 0;
        }
    }
    // #671: a GUI copyout completed inside a callback continues its subcall, then reparks.
    if matches!(continuation.pending, PendingComponentDispatch::GuiCopyout(_))
        && (!matches!(shared, Some((_, _, SharedReturn::Complete
            | SharedReturn::ContinueAndRepark(_) | SharedReturn::Repark(_))))
            || !gui_ticket.is_some_and(|ticket|
                win32k_glue::ordinary_gui_copyout_owner::can_retire_terminal(ticket, identity)))
    {
        report_retained_failure(identity.lane(), b"ordinary-gui-owner-missing",
            None, Some(phase), callback_owned);
        return 0;
    }
    if let (Some(ticket), Some((route, dispatch, action))) = (gui_ticket, shared) {
        if !reserve_ordinary_gui_shared_return(
            identity, route, dispatch, reply_object, action, ticket,
        ) {
            report_retained_failure(identity.lane(), b"ordinary-gui-reservation",
                None, Some(phase), callback_owned);
            return 0;
        }
    }
    let completed = if let Some((route, dispatch, action)) = shared {
        if let Some(ticket) = maintenance_ticket {
            match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .finish_shared_root_maintenance_terminal(
                    route, dispatch, identity, reply_object, local,
                ) {
                Ok(Some(_retired)) => {
                    let owner_retired = root_maintenance_owner::retire(ticket).is_some();
                    if owner_retired {
                        let _ = publish_root_maintenance_shared_return(identity, ticket);
                    }
                    (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))
                        [identity.lane().index as usize] = None;
                    true
                }
                Ok(None) | Err(_) => {
                    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))
                        [identity.lane().index as usize] = None;
                    false
                }
            }
        } else if let Some(ticket) = nested_ticket {
            match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .finish_shared_nested_restore_terminal(
                    route, dispatch, identity, reply_object, local,
                ) {
                Ok(Some(_retired)) => {
                    let owner_retired = nested_restore_owner::retire_terminal(ticket);
                    if owner_retired {
                        let index = identity.lane().index as usize;
                        if let Some(pending) =
                            (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                                .as_mut()
                        {
                            pending.ready = true;
                            pending.nested_ticket = None;
                        }
                        (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))
                            [identity.lane().index as usize] = None;
                    }
                    owner_retired
                }
                Ok(None) | Err(_) => {
                    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))
                        [identity.lane().index as usize] = None;
                    false
                }
            }
        } else if let Some(ticket) = gui_ticket {
            match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .finish_shared_gui_copyout_terminal(
                    route, dispatch, identity, reply_object, local,
                ) {
                Ok(Some(_retired)) => {
                    let owner_retired = win32k_glue::ordinary_gui_copyout_owner::retire_terminal(ticket);
                    if owner_retired {
                        let index = identity.lane().index as usize;
                        if let Some(pending) =
                            (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index]
                                .as_mut()
                        {
                            pending.ready = true;
                            pending.gui_ticket = None;
                        }
                        (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))
                            [identity.lane().index as usize] = None;
                    }
                    owner_retired
                }
                Ok(None) | Err(_) => {
                    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))
                        [identity.lane().index as usize] = None;
                    false
                }
            }
        } else {
        if let Some(pending) = PendingSharedReturn::new(
            route, dispatch, reply_object, action, true, None, None, None,
        ) {
            match (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .finish_shared_terminal(route, dispatch, identity, reply_object, local)
            {
                Ok(Some(_retired)) => {
                    let index = identity.lane().index as usize;
                    (&mut *core::ptr::addr_of_mut!(PENDING_SHARED_RETURNS))[index] =
                        Some(pending);
                    (&mut *core::ptr::addr_of_mut!(SHARED_RETIRED_REPLIES))[index] = None;
                    true
                }
                Ok(None) | Err(_) => false,
            }
        } else {
            false
        }
        }
    } else {
        (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .finish_terminal(identity, reply_object, local)
            .expect("acknowledged terminal retirement lost its owner").is_some()
    };
    if !completed {
        report_retained_failure(
            identity.lane(),
            if local.is_err() { b"reply-retirement" } else { b"semantic-retirement-refused" },
            None, Some(phase), callback_owned,
        );
        return 0;
    }
    crate::driver_launch::win32k_device_properties::retire_completed_transfers();
    if matches!(continuation.pending, PendingComponentDispatch::Provider(_)) {
        PROVIDER_WAIT_DISPATCH_COMPLETIONS.fetch_add(1, Ordering::Relaxed);
    }
    COMPONENT_WAIT_DISPATCH_COMPLETIONS.fetch_add(1, Ordering::Relaxed);
    if identity.external_token().is_some() {
        CALLBACK_HANDOFFS.fetch_add(1, Ordering::Relaxed);
    }
    RETIRED.fetch_add(1, Ordering::Relaxed);
    let mut retired = 1;
    if shared.is_some() {
        // The exact terminal above just published this row. Its physical Reply
        // and lane dispatch bind the immediate post-publication drain to it.
        retired += drain_shared_returns_for(
            exact.map(|(_, dispatch)| (dispatch, reply_object)));
    }
    retired
}
