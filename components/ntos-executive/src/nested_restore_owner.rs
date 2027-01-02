//! Original root Reply and pump continuation retained across a nested parent restore refusal.
//!
//! The ingress owner keeps the physical parent and its Reply. This owner keeps the independent
//! root Reply and the already-entered receive-half snapshot; neither may be inferred from a
//! copied ticket after an outer service turn.

use super::*;
use core::sync::atomic::AtomicUsize;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::{NestedRestoreFrame, NestedRestoreKey, NestedRestorePhase,
    NestedRestoreTransferRefusal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NestedRestoreOwnerTicket {
    index: usize,
    generation: u64,
    key: NestedRestoreKey,
}

impl NestedRestoreOwnerTicket {
    pub(crate) fn key(self) -> NestedRestoreKey { self.key }
}

/// Who receives this row's result once its receive half returns.
#[derive(Clone, Copy)]
enum Receiver {
    /// An initial dispatch's root Reply and destination; `parked` once RootReplyPark rotated.
    Root {
        return_target: HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
        destination: HostedContinuationDestination,
        parked: bool,
    },
    /// A resumed component frame (#1243). It stays Resuming with its own return target; the
    /// result finishes that exact frame through its own key.
    Resumed(win32k_glue::ResumedOrigin),
}

impl Receiver {
    /// The owner may drive the retained parent: its result has a receiver.
    const fn attached(self) -> bool {
        matches!(self, Self::Root { parked: true, .. } | Self::Resumed(_))
    }

    fn can_resume(self) -> bool {
        match self {
            Self::Root { return_target, parked, .. } => parked && return_target.can_resume(),
            Self::Resumed(_) => true,
        }
    }

    /// The parked root Reply's target and destination. A resumed frame has none.
    const fn root(self) -> Option<(
        HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
        HostedContinuationDestination,
    )> {
        match self {
            Self::Root { return_target, destination, parked: true } =>
                Some((return_target, destination)),
            _ => None,
        }
    }
}

struct Row {
    generation: u64,
    frame: NestedRestoreFrame<win32k_glue::PendingNestedRestoreDispatch>,
    receiver: Receiver,
    result_entered: bool,
    result: Option<win32k_glue::NestedRestorePumpCompletion>,
    callback_reservation: Option<component_callback_transfer::CallbackTransfer>,
    callback_token: Option<u64>,
    callback_terminal_payload: Option<component_terminal::NativeTerminal>,
    callback_failure: Option<u32>,
    terminal: Option<nt_component_suspension::TerminalIdentity>,
    due_at: u64,
    shared_leases: nt_user_callback::SharedPageLeaseStack<2>,
    displaced_shared_resume: Option<win32k_glue::SharedResumeSnapshot>,
    pending_gui_copyout: Option<crate::spawn_hosts::PumpResult>,
    gui_copyout_effect_entered: bool,
    /// Native GUI capture, claim or Reply may reenter and grow ROWS. Keep the original pump
    /// in this row while refusing another pass for the same ticket.
    gui_copyout_in_flight: bool,
    quarantined_parent_pump: Option<crate::spawn_hosts::PumpResult>,
    quarantined_child_pump: Option<QuarantinedChildPump>,
    quarantined_child_job_result: Option<QuarantinedChildJobResult>,
}

#[allow(dead_code)] // Retained for owner diagnostics and explicit recovery, never replayed.
struct QuarantinedChildPump {
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
}

#[allow(dead_code)] // A restore refusal retains this completed effect; it is never replayed.
struct QuarantinedChildJobResult {
    result: Result<(u64, bool), u32>,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
}

static mut ROWS: Vec<Option<Row>> = Vec::new();
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn exact(row: &Row, ticket: NestedRestoreOwnerTicket) -> bool {
    row.generation == ticket.generation && row.frame.key() == ticket.key
}

static OWNER_STATE_TRACE_SAMPLES: AtomicU64 = AtomicU64::new(0);
static TERMINAL_REFUSAL_TRACE_SAMPLES: AtomicU64 = AtomicU64::new(0);

/// A completed nested result may retain its original parent Reply after the running lane
/// adopts a new Call. Record the exact no-effect refusal without changing either owner.
unsafe fn trace_completed_terminal_refusal(
    ticket: NestedRestoreOwnerTicket, stage: &[u8], error: Option<nt_component_suspension::LaneError>,
    pump_reply: u64,
) {
    let sample = TERMINAL_REFUSAL_TRACE_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 32 && !sample.is_power_of_two() { return; }
    let error = match error {
        None => 0,
        Some(nt_component_suspension::LaneError::InvalidIdentity) => 1,
        Some(nt_component_suspension::LaneError::DuplicateBinding) => 2,
        Some(nt_component_suspension::LaneError::NoCapacity) => 3,
        Some(nt_component_suspension::LaneError::NotFound) => 4,
        Some(nt_component_suspension::LaneError::StaleGeneration) => 5,
        Some(nt_component_suspension::LaneError::WrongBinding) => 6,
        Some(nt_component_suspension::LaneError::Busy) => 7,
        Some(nt_component_suspension::LaneError::InvalidPhase) => 8,
        Some(nt_component_suspension::LaneError::Suspension(_)) => 9,
    };
    let key = ticket.key;
    let current = runtime::current_reply(key.scope().route()).ok().unwrap_or(0);
    print_str(b"[nested-completed-terminal-refusal] stage/sample/error/row/gen/route/epoch/parent-reply/current-reply/pump-reply/root-reply=");
    print_str(stage);
    print_str(b"/");
    for value in [sample, error, ticket.index as u64, ticket.generation,
        key.scope().route().badge(), key.scope().dispatch().epoch(),
        key.parent_reply(), current, pump_reply, key.root_reply()] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

/// Diagnostic receipt for a nested receive or transition into quarantine. A receive can
/// send its old Reply and adopt a new one before GUI copyout; show both identities and
/// the returned pump so a later refusal is not mistaken for a failed physical Reply.
#[track_caller]
unsafe fn trace_owner_state(
    stage: &[u8], row: &Row, index: usize, key: NestedRestoreKey,
    pump: Option<&crate::spawn_hosts::PumpResult>,
    before: NestedRestorePhase, accepted: bool,
) {
    let sample = OWNER_STATE_TRACE_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 256 && !sample.is_power_of_two() { return; }
    let pump = pump.or(row.quarantined_parent_pump.as_ref())
        .or(row.pending_gui_copyout.as_ref());
    let pending = pump.and_then(|pump| pump.gui_copyout_pending);
    let ready = pump.and_then(|pump| pump.gui_copyout_reply);
    let pending_state = pending.map_or(0, |pending| match pending.capture_state {
        crate::spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect => 1,
        crate::spawn_hosts::GuiCopyoutCaptureState::Stale => 2,
        crate::spawn_hosts::GuiCopyoutCaptureState::Indeterminate => 3,
    });
    let current = runtime::current_reply(key.scope().route()).ok().unwrap_or(0);
    print_str(b"[nested-restore-owner-state] stage/sample/site/row/gen/route/epoch/before/after/accepted/parent-reply/current-reply/pump-reply/gui-pending/state/pending-reply/gui-ready/ready-reply=");
    print_str(stage);
    print_str(b"/");
    for value in [sample, core::panic::Location::caller().line() as u64,
        index as u64, row.generation, key.scope().route().badge(),
        key.scope().dispatch().epoch(), before as u64, row.frame.phase() as u64,
        u64::from(accepted), key.parent_reply(), current,
        pump.map_or(0, |pump| pump.reply_cap), u64::from(pending.is_some()),
        pending_state, pending.map_or(0, |pending| pending.reply_cap),
        u64::from(ready.is_some()), ready.map_or(0, |ready| ready.reply_cap())] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

#[track_caller]
unsafe fn quarantine_receive_traced(
    row: &mut Row, index: usize, key: NestedRestoreKey,
    pump: Option<&crate::spawn_hosts::PumpResult>,
) -> Result<(), nt_component_suspension::NestedRestoreFrameError> {
    let before = row.frame.phase();
    let result = row.frame.quarantine_receive(key);
    trace_owner_state(b"quarantine", row, index, key, pump, before, result.is_ok());
    result
}

// Restore failures remain visible after the first completed child transitions.
static GUI_CHILD_FINISH_TRACES: AtomicU64 = AtomicU64::new(0);
static GUI_CHILD_FINISH_FAILURE_TRACES: AtomicU64 = AtomicU64::new(0);

unsafe fn trace_child_finish(
    stage: &[u8], effect: &[u8], ticket: NestedRestoreOwnerTicket,
    child: nt_user_callback::DispatchContext, terminal: bool, yielded: bool,
) {
    let row = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref)
        .filter(|row| exact(row, ticket));
    let (phase, parent_dispatch, parent_lane_generation, provider_tcb,
        client_generation, displaced, leases) =
        row.map(|row| {
            let pending = row.frame.continuation_ref(ticket.key).ok().copied();
            (row.frame.phase() as u64,
                pending.map_or(ticket.key.owner().dispatch_id,
                    |pending| pending.snapshot.dispatch.dispatch_id),
                pending.map_or(0,
                    |pending| pending.snapshot.dispatch.lane.generation),
                pending.map_or(0, |pending| pending.snapshot.channel.tcb),
                pending.map_or(0, |pending| pending.snapshot.client.generation),
                row.displaced_shared_resume.is_some(),
                row.shared_leases.len())
        }).unwrap_or((u64::MAX, ticket.key.owner().dispatch_id, 0,
            0, 0, false, 0));
    print_str(b"[gui-child-finish-diag] stage/effect/row/gen/phase/parent-dispatch/parent-lane-gen/provider-tcb/client-generation/route-badge/child-dispatch/child-lane-gen/terminal/yielded/displaced/leases/parent-reply/root-reply=");
    print_str(stage); print_str(b"/"); print_str(effect); print_str(b"/");
    for value in [ticket.index as u64, ticket.generation, phase, parent_dispatch,
        parent_lane_generation, provider_tcb, client_generation,
        ticket.key.scope().route().badge(), child.dispatch_id, child.lane.generation,
        u64::from(terminal), u64::from(yielded), u64::from(displaced),
        leases as u64, ticket.key.parent_reply(), ticket.key.root_reply()] {
        print_hex_u64(value); print_str(b"/");
    }
    print_str(b"\n");
}

fn retain_callback_failure(
    row: &mut Row,
    ticket: NestedRestoreOwnerTicket,
    stage: &[u8],
    status: u32,
) {
    if row.callback_failure.is_some() { return; }
    row.callback_failure = Some(status);
    print_str(b"[nested-restore] callback-retained stage=");
    print_str(stage);
    print_str(b" row/generation=");
    print_u64(ticket.index as u64);
    print_str(b"/");
    print_u64(ticket.generation);
    print_str(b" parent-reply=");
    print_hex_u64(ticket.key.parent_reply());
    print_str(b" root-reply=");
    print_hex_u64(ticket.key.root_reply());
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
}

unsafe fn retain_exact_callback_failure(
    ticket: NestedRestoreOwnerTicket,
    stage: &[u8],
    status: u32,
) {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) {
            retain_callback_failure(row, ticket, stage, status);
        }
    }
}

/// Rows promised to resumed pumps that have not returned yet.
static HELD_ROWS: AtomicUsize = AtomicUsize::new(0);

/// Make at least `count` rows vacant.
unsafe fn ensure_vacant(count: usize) -> Option<()> {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let vacant = rows.iter().filter(|row| row.is_none()).count();
    let missing = count.saturating_sub(vacant);
    if missing != 0 {
        let _durable = allocator::enter_durable();
        rows.try_reserve(missing).ok()?;
        for _ in 0..missing { rows.push(None); }
    }
    Some(())
}

/// Reserve storage before the root Reply can be parked. The returned index is only a free slot;
/// no physical or Reply authority has transferred yet. Rows held for running pumps stay vacant.
pub(crate) unsafe fn reserve_capacity() -> Option<usize> {
    ensure_vacant(HELD_ROWS.load(Ordering::Acquire).checked_add(1)?)?;
    (&*core::ptr::addr_of!(ROWS)).iter().position(Option::is_none)
}

/// One vacant row promised to a resumed pump before it enters, so its nested restore pause can
/// never fail on storage after the pump's effects. Dropping it releases the promise.
pub(crate) struct CapacityHold(());

impl CapacityHold {
    pub(crate) unsafe fn new() -> Option<Self> {
        ensure_vacant(HELD_ROWS.load(Ordering::Acquire).checked_add(1)?)?;
        HELD_ROWS.fetch_add(1, Ordering::AcqRel);
        Some(Self(()))
    }
}

impl Drop for CapacityHold {
    fn drop(&mut self) {
        HELD_ROWS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn expected_owner(
    pending: &win32k_glue::PendingNestedRestoreDispatch,
) -> Option<nt_component_suspension::SuspensionOwner> {
    let owner = pending.origin.owner?;
    let client = pending.snapshot.client;
    (owner.is_valid()
        && owner.dispatch_id == pending.snapshot.dispatch.dispatch_id
        && owner.caller == nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: client.pi,
                client_generation: client.generation,
                client_tid: client.tid,
                client_badge: client.badge,
            },
        ))
        .then_some(owner)
}

/// Move the source snapshot into a durable frame before attempting `RootReplyPark`. A refused
/// preflight returns the unchanged snapshot to the caller. Quarantine is still retained here;
/// its physical ticket can never be selected for a retry.
pub(crate) unsafe fn retain(
    index: usize,
    pending: win32k_glue::PendingNestedRestoreDispatch,
    root_reply: u64,
    destination: HostedContinuationDestination,
    root_already_parked: bool,
) -> Result<NestedRestoreOwnerTicket, win32k_glue::PendingNestedRestoreDispatch> {
    let Ok(return_target) = HostedReturnTarget::new(root_reply, None) else {
        return Err(pending);
    };
    retain_root(index, &pending, Some(root_reply), Receiver::Root {
        return_target, destination, parked: root_already_parked,
    }).ok_or(pending)
}

/// Install one row whose result goes to a root Reply, or to a client that died and has none.
/// A refusal wrote nothing.
unsafe fn retain_root(
    index: usize,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    root_reply: Option<u64>,
    receiver: Receiver,
) -> Option<NestedRestoreOwnerTicket> {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    if !rows.get(index).is_some_and(Option::is_none) { return None; }
    let admission = admit_row(pending, root_reply)?;
    let ticket = NestedRestoreOwnerTicket {
        index, generation: admission.generation, key: admission.key,
    };
    install_row(&mut rows[index], admission, pending, receiver);
    Some(ticket)
}

/// #1295: a user callback returned, and the call it belongs to paused on its parent's restore.
/// The row keeps the callback's token on the lane, and the client's saved context with the
/// NtCallbackReturn Reply, until the call's real result takes both. A refusal wrote nothing.
/// #1297: a callback that failed because its client died is kept the same way, without a Reply.
pub(super) unsafe fn admit_finished_callback(
    pending: win32k_glue::PendingNestedRestoreDispatch,
    root_reply: u64,
    transfer: NestedWaitTransfer,
    destination: HostedContinuationDestination,
) -> crate::retained_admissions::RetainedWaitAdmission {
    use crate::retained_admissions::RetainedWaitAdmission::{Accepted, RefusedNoEffect};
    let (token, parked_reply) = match transfer {
        NestedWaitTransfer::CallbackReturn(returned) => (returned.token, Some(root_reply)),
        NestedWaitTransfer::DeadClient { token } if root_reply == 0 => (token, None),
        _ => return RefusedNoEffect,
    };
    let lane = pending.snapshot.dispatch.lane;
    if token == 0 || pending.snapshot.callback_token != Some(token)
        || pending.origin.outer_callback.is_some()
        || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS)).external_top(lane) != Ok(Some(token))
    {
        return RefusedNoEffect;
    }
    let Ok(return_target) = transfer.return_target(root_reply) else { return RefusedNoEffect; };
    let Some(index) = reserve_capacity() else { return RefusedNoEffect; };
    match retain_root(index, &pending, parked_reply, Receiver::Root {
        return_target, destination, parked: true,
    }) {
        Some(ticket) => {
            trace_finished_callback(ticket, token);
            Accepted
        }
        None => RefusedNoEffect,
    }
}

static FINISHED_CALLBACK_TRACES: AtomicU64 = AtomicU64::new(0);

fn trace_finished_callback(ticket: NestedRestoreOwnerTicket, token: u64) {
    let sample = FINISHED_CALLBACK_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 32 && !sample.is_power_of_two() { return; }
    print_str(b"[nested-restore-callback] n/row/generation/route/dispatch/token/root-reply=");
    for value in [sample, ticket.index as u64, ticket.generation,
        ticket.key.scope().route().badge(), ticket.key.owner().dispatch_id, token,
        ticket.key.root_reply()] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

/// #1243: a resumed frame's pump paused on its parent's restore. The frame stays Resuming; this
/// row drives the same restore and receive half, then hands the result back to that exact frame.
/// A refusal wrote nothing.
pub(crate) unsafe fn retain_resumed(
    hold: CapacityHold,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    origin: win32k_glue::ResumedOrigin,
) -> bool {
    if pending.origin.owner != Some(origin.owner)
        || (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .active_dispatch_identity(origin.lane).ok().flatten() != Some(origin.dispatch)
    {
        return false;
    }
    let Some(index) = (&*core::ptr::addr_of!(ROWS)).iter().position(Option::is_none) else {
        return false;
    };
    let Some(admission) = admit_row(pending, None) else { return false; };
    install_row(&mut (&mut *core::ptr::addr_of_mut!(ROWS))[index], admission, pending,
        Receiver::Resumed(origin));
    drop(hold);
    trace_resumed_row(b"retained", &origin, pending);
    true
}

static RESUMED_ROW_TRACES: AtomicU64 = AtomicU64::new(0);

/// #1243: KVM receipt for a resumed frame entering or leaving this owner; bounded.
fn trace_resumed_row(
    stage: &[u8], origin: &win32k_glue::ResumedOrigin,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
) {
    let sample = RESUMED_ROW_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 64 && !sample.is_power_of_two() { return; }
    print_str(b"[nested-restore-resumed] stage="); print_str(stage);
    print_str(b" n="); print_u64(sample);
    print_str(b" lane="); print_u64(u64::from(origin.lane.index));
    print_str(b"/"); print_u64(origin.lane.generation);
    print_str(b" dispatch="); print_u64(pending.snapshot.dispatch.dispatch_id);
    print_str(b" service-wait="); print_u64(u64::from(origin.service_wait));
    print_str(b" quarantined=");
    print_u64(u64::from(pending.snapshot.pump.nested_restore_quarantined.is_some()));
    print_str(b"\n");
}

/// A nested restore row's exact identity, validated before any slot is written.
struct RowAdmission {
    key: NestedRestoreKey,
    generation: u64,
}

#[inline(never)]
unsafe fn admit_row(
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    root_reply: Option<u64>,
) -> Option<RowAdmission> {
    let parent = pending.snapshot.pump.nested_restore_yield
        .or(pending.snapshot.pump.nested_restore_quarantined)?;
    let owner = expected_owner(pending)?;
    let channel = &pending.snapshot.channel;
    let route = runtime::channel_route(channel).ok().flatten()?;
    let provider = runtime::physical_source(route).ok();
    if !runtime::nested::retained_ticket_matches_channel(
        parent, route, pending.snapshot.pump.reply_cap,
    ) || pending.snapshot.dispatch.lane != route.identity().lane
        || !provider.is_some_and(|physical| matches!(physical.domain,
            runtime::PhysicalDomain::Provider { domain, .. }
                if domain.domain == owner.provider_domain
                    && domain.generation == owner.provider_generation))
        || !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
    {
        return None;
    }
    let parent_reply = pending.snapshot.pump.reply_cap;
    let key = match root_reply {
        Some(root_reply) =>
            NestedRestoreKey::new(parent.identity(), parent_reply, root_reply, owner),
        None => NestedRestoreKey::without_root_reply(parent.identity(), parent_reply, owner),
    }?;
    let generation = NEXT_GENERATION.try_update(
        Ordering::AcqRel, Ordering::Acquire, |next| next.checked_add(1),
    ).ok()?;
    Some(RowAdmission { key, generation })
}

/// Build an admitted row directly in its reserved slot; nothing here can refuse.
#[inline(never)]
unsafe fn install_row(
    slot: &mut Option<Row>,
    admission: RowAdmission,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    receiver: Receiver,
) {
    let RowAdmission { key, generation } = admission;
    let mut frame = NestedRestoreFrame::prepare(key, *pending);
    frame.retain(key).expect("new frame has its exact key and prepared phase");
    if pending.snapshot.pump.nested_restore_quarantined.is_some() {
        frame.quarantine(key).expect("retained quarantine has its exact key");
    }
    *slot = Some(Row {
        generation, frame, receiver,
        result_entered: false, result: None,
        callback_reservation: None, callback_token: None,
        callback_terminal_payload: None, callback_failure: None,
        terminal: None,
        due_at: if receiver.attached() { monotonic_time_100ns() } else { 0 },
        shared_leases: nt_user_callback::SharedPageLeaseStack::new(),
        displaced_shared_resume: None,
        pending_gui_copyout: None,
        gui_copyout_effect_entered: false,
        gui_copyout_in_flight: false,
        quarantined_parent_pump: None,
        quarantined_child_pump: None,
        quarantined_child_job_result: None,
    });
}

/// A row resumes its client's call later, and that call may still use the client's memory.
pub(crate) unsafe fn has_row_for_pi(pi: u32) -> bool {
    (&*core::ptr::addr_of!(ROWS)).iter().flatten().any(|row| {
        row.frame.key().owner().hosted_client().is_some_and(|client| client.client_pi == pi)
    })
}

/// Whether a row brings back a call of thread `tid`. A stopped row does not.
pub(crate) unsafe fn has_client_call(tid: u64) -> bool {
    (&*core::ptr::addr_of!(ROWS)).iter().flatten().any(|row| {
        row.frame.key().owner().hosted_client().is_some_and(|client| client.client_tid == tid)
            && row.frame.phase() != NestedRestorePhase::Quarantined
            && row.callback_failure.is_none()
    })
}

/// The prepared park has only pre-effect validation and infallible pool/slot stores. Keep the
/// frame borrowed through that memory-only transition so no successful park can leave its row
/// undiscoverable by the outer scheduler.
pub(crate) unsafe fn park_root(
    ticket: NestedRestoreOwnerTicket,
    reply_park: crate::root_reply_park::RootReplyPark,
) -> Result<(), crate::root_reply_park::RootReplyPark> {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return Err(reply_park); };
    if !exact(row, ticket) { return Err(reply_park); }
    let Receiver::Root { parked: parked @ false, .. } = &mut row.receiver else {
        return Err(reply_park);
    };
    reply_park.try_commit()?;
    *parked = true;
    row.due_at = monotonic_time_100ns();
    Ok(())
}

/// A refused pre-effect park leaves the original Reply active and the snapshot owned here.
/// Expose that exact row so service-loop diagnostics or a later safe park retry can find it.
pub(crate) unsafe fn next_unparked() -> Option<NestedRestoreOwnerTicket> {
    (&*core::ptr::addr_of!(ROWS)).iter().enumerate().find_map(|(index, row)| {
        let row = row.as_ref()?;
        (!row.receiver.attached()).then_some(NestedRestoreOwnerTicket {
            index, generation: row.generation, key: row.frame.key(),
        })
    })
}

/// A refused park has not changed the original Reply. Retry only the exact row and same root
/// cap; a changed main slot must be investigated without rotating another caller's Reply.
pub(crate) unsafe fn retry_unparked_root(
    ticket: NestedRestoreOwnerTicket,
) -> bool {
    let Some(row) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return false; };
    if !exact(row, ticket) || row.receiver.attached()
        || REPLY_MAIN_SLOT.load(Ordering::Relaxed) != ticket.key.root_reply()
    { return false; }
    let Some(park) = crate::root_reply_park::RootReplyPark::prepare() else { return false; };
    park_root(ticket, park).is_ok()
}

/// A ServiceAwait whose exact child is not due belongs to the autonomous owner deadline,
/// not another generic nested-restore poll. All other rows retain their existing due policy.
unsafe fn autonomous_restore_waiting(row: &Row) -> bool {
    row.frame.phase() == NestedRestorePhase::Retained
        && row.frame.continuation_ref(row.frame.key()).ok()
            .and_then(|pending| pending.snapshot.pump.nested_restore_yield)
            .is_some_and(|ticket| {
                crate::spawn_hosts::autonomous_continuation_parent_current(ticket)
                    && !crate::spawn_hosts::autonomous_continuation_parent_due(ticket)
            })
}

/// Read-only selection. A quarantined parent retains both Replies but is never retried.
pub(crate) unsafe fn next_retry() -> Option<NestedRestoreOwnerTicket> {
    let now = monotonic_time_100ns();
    (&*core::ptr::addr_of!(ROWS)).iter().enumerate().find_map(|(index, row)| {
        let row = row.as_ref()?;
        (row.receiver.attached() && row.due_at <= now && !row.gui_copyout_in_flight
            && !autonomous_restore_waiting(row)
            && row.callback_failure.is_none()
            && (!row.result_entered || row.result.is_some())
            && (row.frame.phase() != NestedRestorePhase::Receiving
                || row.pending_gui_copyout.is_some())
            && matches!(row.frame.phase(),
            NestedRestorePhase::Retained | NestedRestorePhase::Restored
                | NestedRestorePhase::Receiving
                | NestedRestorePhase::ResultRetained))
            .then_some(NestedRestoreOwnerTicket {
                index, generation: row.generation, key: row.frame.key(),
            })
    })
}

/// Evidence at the idle-receive safety gate. Match the exact running lane and route; a
/// numeric Reply alone cannot identify the owner after capability reuse.
pub(crate) unsafe fn trace_running_lane_owner(
    running: &runtime::RunningSnapshot,
) {
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    let sample = SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 { return; }
    let mut matches = 0u64;
    for (index, row) in (&*core::ptr::addr_of!(ROWS)).iter().enumerate() {
        let Some(row) = row.as_ref() else { continue; };
        let key = row.frame.key();
        if running.route != Some(key.scope().route())
            || key.scope().dispatch().lane() != running.lane
        { continue; }
        matches += 1;
        let pending = row.frame.continuation_ref(key).ok().copied();
        let pump = pending.map(|pending| pending.snapshot.pump);
        let (result_kind, result_subtype, result_status) = match row.result {
            None => (0, 0, 0),
            Some(win32k_glue::NestedRestorePumpCompletion::Restored(result)) => {
                use win32k_glue::ProviderWaitPumpCompletion as Completion;
                let (subtype, status) = match result {
                    Completion::Completed(_) => (1, 0),
                    Completion::Reparked(_) => (2, 0),
                    Completion::LpcReparked(_) => (3, 0),
                    Completion::UserCallbackSuspended => (4, 0),
                    Completion::Failed(status) => (5, status as u32 as u64),
                    Completion::RetainedFailure(_, status) => (6, status as u32 as u64),
                    Completion::CaptureRefused(_, _, _) => (7, 0),
                    Completion::ReceiveReparked(_) => (8, 0),
                    Completion::ServiceReparked(_) => (9, 0),
                    Completion::NestedSourceDeferred => (10, 0),
                };
                (1, subtype, status)
            }
            Some(win32k_glue::NestedRestorePumpCompletion::NestedReparked(_)) => (2, 0, 0),
            Some(win32k_glue::NestedRestorePumpCompletion::ReceiveReparked(_)) => (3, 0, 0),
            Some(win32k_glue::NestedRestorePumpCompletion::ServiceReparked(_)) => (4, 0, 0),
            Some(win32k_glue::NestedRestorePumpCompletion::MaintenanceReparked(_)) => (6, 0, 0),
            Some(win32k_glue::NestedRestorePumpCompletion::RetainedFailure(status)) =>
                (5, 0, status as u64),
        };
        print_str(b"[running-lane-nested-owner] sample/row/gen/phase/root-parked/result-entered/result-kind/result-subtype/result-status/parent-reply/root-reply/pump-reply/pump-status/completed/scheduler/receive/service-wait/maintenance/nested/child/quarantined/gui-copyout/callback-failure/terminal=");
        for value in [sample, index as u64, row.generation, row.frame.phase() as u64,
            u64::from(row.receiver.attached()), u64::from(row.result_entered),
            result_kind, result_subtype, result_status, key.parent_reply(), key.root_reply(),
            pump.map_or(0, |pump| pump.reply_cap),
            pump.map_or(0, |pump| pump.status as u32 as u64),
            pump.map_or(0, |pump| u64::from(pump.completed)),
            pump.map_or(0, |pump| u64::from(pump.scheduler_yielded)),
            pump.map_or(0, |pump| u64::from(pump.receive_yield().is_some())),
            pump.map_or(0, |pump| u64::from(pump.service_wait_yield.is_some())),
            pump.map_or(0, |pump| u64::from(pump.maintenance_yield.is_some())),
            pump.map_or(0, |pump| u64::from(pump.nested_restore_yield.is_some())),
            pump.map_or(0, |pump| u64::from(pump.nested_child_work.is_some())),
            pump.map_or(0, |pump| u64::from(pump.nested_restore_quarantined.is_some())),
            pump.map_or(0, |pump| u64::from(pump.gui_copyout_reply.is_some()
                || pump.gui_copyout_pending.is_some())),
            row.callback_failure.unwrap_or(0) as u64, u64::from(row.terminal.is_some())] {
            print_u64(value);
            print_str(b"/");
        }
        print_str(b"\n");
    }
    if matches == 0 {
        print_str(b"[running-lane-nested-owner] sample/no-matching-row/lane/gen/route=");
        for value in [sample, running.lane.index as u64, running.lane.generation,
            running.route.map_or(0, |route| route.badge())] {
            print_u64(value);
            print_str(b"/");
        }
        print_str(b"\n");
    }
}

pub(crate) unsafe fn next_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(ROWS)).iter().flatten()
        .filter(|row| row.receiver.attached() && !row.gui_copyout_in_flight
            && !autonomous_restore_waiting(row)
            && row.callback_failure.is_none()
            && (!row.result_entered || row.result.is_some())
            && (row.frame.phase() != NestedRestorePhase::Receiving
                || row.pending_gui_copyout.is_some())
            && matches!(row.frame.phase(),
            NestedRestorePhase::Retained | NestedRestorePhase::Restored
                | NestedRestorePhase::Receiving
                | NestedRestorePhase::ResultRetained))
        .map(|row| row.due_at)
        .min()
}

pub(crate) unsafe fn defer_retry(ticket: NestedRestoreOwnerTicket) {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) && row.receiver.attached() {
            row.due_at = monotonic_time_100ns().saturating_add(1_600_000);
        }
    }
}

pub(crate) unsafe fn pending(
    ticket: NestedRestoreOwnerTicket,
) -> Option<win32k_glue::PendingNestedRestoreDispatch> {
    let row = (&*core::ptr::addr_of!(ROWS)).get(ticket.index)?.as_ref()?;
    if !exact(row, ticket) || !row.receiver.attached() { return None; }
    // The pending snapshot is Copy. The frame remains the sole authority to transfer it.
    row.frame.continuation_ref(ticket.key).ok().copied()
}

/// The receiving row is the durable owner of the parent pump and both Replies. A child may
/// overwrite its singleton shared page only after this exact row retains a stable full copy.
/// `None` means no receiving parent; `Some(Err(()))` fences a matched parent on uncertainty.
pub(crate) unsafe fn capture_displaced_shared_resume(
    active: nt_user_callback::DispatchContext,
) -> Option<Result<NestedRestoreOwnerTicket, ()>> {
    if active.dispatch_id == 0 { return None; }
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    for (index, row) in rows.iter_mut().enumerate() {
        let Some(row) = row.as_mut() else { continue };
        if row.frame.phase() != NestedRestorePhase::Receiving { continue }
        let key = row.frame.key();
        let Some(pending) = row.frame.continuation_ref(key).ok().copied() else { continue };
        // A grandchild would overwrite the live child page. Refuse it before any write until
        // that child has its own durable nested owner; the parent row remains retryable.
        if row.shared_leases.len() > 1 { return Some(Err(())); }
        if pending.snapshot.dispatch.dispatch_id != active.dispatch_id { continue }
        if pending.snapshot.dispatch != active {
            let _ = quarantine_receive_traced(row, index, key, None);
            return Some(Err(()));
        }
        let ticket = NestedRestoreOwnerTicket { index, generation: row.generation, key };
        let identity = nt_user_callback::SharedPageLeaseIdentity {
            dispatch: active,
            client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
        };
        let Some(snapshot) = win32k_glue::try_capture_exact_shared_resume_snapshot(
            active, pending.snapshot.client,
        ) else {
            let _ = quarantine_receive_traced(row, index, key, None);
            return Some(Err(()));
        };
        let Some(page) = snapshot.lease_snapshot(pending.snapshot.client) else {
            let _ = quarantine_receive_traced(row, index, key, None);
            return Some(Err(()));
        };
        if row.shared_leases.begin(identity).is_err()
            || row.shared_leases.displace(identity, page).is_err()
        {
            let _ = quarantine_receive_traced(row, index, key, None);
            return Some(Err(()));
        }
        // #419: the parent yields the page to its nested child.
        crate::win32k_shared_page_authority::audit_park(identity, Some(page), b"nested-displace");
        row.displaced_shared_resume = Some(snapshot);
        return Some(Ok(ticket));
    }
    None
}

pub(crate) unsafe fn begin_displacing_child(
    ticket: NestedRestoreOwnerTicket,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false };
    if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving
        || row.displaced_shared_resume.is_none()
    { return false }
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch, client: win32k_glue::shared_page_client_identity(client),
    };
    row.shared_leases.begin(identity).is_ok()
}

/// A child source pump returned without a certified terminal handoff. Keep the parent's
/// original Reply, publication, and child lease in this exact row, with no receive retry.
pub(crate) unsafe fn quarantine_displaced_child(ticket: NestedRestoreOwnerTicket) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false };
    if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving {
        return false;
    }
    quarantine_receive_traced(row, ticket.index, ticket.key, None).is_ok()
}

/// The new dispatch refused before its first shared write. The old publication remains owned
/// by this row even if client-window re-selection or the exact restoration refuses.
pub(crate) unsafe fn abort_displaced_shared_resume(
    ticket: NestedRestoreOwnerTicket,
) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false };
    if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving {
        return false;
    }
    let Some(parent) = row.frame.continuation_ref(ticket.key).ok().copied() else {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return false;
    };
    let Some(snapshot) = row.displaced_shared_resume else {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return false;
    };
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: parent.snapshot.dispatch,
        client: win32k_glue::shared_page_client_identity(parent.snapshot.client),
    };
    let Some(page) = snapshot.lease_snapshot(parent.snapshot.client) else {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return false;
    };
    if !win32k_glue::select_and_restore_shared_resume_snapshot(
        snapshot, parent.snapshot.dispatch, parent.snapshot.client,
    ).1
    {
        let _ = row.shared_leases.acknowledge_restore(
            identity, nt_user_callback::SharedPageRestoreEffect::Uncertain,
        );
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return false;
    }
    if row.shared_leases.acknowledge_restore(
        identity, nt_user_callback::SharedPageRestoreEffect::Applied(page),
    ).is_err() || row.shared_leases.finish(identity, Some(page)).is_err() {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return false;
    }
    row.displaced_shared_resume = None;
    true
}

/// A completed child releases only its live lease. A yielded child must supply its full exact
/// page after the pending pump/Reply owner is retained. Restore then acknowledges the old page.
pub(crate) unsafe fn finish_displacing_child(
    ticket: NestedRestoreOwnerTicket,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
    terminal: bool,
    yielded: Option<win32k_glue::SharedResumeSnapshot>,
) -> bool {
    let sample = GUI_CHILD_FINISH_TRACES.fetch_add(1, Ordering::Relaxed);
    if sample < 16 {
        trace_child_finish(b"enter", b"pending", ticket, dispatch, terminal, yielded.is_some());
    }
    let (finished, effect) = finish_displacing_child_inner(
        ticket, dispatch, client, terminal, yielded,
    );
    let trace_failure = !finished
        && GUI_CHILD_FINISH_FAILURE_TRACES.fetch_add(1, Ordering::Relaxed) < 32;
    if sample < 16 || trace_failure {
        trace_child_finish(b"exit", effect, ticket, dispatch, terminal, yielded.is_some());
    }
    finished
}

/// The original transition is kept separate so its mutable row borrow ends before the
/// read-only exit observation. Effect names describe the row's acknowledged restore result.
unsafe fn finish_displacing_child_inner(
    ticket: NestedRestoreOwnerTicket,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
    terminal: bool,
    yielded: Option<win32k_glue::SharedResumeSnapshot>,
) -> (bool, &'static [u8]) {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return (false, b"missing-row") };
    if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving {
        return (false, b"wrong-row-or-phase");
    }
    let child = nt_user_callback::SharedPageLeaseIdentity {
        dispatch, client: win32k_glue::shared_page_client_identity(client),
    };
    let finished = if terminal && yielded.is_none() {
        row.shared_leases.finish_terminal(child).is_ok()
    } else if !terminal {
        yielded.is_some_and(|snapshot| snapshot.lease_snapshot(client)
            .is_some_and(|page| row.shared_leases.finish(child, Some(page)).is_ok()))
    } else { false };
    if !finished {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return (false, b"child-lease-refused");
    }
    let Some(parent_snapshot) = row.displaced_shared_resume else {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return (false, b"missing-parent-snapshot");
    };
    let Some(parent) = row.frame.continuation_ref(ticket.key).ok().copied() else {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return (false, b"missing-parent-continuation");
    };
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: parent.snapshot.dispatch,
        client: win32k_glue::shared_page_client_identity(parent.snapshot.client),
    };
    let Some(page) = parent_snapshot.lease_snapshot(parent.snapshot.client) else {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return (false, b"invalid-parent-page");
    };
    let (selected, restored) = win32k_glue::select_and_restore_shared_resume_snapshot(
        parent_snapshot, parent.snapshot.dispatch, parent.snapshot.client,
    );
    if !restored {
        let _ = row.shared_leases.acknowledge_restore(
            identity, nt_user_callback::SharedPageRestoreEffect::Uncertain,
        );
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        // The restore API reports only a boolean here; its refused/no-write and uncertain
        // physical effects both pin this row as Uncertain, without authorizing another write.
        let effect: &'static [u8] = if selected {
            b"restore-write-refused"
        } else {
            b"reacquire-or-select-refused"
        };
        return (false, effect);
    }
    if row.shared_leases.acknowledge_restore(
        identity, nt_user_callback::SharedPageRestoreEffect::Applied(page),
    ).is_err() || row.shared_leases.finish(identity, Some(page)).is_err() {
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return (false, b"applied-row-refused");
    }
    (true, b"applied")
}

/// Keep a nonterminal child pump whose outcome has no other durable pending owner. Neither its
/// Reply nor its channel may be reused while the parent's displaced page remains uncertain.
pub(crate) unsafe fn retain_quarantined_child_pump(
    ticket: NestedRestoreOwnerTicket,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
) {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) && row.quarantined_child_pump.is_none() {
            row.quarantined_child_pump = Some(QuarantinedChildPump {
                pump, channel, dispatch, client,
            });
        }
    }
}

/// The early kernel-job path has no PumpResult or pending child slot. Preserve its exact
/// completed/failed effect when the parent page cannot be restored after the job returned.
pub(crate) unsafe fn retain_quarantined_child_job_result(
    ticket: NestedRestoreOwnerTicket,
    result: Result<(u64, bool), u32>,
    dispatch: nt_user_callback::DispatchContext,
    client: win32k_glue::Win32kClientContext,
) {
    if let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) && row.quarantined_child_job_result.is_none() {
            row.quarantined_child_job_result = Some(QuarantinedChildJobResult {
                result, dispatch, client,
            });
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NestedRestorePassOutcome {
    Refused,
    Quarantined,
    ResultRetained,
}

/// Confirm that this parent still owns the singleton publication before a retained GUI
/// copyout or Reply enters any native effect. A displaced page is an ordinary refusal.
unsafe fn nested_gui_page_active(pending: &win32k_glue::PendingNestedRestoreDispatch) -> bool {
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: pending.snapshot.dispatch,
        client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
    };
    let physical = win32k_glue::try_capture_exact_shared_resume_snapshot(
        pending.snapshot.dispatch, pending.snapshot.client,
    ).and_then(|snapshot| snapshot.lease_snapshot(pending.snapshot.client));
    crate::win32k_shared_page_authority::admit_exact_reply(
        identity, physical.as_ref(), (),
    ).is_ok()
}

/// One outer turn advances at most one physical restore or receive-half entry. The frame phase
/// is committed before each fallible effect; a later turn cannot replay an acknowledged restore
/// or an already-entered receive. Terminal/wait transfer consumes only `ResultRetained`.
#[inline(never)]
pub(crate) unsafe fn run_one(
    ticket: NestedRestoreOwnerTicket,
) -> NestedRestorePassOutcome {
    let Some(pending) = pending(ticket) else { return NestedRestorePassOutcome::Refused; };
    // Restoring the parent makes its lane the running one. While another dispatch holds the
    // win32k page that lane could not receive, and the holder could not run to release the page,
    // so leave the parent parked and try again on a later turn (#612).
    let needs_page = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref)
        .is_some_and(|row| exact(row, ticket) && matches!(row.frame.phase(),
            NestedRestorePhase::Retained | NestedRestorePhase::Restored));
    if needs_page && win32k_glue::nested_receive_page_busy(&pending) {
        return NestedRestorePassOutcome::Refused;
    }
    let restoring = {
        let row = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut);
        let Some(row) = row else { return NestedRestorePassOutcome::Refused; };
        if !exact(row, ticket) || !row.receiver.can_resume()
            || row.gui_copyout_in_flight
        {
            return NestedRestorePassOutcome::Refused;
        }
        if row.frame.phase() == NestedRestorePhase::ResultRetained {
            return NestedRestorePassOutcome::ResultRetained;
        }
        let restoring = row.frame.phase() == NestedRestorePhase::Retained;
        if restoring && row.frame.begin_retry(ticket.key).is_err() {
            return NestedRestorePassOutcome::Refused;
        }
        restoring
    };
    // Each phase runs in its own frame; only the pending snapshot and the current pump are
    // live in this one (#703).
    if restoring {
        if let Err(outcome) = restore_nested_parent(ticket, &pending) { return outcome; }
    }
    let has_pending_gui = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref)
        .is_some_and(|row| exact(row, ticket)
            && row.frame.phase() == NestedRestorePhase::Receiving
            && row.pending_gui_copyout.is_some());
    if has_pending_gui && !nested_gui_page_active(&pending)
    {
        return NestedRestorePassOutcome::Refused;
    }
    let receiving = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref)
        .is_some_and(|row| exact(row, ticket)
            && row.frame.phase() == NestedRestorePhase::Receiving);
    let pump = if receiving {
        retry_nested_gui_capture(ticket, &pending)
    } else {
        enter_nested_receive(ticket, &pending)
    };
    let pump = match pump {
        Ok(pump) => pump,
        Err(outcome) => return outcome,
    };
    if pump.gui_copyout_pending.is_some() {
        return retain_nested_gui_copyout(ticket, &pending, pump);
    }
    match drive_nested_gui_replies(ticket, &pending, pump) {
        Ok(pump) => record_nested_receive(ticket, &pending, pump),
        Err(outcome) => outcome,
    }
}

/// Restore the exact physical parent before its receive half can run again.
#[inline(never)]
unsafe fn restore_nested_parent(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
) -> Result<(), NestedRestorePassOutcome> {
    let restore = crate::spawn_hosts::component_pump_restore_nested_parent(
        &pending.snapshot.channel, &pending.snapshot.pump,
    );
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
    if !exact(row, ticket) { return Err(NestedRestorePassOutcome::Quarantined); }
    match restore {
        Ok(crate::spawn_hosts::NestedParentRestoreOutcome::Restored) => {
            if row.frame.acknowledge_restored(ticket.key).is_err() {
                return Err(NestedRestorePassOutcome::Quarantined);
            }
        }
        Ok(crate::spawn_hosts::NestedParentRestoreOutcome::Retryable) => {
            let _ = row.frame.refuse_retry_no_effects(ticket.key);
            return Err(NestedRestorePassOutcome::Refused);
        }
        Ok(crate::spawn_hosts::NestedParentRestoreOutcome::Quarantined) | Err(_) => {
            let before = row.frame.phase();
            let accepted = row.frame.quarantine(ticket.key).is_ok();
            trace_owner_state(b"restore-quarantine", row, ticket.index, ticket.key,
                None, before, accepted);
            return Err(NestedRestorePassOutcome::Quarantined);
        }
    }
    Ok(())
}

/// The receive half already entered: retry only the GUI capture certified to have made no
/// effect, then return its retained pump.
#[inline(never)]
unsafe fn retry_nested_gui_capture(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
) -> Result<crate::spawn_hosts::PumpResult, NestedRestorePassOutcome> {
    // The receive half already entered. Retry only the packet capture certified to have
    // made no effect. Copy the pump before native service can reenter and grow ROWS.
    let (mut retained, mut effect_entered) = {
        let row = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut);
        let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
        if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving
            || row.gui_copyout_in_flight
        {
            return Err(NestedRestorePassOutcome::Quarantined);
        }
        let Some(retained) = row.pending_gui_copyout else {
            return Err(NestedRestorePassOutcome::Quarantined);
        };
        row.gui_copyout_in_flight = true;
        (retained, row.gui_copyout_effect_entered)
    };
    let attempt = if retained.gui_copyout_pending.is_some() {
        Some(win32k_glue::resume_nested_gui_copyout_capture(
            *pending, &mut retained, &mut effect_entered,
        ))
    } else { None };
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
    if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving
        || row.pending_gui_copyout.is_none() || !row.gui_copyout_in_flight
    {
        return Err(NestedRestorePassOutcome::Quarantined);
    }
    row.gui_copyout_effect_entered = effect_entered;
    row.gui_copyout_in_flight = false;
    match attempt {
        Some(Ok(false)) => return Err(NestedRestorePassOutcome::Refused),
        Some(Err(_)) => {
            row.quarantined_parent_pump = Some(retained);
            row.pending_gui_copyout = None;
            let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
            return Err(NestedRestorePassOutcome::Quarantined);
        }
        Some(Ok(true)) | None => {}
    }
    if retained.gui_copyout_reply.is_none() {
        row.quarantined_parent_pump = Some(retained);
        row.pending_gui_copyout = None;
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return Err(NestedRestorePassOutcome::Quarantined);
    }
    row.pending_gui_copyout = None;
    Ok(retained)
}

/// Enter the receive half once, with its callback storage reserved first.
#[inline(never)]
unsafe fn enter_nested_receive(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
) -> Result<crate::spawn_hosts::PumpResult, NestedRestorePassOutcome> {
    let needs_reservation = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref)
        .is_some_and(|row| exact(row, ticket) && row.callback_reservation.is_none());
    let reservation = if needs_reservation {
        let Ok(reservation) = component_callback_transfer::CallbackTransfer::reserve() else {
            return Err(NestedRestorePassOutcome::Refused);
        };
        Some(reservation)
    } else { None };
    {
        let row = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut);
        let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
        if !exact(row, ticket) { return Err(NestedRestorePassOutcome::Quarantined); }
        if row.callback_reservation.is_none() {
            row.callback_reservation = reservation;
        }
        if row.frame.begin_receive(ticket.key).is_err() {
            return Err(NestedRestorePassOutcome::Refused);
        }
    }
    let result = win32k_glue::resume_suspended_nested_restore_receive(*pending);
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
    if result.is_err() || row.frame.phase() != NestedRestorePhase::Receiving
        || result.as_ref().ok().is_some_and(|pump|
            pump.gui_copyout_pending.is_some() || pump.gui_copyout_reply.is_some())
    {
        trace_owner_state(b"post-receive", row, ticket.index, ticket.key,
            result.as_ref().ok(), row.frame.phase(), false);
    }
    if !exact(row, ticket) { return Err(NestedRestorePassOutcome::Quarantined); }
    if row.frame.phase() != NestedRestorePhase::Receiving {
        row.quarantined_parent_pump = result.ok();
        return Err(NestedRestorePassOutcome::Quarantined);
    }
    match result {
        Ok(pump) => Ok(pump),
        Err(win32k_glue::NestedReceiveRefusal::PageBusy) => {
            // Nothing was written or received: the restored parent keeps its receive half.
            if row.frame.refuse_receive_no_effects(ticket.key).is_err() {
                return Err(NestedRestorePassOutcome::Quarantined);
            }
            Err(NestedRestorePassOutcome::Refused)
        }
        Err(win32k_glue::NestedReceiveRefusal::Uncertain) => {
            // An entered receive may have mapping effects; it is never replayed.
            let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
            return Err(NestedRestorePassOutcome::Quarantined);
        }
    }
}

/// A receive half paused on a GUI copyout: this row owns its pump until the capture runs.
#[inline(never)]
unsafe fn retain_nested_gui_copyout(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    pump: crate::spawn_hosts::PumpResult,
) -> NestedRestorePassOutcome {
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return NestedRestorePassOutcome::Quarantined; };
    if pump.gui_copyout_pending.is_some_and(|copyout|
        copyout.capture_state != crate::spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect)
    {
        row.quarantined_parent_pump = Some(pump);
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return NestedRestorePassOutcome::Quarantined;
    }
    if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving
        || !pump.gui_copyout_pending.is_some_and(|copyout|
            pump.reply_cap == copyout.reply_cap && copyout.matches_current(
                &pending.snapshot.channel, ticket.key.scope().route(),
                ticket.key.scope().dispatch(),
            ))
    {
        row.quarantined_parent_pump = Some(pump);
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return NestedRestorePassOutcome::Quarantined;
    }
    row.pending_gui_copyout = Some(pump);
    return NestedRestorePassOutcome::Refused;
}

/// Drive each ready GUI copyout Reply through this row, which owns it before any effect.
#[inline(never)]
unsafe fn drive_nested_gui_replies(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    mut pump: crate::spawn_hosts::PumpResult,
) -> Result<crate::spawn_hosts::PumpResult, NestedRestorePassOutcome> {
    while let Some(reply) = pump.gui_copyout_reply {
        // A displaced page is a certified pre-effect refusal. Retain the already-completed
        // copyout and its original Reply; the next turn must not capture or copy out again.
        if !nested_gui_page_active(pending) {
            let row = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut);
            let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
            if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving {
                return Err(NestedRestorePassOutcome::Quarantined);
            }
            row.pending_gui_copyout = Some(pump);
            row.gui_copyout_in_flight = false;
            return Err(NestedRestorePassOutcome::Refused);
        }
        {
            let row = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut);
            let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
            if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving {
                return Err(NestedRestorePassOutcome::Quarantined);
            }
            // The claim is pre-effect, but it may reenter. Retain the pump before entering it.
            row.pending_gui_copyout = Some(pump);
            row.gui_copyout_in_flight = true;
        }
        let claim = match crate::spawn_hosts::claim_gui_copyout_reply(
            &pending.snapshot.channel, &pump, ticket.key.scope().dispatch(),
        ) {
            Ok(claim) => claim,
            Err(crate::spawn_hosts::GuiCopyoutClaimError::BusyNoEffect) => {
                let row = (&mut *core::ptr::addr_of_mut!(ROWS))
                    .get_mut(ticket.index).and_then(Option::as_mut);
                let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
                if !exact(row, ticket) || !row.gui_copyout_in_flight {
                    return Err(NestedRestorePassOutcome::Quarantined);
                }
                row.pending_gui_copyout = Some(pump);
                row.gui_copyout_in_flight = false;
                return Err(NestedRestorePassOutcome::Refused);
            }
            Err(crate::spawn_hosts::GuiCopyoutClaimError::InvalidIdentity) => {
                let row = (&mut *core::ptr::addr_of_mut!(ROWS))
                    .get_mut(ticket.index).and_then(Option::as_mut);
                let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
                if !exact(row, ticket) || !row.gui_copyout_in_flight {
                    return Err(NestedRestorePassOutcome::Quarantined);
                }
                row.pending_gui_copyout = None;
                row.quarantined_parent_pump = Some(pump);
                row.gui_copyout_in_flight = false;
                let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
                return Err(NestedRestorePassOutcome::Quarantined);
            }
        };
        // This row is the durable owner before any physical Reply is attempted. A child Reply
        // must never be parked behind the parent it is needed to restore.
        {
            let row = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut);
            let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
            if !exact(row, ticket) || !row.gui_copyout_in_flight
                || row.frame.phase() != NestedRestorePhase::Receiving
            {
                return Err(NestedRestorePassOutcome::Quarantined);
            }
            row.pending_gui_copyout = None;
            row.quarantined_parent_pump = Some(pump);
            if reply.route() != Some(ticket.key.scope().route())
                || reply.reply_cap() != claim.reply_cap()
            {
                row.gui_copyout_in_flight = false;
                let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
                return Err(NestedRestorePassOutcome::Quarantined);
            }
        }
        let continued = win32k_glue::resume_nested_gui_copyout_reply(*pending, pump, claim);
        let row = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut);
        let Some(row) = row else { return Err(NestedRestorePassOutcome::Quarantined); };
        if !exact(row, ticket) || !row.gui_copyout_in_flight
            || row.frame.phase() != NestedRestorePhase::Receiving
        {
            return Err(NestedRestorePassOutcome::Quarantined);
        }
        match continued {
            Ok(next) => {
                // The entered continuation owns the old Reply's effect. A second GUI service
                // may yield another Reply, which is retained by this same row on the next pass.
                row.quarantined_parent_pump = None;
                pump = next;
                if pump.gui_copyout_pending.is_some() {
                    row.pending_gui_copyout = Some(pump);
                    row.gui_copyout_effect_entered = false;
                    row.gui_copyout_in_flight = false;
                    return Err(NestedRestorePassOutcome::Refused);
                }
                if pump.gui_copyout_reply.is_some() {
                    // Keep the next ready Reply and the in-flight fence across its page probe.
                    row.pending_gui_copyout = Some(pump);
                    row.gui_copyout_in_flight = true;
                }
            }
            Err(_) => {
                // The effect is not certified as absent, so retain and fence its one-shot Reply.
                row.gui_copyout_in_flight = false;
                let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
                return Err(NestedRestorePassOutcome::Quarantined);
            }
        }
    }
    Ok(pump)
}

/// Record the real returned pump in the frame with its freshly captured shared page.
#[inline(never)]
unsafe fn record_nested_receive(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    pump: crate::spawn_hosts::PumpResult,
) -> NestedRestorePassOutcome {
    let mut next = *pending;
    next.snapshot.pump = pump;
    {
        let row = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut);
        let Some(row) = row else { return NestedRestorePassOutcome::Quarantined; };
        if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::Receiving {
            return NestedRestorePassOutcome::Quarantined;
        }
        row.quarantined_parent_pump = Some(pump);
        row.gui_copyout_in_flight = true;
    }
    let shared_resume = win32k_glue::try_capture_exact_shared_resume_snapshot(
        pending.snapshot.dispatch, pending.snapshot.client,
    );
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return NestedRestorePassOutcome::Quarantined; };
    if !exact(row, ticket) || !row.gui_copyout_in_flight
        || row.frame.phase() != NestedRestorePhase::Receiving
    {
        return NestedRestorePassOutcome::Quarantined;
    }
    let Some(shared_resume) = shared_resume else {
        row.quarantined_parent_pump = Some(pump);
        row.gui_copyout_in_flight = false;
        let _ = quarantine_receive_traced(row, ticket.index, ticket.key, None);
        return NestedRestorePassOutcome::Quarantined;
    };
    next.snapshot.shared_resume = shared_resume;
    row.displaced_shared_resume = None;
    if let Err((_, retained)) = row.frame.record_receive_result(ticket.key, next) {
        row.quarantined_parent_pump = Some(retained.snapshot.pump);
        row.gui_copyout_in_flight = false;
        return NestedRestorePassOutcome::Quarantined;
    }
    row.pending_gui_copyout = None;
    row.quarantined_parent_pump = None;
    row.gui_copyout_in_flight = false;
    NestedRestorePassOutcome::ResultRetained
}

/// Output and callback settlement is an entered effect, even if a later pure transfer refuses.
/// Cache its typed outcome once; a later outer turn may retry only the destination admission.
pub(crate) unsafe fn settle_result(
    ticket: NestedRestoreOwnerTicket,
) -> Option<win32k_glue::NestedRestorePumpCompletion> {
    let pending = pending(ticket)?;
    {
        let row = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index)?.as_mut()?;
        if !exact(row, ticket) || row.frame.phase() != NestedRestorePhase::ResultRetained {
            return None;
        }
        if let Some(result) = row.result { return Some(result); }
        if row.result_entered { return None; }
        row.result_entered = true;
    }
    let result = win32k_glue::settle_nested_restore_result(&pending);
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index)?.as_mut()?;
    if !exact(row, ticket) || !row.result_entered || row.result.is_some() {
        return None;
    }
    row.result = Some(result);
    // A resumed frame's own finish captures its callback, with this row's reservation.
    if matches!(row.receiver, Receiver::Resumed(_)) { return Some(result); }
    if matches!(result, win32k_glue::NestedRestorePumpCompletion::Restored(
        win32k_glue::ProviderWaitPumpCompletion::UserCallbackSuspended,
    )) {
        let Some(callback) = row.callback_reservation.as_mut() else {
            retain_callback_failure(row, ticket, b"missing-reservation",
                nt_process::STATUS_INSUFFICIENT_RESOURCES);
            return Some(result);
        };
        match callback.capture(
            pending.snapshot.client,
            pending.snapshot.dispatch.lane,
            pending.snapshot.dispatch.dispatch_id,
        ) {
            Ok(token) => {
                if let Some(callback) = row.callback_reservation.take() {
                    row.callback_token = Some(token);
                    row.callback_terminal_payload = Some(
                        component_terminal::NativeTerminal::nested_callback(callback),
                    );
                } else {
                    retain_callback_failure(row, ticket, b"capture-owner",
                        nt_process::STATUS_UNSUCCESSFUL);
                }
            }
            Err(status) => {
                // Capture may have observed a reused shared bank. Keep the exact result, failed
                // transfer, physical owner and both Replies; never recapture another callback.
                retain_callback_failure(row, ticket, b"capture", status);
            }
        }
    } else {
        row.callback_reservation = None;
    }
    Some(result)
}

/// The nested key retains the acknowledged parent Reply. A receive-next may adopt a new
/// physical Reply on the same dispatch before settlement. Resolve that current Reply through
/// the retained channel and generational route immediately before terminal admission.
unsafe fn current_nested_terminal_reply(
    key: NestedRestoreKey,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
) -> Option<u64> {
    let route = key.scope().route();
    let reply = pending.snapshot.pump.reply_cap;
    (reply != 0
        && runtime::channel_route(&pending.snapshot.channel).ok().flatten() == Some(route)
        && runtime::dispatch(route).ok() == Some(key.scope().dispatch())
        && runtime::current_reply(route).ok() == Some(reply))
        .then_some(reply)
}

/// A real callback reached by the resumed receive half retains its newly captured input and
/// token through the ordinary four-stage callback terminal. A pure admission refusal returns
/// the non-Copy native payload to this row; it never recaptures the shared callback bank.
pub(crate) unsafe fn transfer_callback_terminal(
    ticket: NestedRestoreOwnerTicket,
) -> Option<nt_component_suspension::TerminalIdentity> {
    let (result, return_target, destination, new_token) = {
        let row = (&*core::ptr::addr_of!(ROWS)).get(ticket.index)?.as_ref()?;
        if !exact(row, ticket)
            || row.frame.phase() != NestedRestorePhase::ResultRetained
            || row.callback_failure.is_some()
        { return None; }
        let (return_target, destination) = row.receiver.root()?;
        (row.result?, return_target, destination, row.callback_token?)
    };
    if !matches!(result, win32k_glue::NestedRestorePumpCompletion::Restored(
        win32k_glue::ProviderWaitPumpCompletion::UserCallbackSuspended,
    )) { return None; }
    let pending = pending(ticket)?;
    let callback = match wait_transfer_origin(&pending, return_target) {
        Some(NestedWaitTransfer::None) if new_token != 0 => CallbackBelow::None,
        Some(NestedWaitTransfer::InCallback { token, .. })
            if new_token != 0 && token != new_token => CallbackBelow::Running(token),
        Some(NestedWaitTransfer::CallbackReturn(ComponentCallbackTransfer { token, .. })
            | NestedWaitTransfer::DeadClient { token })
            if new_token != 0 && token != new_token => CallbackBelow::Finished(token),
        _ => {
            retain_exact_callback_failure(ticket, b"origin",
                nt_process::STATUS_INVALID_PARAMETER);
            return None;
        }
    };
    if pending.origin.registered_client
        && !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
    {
        retain_exact_callback_failure(ticket, b"client",
            nt_process::STATUS_INVALID_PARAMETER);
        return None;
    }
    let sequence = next_dispatcher_wait_sequence();
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index)?.as_mut()?;
    if !exact(row, ticket) || row.terminal.is_some() { return None; }
    let Some(offered) = row.callback_terminal_payload.take() else {
        retain_callback_failure(row, ticket, b"missing-payload",
            nt_process::STATUS_UNSUCCESSFUL);
        return None;
    };
    let mut payload = Some(offered);
    let retained = row.frame.transfer_result_no_effects(ticket.key, |pending| {
        retain_nested_callback_terminal(
            ticket, &pending, return_target, destination, callback, new_token, sequence,
            &mut payload,
        ).ok_or(pending)
    });
    if let Some(offered) = payload {
        row.callback_terminal_payload = Some(offered);
    } else if retained.is_err() {
        retain_callback_failure(row, ticket, b"terminal-payload",
            nt_process::STATUS_UNSUCCESSFUL);
    }
    let Ok(identity) = retained else { return None; };
    row.terminal = Some(identity);
    Some(identity)
}

/// Admit a genuinely completed receive half to the existing terminal pipeline. The pure lane
/// transition either atomically takes both continuation and payload or returns them untouched;
/// the independent frame still retains the original root Reply on every refusal.
pub(crate) unsafe fn transfer_completed_terminal(
    ticket: NestedRestoreOwnerTicket,
) -> Option<nt_component_suspension::TerminalIdentity> {
    let (result, return_target, destination) = {
        let row = (&*core::ptr::addr_of!(ROWS)).get(ticket.index)?.as_ref()?;
        if !exact(row, ticket)
            || row.frame.phase() != NestedRestorePhase::ResultRetained
        { return None; }
        let (return_target, destination) = row.receiver.root()?;
        (row.result?, return_target, destination)
    };
    let win32k_glue::NestedRestorePumpCompletion::Restored(
        win32k_glue::ProviderWaitPumpCompletion::Completed(dispatch),
    ) = result else { return None; };
    let sequence = next_dispatcher_wait_sequence();
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index)?.as_mut()?;
    if !exact(row, ticket) || row.terminal.is_some() { return None; }
    let retained = row.frame.transfer_result_no_effects(ticket.key, |pending| {
        retain_nested_completed_terminal(
            ticket, &pending, return_target, destination, dispatch, sequence,
        ).ok_or(pending)
    });
    let Ok(identity) = retained else {
        if !matches!(retained, Err(nt_component_suspension::NestedRestoreFrameError::RefusedNoEffects)) {
            trace_completed_terminal_refusal(ticket, b"frame", None, 0);
        }
        return None;
    };
    row.terminal = Some(identity);
    Some(identity)
}

/// The callback on the lane below a nested call's terminal.
#[derive(Clone, Copy)]
enum CallbackBelow {
    None,
    /// The call was made inside this callback, which goes on after it.
    Running(u64),
    /// This callback is over, and the call goes on. Its token is given up with the terminal
    /// (#1295).
    Finished(u64),
}

/// Offer the callback payload to the nested terminal owner. A refusal hands the payload back
/// to `payload`; the frame's continuation is only borrowed, so it is not copied here (#703).
#[inline(never)]
unsafe fn retain_nested_callback_terminal(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    return_target: HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
    destination: HostedContinuationDestination,
    callback: CallbackBelow,
    new_token: u64,
    sequence: u64,
    payload: &mut Option<component_terminal::NativeTerminal>,
) -> Option<nt_component_suspension::TerminalIdentity> {
    let current_reply = current_nested_terminal_reply(ticket.key, pending)?;
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::NestedRestore(PendingNestedTerminalDispatch {
            ticket, client: pending.snapshot.client,
        }),
        return_target,
        destination,
    });
    let offered = payload.take()?;
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let retained = match callback {
        CallbackBelow::Finished(token) => lanes.retain_nested_restored_callback_return_owned(
            ticket.key, current_reply, token, Some(new_token), sequence, continuation, offered,
        ),
        CallbackBelow::None => lanes.retain_nested_restored_callback_terminal_owned(
            ticket.key, current_reply, None, new_token, sequence, continuation, offered,
        ),
        CallbackBelow::Running(token) => lanes.retain_nested_restored_callback_terminal_owned(
            ticket.key, current_reply, Some(token), new_token, sequence, continuation, offered,
        ),
    };
    match retained {
        Ok(identity) => Some(identity),
        Err((_error, _continuation, offered)) => {
            *payload = Some(offered);
            None
        }
    }
}

/// Offer a genuinely completed receive half to the nested terminal owner. It borrows the
/// frame's continuation, so a refusal leaves it in the frame uncopied (#703).
#[inline(never)]
unsafe fn retain_nested_completed_terminal(
    ticket: NestedRestoreOwnerTicket,
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    return_target: HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
    destination: HostedContinuationDestination,
    dispatch: win32k_glue::CompletedWin32kDispatch,
    sequence: u64,
) -> Option<nt_component_suspension::TerminalIdentity> {
    let Some(current_reply) = current_nested_terminal_reply(ticket.key, pending) else {
        trace_completed_terminal_refusal(ticket, b"current-reply", None,
            pending.snapshot.pump.reply_cap);
        return None;
    };
    // An in-callback nested syscall returns through its existing external token. It is not
    // NtCallbackReturn, so no staged parent-TCB context may be manufactured for this path.
    let callback = match wait_transfer_origin(pending, return_target) {
        Some(NestedWaitTransfer::None) => CallbackBelow::None,
        Some(NestedWaitTransfer::InCallback { token, .. }) => CallbackBelow::Running(token),
        Some(NestedWaitTransfer::CallbackReturn(ComponentCallbackTransfer { token, .. })
            | NestedWaitTransfer::DeadClient { token }) => CallbackBelow::Finished(token),
        None => {
            trace_completed_terminal_refusal(ticket, b"origin", None,
                pending.snapshot.pump.reply_cap);
            return None;
        }
    };
    if pending.origin.registered_client
        && !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
    {
        trace_completed_terminal_refusal(ticket, b"client", None,
            pending.snapshot.pump.reply_cap);
        return None;
    }
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::NestedRestore(PendingNestedTerminalDispatch {
            ticket, client: pending.snapshot.client,
        }),
        return_target,
        destination,
    });
    let payload = component_terminal::NativeTerminal::completed(dispatch);
    let lanes = &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS);
    let retained = match callback {
        CallbackBelow::Finished(token) => lanes.retain_nested_restored_callback_return_owned(
            ticket.key, current_reply, token, None, sequence, continuation, payload,
        ),
        CallbackBelow::None => lanes.retain_nested_restored_terminal_owned(
            ticket.key, current_reply, None, sequence, continuation, payload,
        ),
        CallbackBelow::Running(token) => lanes.retain_nested_restored_terminal_owned(
            ticket.key, current_reply, Some(token), sequence, continuation, payload,
        ),
    };
    match retained {
        Ok(identity) => Some(identity),
        Err((error, _continuation, _payload)) => {
            trace_completed_terminal_refusal(ticket, b"lane", Some(error),
                pending.snapshot.pump.reply_cap);
            None
        }
    }
}

/// A nested syscall entered while a user callback is running has an external token, but has not
/// completed NtCallbackReturn. Keep that distinction when handing a genuine wait to its owner.
/// Only a completed NtCallbackReturn has the client's saved context in its return target, and
/// only the failed callback of a dead client has a target without a Reply.
fn wait_transfer_origin(
    pending: &win32k_glue::PendingNestedRestoreDispatch,
    return_target: HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
) -> Option<NestedWaitTransfer> {
    use nt_user_host::hosted_return_target::HostedReply;
    if let Some(HostedReply::Callback { context, .. }) = return_target.delivery() {
        let token = pending.snapshot.callback_token.filter(|token| *token != 0)?;
        return pending.origin.outer_callback.is_none().then_some(
            NestedWaitTransfer::CallbackReturn(ComponentCallbackTransfer { token, context }));
    }
    if return_target.is_abandoned() {
        let token = pending.snapshot.callback_token.filter(|token| *token != 0)?;
        return pending.origin.outer_callback.is_none()
            .then_some(NestedWaitTransfer::DeadClient { token });
    }
    match (pending.origin.nested_user_callback, pending.origin.outer_callback,
        pending.snapshot.callback_token)
    {
        (false, None, None) => Some(NestedWaitTransfer::None),
        (true, Some((lane, token)), Some(snapshot_token))
            if lane == pending.snapshot.dispatch.lane && token != 0
                && token == snapshot_token =>
        {
            Some(NestedWaitTransfer::InCallback { lane, token })
        }
        _ => None,
    }
}

fn quarantine_wait_transfer(ticket: NestedRestoreOwnerTicket) {
    // The pure frame has already retained and quarantined the result. This diagnostic points to
    // the durable row; a failed LPC cancellation is never authority to retry its admission.
    print_str(b"[nested-restore] wait-transfer-indeterminate row/generation=");
    print_u64(ticket.index as u64);
    print_str(b"/");
    print_u64(ticket.generation);
    print_str(b"\n");
}

#[repr(u64)]
#[derive(Clone, Copy)]
enum MaintenanceTransferStage {
    IdentityRefused = 1,
    CapacityRefused = 2,
    RetainRefused = 3,
    LaneRefused = 4,
    LaneRollbackRefused = 5,
    PhysicalRefused = 6,
    PhysicalUncertain = 7,
    MarkRefused = 8,
    Admitted = 9,
}

static MAINTENANCE_TRANSFER_TRACE_SAMPLES: AtomicU64 = AtomicU64::new(0);

fn trace_maintenance_transfer(
    stage: MaintenanceTransferStage,
    nested: NestedRestoreOwnerTicket,
    maintenance: Option<root_maintenance_owner::RootMaintenanceTicket>,
) {
    let sample = MAINTENANCE_TRANSFER_TRACE_SAMPLES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 32 && !sample.is_power_of_two() { return; }
    print_str(b"[nested-maintenance-transfer] stage/sample/nested-row/nested-gen/maintenance-row/maintenance-gen/route/dispatch/reply/root-reply=");
    for value in [stage as u64, sample, nested.index as u64, nested.generation,
        maintenance.map_or(0, |ticket| ticket.index as u64),
        maintenance.map_or(0, |ticket| ticket.generation),
        maintenance.map_or(0, |ticket| ticket.route.badge()),
        maintenance.map_or(0, |ticket| ticket.dispatch.epoch()),
        maintenance.map_or(0, |ticket| ticket.reply), nested.key.root_reply()] {
        print_u64(value);
        print_str(b"/");
    }
    print_str(b"\n");
}

/// The nested parent already parked the root Reply. Transfer its exact return target to a
/// generation-bound maintenance owner before admitting the running dispatch, then acquire the
/// physical exclusion. A failed or uncertain effect never manufactures another root park.
unsafe fn maintenance_admit_with_transfer(
    nested_ticket: NestedRestoreOwnerTicket,
    pending: win32k_glue::PendingRootMaintenanceDispatch,
    root_reply: u64,
    return_target: HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
    origin: NestedWaitTransfer,
    destination: HostedContinuationDestination,
    expected_owner: nt_component_suspension::SuspensionOwner,
) -> RetainedWaitAdmission {
    let yielded = pending.yielded;
    let lane = yielded.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    if !matches!(origin, NestedWaitTransfer::None)
        || destination != HostedContinuationDestination::Win32k
        || !matches!(return_target.delivery(),
            Some(nt_user_host::hosted_return_target::HostedReply::Syscall { reply_cap })
                if reply_cap == root_reply)
        || root_reply == 0
        || yielded.owner != expected_owner
        || pending.snapshot.callback_token.is_some()
        || pending.snapshot.pump.reply_cap != yielded.reply
        || pending.snapshot.dispatch.lane != lane
        || pending.snapshot.dispatch.dispatch_id != yielded.owner.dispatch_id
        || yielded.route.identity().lane != lane
        || lanes.active_dispatch_identity(lane) != Ok(Some(yielded.dispatch))
        || lanes.phase(lane) != Ok(nt_component_suspension::LanePhase::Running)
        || lanes.peer_route(lane) != Ok(Some(yielded.route))
        || lanes.suspension_count(lane) != Ok(0)
        || lanes.external_depth(lane) != Ok(0)
        || !lanes.binding(lane).is_ok_and(|binding| {
            binding.reply_object == yielded.reply
                && binding.executor_id == pending.snapshot.channel.tcb
                && binding.executor_id == yielded.route.identity().executor
                && binding.receive_endpoint == pending.snapshot.channel.fault_ep
                && binding.receive_endpoint == yielded.route.endpoint()
        })
        || runtime::dispatch(yielded.route).ok() != Some(yielded.dispatch)
        || runtime::current_reply(yielded.route).ok() != Some(yielded.reply)
        || runtime::channel_route(&pending.snapshot.channel).ok().flatten()
            != Some(yielded.route)
        || !runtime::physical_source(yielded.route).ok().is_some_and(|physical| {
            matches!(physical.domain, runtime::PhysicalDomain::Provider { domain, .. }
                if domain.domain == yielded.owner.provider_domain
                    && domain.generation == yielded.owner.provider_generation)
        })
        || !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
        || !crate::current_win32k_provider_domain().is_some_and(|provider| {
            provider.domain == yielded.owner.provider_domain
                && provider.generation == yielded.owner.provider_generation
        })
    {
        trace_maintenance_transfer(MaintenanceTransferStage::IdentityRefused,
            nested_ticket, None);
        return RetainedWaitAdmission::RefusedNoEffect;
    }

    let Some(reservation) = root_maintenance_owner::reserve_capacity() else {
        trace_maintenance_transfer(MaintenanceTransferStage::CapacityRefused,
            nested_ticket, None);
        return RetainedWaitAdmission::RefusedNoEffect;
    };
    let ticket = match root_maintenance_owner::retain(reservation, pending, root_reply) {
        Ok(ticket) => ticket,
        Err(_) => {
            root_maintenance_owner::cancel_reservation(reservation);
            trace_maintenance_transfer(MaintenanceTransferStage::RetainRefused,
                nested_ticket, None);
            return RetainedWaitAdmission::RefusedNoEffect;
        }
    };
    let key = nt_component_suspension::SuspensionKey::root_maintenance(yielded.dispatch.epoch());
    let continuation = ComponentNativeContinuation::Hosted(HostedNativeContinuation {
        pending: PendingComponentDispatch::RootMaintenance(pending),
        return_target,
        destination,
    });
    let admitted = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .admit_root_maintenance_owned(
            lane, yielded.reply, yielded.dispatch, key,
            next_dispatcher_wait_sequence(), yielded.owner, yielded.captured_pass,
            continuation,
        ).is_ok();
    if !admitted {
        return if root_maintenance_owner::discard_unentered(ticket) {
            trace_maintenance_transfer(MaintenanceTransferStage::LaneRefused,
                nested_ticket, Some(ticket));
            RetainedWaitAdmission::RefusedNoEffect
        } else {
            let _ = root_maintenance_owner::quarantine_admission(ticket);
            trace_maintenance_transfer(MaintenanceTransferStage::LaneRollbackRefused,
                nested_ticket, Some(ticket));
            RetainedWaitAdmission::Indeterminate
        };
    }

    let acquired = root_maintenance_owner::with_physical(ticket, |physical| physical.acquire())
        .is_some_and(|result| result.is_ok());
    if !acquired {
        let no_effects = root_maintenance_owner::with_physical(ticket, |physical| {
            physical.acquire_has_no_effects()
        }).unwrap_or(false);
        if no_effects
            && (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .rollback_admission(lane, yielded.reply, key).is_ok()
            && root_maintenance_owner::discard_unentered(ticket)
        {
            trace_maintenance_transfer(MaintenanceTransferStage::PhysicalRefused,
                nested_ticket, Some(ticket));
            return RetainedWaitAdmission::RefusedNoEffect;
        }
        let _ = root_maintenance_owner::quarantine_admission(ticket);
        trace_maintenance_transfer(MaintenanceTransferStage::PhysicalUncertain,
            nested_ticket, Some(ticket));
        return RetainedWaitAdmission::Indeterminate;
    }
    if !root_maintenance_owner::mark_admitted(ticket, key) {
        let _ = root_maintenance_owner::quarantine_admission(ticket);
        trace_maintenance_transfer(MaintenanceTransferStage::MarkRefused,
            nested_ticket, Some(ticket));
        return RetainedWaitAdmission::Indeterminate;
    }
    trace_maintenance_transfer(MaintenanceTransferStage::Admitted,
        nested_ticket, Some(ticket));
    RetainedWaitAdmission::Accepted
}

/// Hand a real later wait to its existing admission owner with the already parked root Reply.
/// A no-effect refusal leaves the real result and root Reply retained for a later outer turn;
/// an indeterminate admission fences them permanently instead of replaying the operation.
pub(crate) unsafe fn transfer_genuine_wait(
    ticket: NestedRestoreOwnerTicket,
    handler: *mut ExecNtHandler,
) -> bool {
    if handler.is_null() { return false; }
    let (result, return_target, destination) = {
        let Some(row) = (&*core::ptr::addr_of!(ROWS))
            .get(ticket.index).and_then(Option::as_ref) else { return false; };
        if !exact(row, ticket)
            || row.frame.phase() != NestedRestorePhase::ResultRetained
        { return false; }
        let Some((return_target, destination)) = row.receiver.root() else { return false; };
        let Some(result) = row.result else { return false; };
        (result, return_target, destination)
    };
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return false; };
    if !exact(row, ticket) { return false; }
    let transfer = row.frame.transfer_result_with(ticket.key, |old| {
        admit_genuine_wait(handler, ticket, old, &result, return_target, destination)
    });
    match transfer {
        Ok(()) => {}
        Err(nt_component_suspension::NestedRestoreFrameError::Indeterminate) => {
            quarantine_wait_transfer(ticket);
            return false;
        }
        Err(_) => return false,
    }
    (&mut *core::ptr::addr_of_mut!(ROWS))[ticket.index] = None;
    true
}

/// Admit the retained genuine wait to its next owner while the frame keeps the original
/// result. Each arm's wait copy lives only in this frame (#703).
#[inline(never)]
unsafe fn admit_genuine_wait(
    handler: *mut ExecNtHandler,
    ticket: NestedRestoreOwnerTicket,
    old: &win32k_glue::PendingNestedRestoreDispatch,
    result: &win32k_glue::NestedRestorePumpCompletion,
    return_target: HostedReturnTarget<win32k_glue::StagedUserCallbackContext>,
    destination: HostedContinuationDestination,
) -> Result<(), NestedRestoreTransferRefusal> {
    let root_reply = ticket.key.root_reply();
    let Some(origin) = wait_transfer_origin(old, return_target) else {
        return Err(NestedRestoreTransferRefusal::NoEffects);
    };
    let admitted = match *result {
        win32k_glue::NestedRestorePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::Reparked(next),
        ) if provider_wait_expected_owner(next) == Some(ticket.key.owner()) => {
            provider_wait_admit_with_transfer(
                &mut *handler, next, root_reply, origin, destination,
            )
        }
        win32k_glue::NestedRestorePumpCompletion::Restored(
            win32k_glue::ProviderWaitPumpCompletion::LpcReparked(next),
        ) if lpc_wait_expected_owner(next) == Some(ticket.key.owner()) => {
            lpc_wait_admit_with_transfer(
                &mut *handler, next, root_reply, origin, destination,
            )
        }
        win32k_glue::NestedRestorePumpCompletion::ReceiveReparked(next)
            if next.yielded.owner == ticket.key.owner() => {
                receive_admit_with_transfer(next, root_reply, origin, destination)
            }
        win32k_glue::NestedRestorePumpCompletion::ServiceReparked(next)
            if service_wait_expected_owner(next) == Some(ticket.key.owner()) => {
                service_wait_admit_with_transfer(next, root_reply, origin, destination)
            }
        win32k_glue::NestedRestorePumpCompletion::MaintenanceReparked(next) => {
            maintenance_admit_with_transfer(
                ticket, next, root_reply, return_target, origin, destination,
                ticket.key.owner(),
            )
        }
        _ => RetainedWaitAdmission::RefusedNoEffect,
    };
    match admitted {
        RetainedWaitAdmission::Accepted => Ok(()),
        RetainedWaitAdmission::RefusedNoEffect =>
            Err(NestedRestoreTransferRefusal::NoEffects),
        RetainedWaitAdmission::Indeterminate =>
            Err(NestedRestoreTransferRefusal::Indeterminate),
    }
}

/// A receive half can refuse another nested parent restore. The new exact physical row already
/// owns that refusal; transfer the same parked root Reply without preparing or committing a
/// second park. The old frame is consumed only after the new row has been retained.
#[inline(never)]
pub(crate) unsafe fn transfer_nested_repark(
    ticket: NestedRestoreOwnerTicket,
) -> bool {
    let (next, receiver) = {
        let Some(row) = (&*core::ptr::addr_of!(ROWS))
            .get(ticket.index).and_then(Option::as_ref) else { return false; };
        if !exact(row, ticket) || row.receiver.root().is_none()
            || row.frame.phase() != NestedRestorePhase::ResultRetained
        { return false; }
        let Some(win32k_glue::NestedRestorePumpCompletion::NestedReparked(next)) = row.result
        else { return false; };
        (next, row.receiver)
    };
    let Some(reservation) = reserve_capacity() else { return false; };
    if !(&*core::ptr::addr_of!(ROWS))
        .get(reservation).is_some_and(Option::is_none)
    { return false; }
    let Some(admission) = admit_row(&next, ticket.key.parked_root_reply()) else { return false; };
    let new_ticket = NestedRestoreOwnerTicket {
        index: reservation, generation: admission.generation, key: admission.key,
    };
    let row = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut);
    let Some(row) = row else { return false; };
    if !exact(row, ticket) { return false; }
    let transferred = row.frame.transfer_result_no_effects(ticket.key, |_old| Ok(new_ticket));
    if transferred.is_err() { return false; }
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    install_row(&mut rows[reservation], admission, &next, receiver);
    rows[ticket.index] = None;
    true
}

pub(crate) unsafe fn can_retire_terminal(
    ticket: NestedRestoreOwnerTicket,
    identity: nt_component_suspension::TerminalIdentity,
) -> bool {
    (&*core::ptr::addr_of!(ROWS)).get(ticket.index)
        .and_then(Option::as_ref)
        .is_some_and(|row| exact(row, ticket) && row.receiver.root().is_some()
            && row.frame.phase() == NestedRestorePhase::Consumed
            && row.terminal == Some(identity))
}

pub(crate) unsafe fn retire_terminal(
    ticket: NestedRestoreOwnerTicket,
) -> bool {
    let Some(identity) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref)
        .and_then(|row| exact(row, ticket).then_some(row.terminal).flatten())
    else { return false; };
    if !can_retire_terminal(ticket, identity) { return false; }
    (&mut *core::ptr::addr_of_mut!(ROWS))[ticket.index] = None;
    true
}

/// The exact Resuming frame a resumed row belongs to; `None` for a root row.
pub(crate) unsafe fn resumed_origin(
    ticket: NestedRestoreOwnerTicket,
) -> Option<win32k_glue::ResumedOrigin> {
    let row = (&*core::ptr::addr_of!(ROWS)).get(ticket.index)?.as_ref()?;
    let Receiver::Resumed(origin) = row.receiver else { return None; };
    exact(row, ticket).then_some(origin)
}

/// The callback storage reserved before a resumed row's receive half entered. Only the finish
/// of its settled result takes it.
pub(crate) unsafe fn take_callback_reservation(
    ticket: NestedRestoreOwnerTicket,
) -> Option<component_callback_transfer::CallbackTransfer> {
    let row = (&mut *core::ptr::addr_of_mut!(ROWS)).get_mut(ticket.index)?.as_mut()?;
    if !exact(row, ticket) || !matches!(row.receiver, Receiver::Resumed(_))
        || row.result.is_none()
    { return None; }
    row.callback_reservation.take()
}

/// A resumed row's result finished its frame, which now owns what the pump produced.
pub(crate) unsafe fn retire_resumed(ticket: NestedRestoreOwnerTicket) -> bool {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false; };
    let Receiver::Resumed(origin) = row.receiver else { return false; };
    if !exact(row, ticket) || row.result.is_none() { return false; }
    let Ok(pending) = row.frame.transfer_result_no_effects(ticket.key, Ok::<_, _>) else {
        return false;
    };
    (&mut *core::ptr::addr_of_mut!(ROWS))[ticket.index] = None;
    trace_resumed_row(b"finished", &origin, &pending);
    true
}

/// A resumed row whose frame no longer matches keeps its result, fenced for good.
pub(crate) unsafe fn quarantine_resumed(ticket: NestedRestoreOwnerTicket) {
    let Some(row) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return; };
    if !exact(row, ticket) || !matches!(row.receiver, Receiver::Resumed(_)) { return; }
    let _ = row.frame.transfer_result_with(ticket.key, |_|
        Err::<(), _>(NestedRestoreTransferRefusal::Indeterminate));
    print_str(b"[nested-restore-resumed] stage=quarantined row=");
    print_u64(ticket.index as u64);
    print_str(b"/"); print_u64(ticket.generation);
    print_str(b"\n");
}
