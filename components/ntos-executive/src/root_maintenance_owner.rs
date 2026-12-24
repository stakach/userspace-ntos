//! Durable physical owner for one root-maintenance win32k syscall yield.
//!
//! A slot is storage, not authority. Every access checks route generation, dispatch epoch,
//! original Reply, and provider/caller owner. Dropping a ticket does not release a native hold.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_component_suspension::peer_registry::PeerRoute;
use nt_component_suspension::{LaneDispatchIdentity, SuspensionKey, SuspensionOwner,
    SuspensionKind, SuspensionPhase, TerminalIdentity};

use crate::spawn_hosts::shared_ingress::owner::runtime::{self, physical_hold::PhysicalExecutionHold};
use super::{component_callback_transfer::CallbackTransfer, ComponentNativeContinuation};
use crate::win32k_glue::{PendingRootMaintenanceDispatch, ProviderWaitPumpCompletion,
    RootMaintenancePumpCompletion, RootMaintenancePumpReturn};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RootMaintenanceTicket {
    pub(crate) index: usize,
    pub(crate) generation: u64,
    pub(crate) route: PeerRoute,
    pub(crate) dispatch: LaneDispatchIdentity,
    /// The current authenticated provider Reply after any interim Call adoption.
    pub(crate) reply: u64,
    /// Immutable Reply captured with the original receive-half continuation.
    pub(crate) origin_reply: u64,
    /// The original hosted syscall Reply held by the root's return target.
    pub(crate) root_reply: u64,
    pub(crate) owner: SuspensionOwner,
}

#[derive(Clone, Copy)]
pub(crate) struct RootMaintenanceReservation(usize);

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Retained,
    Admitted,
    Resuming,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootMaintenanceTransferKind {
    Terminal,
    CallbackTerminal,
    Provider,
    Lpc,
    Receive,
    ServiceWait,
    RootMaintenance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootMaintenanceAcceptedTransfer {
    Terminal(TerminalIdentity),
    Frame(SuspensionKey),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootMaintenanceTransferPhase {
    Returned,
    Entering { kind: RootMaintenanceTransferKind, key: SuspensionKey },
    Transferred { kind: RootMaintenanceTransferKind, accepted: RootMaintenanceAcceptedTransfer },
    Indeterminate,
}

#[derive(Clone, Copy)]
struct PostPump {
    result: RootMaintenancePumpCompletion,
    phase: RootMaintenanceTransferPhase,
}

struct Row {
    generation: u64,
    pending: PendingRootMaintenanceDispatch,
    active_reply: u64,
    root_reply: u64,
    physical: PhysicalExecutionHold,
    continuation: Option<ComponentNativeContinuation>,
    callback: Option<CallbackTransfer>,
    post_pump: Option<PostPump>,
    /// The already returned receive continuation, held before any exact parent redrive.
    nested_service: Option<crate::driver_launch::HostedPumpRestore>,
    /// A second returned continuation still has a preallocated place if an entered handoff
    /// cannot rejoin its primary slot. Neither value may then be selected for redrive.
    nested_refused: Option<crate::driver_launch::HostedPumpRestore>,
    nested_ticket: Option<crate::spawn_hosts::shared_ingress::owner::runtime::nested::NestedRestoreTicket>,
    nested_channel: Option<crate::spawn_hosts::PumpChannel>,
    nested_entering: bool,
    nested_started: bool,
    gui_reply_in_flight: bool,
    gui_capture_in_flight: bool,
    /// A certified no-effect refusal retains this exact owner but yields one outer turn to
    /// unrelated ready work before another page or SEH claim attempt.
    due_at: u64,
    /// An effectful return refused by the exact lane gate. This preallocated row owns the
    /// adopted Reply and complete return while Quarantined; it is never a retry candidate.
    refused_return: Option<RootMaintenancePumpReturn>,
    callback_token: Option<u64>,
    next_repark: Option<RootMaintenanceTicket>,
    key: Option<SuspensionKey>,
    state: State,
}

enum Slot {
    Reserved,
    Active(Row),
}

static mut ROWS: Vec<Option<Slot>> = Vec::new();
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static NEXT_READY_CURSOR: AtomicU64 = AtomicU64::new(0);

/// Reserve storage before consuming the sole pending snapshot. A failed allocation leaves that
/// snapshot and its original Reply in the win32k pending cell.
pub(crate) unsafe fn reserve_capacity() -> Option<RootMaintenanceReservation> {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    if let Some(index) = rows.iter().position(Option::is_none) {
        rows[index] = Some(Slot::Reserved);
        return Some(RootMaintenanceReservation(index));
    }
    let _durable = crate::allocator::enter_durable();
    rows.try_reserve(1).ok()?;
    let index = rows.len();
    rows.push(Some(Slot::Reserved));
    Some(RootMaintenanceReservation(index))
}

pub(crate) unsafe fn cancel_reservation(reservation: RootMaintenanceReservation) {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    if let Some(slot @ Some(Slot::Reserved)) = rows.get_mut(reservation.0) {
        *slot = None;
    }
}

/// Transfer the captured snapshot into a durable row. No physical operation has entered yet.
pub(crate) unsafe fn retain(
    reservation: RootMaintenanceReservation,
    pending: PendingRootMaintenanceDispatch,
    root_reply: u64,
) -> Result<RootMaintenanceTicket, PendingRootMaintenanceDispatch> {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let Some(slot @ Some(Slot::Reserved)) = rows.get_mut(reservation.0) else {
        return Err(pending);
    };
    let generation = NEXT_GENERATION.try_update(
        Ordering::AcqRel, Ordering::Acquire, |next| next.checked_add(1),
    ).map_err(|_| pending)?;
    let yielded = pending.yielded;
    let ticket = RootMaintenanceTicket {
        index: reservation.0,
        generation,
        route: yielded.route,
        dispatch: yielded.dispatch,
        reply: yielded.reply,
        origin_reply: yielded.reply,
        root_reply,
        owner: yielded.owner,
    };
    *slot = Some(Slot::Active(Row {
        generation,
        pending,
        active_reply: yielded.reply,
        root_reply,
        physical: PhysicalExecutionHold::new(yielded.route, yielded.dispatch),
        continuation: None,
        callback: None,
        post_pump: None,
        nested_service: None,
        nested_refused: None,
        nested_ticket: None,
        nested_channel: None,
        nested_entering: false,
        nested_started: false,
        gui_reply_in_flight: false,
        gui_capture_in_flight: false,
        due_at: 0,
        refused_return: None,
        callback_token: None,
        next_repark: None,
        key: None,
        state: State::Retained,
    }));
    Ok(ticket)
}

fn row_matches(ticket: RootMaintenanceTicket, row: &Row) -> bool {
    let yielded = row.pending.yielded;
    row.generation == ticket.generation
        && yielded.route == ticket.route
        && yielded.dispatch == ticket.dispatch
        && yielded.reply == ticket.origin_reply
        && row.pending.snapshot.pump.reply_cap == ticket.origin_reply
        && row.active_reply == ticket.reply
        && row.root_reply == ticket.root_reply
        && yielded.owner == ticket.owner
}

unsafe fn row(ticket: RootMaintenanceTicket) -> Option<&'static Row> {
    let Some(Some(Slot::Active(row))) = (&*core::ptr::addr_of!(ROWS)).get(ticket.index) else {
        return None;
    };
    row_matches(ticket, row).then_some(row)
}

unsafe fn row_mut(ticket: RootMaintenanceTicket) -> Option<&'static mut Row> {
    let Some(Some(Slot::Active(row))) = (&mut *core::ptr::addr_of_mut!(ROWS)).get_mut(ticket.index) else {
        return None;
    };
    row_matches(ticket, row).then_some(row)
}

pub(crate) unsafe fn pending(ticket: RootMaintenanceTicket) -> Option<PendingRootMaintenanceDispatch> {
    row(ticket).map(|row| row.pending)
}

pub(crate) unsafe fn key(ticket: RootMaintenanceTicket) -> Option<SuspensionKey> {
    row(ticket)?.key
}

/// The closure must not retain this mutable reference across a callback. The row itself
/// remains stored before and after every native effect, including uncertain results.
pub(crate) unsafe fn with_physical<T>(
    ticket: RootMaintenanceTicket,
    use_hold: impl FnOnce(&mut PhysicalExecutionHold) -> T,
) -> Option<T> {
    let row = row_mut(ticket)?;
    if row.state == State::Quarantined { return None; }
    Some(use_hold(&mut row.physical))
}

/// Discard a checkpoint that never entered physical execution and whose pure admission was
/// either refused or rolled back. A slot is reusable only after the exact dispatch is running
/// again with no maintenance frame or other suspension left behind.
pub(crate) unsafe fn discard_unentered(ticket: RootMaintenanceTicket) -> bool {
    let Some(held) = row(ticket) else { return false; };
    if held.state != State::Retained
        || !held.physical.acquire_has_no_effects()
        || held.continuation.is_some()
        || held.key.is_some()
        || held.callback.is_some()
        || held.post_pump.is_some()
        || held.nested_service.is_some() || held.nested_refused.is_some()
        || held.nested_ticket.is_some()
        || held.nested_channel.is_some()
        || held.nested_entering || held.nested_started
        || held.refused_return.is_some()
        || held.callback_token.is_some()
        || held.next_repark.is_some()
    { return false; }

    let lane = ticket.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    if ticket.route.identity().lane != lane
        || held.pending.snapshot.dispatch.lane != lane
        || lanes.phase(lane) != Ok(nt_component_suspension::LanePhase::Running)
        || lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch))
        || lanes.peer_route(lane) != Ok(Some(ticket.route))
        || !lanes.binding(lane).is_ok_and(|binding| {
            binding.reply_object == ticket.reply
                && binding.executor_id == held.pending.snapshot.channel.tcb
                && binding.executor_id == ticket.route.identity().executor
                && binding.receive_endpoint == held.pending.snapshot.channel.fault_ep
                && binding.receive_endpoint == ticket.route.endpoint()
        })
        || lanes.suspension_count(lane) != Ok(0)
        || lanes.external_depth(lane) != Ok(0)
    { return false; }

    // A successor retained by an older checkpoint cannot be recycled independently.
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    if rows.iter().any(|slot| matches!(slot,
        Some(Slot::Active(row)) if row.next_repark == Some(ticket)))
    { return false; }
    rows[ticket.index] = None;
    true
}

/// Fence an uncertain admission without releasing its Reply, continuation, or physical hold.
/// No ready, returned, repark, or terminal selector accepts this state.
pub(crate) unsafe fn quarantine_admission(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state == State::Quarantined { return true; }
    if row.state != State::Retained { return false; }
    row.state = State::Quarantined;
    true
}

pub(crate) unsafe fn store_continuation(
    ticket: RootMaintenanceTicket,
    continuation: ComponentNativeContinuation,
) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Retained || row.continuation.is_some() { return false; }
    row.continuation = Some(continuation);
    true
}

pub(crate) unsafe fn take_continuation(
    ticket: RootMaintenanceTicket,
) -> Option<ComponentNativeContinuation> {
    let row = row_mut(ticket)?;
    if row.state != State::Retained { return None; }
    row.continuation.take()
}

pub(crate) unsafe fn restore_continuation(
    ticket: RootMaintenanceTicket,
    continuation: ComponentNativeContinuation,
) -> bool {
    store_continuation(ticket, continuation)
}

pub(crate) unsafe fn mark_admitted(
    ticket: RootMaintenanceTicket,
    key: SuspensionKey,
) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Retained || row.key.is_some() || row.continuation.is_some()
        || key.kind != nt_component_suspension::SuspensionKind::RootMaintenance {
        return false;
    }
    row.key = Some(key);
    row.state = State::Admitted;
    true
}

pub(crate) unsafe fn is_admitted(ticket: RootMaintenanceTicket) -> bool {
    row(ticket).is_some_and(|row| matches!(row.state, State::Admitted | State::Resuming))
}

/// Select an admitted checkpoint for a later outer turn after a Busy refusal. Selection does
/// not begin resume or touch the native hold; exact route and lane identities are checked again
/// by the caller before any effect. Resuming rows are never selected for possible replay.
pub(crate) unsafe fn next_ready_ticket() -> Option<RootMaintenanceTicket> {
    let rows = &*core::ptr::addr_of!(ROWS);
    if rows.is_empty() { return None; }
    let now = crate::monotonic_time_100ns();
    let start = (NEXT_READY_CURSOR.fetch_add(1, Ordering::Relaxed) as usize) % rows.len();
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    for offset in 0..rows.len() {
        let index = (start + offset) % rows.len();
        let Some(Slot::Active(row)) = rows[index].as_ref() else { continue; };
        if row.due_at > now { continue; }
        if row.state != State::Admitted || !row.physical.held() {
            continue;
        }
        let Some(key) = row.key else { continue; };
        let yielded = row.pending.yielded;
        let lane = yielded.dispatch.lane();
        if lanes.phase(lane) != Ok(nt_component_suspension::LanePhase::Suspended)
            || lanes.active_dispatch_identity(lane) != Ok(Some(yielded.dispatch))
            || !lanes.peer_route(lane).is_ok_and(|route| route == Some(yielded.route))
            || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == yielded.reply)
        {
            continue;
        }
        let Some(frame) = lanes.frame(lane, key).ok().flatten() else { continue; };
        if frame.key != key || frame.owner != yielded.owner
            || !matches!(&frame.phase,
                nt_component_suspension::SuspensionPhase::MaintenanceReady { observed_pass }
                    if *observed_pass > yielded.captured_pass)
        {
            continue;
        }
        return Some(RootMaintenanceTicket {
            index,
            generation: row.generation,
            route: yielded.route,
            dispatch: yielded.dispatch,
            reply: row.active_reply,
            origin_reply: yielded.reply,
            root_reply: row.root_reply,
            owner: yielded.owner,
        });
    }
    None
}

/// A returned GUI copyout whose capture or Reply has not been entered.
fn gui_step_ready(row: &Row, owned: PostPump) -> bool {
    owned.phase == RootMaintenanceTransferPhase::Returned && match owned.result {
        RootMaintenancePumpCompletion::GuiCopyoutReply(_) => !row.gui_reply_in_flight,
        RootMaintenancePumpCompletion::GuiCopyoutPending(_) => !row.gui_capture_in_flight,
        _ => false,
    }
}

/// Return a stored native result for reconciliation. Entering and Indeterminate rows are not
/// candidates: a pure effect may already have occurred and selecting them could replay it.
pub(crate) unsafe fn next_returned_ticket() -> Option<RootMaintenanceTicket> {
    let rows = &*core::ptr::addr_of!(ROWS);
    if rows.is_empty() { return None; }
    let now = crate::monotonic_time_100ns();
    let start = (NEXT_READY_CURSOR.fetch_add(1, Ordering::Relaxed) as usize) % rows.len();
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    for offset in 0..rows.len() {
        let index = (start + offset) % rows.len();
        let Some(Slot::Active(row)) = rows[index].as_ref() else { continue; };
        if row.due_at > now { continue; }
        if row.state != State::Resuming { continue; }
        let Some(old_key) = row.key else { continue; };
        let yielded = row.pending.yielded;
        let lane = yielded.dispatch.lane();
        let ticket = RootMaintenanceTicket {
            index, generation: row.generation, route: yielded.route,
            dispatch: yielded.dispatch, reply: row.active_reply,
            origin_reply: yielded.reply,
            root_reply: row.root_reply, owner: yielded.owner,
        };
        if let (Some(_), Some(service_ticket)) = (&row.nested_service, row.nested_ticket) {
            let service_ready = row.nested_started
                || crate::driver_launch::with_service_continuations(|services|
                    services.settled(service_ticket));
            if !row.nested_entering && service_ready
                && lanes.active_dispatch_identity(lane) == Ok(Some(yielded.dispatch))
                && lanes.peer_route(lane) == Ok(Some(yielded.route))
                && lanes.binding(lane).is_ok_and(|binding|
                    binding.reply_object == row.active_reply)
                && lanes.frame(lane, old_key).ok().flatten().is_some_and(|frame|
                    frame.key == old_key && frame.owner == yielded.owner
                        && matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. }))
            { return Some(ticket); }
            continue;
        }
        let Some(owned) = row.post_pump else { continue; };
        let gui_step = gui_step_ready(row, owned);
        if result_kind(owned.result).is_none() && !gui_step { continue; }
        if lanes.active_dispatch_identity(lane) != Ok(Some(yielded.dispatch))
            || !lanes.peer_route(lane).is_ok_and(|route| route == Some(yielded.route))
            || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == row.active_reply)
        { continue; }
        let actionable = if gui_step {
            lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Running)
                && lanes.frame(lane, old_key).ok().flatten().is_some_and(|frame| {
                    frame.key == old_key && frame.owner == yielded.owner
                        && matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. })
                })
        } else { match owned.phase {
            RootMaintenanceTransferPhase::Returned => match result_kind(owned.result) {
                Some(RootMaintenanceTransferKind::ServiceWait) =>
                    returned_service_wait_external_is_exact(ticket, owned.result),
                Some(RootMaintenanceTransferKind::Receive) =>
                    returned_receive_parent_is_exact(ticket, owned.result),
                Some(_) => lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Running)
                    && lanes.frame(lane, old_key).ok().flatten().is_some_and(|frame| {
                        frame.key == old_key && frame.owner == yielded.owner
                            && matches!(&frame.phase, SuspensionPhase::MaintenanceResuming { .. })
                    }),
                None => false,
            },
            RootMaintenanceTransferPhase::Transferred { kind, accepted } => match accepted {
                RootMaintenanceAcceptedTransfer::Terminal(identity) =>
                    result_kind(owned.result) == Some(kind)
                        && matches!(kind, RootMaintenanceTransferKind::Terminal
                            | RootMaintenanceTransferKind::CallbackTerminal)
                        && identity.lane() == lane && identity.key() == old_key
                        && identity.owner() == yielded.owner
                        && lanes.terminal(identity, row.active_reply).is_ok_and(|terminal| {
                            matches!(terminal.phase,
                                nt_component_suspension::TerminalPhase::Ready { .. }
                                | nt_component_suspension::TerminalPhase::Acknowledged { .. })
                        }),
                RootMaintenanceAcceptedTransfer::Frame(next_key) =>
                    result_kind(owned.result) == Some(kind)
                        && next_key.kind == expected_key_kind(kind)
                        && !matches!(kind, RootMaintenanceTransferKind::Terminal
                            | RootMaintenanceTransferKind::CallbackTerminal)
                        && (if kind == RootMaintenanceTransferKind::Receive {
                            transferred_receive_parent_is_exact(ticket, owned.result, next_key)
                        } else {
                            lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Suspended)
                        })
                        && lanes.frame(lane, next_key).ok().flatten().is_some_and(|frame| {
                            frame.key == next_key && frame.owner == yielded.owner
                        }),
            },
            RootMaintenanceTransferPhase::Entering { .. }
            | RootMaintenanceTransferPhase::Indeterminate => false,
        }};
        if !actionable { continue; }
        return Some(ticket);
    }
    None
}

/// The idle-receive gate may drive an already-running root-owned receive. This exact
/// selection does not admit ordinary maintenance work or change the retry deadline: only
/// the unique owner of the current physical Call is eligible, whether it still holds the
/// nested continuation or already the result that continuation returned (#732).
pub(crate) unsafe fn next_running_ticket(
    running: &runtime::RunningSnapshot,
) -> Option<RootMaintenanceTicket> {
    let (route, dispatch, binding, physical) = (
        running.route?, running.dispatch?, running.binding?, running.physical?,
    );
    let live = runtime::hold_snapshot().running?;
    let lane = running.lane;
    if running.quarantined != Some(false) || live.quarantined != Some(false)
        || live.lane != lane || live.route != Some(route) || live.dispatch != Some(dispatch)
        || live.binding != Some(binding) || live.physical != Some(physical)
        || dispatch.lane() != lane || route.identity().lane != lane
        || binding.reply_object == 0 || binding.executor_id != physical.tcb
        || runtime::physical_source(route).ok() != Some(physical)
    { return None; }

    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let mut matched = false;
    let mut selected = None;
    for (index, slot) in (&*core::ptr::addr_of!(ROWS)).iter().enumerate() {
        let Some(Slot::Active(row)) = slot.as_ref() else { continue; };
        let yielded = row.pending.yielded;
        if yielded.route != route || yielded.dispatch != dispatch
            || row.active_reply != binding.reply_object
        { continue; }
        let Some(key) = row.key else { continue; };
        if row.nested_ticket.is_none() && row.post_pump.is_none() { continue; }
        if lanes.validate_root_maintenance_return_reply(
            route, dispatch, key, yielded.owner, row.active_reply,
        ).is_err() { continue; }
        // Two rows claiming this exact nested frame cannot independently authorize
        // its next receive, even if one has temporarily lost retry authority.
        if matched { return None; }
        matched = true;
        if row.state != State::Resuming || row.nested_entering
            || row.nested_refused.is_some() || row.refused_return.is_some()
            || row.gui_reply_in_flight || row.gui_capture_in_flight
            || row.pending.snapshot.pump.reply_cap != yielded.reply
        { continue; }
        let ticket = RootMaintenanceTicket {
            index, generation: row.generation, route, dispatch, reply: row.active_reply,
            origin_reply: yielded.reply, root_reply: row.root_reply, owner: yielded.owner,
        };
        if let Some(owned) = row.post_pump {
            if row.nested_ticket.is_none() && result_ready_on_running_lane(row, owned) {
                selected = Some(ticket);
            }
            continue;
        }
        let (Some(service_ticket), Some(continued), Some(saved_channel)) =
            (row.nested_ticket, &row.nested_service, row.nested_channel)
        else { continue; };
        if !row.nested_started && !crate::driver_launch::with_service_continuations(|services|
            services.settled(service_ticket)) { continue; }
        let Some(channel) = continued.root_nested_running_receive_channel(route, dispatch)
        else { continue; };
        if channel.ingress_route != Some(route) || channel.reply_cap != row.active_reply
            || channel.tcb != physical.tcb || channel.pml4 != physical.pml4
            || saved_channel.ingress_route != Some(route) || saved_channel.reply_cap != row.active_reply
            || channel.tcb != saved_channel.tcb || channel.pml4 != saved_channel.pml4
            || channel.fault_ep != saved_channel.fault_ep || channel.shared_va != saved_channel.shared_va
        { continue; }
        selected = Some(ticket);
    }
    selected
}

/// Whether a stored result's next step belongs to the lane that is still running. A service
/// wait or a receive has parked its lane, and an entered transfer may not be repeated.
fn result_ready_on_running_lane(row: &Row, owned: PostPump) -> bool {
    gui_step_ready(row, owned)
        || owned.phase == RootMaintenanceTransferPhase::Returned
            && !matches!(result_kind(owned.result), None
                | Some(RootMaintenanceTransferKind::ServiceWait | RootMaintenanceTransferKind::Receive))
}

/// #732: the maintenance rows of a running lane nothing drives. Observation only.
#[cold]
#[inline(never)]
pub(crate) unsafe fn trace_running_lane_owner(running: &runtime::RunningSnapshot) {
    static SAMPLES: AtomicU64 = AtomicU64::new(0);
    if SAMPLES.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    let now = crate::monotonic_time_100ns();
    for (index, slot) in (&*core::ptr::addr_of!(ROWS)).iter().enumerate() {
        let Some(Slot::Active(row)) = slot.as_ref() else { continue; };
        if Some(row.pending.yielded.dispatch) != running.dispatch { continue; }
        crate::print_str(b"[running-lane-maintenance-owner] row/gen/resuming/active-reply/wait-ms/nested/started/entering/refused=");
        for value in [index as u64, row.generation, u64::from(row.state == State::Resuming),
            row.active_reply, row.due_at.saturating_sub(now) / 10_000,
            u64::from(row.nested_service.is_some()), u64::from(row.nested_started),
            u64::from(row.nested_entering),
            u64::from(row.nested_refused.is_some() || row.refused_return.is_some())] {
            crate::print_u64(value);
            crate::print_str(b"/");
        }
        crate::print_str(b" result=");
        crate::print_str(row.post_pump.map_or(b"none", |owned| returned_kind(owned.result)));
        crate::print_str(b"\n");
    }
}

/// A root row that refused without effect must stop advertising immediate readiness. The
/// generation and original physical owner are stable even if a returned pump adopted a new
/// Reply, so this transition deliberately does not compare the stale ticket's active Reply.
pub(crate) unsafe fn defer_retry(ticket: RootMaintenanceTicket) {
    let Some(Some(Slot::Active(row))) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index) else { return; };
    let yielded = row.pending.yielded;
    if row.generation != ticket.generation || yielded.dispatch != ticket.dispatch
        || yielded.route != ticket.route || yielded.reply != ticket.origin_reply
        || yielded.owner != ticket.owner
        || !matches!(row.state, State::Admitted | State::Resuming)
    { return; }
    row.due_at = crate::monotonic_time_100ns().saturating_add(1_600_000);
}

pub(crate) unsafe fn clear_retry_defer(ticket: RootMaintenanceTicket) {
    let Some(row) = row_mut(ticket) else { return; };
    row.due_at = 0;
}

/// An expired root retry asks for a timer wake only if some exact root row is selectable.
/// If the lane is still held elsewhere, its later physical wake supplies the next attempt;
/// repeatedly arming an expired timer would starve that owner.
unsafe fn expired_retry_ready(now: u64) -> bool {
    let has_expired = (&*core::ptr::addr_of!(ROWS)).iter().flatten().any(|slot| {
        let Slot::Active(row) = slot else { return false; };
        matches!(row.state, State::Admitted | State::Resuming)
            && row.due_at != 0 && row.due_at <= now
    });
    has_expired && (next_returned_ticket().is_some() || next_ready_ticket().is_some())
}

/// Timer demand for a retained owner. This does not claim a page, Reply, or continuation.
pub(crate) unsafe fn next_deadline() -> Option<u64> {
    let now = crate::monotonic_time_100ns();
    let future = (&*core::ptr::addr_of!(ROWS)).iter().flatten().filter_map(|slot| {
        let Slot::Active(row) = slot else { return None; };
        (matches!(row.state, State::Admitted | State::Resuming)
            && row.due_at > now).then_some(row.due_at)
    }).min();
    if expired_retry_ready(now) { Some(now) } else { future }
}

pub(crate) unsafe fn mark_resuming(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Admitted { return false; }
    row.state = State::Resuming;
    true
}

pub(crate) unsafe fn is_resuming(ticket: RootMaintenanceTicket) -> bool {
    row(ticket).is_some_and(|row| row.state == State::Resuming)
}

pub(crate) unsafe fn is_quarantined(ticket: RootMaintenanceTicket) -> bool {
    row(ticket).is_some_and(|row| row.state == State::Quarantined)
}

/// The receive half has already taken effect, but its returned lane state was refused. Retain
/// the complete typed return in the row reserved before that effect. The original and root
/// Replies remain in `pending` and `root_reply`; the adopted Reply stays in `refused_return`.
/// No selector, retirement gate, or physical restore accepts a quarantined row.
pub(crate) unsafe fn retain_refused_result(
    ticket: RootMaintenanceTicket, returned: RootMaintenancePumpReturn,
) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    // An impossible second native return must still be retained beside the first accepted
    // result. Quarantine makes both non-actionable; only a third return exhausts this slot.
    if row.state != State::Resuming || row.refused_return.is_some() { return false; }
    row.refused_return = Some(returned);
    row.state = State::Quarantined;
    true
}

/// A returned native receive half has already performed its physical effects. Keep the exact
/// result in its durable owner so terminal and repark refusals cannot cause a second receive.
pub(crate) unsafe fn result(ticket: RootMaintenanceTicket) -> Option<RootMaintenancePumpCompletion> {
    let row = row(ticket)?;
    if row.state != State::Resuming { return None; }
    row.post_pump.map(|owned| owned.result)
}

pub(crate) unsafe fn nested_pending(ticket: RootMaintenanceTicket) -> bool {
    row(ticket).is_some_and(|row| row.state == State::Resuming
        && row.nested_ticket.is_some())
}

/// Record the entered redrive before moving the sole retained continuation onto the stack.
/// The service row must have settled before its exact parent may be restored. Later bounded
/// redrives continue the same owner even after that service's Reply has been taken.
pub(crate) unsafe fn take_nested(
    ticket: RootMaintenanceTicket,
) -> Option<crate::driver_launch::HostedPumpRestore> {
    let held = row(ticket)?;
    if held.state != State::Resuming || held.nested_entering
        || held.nested_service.is_none() || held.post_pump.is_some() {
        return None;
    }
    let service_ticket = held.nested_ticket?;
    if !held.nested_started
        && !crate::driver_launch::with_service_continuations(|services|
            services.settled(service_ticket))
    { return None; }
    let held = row_mut(ticket)?;
    held.nested_entering = true;
    held.nested_started = true;
    held.nested_service.take()
}

/// A refused no-effect restore or another retained receive stays in the same root row.
/// A renewed receive can adopt a later provider Call, but only its authenticated
/// continuation may rebase the active Reply of this exact maintenance owner.
pub(crate) unsafe fn return_nested(
    ticket: RootMaintenanceTicket,
    continued: crate::driver_launch::HostedPumpRestore,
) -> Result<RootMaintenanceTicket, crate::driver_launch::HostedPumpRestore> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    use nt_component_suspension::LanePhase;

    let Some(row) = row_mut(ticket) else { return Err(continued); };
    if row.state != State::Resuming || !row.nested_entering
        || row.nested_service.is_some() || row.post_pump.is_some()
    { return Err(continued); }
    let Some(key) = row.key else { return Err(continued); };
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let lane = ticket.dispatch.lane();
    let Ok(binding) = lanes.binding(lane) else { return Err(continued); };
    if key.kind != SuspensionKind::RootMaintenance
        || lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch))
        || lanes.peer_route(lane) != Ok(Some(ticket.route))
        || binding.executor_id != ticket.route.identity().executor
        || binding.receive_endpoint != ticket.route.endpoint()
        || !lanes.frame(lane, key).ok().flatten().is_some_and(|frame|
            frame.key == key && frame.owner == ticket.owner
                && matches!(frame.phase, SuspensionPhase::MaintenanceResuming { .. }))
    { return Err(continued); }

    if let Some((channel, restore)) = continued.root_nested_receive_channel(ticket.route, ticket.dispatch) {
        let Some(previous) = row.nested_channel else { return Err(continued); };
        if channel.ingress_route != Some(ticket.route) || channel.reply_cap == 0
            || channel.reply_cap != binding.reply_object
            || channel.tcb != previous.tcb || channel.pml4 != previous.pml4
            || channel.fault_ep != previous.fault_ep || channel.shared_va != previous.shared_va
        { return Err(continued); }
        let phase_matches = match (lanes.phase(lane), restore) {
            (Ok(LanePhase::Running), None) => lanes.validate_root_maintenance_return_reply(
                ticket.route, ticket.dispatch, key, ticket.owner, channel.reply_cap,
            ).is_ok(),
            (Ok(LanePhase::NestedExecution(sequence)), Some(restore)) =>
                restore.identity().sequence() == sequence
                    && restore.identity().route() == ticket.route
                    && restore.identity().dispatch() == ticket.dispatch
                    && lanes.external_depth(lane) == Ok(0)
                    && lanes.suspension_count(lane) == Ok(1)
                    && runtime::nested::ticket_matches_channel(restore, ticket.route, channel.reply_cap),
            _ => false,
        };
        if !phase_matches { return Err(continued); }
        row.active_reply = channel.reply_cap;
        row.nested_channel = Some(channel);
    } else if binding.reply_object != row.active_reply
        || continued.retryable_continuation() || continued.awaiting_own_wake()
    {
        // Preserve old custody on uncertainty. A retryable continuation without a
        // current physical witness cannot authorize another receive.
        return Err(continued);
    }
    row.nested_service = Some(continued);
    row.nested_entering = false;
    Ok(RootMaintenanceTicket { reply: row.active_reply, ..ticket })
}

/// A root-owned nested receive may yield again after writing its page. Replace the saved
/// publication only after that exact page was captured and parked by the page authority.
pub(crate) unsafe fn update_nested_page(
    ticket: RootMaintenanceTicket,
    snapshot: crate::win32k_glue::SharedResumeSnapshot,
) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || !row.nested_entering
        || row.post_pump.is_some() || row.nested_service.is_some()
    { return false; }
    let pending = &mut row.pending.snapshot;
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: pending.dispatch,
        client: crate::win32k_glue::shared_page_client_identity(pending.client),
    };
    if !snapshot.lease_snapshot(pending.client).is_some_and(|page| page.matches(identity)) {
        return false;
    }
    pending.shared_resume = snapshot;
    true
}

/// Preserve an unexpected entered return in the same preallocated row and fence both values.
pub(crate) unsafe fn retain_refused_nested(
    ticket: RootMaintenanceTicket,
    continued: crate::driver_launch::HostedPumpRestore,
) -> Result<(), crate::driver_launch::HostedPumpRestore> {
    let Some(row) = row_mut(ticket) else { return Err(continued); };
    if row.nested_refused.is_some() { return Err(continued); }
    row.nested_refused = Some(continued);
    row.state = State::Quarantined;
    Ok(())
}

/// The continuation has produced a new returned receive. The caller classifies that exact
/// result and stores it before any selector may consider the root row again.
pub(crate) unsafe fn finish_nested(
    ticket: RootMaintenanceTicket,
) -> Option<crate::spawn_hosts::PumpChannel> {
    let row = row_mut(ticket)?;
    if row.state != State::Resuming || !row.nested_entering
        || row.nested_service.is_some() || row.post_pump.is_some()
    { return None; }
    row.nested_entering = false;
    row.nested_started = false;
    row.nested_ticket = None;
    row.nested_channel.take()
}

/// Mark the exact stored GUI Reply entered before any native claim or Reply effect. An uncertain
/// result leaves this gate closed and the original pump/Reply retained in the row.
pub(crate) unsafe fn begin_gui_reply(
    ticket: RootMaintenanceTicket,
) -> Option<crate::win32k_glue::SuspendedPumpSnapshot> {
    let row = row_mut(ticket)?;
    if row.state != State::Resuming || row.gui_reply_in_flight { return None; }
    let post = row.post_pump?;
    if post.phase != RootMaintenanceTransferPhase::Returned { return None; }
    let RootMaintenancePumpCompletion::GuiCopyoutReply(snapshot) = post.result else {
        return None;
    };
    if snapshot.pump.reply_cap != ticket.reply || snapshot.channel.reply_cap != ticket.reply
        || !snapshot.pump.gui_copyout_reply.is_some_and(|reply|
            reply.matches_channel(&snapshot.channel))
    { return None; }
    row.gui_reply_in_flight = true;
    Some(snapshot)
}

/// The pending copyout has a certified no-effect capture refusal. Reserve the same durable
/// row before retrying its service so a reentrant or uncertain effect cannot replay it.
pub(crate) unsafe fn begin_gui_capture(
    ticket: RootMaintenanceTicket,
) -> Option<crate::win32k_glue::SuspendedPumpSnapshot> {
    let row = row_mut(ticket)?;
    if row.state != State::Resuming || row.gui_capture_in_flight { return None; }
    let post = row.post_pump?;
    if post.phase != RootMaintenanceTransferPhase::Returned { return None; }
    let RootMaintenancePumpCompletion::GuiCopyoutPending(snapshot) = post.result else {
        return None;
    };
    let pending = snapshot.pump.gui_copyout_pending?;
    if snapshot.pump.reply_cap != ticket.reply || snapshot.channel.reply_cap != ticket.reply
        || pending.capture_state != crate::spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect
        || !pending.matches_current(&snapshot.channel, ticket.route, ticket.dispatch)
    { return None; }
    row.gui_capture_in_flight = true;
    Some(snapshot)
}

pub(crate) unsafe fn return_gui_capture_no_effect(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || !row.gui_capture_in_flight { return false; }
    row.gui_capture_in_flight = false;
    true
}

pub(crate) unsafe fn fence_gui_capture(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || !row.gui_capture_in_flight { return false; }
    row.state = State::Quarantined;
    true
}

pub(crate) unsafe fn quarantine_gui_result(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || !row.post_pump.is_some_and(|post|
        matches!(post.result, RootMaintenancePumpCompletion::GuiCopyoutPending(_)
            | RootMaintenancePumpCompletion::GuiCopyoutReply(_)))
    { return false; }
    row.state = State::Quarantined;
    true
}

pub(crate) unsafe fn finish_gui_capture(
    ticket: RootMaintenanceTicket,
    returned: RootMaintenancePumpReturn,
) -> Result<RootMaintenanceTicket, RootMaintenancePumpReturn> {
    let Some(row) = row(ticket) else { return Err(returned); };
    if row.state != State::Resuming || !row.gui_capture_in_flight
        || row.post_pump.is_none_or(|post|
            !matches!(post.result, RootMaintenancePumpCompletion::GuiCopyoutPending(_)))
        || crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(ticket.route).ok()
            != Some(returned.reply_cap)
    { return Err(returned); }
    store_result(ticket, returned)
}

pub(crate) unsafe fn return_gui_reply_no_effect(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || !row.gui_reply_in_flight { return false; }
    row.gui_reply_in_flight = false;
    true
}

pub(crate) unsafe fn fence_gui_reply(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || !row.gui_reply_in_flight { return false; }
    row.state = State::Quarantined;
    true
}

pub(crate) unsafe fn finish_gui_reply(
    ticket: RootMaintenanceTicket,
    returned: RootMaintenancePumpReturn,
) -> Result<RootMaintenanceTicket, RootMaintenancePumpReturn> {
    let Some(row) = row(ticket) else { return Err(returned); };
    if row.state != State::Resuming || !row.gui_reply_in_flight
        || row.post_pump.is_none_or(|post|
            !matches!(post.result, RootMaintenancePumpCompletion::GuiCopyoutReply(_)))
        || crate::spawn_hosts::shared_ingress::owner::runtime::current_reply(ticket.route).ok()
            != Some(returned.reply_cap)
    { return Err(returned); }
    // The same exact return admission handles a fresh nested service tail as well as a
    // terminal/repark result. Replacing the GUI row directly would skip nested ownership.
    store_result(ticket, returned)
}

pub(crate) unsafe fn quarantine_nested(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || row.nested_service.is_none() { return false; }
    row.state = State::Quarantined;
    true
}

static STORE_RESULT_REFUSAL_TRACES: AtomicU64 = AtomicU64::new(0);

fn returned_kind(result: RootMaintenancePumpCompletion) -> &'static [u8] {
    use ProviderWaitPumpCompletion as Provider;
    use RootMaintenancePumpCompletion as Pump;
    match result {
        Pump::Restored(Provider::NestedSourceDeferred) => b"nested-source-deferred",
        Pump::Restored(Provider::Completed(_)) => b"completed",
        Pump::Restored(Provider::Reparked(_)) => b"provider-reparked",
        Pump::Restored(Provider::LpcReparked(_)) => b"lpc-reparked",
        Pump::Restored(Provider::ReceiveReparked(_)) => b"nested-receive-reparked",
        Pump::Restored(Provider::ServiceReparked(_)) => b"nested-service-reparked",
        Pump::Restored(Provider::UserCallbackSuspended) => b"callback-suspended",
        Pump::Restored(Provider::CaptureRefused(_, _, _)) => b"capture-refused",
        Pump::Restored(Provider::RetainedFailure(_, _)) => b"provider-retained",
        Pump::Restored(Provider::Failed(_)) => b"failed",
        Pump::ServiceReparked(_) => b"service-reparked",
        Pump::ReceiveReparked(_) => b"receive-reparked",
        Pump::MaintenanceReparked(_) => b"maintenance-reparked",
        Pump::NestedServiceTail(_) => b"nested-service-tail",
        Pump::GuiCopyoutReply(_) => b"gui-copyout-reply",
        Pump::GuiCopyoutPending(_) => b"gui-copyout-pending",
        Pump::Unclassified(_) => b"unclassified-raw",
        Pump::CaptureRefused(_, _, _) => b"root-capture-refused",
        Pump::RetainedFailure(_) => b"root-retained",
    }
}

/// Read-only diagnostic after the receive half has returned. It neither changes ownership nor
/// authorizes retry; the typed refusal is returned to the caller unchanged.
unsafe fn refused_store_result(
    ticket: RootMaintenanceTicket, returned: RootMaintenancePumpReturn, guard: &'static [u8],
) -> RootMaintenancePumpReturn {
    if STORE_RESULT_REFUSAL_TRACES.fetch_add(1, Ordering::Relaxed) >= 8 { return returned; }
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let lane = ticket.dispatch.lane();
    let root_key = key(ticket);
    let return_validation: &'static [u8] =
        if matches!(returned.completion, RootMaintenancePumpCompletion::Restored(_)) {
            match root_key.map(|key| lanes.validate_root_maintenance_return_reply(
                ticket.route, ticket.dispatch, key, ticket.owner, returned.reply_cap)) {
                Some(Ok(())) => b"ok",
                Some(Err(nt_component_suspension::LaneError::InvalidPhase)) => b"invalid-phase",
                Some(Err(nt_component_suspension::LaneError::InvalidIdentity)) => b"invalid-identity",
                Some(Err(nt_component_suspension::LaneError::WrongBinding)) => b"wrong-binding",
                Some(Err(nt_component_suspension::LaneError::Busy)) => b"busy",
                Some(Err(_)) => b"other-lane-error",
                None => b"missing-key",
            }
        } else { b"not-restored" };
    let top = lanes.top(lane).ok().flatten();
    let phase = match lanes.phase(lane) {
        Ok(nt_component_suspension::LanePhase::Running) => 1,
        Ok(nt_component_suspension::LanePhase::Suspended) => 2,
        Ok(nt_component_suspension::LanePhase::NestedExecution(_)) => 3,
        Ok(_) => 4,
        Err(_) => 0,
    };
    crate::print_str(b"[root-store-result-refusal] guard="); crate::print_str(guard);
    crate::print_str(b" kind="); crate::print_str(returned_kind(returned.completion));
    crate::print_str(b" return-validation="); crate::print_str(return_validation);
    crate::print_str(b" ticket="); crate::print_u64(ticket.index as u64);
    crate::print_str(b"/"); crate::print_u64(ticket.generation);
    crate::print_str(b" old-reply="); crate::print_u64(ticket.reply);
    crate::print_str(b" origin-reply="); crate::print_u64(ticket.origin_reply);
    crate::print_str(b" root-reply="); crate::print_u64(ticket.root_reply);
    crate::print_str(b" returned-reply="); crate::print_u64(returned.reply_cap);
    crate::print_str(b" binding-reply="); crate::print_u64(lanes.binding(lane)
        .ok().map_or(0, |binding| binding.reply_object));
    crate::print_str(b" lane-phase="); crate::print_u64(phase);
    crate::print_str(b" depth="); crate::print_u64(lanes.suspension_count(lane)
        .ok().map_or(0, |depth| depth as u64));
    crate::print_str(b" root-key="); crate::print_u64(root_key.map_or(0, |key| key.id));
    crate::print_str(b" top-key="); crate::print_u64(top.map_or(0, |frame| frame.key.id));
    crate::print_str(b" top-is-root="); crate::print_u64(top.is_some_and(|frame|
        root_key == Some(frame.key)) as u64);
    crate::print_str(b" external-top="); crate::print_u64(lanes.external_top(lane)
        .ok().flatten().unwrap_or(0));
    crate::print_str(b"\n");
    returned
}

pub(crate) unsafe fn store_result(
    ticket: RootMaintenanceTicket,
    returned: RootMaintenancePumpReturn,
) -> Result<RootMaintenanceTicket, RootMaintenancePumpReturn> {
    let Some(row) = row(ticket) else {
        return Err(refused_store_result(ticket, returned, b"row-identity"));
    };
    if row.state != State::Resuming {
        return Err(refused_store_result(ticket, returned, b"state"));
    }
    let replacing_gui = row.post_pump.is_some_and(|post|
        (row.gui_reply_in_flight && matches!(post.result,
            RootMaintenancePumpCompletion::GuiCopyoutReply(_)))
        || (row.gui_capture_in_flight && matches!(post.result,
            RootMaintenancePumpCompletion::GuiCopyoutPending(_))));
    if (row.post_pump.is_some() && !replacing_gui)
        || row.nested_service.is_some() || row.nested_entering {
        return Err(refused_store_result(ticket, returned, b"already-stored"));
    }
    if returned.reply_cap == 0 {
        return Err(refused_store_result(ticket, returned, b"zero-reply"));
    }
    let Some(key) = row.key else {
        return Err(refused_store_result(ticket, returned, b"missing-key"));
    };
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let lane = ticket.dispatch.lane();
    if lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch)) {
        return Err(refused_store_result(ticket, returned, b"dispatch"));
    }
    if !lanes.peer_route(lane).is_ok_and(|route| route == Some(ticket.route)) {
        return Err(refused_store_result(ticket, returned, b"route"));
    }
    if !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == returned.reply_cap) {
        return Err(refused_store_result(ticket, returned, b"binding-reply"));
    }
    if let RootMaintenancePumpCompletion::NestedServiceTail(snapshot) = returned.completion {
        let Some(service_ticket) = snapshot.pump.nested_restore_yield else {
            return Err(refused_store_result(ticket, returned, b"nested-ticket"));
        };
        if service_ticket.identity().route() != ticket.route
            || service_ticket.identity().dispatch() != ticket.dispatch
            || !crate::spawn_hosts::shared_ingress::owner::runtime::nested::ticket_matches_channel(
                service_ticket, ticket.route, returned.reply_cap,
            )
        {
            return Err(refused_store_result(ticket, returned, b"nested-parent"));
        }
        let Some(continuation) = crate::driver_launch::retain_root_nested_service(
            snapshot.pump, snapshot.channel, ticket.route, ticket.dispatch,
        ) else { return Err(refused_store_result(ticket, returned, b"nested-continuation")); };
        let captured = crate::driver_launch::with_service_continuations(|services|
            lanes.capture_root_maintenance_nested_result_owned(
                ticket.route, ticket.dispatch, key, ticket.owner, ticket.origin_reply,
                ticket.root_reply, returned.reply_cap, service_ticket.identity(), service_ticket,
                services, continuation,
            ));
        let Ok(captured) = captured else {
            return Err(refused_store_result(ticket, returned, b"nested-capture"));
        };
        let Some(row) = row_mut(ticket) else {
            return Err(refused_store_result(ticket, returned, b"nested-row-recheck"));
        };
        row.active_reply = returned.reply_cap;
        row.pending.snapshot.shared_resume = snapshot.shared_resume;
        row.post_pump = None;
        row.gui_reply_in_flight = false;
        row.gui_capture_in_flight = false;
        row.nested_channel = Some(snapshot.channel);
        row.nested_ticket = Some(service_ticket);
        row.nested_service = Some(captured.into_durable_result());
        return Ok(RootMaintenanceTicket { reply: returned.reply_cap, ..ticket });
    }
    let exact = match returned.completion {
        RootMaintenancePumpCompletion::Unclassified(_)
        | RootMaintenancePumpCompletion::NestedServiceTail(_) => false,
        RootMaintenancePumpCompletion::GuiCopyoutReply(snapshot) =>
            snapshot.pump.reply_cap == returned.reply_cap
                && snapshot.channel.reply_cap == returned.reply_cap
                && snapshot.pump.gui_copyout_reply.is_some_and(|reply|
                    reply.matches_channel(&snapshot.channel)
                        && reply.route() == Some(ticket.route)
                        && reply.reply_cap() == returned.reply_cap)
                && lanes.validate_root_maintenance_return_reply(
                    ticket.route, ticket.dispatch, key, ticket.owner, returned.reply_cap,
                ).is_ok(),
        RootMaintenancePumpCompletion::GuiCopyoutPending(snapshot) =>
            snapshot.pump.reply_cap == returned.reply_cap
                && snapshot.channel.reply_cap == returned.reply_cap
                && snapshot.pump.gui_copyout_pending.is_some_and(|pending|
                    pending.capture_state == crate::spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect
                        && pending.matches_channel(&snapshot.channel)
                        && pending.route == ticket.route
                        && pending.dispatch == ticket.dispatch
                        && pending.reply_cap == returned.reply_cap)
                && lanes.validate_root_maintenance_return_reply(
                    ticket.route, ticket.dispatch, key, ticket.owner, returned.reply_cap,
                ).is_ok(),
        RootMaintenancePumpCompletion::Restored(_)
        | RootMaintenancePumpCompletion::MaintenanceReparked(_)
        | RootMaintenancePumpCompletion::CaptureRefused(_, _, _)
        | RootMaintenancePumpCompletion::RetainedFailure(_) =>
            lanes.validate_root_maintenance_return_reply(
                ticket.route, ticket.dispatch, key, ticket.owner, returned.reply_cap,
            ).is_ok(),
        RootMaintenancePumpCompletion::ServiceReparked(next) =>
            next.yielded.route == ticket.route
                && next.yielded.dispatch == ticket.dispatch
                && next.yielded.token != 0
                && next.yielded.reply == returned.reply_cap
                && next.snapshot.pump.reply_cap == returned.reply_cap,
        RootMaintenancePumpCompletion::ReceiveReparked(next) =>
            next.yielded.parent.route() == ticket.route
                && next.yielded.parent.dispatch() == ticket.dispatch
                && next.yielded.owner == ticket.owner
                && next.snapshot.pump.reply_cap == returned.reply_cap,
    };
    if !exact { return Err(refused_store_result(ticket, returned, b"completion")); }
    // The captured continuation and its original Reply remain immutable provenance. Publish
    // the authenticated current Reply and returned result in one no-effect owner transition.
    let Some(row) = row_mut(ticket) else {
        return Err(refused_store_result(ticket, returned, b"row-recheck"));
    };
    row.active_reply = returned.reply_cap;
    row.post_pump = Some(PostPump { result: returned.completion,
        phase: RootMaintenanceTransferPhase::Returned });
    row.gui_reply_in_flight = false;
    row.gui_capture_in_flight = false;
    Ok(RootMaintenanceTicket { reply: returned.reply_cap, ..ticket })
}

fn result_kind(result: RootMaintenancePumpCompletion) -> Option<RootMaintenanceTransferKind> {
    use RootMaintenancePumpCompletion as Pump;
    use ProviderWaitPumpCompletion as Provider;
    Some(match result {
        Pump::Restored(Provider::Completed(_)) => RootMaintenanceTransferKind::Terminal,
        Pump::NestedServiceTail(_) => return None,
        Pump::GuiCopyoutReply(_) => return None,
        Pump::GuiCopyoutPending(_) => return None,
        Pump::Restored(Provider::UserCallbackSuspended) =>
            RootMaintenanceTransferKind::CallbackTerminal,
        Pump::Restored(Provider::Reparked(_)) => RootMaintenanceTransferKind::Provider,
        Pump::Restored(Provider::LpcReparked(_)) => RootMaintenanceTransferKind::Lpc,
        Pump::ReceiveReparked(_) => RootMaintenanceTransferKind::Receive,
        Pump::ServiceReparked(_) => RootMaintenanceTransferKind::ServiceWait,
        Pump::MaintenanceReparked(_) => RootMaintenanceTransferKind::RootMaintenance,
        Pump::CaptureRefused(_, _, _) => return None,
        Pump::Restored(Provider::NestedSourceDeferred
            | Provider::Failed(_) | Provider::RetainedFailure(_, _)
            | Provider::CaptureRefused(_, _, _)
            | Provider::ReceiveReparked(_)
            | Provider::ServiceReparked(_)) | Pump::RetainedFailure(_)
            | Pump::Unclassified(_) => return None,
    })
}

fn expected_key_kind(kind: RootMaintenanceTransferKind) -> SuspensionKind {
    match kind {
        RootMaintenanceTransferKind::Terminal | RootMaintenanceTransferKind::CallbackTerminal
        | RootMaintenanceTransferKind::RootMaintenance => SuspensionKind::RootMaintenance,
        RootMaintenanceTransferKind::Provider => SuspensionKind::ProviderWait,
        RootMaintenanceTransferKind::Lpc => SuspensionKind::LpcRequest,
        RootMaintenanceTransferKind::Receive => SuspensionKind::Receive,
        RootMaintenanceTransferKind::ServiceWait => SuspensionKind::ServiceWait,
    }
}

fn returned_service_wait_external_is_exact(
    ticket: RootMaintenanceTicket,
    result: RootMaintenancePumpCompletion,
) -> bool {
    let RootMaintenancePumpCompletion::ServiceReparked(next) = result else { return false; };
    let yielded = next.yielded;
    let Some(old_key) = (unsafe { row(ticket) }).and_then(|row| row.key) else { return false; };
    let lanes = unsafe { &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS) };
    let lane = ticket.dispatch.lane();
    yielded.token != 0
        && yielded.route == ticket.route
        && yielded.dispatch == ticket.dispatch
        && yielded.reply == ticket.reply
        && lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Suspended)
        && lanes.external_top(lane) == Ok(Some(yielded.token))
        && lanes.frame(lane, old_key).ok().flatten().is_some_and(|frame| {
            frame.key == old_key && frame.owner == ticket.owner
                && matches!(&frame.phase, SuspensionPhase::MaintenanceResuming { .. })
        })
}

fn returned_receive_parent_is_exact(
    ticket: RootMaintenanceTicket,
    result: RootMaintenancePumpCompletion,
) -> bool {
    let RootMaintenancePumpCompletion::ReceiveReparked(next) = result else { return false; };
    let parent = next.yielded.parent;
    let Some(old_key) = (unsafe { row(ticket) }).and_then(|row| row.key) else { return false; };
    let lanes = unsafe { &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS) };
    let lane = ticket.dispatch.lane();
    parent.route() == ticket.route && parent.dispatch() == ticket.dispatch
        && next.yielded.owner == ticket.owner
        && next.yielded.replaces == Some(old_key)
        && next.snapshot.pump.reply_cap == ticket.reply
        && lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::NestedExecution(parent.sequence()))
        && unsafe { crate::spawn_hosts::shared_ingress::owner::runtime::with_bound_receive_scope(
            parent, |scope| Ok(scope.identity() == parent && !scope.is_consumed()
                && scope.route() == ticket.route && scope.dispatch() == ticket.dispatch),
        ) }.ok() == Some(true)
        && lanes.frame(lane, old_key).ok().flatten().is_some_and(|frame| {
            frame.key == old_key && frame.owner == ticket.owner
                && matches!(&frame.phase, SuspensionPhase::MaintenanceResuming { .. })
        })
}

fn transferred_receive_parent_is_exact(
    ticket: RootMaintenanceTicket,
    result: RootMaintenancePumpCompletion,
    next_key: SuspensionKey,
) -> bool {
    let RootMaintenancePumpCompletion::ReceiveReparked(next) = result else { return false; };
    let parent = next.yielded.parent;
    let lanes = unsafe { &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS) };
    let lane = ticket.dispatch.lane();
    parent.route() == ticket.route && parent.dispatch() == ticket.dispatch
        && next.yielded.owner == ticket.owner
        && next.snapshot.pump.reply_cap == ticket.reply
        && lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::NestedExecution(parent.sequence()))
        && unsafe { crate::spawn_hosts::shared_ingress::owner::runtime::with_bound_receive_scope(
            parent, |scope| Ok(scope.identity() == parent && !scope.is_consumed()),
        ) }.ok() == Some(true)
        && lanes.frame(lane, next_key).ok().flatten().is_some_and(|frame| {
            frame.key == next_key && frame.owner == ticket.owner
                && matches!(&frame.phase, SuspensionPhase::Waiting)
        })
}

pub(crate) unsafe fn transfer_phase(
    ticket: RootMaintenanceTicket,
) -> Option<RootMaintenanceTransferPhase> {
    let row = row(ticket)?;
    if row.state != State::Resuming { return None; }
    Some(row.post_pump?.phase)
}

/// Record exact intended kind and key before entering any pure terminal or repark operation.
pub(crate) unsafe fn begin_result_transfer(
    ticket: RootMaintenanceTicket,
    kind: RootMaintenanceTransferKind,
    next_key: SuspensionKey,
) -> bool {
    if !next_key.is_valid() { return false; }
    let Some(row) = row(ticket) else { return false; };
    let Some(owned) = row.post_pump else { return false; };
    if row.state != State::Resuming || owned.phase != RootMaintenanceTransferPhase::Returned
        || result_kind(owned.result) != Some(kind)
    { return false; }
    let expected = expected_key_kind(kind);
    if next_key.kind != expected
        || matches!(kind, RootMaintenanceTransferKind::Terminal
            | RootMaintenanceTransferKind::CallbackTerminal
            | RootMaintenanceTransferKind::RootMaintenance)
            && row.key != Some(next_key)
    { return false; }
    let Some(old_key) = row.key else { return false; };
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let lane = ticket.dispatch.lane();
    let old_phase_exact = match kind {
        RootMaintenanceTransferKind::ServiceWait =>
            returned_service_wait_external_is_exact(ticket, owned.result),
        RootMaintenanceTransferKind::Receive =>
            returned_receive_parent_is_exact(ticket, owned.result),
        _ => lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Running),
    };
    if !old_phase_exact
        || lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch))
        || !lanes.peer_route(lane).is_ok_and(|route| route == Some(ticket.route))
        || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == ticket.reply)
        || !lanes.frame(lane, old_key).ok().flatten().is_some_and(|frame| {
            frame.key == old_key && frame.owner == ticket.owner
                && matches!(&frame.phase, SuspensionPhase::MaintenanceResuming { .. })
        })
    { return false; }
    let Some(row) = row_mut(ticket) else { return false; };
    let Some(owned) = row.post_pump.as_mut() else { return false; };
    if owned.phase != RootMaintenanceTransferPhase::Returned { return false; }
    owned.phase = RootMaintenanceTransferPhase::Entering { kind, key: next_key };
    true
}

/// Only a proven pure no-effect refusal can return to the stored result for another attempt.
pub(crate) unsafe fn refuse_result_transfer_no_effects(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row(ticket) else { return false; };
    let Some(owned) = row.post_pump else { return false; };
    if row.state != State::Resuming
        || !matches!(owned.phase, RootMaintenanceTransferPhase::Entering { .. })
    { return false; }
    let Some(key) = row.key else { return false; };
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let lane = ticket.dispatch.lane();
    let old_phase_exact = match result_kind(owned.result) {
        Some(RootMaintenanceTransferKind::ServiceWait) =>
            returned_service_wait_external_is_exact(ticket, owned.result),
        Some(RootMaintenanceTransferKind::Receive) =>
            returned_receive_parent_is_exact(ticket, owned.result),
        Some(_) => lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Running),
        None => false,
    };
    if !old_phase_exact
        || lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch))
        || !lanes.peer_route(lane).is_ok_and(|route| route == Some(ticket.route))
        || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == ticket.reply)
        || lanes.terminal_identities().any(|identity| identity.lane() == lane)
        || !lanes.frame(lane, key).ok().flatten().is_some_and(|frame| {
            frame.key == key && frame.owner == ticket.owner
                && matches!(&frame.phase, SuspensionPhase::MaintenanceResuming { .. })
        })
    { return false; }
    let Some(row) = row_mut(ticket) else { return false; };
    let Some(owned) = row.post_pump.as_mut() else { return false; };
    if !matches!(owned.phase, RootMaintenanceTransferPhase::Entering { .. }) { return false; }
    owned.phase = RootMaintenanceTransferPhase::Returned;
    true
}

/// The accepted identity is retained before subsequent owner retirement or backend admission.
pub(crate) unsafe fn accept_result_transfer(
    ticket: RootMaintenanceTicket,
    accepted: RootMaintenanceAcceptedTransfer,
) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    let Some(owned) = row.post_pump.as_mut() else { return false; };
    let RootMaintenanceTransferPhase::Entering { kind, key } = owned.phase else { return false; };
    if row.state != State::Resuming { return false; }
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let lane = ticket.dispatch.lane();
    if lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch))
        || !lanes.peer_route(lane).is_ok_and(|route| route == Some(ticket.route))
        || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == ticket.reply)
    { return false; }
    let accepted_exact = match accepted {
        RootMaintenanceAcceptedTransfer::Terminal(identity) => {
            matches!(kind, RootMaintenanceTransferKind::Terminal
                | RootMaintenanceTransferKind::CallbackTerminal)
                && identity.lane() == lane && identity.key() == key
                && identity.owner() == ticket.owner
                && lanes.terminal(identity, ticket.reply).is_ok()
        }
        RootMaintenanceAcceptedTransfer::Frame(next_key) => {
            !matches!(kind, RootMaintenanceTransferKind::Terminal
                | RootMaintenanceTransferKind::CallbackTerminal)
                && next_key == key
                && (if kind == RootMaintenanceTransferKind::Receive {
                    transferred_receive_parent_is_exact(ticket, owned.result, next_key)
                } else {
                    lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Suspended)
                })
                && lanes.frame(lane, key).ok().flatten().is_some_and(|frame| {
                    frame.key == key && frame.owner == ticket.owner
                        && (kind != RootMaintenanceTransferKind::RootMaintenance
                            || matches!(&frame.phase, SuspensionPhase::MaintenanceWaiting { .. }))
                })
        }
    };
    if !accepted_exact { return false; }
    owned.phase = RootMaintenanceTransferPhase::Transferred { kind, accepted };
    true
}

pub(crate) unsafe fn mark_result_transfer_indeterminate(ticket: RootMaintenanceTicket) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    let Some(owned) = row.post_pump.as_mut() else { return false; };
    if row.state != State::Resuming
        || !matches!(owned.phase, RootMaintenanceTransferPhase::Entering { .. })
    { return false; }
    owned.phase = RootMaintenanceTransferPhase::Indeterminate;
    true
}

/// Capturing a callback may consume native state. Retain its token across a typed terminal
/// refusal so retry publishes the same callback rather than capturing it again.
pub(crate) unsafe fn callback_token(ticket: RootMaintenanceTicket) -> Option<u64> {
    let row = row(ticket)?;
    if row.state != State::Resuming { return None; }
    row.callback_token
}

pub(crate) unsafe fn store_callback_token(ticket: RootMaintenanceTicket, token: u64) -> bool {
    let Some(row) = row_mut(ticket) else { return false; };
    if row.state != State::Resuming || row.callback_token.is_some() || token == 0 {
        return false;
    }
    row.callback_token = Some(token);
    true
}

fn same_repark_pending(a: PendingRootMaintenanceDispatch, b: PendingRootMaintenanceDispatch) -> bool {
    a.yielded.route == b.yielded.route
        && a.yielded.dispatch == b.yielded.dispatch
        && a.yielded.reply == b.yielded.reply
        && a.yielded.owner == b.yielded.owner
        && a.yielded.captured_pass == b.yielded.captured_pass
        && a.snapshot.dispatch.lane == b.snapshot.dispatch.lane
        && a.snapshot.dispatch.dispatch_id == b.snapshot.dispatch.dispatch_id
        && a.snapshot.client.pi == b.snapshot.client.pi
        && a.snapshot.client.generation == b.snapshot.client.generation
        && a.snapshot.client.tid == b.snapshot.client.tid
        && a.snapshot.client.badge == b.snapshot.client.badge
        && a.snapshot.client.tcb == b.snapshot.client.tcb
        && a.snapshot.channel.tcb == b.snapshot.channel.tcb
        && a.snapshot.channel.fault_ep == b.snapshot.channel.fault_ep
        && a.snapshot.pump.reply_cap == b.snapshot.pump.reply_cap
}

pub(crate) unsafe fn next_repark_ticket(old: RootMaintenanceTicket) -> Option<RootMaintenanceTicket> {
    let old_row = row(old)?;
    let next = old_row.next_repark?;
    let new_row = row(next)?;
    (old_row.state == State::Resuming
        && matches!(new_row.state, State::Retained | State::Admitted)
        && new_row.root_reply == old.root_reply
        && next.route == old.route && next.dispatch == old.dispatch
        && next.reply == old.reply && next.owner == old.owner).then_some(next)
}

/// Reserve and retain the next physical generation before its hold is acquired. A retry returns
/// the same generation-bound ticket, including after a certified no-effects acquire refusal.
pub(crate) unsafe fn prepare_next_repark(
    old: RootMaintenanceTicket,
    next: PendingRootMaintenanceDispatch,
) -> Option<RootMaintenanceTicket> {
    let old_row = row(old)?;
    let Some(owned) = old_row.post_pump else { return None; };
    let RootMaintenancePumpCompletion::MaintenanceReparked(expected) = owned.result else {
        return None;
    };
    if old_row.state != State::Resuming
        || owned.phase != RootMaintenanceTransferPhase::Returned
        || !same_repark_pending(expected, next)
        || next.yielded.route != old.route || next.yielded.dispatch != old.dispatch
        || next.yielded.reply != old.reply || next.yielded.owner != old.owner
    { return None; }
    if let Some(ticket) = old_row.next_repark {
        return (next_repark_ticket(old) == Some(ticket)
            && row(ticket).is_some_and(|new_row| same_repark_pending(new_row.pending, next)))
            .then_some(ticket);
    }
    let reservation = reserve_capacity()?;
    let ticket = match retain(reservation, next, old.root_reply) {
        Ok(ticket) => ticket,
        Err(_) => {
            cancel_reservation(reservation);
            return None;
        }
    };
    // The owner is serialized. Even if the old row unexpectedly disappears, retain the new
    // row and refuse native acquisition; dropping the ticket cannot release a physical effect.
    let Some(old_row) = row_mut(old) else { return None; };
    if old_row.next_repark.is_some() { return None; }
    old_row.next_repark = Some(ticket);
    Some(ticket)
}

/// Store a callback before reading or mutating the shared callback bank. Refusal returns the
/// exact owned transfer; no callback input, parent context, or Reply is discarded.
pub(crate) unsafe fn store_callback(
    ticket: RootMaintenanceTicket,
    callback: CallbackTransfer,
) -> Result<(), CallbackTransfer> {
    let Some(row) = row_mut(ticket) else { return Err(callback); };
    if !matches!(row.state, State::Admitted | State::Resuming) || row.callback.is_some() {
        return Err(callback);
    }
    row.callback = Some(callback);
    Ok(())
}

/// Memory-only access to the row's callback. Native capture/preparation may enter inside the
/// closure; on any failure this row continues to own the transfer and its original Reply.
pub(crate) unsafe fn with_callback<T>(
    ticket: RootMaintenanceTicket,
    use_callback: impl FnOnce(&mut CallbackTransfer) -> T,
) -> Option<T> {
    let row = row_mut(ticket)?;
    if !matches!(row.state, State::Admitted | State::Resuming) { return None; }
    Some(use_callback(row.callback.as_mut()?))
}

/// Transfer only after the typed terminal path has accepted the callback payload. A refusal
/// leaves this row intact so capture or publication is never silently repeated.
pub(crate) unsafe fn take_callback(ticket: RootMaintenanceTicket) -> Option<CallbackTransfer> {
    let row = row_mut(ticket)?;
    if row.state != State::Resuming { return None; }
    row.callback.take()
}

pub(crate) unsafe fn physical_restore_done(ticket: RootMaintenanceTicket) -> bool {
    row(ticket).is_some_and(|row| {
        row.physical.restore_step().ok()
            == Some(nt_user_host::physical_execution_restore::RestoreStep::Done)
    })
}

pub(crate) unsafe fn can_retire(ticket: RootMaintenanceTicket) -> bool {
    row(ticket).is_some_and(|row| row.state == State::Resuming
        && row.callback.is_none()
        && row.nested_service.is_none() && row.nested_refused.is_none()
        && row.nested_ticket.is_none() && !row.nested_entering
        && row.post_pump.is_some_and(|owned| {
            matches!(owned.phase, RootMaintenanceTransferPhase::Transferred { .. })
        }))
        && physical_restore_done(ticket)
}

/// Find the still-retained physical row for a returned maintenance continuation. The terminal
/// path may have moved its hosted return target into retirement, so authenticate against the
/// original yielded route, dispatch, component Reply, owner, and captured client/dispatch.
/// Ambiguous matches are refused rather than selecting a slot by numeric index alone.
pub(crate) unsafe fn ticket_for(
    pending: PendingRootMaintenanceDispatch,
) -> Option<RootMaintenanceTicket> {
    let rows = &*core::ptr::addr_of!(ROWS);
    let mut matched = None;
    for (index, slot) in rows.iter().enumerate() {
        let Some(Slot::Active(row)) = slot else { continue; };
        let held = row.pending;
        if row.state != State::Resuming
            || held.yielded.route != pending.yielded.route
            || held.yielded.dispatch != pending.yielded.dispatch
            || held.yielded.reply != pending.yielded.reply
            || held.yielded.owner != pending.yielded.owner
            || held.snapshot.dispatch.lane != pending.snapshot.dispatch.lane
            || held.snapshot.dispatch.dispatch_id != pending.snapshot.dispatch.dispatch_id
            || held.snapshot.client.pi != pending.snapshot.client.pi
            || held.snapshot.client.generation != pending.snapshot.client.generation
            || held.snapshot.client.tid != pending.snapshot.client.tid
            || held.snapshot.client.badge != pending.snapshot.client.badge
            || held.snapshot.client.tcb != pending.snapshot.client.tcb
            || held.snapshot.channel.tcb != pending.snapshot.channel.tcb
            || held.snapshot.channel.fault_ep != pending.snapshot.channel.fault_ep
        {
            continue;
        }
        let ticket = RootMaintenanceTicket {
            index,
            generation: row.generation,
            route: held.yielded.route,
            dispatch: held.yielded.dispatch,
            reply: row.active_reply,
            origin_reply: held.yielded.reply,
            root_reply: row.root_reply,
            owner: held.yielded.owner,
        };
        if matched.is_some() { return None; }
        matched = Some(ticket);
    }
    matched
}

/// Only the terminal ACK path may call this after the exact physical hold is restored. A
/// stale ticket or uncertain release leaves the row retained and cannot recycle its slot.
pub(crate) unsafe fn retire(ticket: RootMaintenanceTicket) -> Option<PendingRootMaintenanceDispatch> {
    if !can_retire(ticket) { return None; }
    // Copy only the snapshot out; the row itself is dropped in place, never moved (#703).
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let pending = match rows[ticket.index].as_ref()? {
        Slot::Active(row) => Some(row.pending),
        Slot::Reserved => None,
    };
    rows[ticket.index] = None;
    pending
}

/// A normally resumed pump may enter a real provider/Receive/ServiceWait wait instead of
/// returning to its caller. Retire this checkpoint only after the typed lane has transferred
/// the same dispatch, owner, component Reply, and continuation to that exact new suspension.
pub(crate) unsafe fn retire_after_repark(
    ticket: RootMaintenanceTicket,
    next_key: SuspensionKey,
) -> Option<PendingRootMaintenanceDispatch> {
    if next_key.kind == nt_component_suspension::SuspensionKind::RootMaintenance
        || !next_key.is_valid() || !can_retire(ticket)
    {
        return None;
    }
    let old = row(ticket)?;
    let owned = old.post_pump?;
    if !matches!(owned.phase,
        RootMaintenanceTransferPhase::Transferred {
            accepted: RootMaintenanceAcceptedTransfer::Frame(key), ..
        } if key == next_key)
    { return None; }
    let lane = ticket.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    let phase_exact = if next_key.kind == SuspensionKind::Receive {
        transferred_receive_parent_is_exact(ticket, owned.result, next_key)
    } else {
        lanes.phase(lane) == Ok(nt_component_suspension::LanePhase::Suspended)
    };
    if !phase_exact || lanes.active_dispatch_identity(lane) != Ok(Some(ticket.dispatch))
        || !lanes.peer_route(lane).is_ok_and(|route| route == Some(ticket.route))
        || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == ticket.reply)
    {
        return None;
    }
    let frame = lanes.frame(lane, next_key).ok()??;
    if frame.key != next_key || frame.owner != ticket.owner { return None; }
    retire(ticket)
}

/// A continued receive half may find another overdue independent task. The new checkpoint must
/// have its own entered physical hold and durable row; a completed hold generation is never
/// re-acquired. Transfer the same pure frame first, then retire only the old restored row.
pub(crate) unsafe fn retire_after_maintenance_repark(
    old: RootMaintenanceTicket,
    new: RootMaintenanceTicket,
) -> Option<PendingRootMaintenanceDispatch> {
    if old.index == new.index
        || old.generation == new.generation
        || old.route != new.route
        || old.dispatch != new.dispatch
        || old.reply != new.reply
        || old.root_reply != new.root_reply
        || old.owner != new.owner
        || !can_retire(old)
    {
        return None;
    }
    let old_row = row(old)?;
    let new_row = row(new)?;
    if old_row.next_repark != Some(new)
        || !matches!(old_row.post_pump?.phase,
            RootMaintenanceTransferPhase::Transferred {
                kind: RootMaintenanceTransferKind::RootMaintenance,
                accepted: RootMaintenanceAcceptedTransfer::Frame(key),
            } if Some(key) == new_row.key)
        || new_row.state != State::Admitted
        || new_row.key.is_none()
        || new_row.key != old_row.key
        || new_row.continuation.is_some()
        || !new_row.physical.held()
        || new_row.physical.restore_step().ok()?
            != nt_user_host::physical_execution_restore::RestoreStep::Canonical
        || old_row.pending.snapshot.dispatch.dispatch_id
            != new_row.pending.snapshot.dispatch.dispatch_id
        || old_row.pending.snapshot.client.pi != new_row.pending.snapshot.client.pi
        || old_row.pending.snapshot.client.generation != new_row.pending.snapshot.client.generation
        || old_row.pending.snapshot.client.tid != new_row.pending.snapshot.client.tid
        || old_row.pending.snapshot.client.badge != new_row.pending.snapshot.client.badge
        || old_row.pending.snapshot.client.tcb != new_row.pending.snapshot.client.tcb
    {
        return None;
    }
    let key = new_row.key?;
    let lane = new.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(super::COMPONENT_SUSPENSIONS);
    if lanes.phase(lane) != Ok(nt_component_suspension::LanePhase::Suspended)
        || lanes.active_dispatch_identity(lane) != Ok(Some(new.dispatch))
        || !lanes.binding(lane).is_ok_and(|binding| binding.reply_object == new.reply)
    {
        return None;
    }
    let frame = lanes.frame(lane, key).ok()??;
    if frame.key != key || frame.owner != new.owner
        || !matches!(&frame.phase,
            nt_component_suspension::SuspensionPhase::MaintenanceWaiting { captured_pass }
                if *captured_pass == new_row.pending.yielded.captured_pass)
    {
        return None;
    }
    retire(old)
}
