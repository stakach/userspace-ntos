//! The original ordinary GUI Call and Reply while its client-info packet is copied out.
//!
//! Pool Busy is a certified pre-effect refusal. The returned pump stays here until the same
//! pinned packet is captured; an uncertain effect or Reply never makes the Call replayable.

use super::*;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Ticket {
    index: usize,
    generation: u64,
}

impl Ticket {
    pub(crate) const fn generation(self) -> u64 { self.generation }
}

struct Row {
    generation: u64,
    snapshot: SuspendedPumpSnapshot,
    /// The exact lane dispatch running when the row was retained. Every retry fences on it;
    /// the Win32k dispatch id in `snapshot.dispatch` is a different counter.
    lane_dispatch: nt_component_suspension::LaneDispatchIdentity,
    effect_entered: bool,
    /// A native capture, page write, or Reply can reenter this owner and grow ROWS. Fence the
    /// exact ticket before releasing its row borrow; reentry may not repeat that effect.
    native_in_flight: bool,
    origin: Origin,
    page_restored: bool,
    reply_gate: nt_component_suspension::GuiCopyoutReplyGate,
    classified: Option<GuiCopyoutResult>,
    callback_capture_entered: bool,
    callback_token: Option<u64>,
    callback_transfer: Option<crate::service_sec_image::GuiCallbackTransfer>,
    terminal: Option<nt_component_suspension::TerminalIdentity>,
    due_at: u64,
}

impl Row {
    /// Its owner may enter the next capture, Reply or classification.
    fn drivable(&self) -> bool {
        self.origin.attached() && !self.native_in_flight && !self.reply_gate.quarantined()
            && self.terminal.is_none()
    }
}

/// Who receives this row's result once the GUI Reply is classified.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Origin {
    /// Retained by the initial dispatch before its outer return target was attached.
    Unattached,
    /// The initial dispatch's root Reply and destination; `parked` once RootReplyPark rotated.
    Root {
        reply: u64,
        destination: crate::service_sec_image::HostedContinuationDestination,
        parked: bool,
    },
    /// A resumed component frame. It stays Resuming with its own return target; the result
    /// finishes that exact frame through its own key.
    Resumed(ResumedOrigin),
}

/// The exact Resuming frame a resumed GUI copyout row belongs to.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct ResumedOrigin {
    pub(crate) lane: nt_component_suspension::LaneHandle,
    pub(crate) binding: nt_component_suspension::LaneBinding,
    pub(crate) dispatch: nt_component_suspension::LaneDispatchIdentity,
    pub(crate) key: nt_component_suspension::SuspensionKey,
    pub(crate) owner: nt_component_suspension::SuspensionOwner,
    pub(crate) admission_sequence: u64,
    /// A resumed SSDT service wait releases its page only on the handler's exact return
    /// receipt, not on transport completion.
    pub(crate) service_wait: bool,
    /// The frame runs inside a user callback: its result completes against that callback's
    /// continuation, and a provider or LPC repark stays nested.
    pub(crate) nested_user_callback: bool,
}

impl Origin {
    /// The owner may drive the retained Reply: its result has a receiver.
    const fn attached(self) -> bool {
        matches!(self, Self::Root { parked: true, .. } | Self::Resumed(_))
    }
}

enum Slot {
    Reserved(u64),
    Retained(Row),
}

static mut ROWS: Vec<Option<Slot>> = Vec::new();
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static LANE_DISPATCH_FENCE_TRACES: AtomicU64 = AtomicU64::new(0);
/// A retained row's publish or settle wakes a suspended initial callout awaiting its own.
fn advance_row_epoch() { super::advance_pending_owner_epoch(); }

/// The single settle point for a retained row.
unsafe fn release_row(ticket: Ticket) {
    (&mut *core::ptr::addr_of_mut!(ROWS))[ticket.index] = None;
    advance_row_epoch();
}

/// #671: a retry whose recorded lane dispatch is no longer active is named, not silent.
fn trace_lane_dispatch_fence(ticket: Ticket) {
    if LANE_DISPATCH_FENCE_TRACES.fetch_add(1, Ordering::Relaxed) >= 64 { return; }
    print_str(b"[gui-copyout-retry] fence=lane-dispatch generation=");
    print_hex_u64(ticket.generation);
    print_str(b"\n");
}

/// Reserve the owner before the initial provider pump enters native effects. A returned GUI
/// packet then transfers with no allocation; a non-GUI return releases this reservation.
pub(crate) unsafe fn reserve() -> Option<Ticket> {
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let index = if let Some(index) = rows.iter().position(Option::is_none) {
        index
    } else {
        let _durable = crate::allocator::enter_durable();
        rows.try_reserve(1).ok()?;
        rows.push(None);
        rows.len() - 1
    };
    let generation = NEXT_GENERATION.try_update(
        Ordering::AcqRel, Ordering::Acquire, |next| next.checked_add(1),
    ).ok()?;
    rows[index] = Some(Slot::Reserved(generation));
    Some(Ticket { index, generation })
}

/// A reserved row released on drop unless a GUI pause retained it first.
pub(crate) struct Reservation(Ticket);

impl Reservation {
    pub(crate) unsafe fn new() -> Option<Self> {
        reserve().map(Self)
    }

    pub(crate) const fn ticket(&self) -> Ticket {
        self.0
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // Only a still-reserved slot is released; a retained row keeps its owner.
        unsafe { let _ = cancel(self.0); }
    }
}

pub(crate) unsafe fn cancel(ticket: Ticket) -> bool {
    let Some(slot) = (&mut *core::ptr::addr_of_mut!(ROWS)).get_mut(ticket.index) else {
        return false;
    };
    if matches!(slot, Some(Slot::Reserved(generation)) if *generation == ticket.generation) {
        *slot = None;
        true
    } else {
        false
    }
}

/// The caller still owns the physical shared page. Capture its exact bytes before settlement.
/// Any failed capture retains and fences the Call; reconstructing it later from a badge or cap
/// would make a different client publication authoritative.
pub(crate) unsafe fn retain_ordinary_gui_copyout(
    ticket: Ticket,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    callback_token: Option<u64>,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
) -> bool {
    retain(ticket, pump, channel, dispatch, client, callback_token, arg_snapshot_len,
        arg_snapshot, Origin::Unattached)
}

/// #671: a resumed frame's GUI copyout. The frame stays Resuming; this row drives the same
/// capture and Reply, then hands the classified result back to that exact frame.
pub(crate) unsafe fn retain_resumed(
    ticket: Ticket,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    callback_token: Option<u64>,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
    origin: ResumedOrigin,
) -> bool {
    retain(ticket, pump, channel, dispatch, client, callback_token, arg_snapshot_len,
        arg_snapshot, Origin::Resumed(origin))
}

unsafe fn retain(
    ticket: Ticket,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    dispatch: UserCallbackDispatchContext,
    client: Win32kClientContext,
    callback_token: Option<u64>,
    arg_snapshot_len: u32,
    arg_snapshot: [u8; COMPLETED_ARG_SNAPSHOT_BYTES],
    origin: Origin,
) -> bool {
    if pump.gui_copyout_pending.is_none() && pump.gui_copyout_reply.is_none() {
        return false;
    }
    let Some(lane_dispatch) = (&*core::ptr::addr_of!(
        crate::service_sec_image::COMPONENT_SUSPENSIONS
    )).active_dispatch_identity(dispatch.lane).ok().flatten() else { return false; };
    if matches!(origin, Origin::Resumed(resumed) if resumed.dispatch != lane_dispatch) {
        return false;
    }
    let Some(shared_resume) = try_capture_exact_shared_resume_snapshot(dispatch, client) else {
        // The reserved slot still owns the returned pump only through this stack. A missing
        // snapshot is an indeterminate publication and cannot be safely resumed.
        return false;
    };
    let quarantined = pump.gui_copyout_pending.is_some_and(|pending|
        pending.capture_state != crate::spawn_hosts::GuiCopyoutCaptureState::BusyNoEffect
            || !pending.matches_channel(&channel)
            || pending.reply_cap != pump.reply_cap
            || pending.dispatch != lane_dispatch)
        || pump.gui_copyout_reply.is_some_and(|reply|
            !reply.matches_channel(&channel) || reply.reply_cap() != pump.reply_cap);
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let Some(slot) = rows.get_mut(ticket.index) else { return false; };
    if !matches!(slot, Some(Slot::Reserved(generation)) if *generation == ticket.generation) {
        return false;
    }
    *slot = Some(Slot::Retained(Row {
        generation: ticket.generation,
        snapshot: SuspendedPumpSnapshot {
            pump, channel, dispatch, client, shared_resume, callback_token,
            arg_snapshot_len, arg_snapshot,
        },
        lane_dispatch,
        effect_entered: quarantined || pump.gui_copyout_reply.is_some(),
        native_in_flight: false,
        origin,
        page_restored: false,
        reply_gate: {
            let mut gate = nt_component_suspension::GuiCopyoutReplyGate::new();
            if quarantined { gate.quarantine(); }
            gate
        },
        classified: None,
        callback_capture_entered: false,
        callback_token: None,
        callback_transfer: None,
        terminal: None,
        due_at: monotonic_time_100ns(),
    }));
    advance_row_epoch();
    true
}

fn exact(row: &Row, ticket: Ticket) -> bool {
    row.generation == ticket.generation
}

pub(crate) unsafe fn pending_dispatch() -> Option<u64> {
    (&*core::ptr::addr_of!(ROWS)).iter().flatten().find_map(|slot| {
        let Slot::Retained(row) = slot else { return None; };
        (row.origin == Origin::Unattached).then_some(row.snapshot.dispatch.dispatch_id)
    })
}

pub(crate) unsafe fn lane_dispatch(
    ticket: Ticket,
) -> Option<nt_component_suspension::LaneDispatchIdentity> {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return None; };
    exact(row, ticket).then_some(row.lane_dispatch)
}

pub(crate) unsafe fn pending(ticket: Ticket) -> Option<SuspendedPumpSnapshot> {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return None; };
    exact(row, ticket).then_some(row.snapshot)
}

pub(crate) unsafe fn return_target(
    ticket: Ticket,
) -> Option<(u64, crate::service_sec_image::HostedContinuationDestination)> {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return None; };
    let Origin::Root { reply, destination, parked: true } = row.origin else { return None; };
    exact(row, ticket).then_some((reply, destination))
}

pub(crate) unsafe fn needs_callback_reservation(ticket: Ticket) -> bool {
    (&*core::ptr::addr_of!(ROWS)).get(ticket.index)
        .and_then(Option::as_ref)
        .is_some_and(|slot| matches!(slot,
            Slot::Retained(row) if exact(row, ticket) && row.origin.attached()
                && !row.reply_gate.entered() && !row.reply_gate.quarantined()))
}

/// Classify the native result once. A refused pure admission may retry the transfer, never the
/// physical GUI Reply or the completion-side client unregister/output capture.
pub(crate) unsafe fn classify_once(ticket: Ticket) -> Option<GuiCopyoutResult> {
    let (snapshot, pump, service_wait, nested_user_callback) = {
        let row = match (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut) {
            Some(Slot::Retained(row)) if exact(row, ticket) && row.origin.attached()
                && row.reply_gate.entered() && !row.reply_gate.quarantined()
                && row.terminal.is_none() => row,
            _ => return None,
        };
        if row.native_in_flight { return None; }
        if let Some(classified) = row.classified { return Some(classified); }
        row.native_in_flight = true;
        let service_wait = matches!(row.origin,
            Origin::Resumed(ResumedOrigin { service_wait: true, .. }));
        // A Root row's dispatch is nested exactly when it ran inside an outer callback.
        let nested_user_callback = match row.origin {
            Origin::Resumed(origin) => origin.nested_user_callback,
            Origin::Root { .. } => row.snapshot.callback_token.is_some(),
            Origin::Unattached => false,
        };
        (row.snapshot, row.snapshot.pump, service_wait, nested_user_callback)
    };
    let result = classify_ordinary_gui_copyout_result(snapshot, pump, service_wait, nested_user_callback);
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return None; };
    if !exact(row, ticket) || !row.native_in_flight || row.classified.is_some() {
        return None;
    }
    row.classified = Some(result);
    row.native_in_flight = false;
    Some(result)
}

pub(crate) unsafe fn mark_terminal(
    ticket: Ticket, terminal: nt_component_suspension::TerminalIdentity,
) -> bool {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false; };
    if !exact(row, ticket) || row.terminal.is_some()
        || !matches!(row.classified, Some(GuiCopyoutResult::Pump(
            ProviderWaitPumpCompletion::Completed(_)
            | ProviderWaitPumpCompletion::UserCallbackSuspended)))
    { return false; }
    row.terminal = Some(terminal);
    true
}

pub(crate) unsafe fn can_retire_terminal(
    ticket: Ticket, terminal: nt_component_suspension::TerminalIdentity,
) -> bool {
    (&*core::ptr::addr_of!(ROWS)).get(ticket.index)
        .and_then(Option::as_ref)
        .is_some_and(|slot| matches!(slot,
            Slot::Retained(row) if exact(row, ticket) && row.origin.attached()
                && row.terminal == Some(terminal)))
}

pub(crate) unsafe fn retire_terminal(ticket: Ticket) -> bool {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return false; };
    if !exact(row, ticket) || row.terminal.is_none() || row.native_in_flight { return false; }
    release_row(ticket);
    true
}

pub(crate) unsafe fn retire_transferred_wait(ticket: Ticket) -> bool {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return false; };
    if !exact(row, ticket) || row.terminal.is_some() || row.native_in_flight
        || !(row.classified.is_some()
            || row.snapshot.pump.nested_restore_yield.is_some()
            || row.snapshot.pump.nested_restore_quarantined.is_some())
    {
        return false;
    }
    release_row(ticket);
    true
}

pub(crate) unsafe fn begin_callback_capture(ticket: Ticket) -> bool {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false; };
    if !exact(row, ticket) || !row.reply_gate.entered()
        || !row.snapshot.pump.callback_suspended || row.callback_capture_entered
    { return false; }
    row.callback_capture_entered = true;
    true
}

pub(crate) unsafe fn callback_token(ticket: Ticket) -> Option<u64> {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return None; };
    exact(row, ticket).then_some(row.callback_token).flatten()
}

pub(crate) unsafe fn store_callback(
    ticket: Ticket,
    token: u64,
    transfer: crate::service_sec_image::GuiCallbackTransfer,
) -> Result<(), crate::service_sec_image::GuiCallbackTransfer> {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return Err(transfer); };
    if !exact(row, ticket) || !row.callback_capture_entered
        || row.callback_transfer.is_some() || row.callback_token.is_some() || token == 0
    { return Err(transfer); }
    row.callback_token = Some(token);
    row.callback_transfer = Some(transfer);
    Ok(())
}

pub(crate) unsafe fn take_callback(
    ticket: Ticket,
) -> Option<crate::service_sec_image::GuiCallbackTransfer> {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return None; };
    if !exact(row, ticket) || row.callback_token.is_none() || row.terminal.is_some() {
        return None;
    }
    row.callback_transfer.take()
}

pub(crate) unsafe fn restore_callback(
    ticket: Ticket,
    transfer: crate::service_sec_image::GuiCallbackTransfer,
) -> Result<(), crate::service_sec_image::GuiCallbackTransfer> {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return Err(transfer); };
    if !exact(row, ticket) || row.callback_token.is_none()
        || row.callback_transfer.is_some() || row.terminal.is_some()
    { return Err(transfer); }
    row.callback_transfer = Some(transfer);
    Ok(())
}

/// Attach the exact outer return destination before RootReplyPark rotates its selector.
pub(crate) unsafe fn attach_root(
    ticket: Ticket,
    root_reply: u64,
    destination: crate::service_sec_image::HostedContinuationDestination,
) -> bool {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false; };
    if !exact(row, ticket) || root_reply == 0 {
        return false;
    }
    match row.origin {
        Origin::Unattached => {
            row.origin = Origin::Root { reply: root_reply, destination, parked: false };
            true
        }
        Origin::Root { reply, destination: attached, parked: false } =>
            reply == root_reply && attached == destination,
        Origin::Root { parked: true, .. } | Origin::Resumed(_) => false,
    }
}

pub(crate) unsafe fn mark_root_parked(ticket: Ticket, root_reply: u64) -> bool {
    let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut) else { return false; };
    let Origin::Root { reply, destination, parked: false } = row.origin else { return false; };
    if !exact(row, ticket) || reply != root_reply {
        return false;
    }
    row.origin = Origin::Root { reply, destination, parked: true };
    true
}

/// The resumed frame this row belongs to, if it came from a resume.
pub(crate) unsafe fn resumed_origin(ticket: Ticket) -> Option<ResumedOrigin> {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return None; };
    let Origin::Resumed(origin) = row.origin else { return None; };
    exact(row, ticket).then_some(origin)
}

/// The resumed frame consumed the classified result through its own key: rearmed, reparked
/// or terminal. The row holds nothing more; its Reply moved with that frame.
pub(crate) unsafe fn retire_resumed(ticket: Ticket) -> bool {
    let Some(Slot::Retained(row)) = (&*core::ptr::addr_of!(ROWS))
        .get(ticket.index).and_then(Option::as_ref) else { return false; };
    if !exact(row, ticket) || !matches!(row.origin, Origin::Resumed(_))
        || row.native_in_flight || row.classified.is_none() || row.terminal.is_some()
    {
        return false;
    }
    release_row(ticket);
    true
}

pub(crate) unsafe fn next_unparked() -> Option<Ticket> {
    (&*core::ptr::addr_of!(ROWS)).iter().enumerate().find_map(|(index, slot)| {
        let Slot::Retained(row) = slot.as_ref()? else { return None; };
        (!row.origin.attached()).then_some(Ticket { index, generation: row.generation })
    })
}

/// The first unattached row that belongs to this suspended initial callout's target thread.
/// Rows of other threads are skipped: they never receive or block this source Reply.
pub(crate) unsafe fn next_unparked_for(
    origin: nt_user_host::process_create_callout::InitialThreadReplyOrigin<HostedThreadRole>,
) -> Option<(Ticket, nt_user_host::process_create_callout::InitialGuiRow)> {
    use nt_user_host::process_create_callout::{initial_gui_row, InitialGuiRow};
    (&*core::ptr::addr_of!(ROWS)).iter().enumerate().find_map(|(index, slot)| {
        let Slot::Retained(row) = slot.as_ref()? else { return None; };
        if row.origin.attached() { return None; }
        match initial_gui_row(origin, row.snapshot.client.logical_caller, row.snapshot.callback_token) {
            InitialGuiRow::Foreign => None,
            own => Some((Ticket { index, generation: row.generation }, own)),
        }
    })
}

pub(crate) unsafe fn quarantine(ticket: Ticket) {
    if let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) { row.reply_gate.quarantine(); }
    }
}

unsafe fn clear_native_in_flight(ticket: Ticket) {
    if let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) { row.native_in_flight = false; }
    }
}

/// A Busy row is retried with its original packet; a Ready row is never copied out twice.
/// Physical page refusal returns without touching the held Reply or the retained result.
pub(crate) unsafe fn resume_capture_and_reply(ticket: Ticket) -> Result<Option<crate::spawn_hosts::PumpResult>, u32> {
    // No reference into ROWS survives a native call: reentrant dispatch can reserve a GUI
    // owner and reallocate the Vec. The in-flight fence also forbids an inner turn replaying
    // this ticket before the outer turn has recorded the returned effect.
    let (mut snapshot, mut pump, mut effect_entered, page_restored, lane_dispatch) = {
        let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut) else {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
        if !exact(row, ticket) || row.reply_gate.quarantined() || !row.origin.attached() {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        if row.native_in_flight { return Ok(None); }
        if row.reply_gate.entered() { return Ok(Some(row.snapshot.pump)); }
        row.native_in_flight = true;
        let pump = row.snapshot.pump;
        (row.snapshot, pump, row.effect_entered, row.page_restored, row.lane_dispatch)
    };
    if pump.gui_copyout_pending.is_some() {
        let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
        core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), snapshot.dispatch);
        let captured = crate::spawn_hosts::resume_gui_copyout_capture(
            &snapshot.channel, &mut pump, &mut effect_entered,
        );
        core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
        let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut) else {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        };
        if !exact(row, ticket) || !row.native_in_flight {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        row.snapshot.pump = pump;
        row.effect_entered = effect_entered;
        match captured {
            Ok(false) => {
                row.native_in_flight = false;
                row.due_at = monotonic_time_100ns().saturating_add(1_600_000);
                return Ok(None);
            }
            Ok(true) => {}
            Err(status) => {
                row.reply_gate.quarantine();
                row.native_in_flight = false;
                return Err(status);
            }
        }
        snapshot.pump = pump;
    }
    let Some(reply) = pump.gui_copyout_reply.filter(|reply|
        reply.matches_channel(&snapshot.channel)) else {
        quarantine(ticket);
        clear_native_in_flight(ticket);
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    };
    if !page_restored {
        match select_and_restore_shared_resume_snapshot_outcome(
            snapshot.shared_resume, snapshot.dispatch, snapshot.client,
        ) {
            SharedResumeSelection::Applied => {
                let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                    .get_mut(ticket.index).and_then(Option::as_mut) else {
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                };
                if !exact(row, ticket) || !row.native_in_flight {
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                }
                row.page_restored = true;
            }
            SharedResumeSelection::RefusedNoEffect => {
                let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                    .get_mut(ticket.index).and_then(Option::as_mut) else {
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                };
                if !exact(row, ticket) || !row.native_in_flight {
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                }
                let _ = row.reply_gate.page_refused();
                row.native_in_flight = false;
                row.due_at = monotonic_time_100ns().saturating_add(1_600_000);
                return Ok(None);
            }
            SharedResumeSelection::Indeterminate { .. } => {
                quarantine(ticket);
                clear_native_in_flight(ticket);
                return Err(nt_process::STATUS_UNSUCCESSFUL);
            }
        }
    }
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: snapshot.dispatch, client: shared_page_client_identity(snapshot.client),
    };
    let physical = try_capture_exact_shared_resume_snapshot(snapshot.dispatch, snapshot.client)
        .and_then(|page| page.lease_snapshot(snapshot.client));
    if crate::win32k_shared_page_authority::admit_exact_reply(
        identity, physical.as_ref(), reply,
    ).is_err() {
        let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut) else {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        };
        if !exact(row, ticket) || !row.native_in_flight {
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
        let _ = row.reply_gate.page_refused();
        row.native_in_flight = false;
        row.due_at = monotonic_time_100ns().saturating_add(1_600_000);
        return Ok(None);
    }
    if !(&*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS))
        .is_dispatch_identity_active(lane_dispatch)
    {
        trace_lane_dispatch_fence(ticket);
        quarantine(ticket);
        clear_native_in_flight(ticket);
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    // A SEH lease may be temporarily unavailable before any physical Reply. Claim it now,
    // while the exact page is admitted, so a certified refusal can park this publication and
    // retry the original Ready Reply without consuming its one-use gate.
    let claim = match crate::spawn_hosts::claim_gui_copyout_reply(
        &snapshot.channel, &pump, lane_dispatch,
    ) {
        Ok(claim) => claim,
        Err(crate::spawn_hosts::GuiCopyoutClaimError::BusyNoEffect) => {
            settle_pump_page(
                snapshot.dispatch, snapshot.client, &pump, b"ordinary-gui-seh-busy",
            );
            let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut) else {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
            if !exact(row, ticket) || !row.native_in_flight {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            row.page_restored = false;
            row.native_in_flight = false;
            row.due_at = monotonic_time_100ns().saturating_add(1_600_000);
            return Ok(None);
        }
        Err(crate::spawn_hosts::GuiCopyoutClaimError::InvalidIdentity) => {
            quarantine(ticket);
            clear_native_in_flight(ticket);
            return Err(nt_process::STATUS_INVALID_PARAMETER);
        }
    };
    // The owner records this fence before the physical Reply. An uncertain native result keeps
    // the original Call and root Reply quarantined; neither operation is replayed.
    let entered = {
        match (&mut *core::ptr::addr_of_mut!(ROWS))
            .get_mut(ticket.index).and_then(Option::as_mut) {
            Some(Slot::Retained(row)) =>
                exact(row, ticket) && row.native_in_flight && row.reply_gate.begin_reply(),
            _ => false,
        }
    };
    if !entered {
        drop(claim);
        quarantine(ticket);
        clear_native_in_flight(ticket);
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), snapshot.dispatch);
    let result = crate::spawn_hosts::component_pump_continue_claimed_gui_copyout_reply(
        &snapshot.channel, &pump, claim, false,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    match result {
        Ok(next) if next.gui_copyout_pending.is_some() || next.gui_copyout_reply.is_some() => {
            {
                let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                    .get_mut(ticket.index).and_then(Option::as_mut) else {
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                };
                if !exact(row, ticket) || !row.native_in_flight {
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                }
                row.snapshot.pump = next;
                if !row.reply_gate.advance_after_ack() {
                    row.reply_gate.quarantine();
                    row.native_in_flight = false;
                    return Err(nt_process::STATUS_INVALID_PARAMETER);
                }
            }
            // This acknowledged receive may have published a different GUI packet on the
            // singleton page. Capture and park that exact publication before another dispatch
            // can take the page; a later retry must restore these new bytes, not the prior ones.
            let Some(shared_resume) = try_capture_exact_shared_resume_snapshot(
                snapshot.dispatch, snapshot.client,
            ) else {
                quarantine(ticket);
                clear_native_in_flight(ticket);
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
            settle_pump_page(
                snapshot.dispatch, snapshot.client, &next, b"ordinary-gui-followup",
            );
            let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut) else {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
            if !exact(row, ticket) || !row.native_in_flight {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            row.snapshot.shared_resume = shared_resume;
            row.page_restored = false;
            row.effect_entered = next.gui_copyout_reply.is_some();
            row.due_at = monotonic_time_100ns();
            row.native_in_flight = false;
            Ok(None)
        }
        Ok(next) => {
            let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut) else {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
            if !exact(row, ticket) || !row.native_in_flight {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            row.snapshot.pump = next;
            row.native_in_flight = false;
            Ok(Some(next))
        }
        Err(status) => {
            let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
                .get_mut(ticket.index).and_then(Option::as_mut) else {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            };
            if !exact(row, ticket) || !row.native_in_flight {
                return Err(nt_process::STATUS_INVALID_PARAMETER);
            }
            row.reply_gate.quarantine();
            row.native_in_flight = false;
            Err(status)
        }
    }
}

pub(crate) unsafe fn next_retry() -> Option<Ticket> {
    let now = monotonic_time_100ns();
    (&*core::ptr::addr_of!(ROWS)).iter().enumerate().find_map(|(index, slot)| {
        let Slot::Retained(row) = slot.as_ref()? else { return None; };
        (row.drivable() && row.due_at <= now)
            .then_some(Ticket { index, generation: row.generation })
    })
}

/// The one row retained at the exact lane dispatch that is running now. Its lane cannot receive
/// anything else, so the root's running-lane gate selects it whatever its retry deadline (#732).
pub(crate) unsafe fn next_running(
    dispatch: nt_component_suspension::LaneDispatchIdentity,
) -> Option<Ticket> {
    let mut rows = (&*core::ptr::addr_of!(ROWS)).iter().enumerate().filter_map(|(index, slot)| {
        let Slot::Retained(row) = slot.as_ref()? else { return None; };
        (row.lane_dispatch == dispatch)
            .then(|| (row.drivable(), Ticket { index, generation: row.generation }))
    });
    let (drivable, ticket) = rows.next()?;
    (drivable && rows.next().is_none()).then_some(ticket)
}

/// Pace a refused transfer before entering its next native attempt. A newly acknowledged GUI
/// packet may publish an immediate deadline afterward; a pure refusal keeps this bounded one.
pub(crate) unsafe fn defer_retry(ticket: Ticket) {
    let due_at = monotonic_time_100ns().saturating_add(1_600_000);
    if let Some(Slot::Retained(row)) = (&mut *core::ptr::addr_of_mut!(ROWS))
        .get_mut(ticket.index).and_then(Option::as_mut)
    {
        if exact(row, ticket) && row.drivable() {
            row.due_at = due_at;
        }
    }
}

pub(crate) unsafe fn next_deadline() -> Option<u64> {
    (&*core::ptr::addr_of!(ROWS)).iter().flatten().filter_map(|slot| {
        let Slot::Retained(row) = slot else { return None; };
        row.drivable().then_some(row.due_at)
    }).min()
}
