//! Exact autonomous pumps that returned with an inner parent or retirement still owed.
use super::*;
use crate::driver_launch::HeldAutonomousRetirement;
use crate::executive_ingress::AutonomousServiceProgress as Progress;
use runtime::nested::{NestedRestoreTicket, ParkedParentHandle};
use runtime::AutonomousRetirementKey;
use crate::root_reply_park::RootSelectorObservation;

const RETRY_100NS: u64 = 1_600_000;
static WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
static PENDING: AtomicBool = AtomicBool::new(false);
static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AutonomousContinuationTicket {
    index: usize,
    generation: u64,
    route: PeerRoute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AutonomousRootContinuationProgress { Settled, Progressed, Pending, Fenced }

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase { Entered, InnerRestore, InnerReceive, Retiring, Fenced, Settled }

struct Row {
    ticket: AutonomousContinuationTicket,
    parent: Option<ParkedParentHandle>,
    parent_ticket: Option<NestedRestoreTicket>,
    parent_awaiting: bool,
    selector: RootSelectorObservation,
    root_origin: bool,
    phase: Phase,
    snapshot: Option<(PumpChannel, PumpResult)>,
    retirement: Option<AutonomousRetirementKey>,
    due: Option<u64>,
}

// Only the executive owns these rows. A slot is reserved before its first physical effect;
// no reference into ROWS survives a nested pump, native invocation or allocator entry.
static mut ROWS: alloc::vec::Vec<Option<Row>> = alloc::vec::Vec::new();
static mut PUBLISHED: Option<(u64, AutonomousContinuationTicket, Phase)> = None;

unsafe fn row(ticket: AutonomousContinuationTicket) -> Option<&'static Row> {
    (&*core::ptr::addr_of!(ROWS)).get(ticket.index)?.as_ref().filter(|row| row.ticket == ticket)
}
unsafe fn row_mut(ticket: AutonomousContinuationTicket) -> Option<&'static mut Row> {
    (&mut *core::ptr::addr_of_mut!(ROWS)).get_mut(ticket.index)?.as_mut().filter(|row| row.ticket == ticket)
}

pub(super) unsafe fn reserve(route: PeerRoute, root_origin: bool) -> Result<AutonomousContinuationTicket, runtime::Error> {
    let selector = crate::root_reply_park::observe_root_selector();
    let generation = NEXT.fetch_update(Ordering::AcqRel, Ordering::Acquire,
        |next| next.checked_add(1)).map_err(|_| runtime::Error::Capacity)?;
    let rows = &mut *core::ptr::addr_of_mut!(ROWS);
    let index = if let Some(index) = rows.iter().position(Option::is_none) { index } else {
        let _durable = crate::allocator::enter_durable();
        rows.try_reserve(1).map_err(|_| runtime::Error::Capacity)?;
        rows.push(None);
        rows.len() - 1
    };
    let ticket = AutonomousContinuationTicket { index, generation, route };
    rows[index] = Some(Row { ticket, parent: None, parent_ticket: None, parent_awaiting: false,
        selector, root_origin, phase: Phase::Entered, snapshot: None, retirement: None, due: None });
    Ok(ticket)
}

pub(super) unsafe fn attach_parent(ticket: AutonomousContinuationTicket, parent: Option<ParkedParentHandle>) {
    let row = row_mut(ticket).expect("reserved autonomous row");
    row.parent_ticket = parent.as_ref().map(ParkedParentHandle::ticket);
    row.parent = parent;
}

pub(super) unsafe fn parent_ticket(ticket: AutonomousContinuationTicket) -> Option<NestedRestoreTicket> {
    row(ticket)?.parent_ticket
}

pub(super) unsafe fn release(ticket: AutonomousContinuationTicket) -> Option<ParkedParentHandle> {
    row(ticket)?;
    (&mut *core::ptr::addr_of_mut!(ROWS))[ticket.index].take()?.parent
}

unsafe fn lookup_child(parent: NestedRestoreTicket) -> Result<Option<AutonomousContinuationTicket>, ()> {
    let mut rows = (&*core::ptr::addr_of!(ROWS)).iter().flatten()
        .filter(|row| row.parent_ticket == Some(parent));
    let ticket = rows.next().map(|row| row.ticket);
    if rows.next().is_some() { return Err(()); }
    Ok(ticket)
}
unsafe fn child_for(parent: NestedRestoreTicket) -> Option<AutonomousContinuationTicket> {
    lookup_child(parent).ok().flatten()
}

unsafe fn inner_ticket(ticket: AutonomousContinuationTicket) -> Option<NestedRestoreTicket> {
    let row = row(ticket)?;
    if row.phase != Phase::InnerRestore { return None; }
    row.snapshot.as_ref()?.1.nested_restore_yield
}

// A chain may have arbitrarily nested service calls. Walk the retained identities, not native
// frames. At most one leaf is eligible and every edge is the exact outer parent of its child.
unsafe fn leaf(mut ticket: AutonomousContinuationTicket) -> Option<AutonomousContinuationTicket> {
    let count = (&*core::ptr::addr_of!(ROWS)).len();
    for _ in 0..count {
        let Some(inner) = inner_ticket(ticket) else { return Some(ticket); };
        let Some(child) = lookup_child(inner).ok()? else { return Some(ticket); };
        ticket = child;
    }
    None
}

unsafe fn leaf_deadline(ticket: AutonomousContinuationTicket) -> Option<u64> {
    let leaf = leaf(ticket)?;
    let row = row(leaf)?;
    match row.phase {
        Phase::InnerRestore | Phase::InnerReceive => row.due,
        Phase::Retiring => row.due,
        _ => None,
    }
}

unsafe fn publish() {
    let earliest = (&*core::ptr::addr_of!(ROWS)).iter().flatten().filter_map(|owner| {
        let leaf = leaf(owner.ticket)?;
        let leaf_row = row(leaf)?;
        match leaf_row.phase {
            Phase::InnerRestore | Phase::InnerReceive | Phase::Retiring =>
                Some((leaf_row.due?, leaf, leaf_row.phase)),
            _ => None,
        }
    }).min_by_key(|candidate| (candidate.0, candidate.1.generation));
    if earliest == PUBLISHED { return; }
    PUBLISHED = earliest;
    if let Some((deadline, _, _)) = earliest {
        WAKE.publish(deadline);
        PENDING.store(true, Ordering::Release);
    } else { PENDING.store(false, Ordering::Release); }
}

pub(crate) fn autonomous_continuation_next_deadline() -> Option<u64> {
    WAKE.next_deadline(PENDING.load(Ordering::Acquire))
}

pub(crate) fn autonomous_continuation_due() -> bool {
    WAKE.due_for_outer_with_clock(PENDING.load(Ordering::Acquire), crate::monotonic_time_100ns)
}

pub(crate) fn autonomous_continuation_wake_due(now: u64) -> u64 {
    u64::from(WAKE.wake_due(now, PENDING.load(Ordering::Acquire)))
}

pub(crate) unsafe fn autonomous_continuation_parent_current(parent: NestedRestoreTicket) -> bool {
    runtime::nested::retained_autonomous_parent(parent)
        && (&*core::ptr::addr_of!(ROWS)).iter().flatten().any(|row|
            row.parent_ticket == Some(parent) && row.parent_awaiting
                && !matches!(row.phase, Phase::Fenced | Phase::Settled))
}

pub(crate) unsafe fn autonomous_continuation_parent_due(parent: NestedRestoreTicket) -> bool {
    autonomous_continuation_parent_current(parent)
        && child_for(parent).and_then(|ticket| leaf_deadline(ticket))
            .is_some_and(|deadline| deadline <= crate::monotonic_time_100ns())
}

pub(crate) unsafe fn autonomous_root_continuation_current(ticket: AutonomousContinuationTicket) -> bool {
    row(ticket).is_some_and(|row| row.parent_ticket.is_none() && row.root_origin
        && row.selector == crate::root_reply_park::observe_root_selector())
}

pub(crate) unsafe fn autonomous_root_continuation_pending() -> bool {
    (&*core::ptr::addr_of!(ROWS)).iter().flatten().any(|row|
        row.parent_ticket.is_none() && row.phase != Phase::Entered)
}

pub(crate) unsafe fn autonomous_root_continuation_wait_permitted(ticket: AutonomousContinuationTicket) -> bool {
    if !autonomous_root_continuation_current(ticket) || crate::executor::root_scheduling_witness().is_none() {
        return false;
    }
    let Some(leaf) = leaf(ticket) else { return false; };
    let Some(row) = row(leaf) else { return false; };
    if row.due.is_none() || matches!(row.phase, Phase::Fenced | Phase::Settled | Phase::Entered) { return false; }
    if runtime::running_lane().is_none() {
        return !crate::service_sec_image::component_execution_is_busy();
    }
    if row.phase != Phase::InnerReceive { return false; }
    let Some((channel, result)) = row.snapshot else { return false; };
    let Some(inner) = result.nested_restore_yield else { return false; };
    runtime::running_lane() == Some(row.ticket.route.identity().lane)
        && runtime::channel_route(&channel).ok().flatten() == Some(row.ticket.route)
        && runtime::dispatch(row.ticket.route).ok() == Some(inner.identity().dispatch())
        && runtime::current_reply(row.ticket.route).ok() == Some(result.reply_cap)
}

pub(crate) unsafe fn autonomous_continuation_parent_fenced(parent: NestedRestoreTicket) -> bool {
    lookup_child(parent).is_err() || (&*core::ptr::addr_of!(ROWS)).iter().flatten()
        .any(|row| row.parent_ticket == Some(parent) && (row.phase == Phase::Fenced
            || (row.parent_awaiting && !matches!(row.phase, Phase::Entered | Phase::Settled)
                && !runtime::nested::retained_autonomous_parent(parent))))
}

pub(crate) unsafe fn autonomous_continuation_next_deadline_for_root(ticket: AutonomousContinuationTicket) -> Option<u64> {
    autonomous_root_continuation_current(ticket).then(|| leaf_deadline(ticket)).flatten()
}

unsafe fn fence_one(ticket: AutonomousContinuationTicket) -> Option<NestedRestoreTicket> {
    let row = row_mut(ticket)?;
    row.phase = Phase::Fenced;
    row.due = None;
    if let Some(parent) = &row.parent {
        let _ = runtime::nested::quarantine_held_autonomous_parent(parent);
    }
    row.parent_ticket
}

// Fencing an inner entered operation also fences every enclosing continuation, preserving its
// actual result and physical parent. It never calls Stop on an enclosing worker.
unsafe fn fence_chain(mut ticket: AutonomousContinuationTicket) {
    let count = (&*core::ptr::addr_of!(ROWS)).len();
    for _ in 0..count {
        let Some(parent) = fence_one(ticket) else { break; };
        let next = (&*core::ptr::addr_of!(ROWS)).iter().flatten().find_map(|row| {
            let inner = row.snapshot.as_ref()?.1.nested_restore_yield;
            (inner == Some(parent) && row.ticket != ticket).then_some(row.ticket)
        });
        let Some(outer) = next else { break; };
        ticket = outer;
    }
}

unsafe fn hold(ticket: AutonomousContinuationTicket) -> Progress {
    let await_result = row(ticket).and_then(|row| {
        if row.phase == Phase::Fenced || row.parent_awaiting { return None; }
        row.parent.as_ref().map(|parent| runtime::nested::await_service(parent))
    });
    match await_result {
        Some(Ok(())) => row_mut(ticket).expect("retained autonomous row").parent_awaiting = true,
        Some(Err(_)) => fence_chain(ticket),
        None => {}
    }
    publish();
    let row = row(ticket).expect("retained autonomous row");
    match row.parent_ticket {
        Some(parent) if row.phase == Phase::Fenced => Progress::ParentQuarantined(parent),
        Some(parent) => Progress::ParentRetained(parent),
        None => Progress::RootRetained(ticket),
    }
}

pub(super) unsafe fn fence_acquisition(ticket: AutonomousContinuationTicket,
    parent: Option<NestedRestoreTicket>) -> Progress {
    row_mut(ticket).expect("reserved autonomous acquisition").parent_ticket = parent;
    fence_chain(ticket);
    publish();
    match parent {
        Some(parent) => Progress::ParentQuarantined(parent),
        None => Progress::ParentAcquireRetained,
    }
}

pub(super) unsafe fn fence(ticket: AutonomousContinuationTicket) -> Progress {
    fence_chain(ticket);
    hold(ticket)
}

/// Only an actual nested receive/restore outcome is a resume authority. Other unresolved
/// typed exits stay fenced with their original ownership, never reclassified as a worker fault.
pub(super) unsafe fn retain_result(ticket: AutonomousContinuationTicket,
    mut channel: PumpChannel, result: PumpResult, seh_finished: bool) -> Progress {
    let nested = result.nested_restore_yield;
    let authentic = seh_finished && result.nested_restore_quarantined.is_none()
        && result.nested_child_work.is_none() && !result.completed && nested.is_some_and(|inner| {
        inner.identity().route() == ticket.route
            && runtime::nested::ticket_matches_channel(inner, ticket.route, result.reply_cap)
    });
    // A receive can acknowledge the entry Call and adopt another exact Reply in
    // the same dispatch. Preserve the resulting channel for the owed receive.
    channel.reply_cap = result.reply_cap;
    let row = row_mut(ticket).expect("reserved autonomous continuation");
    row.snapshot = Some((channel, result));
    if authentic && (row.parent_ticket.is_some() || row.root_origin) {
        row.phase = Phase::InnerRestore;
        row.due = Some(crate::monotonic_time_100ns());
        hold(ticket)
    } else {
        fence(ticket)
    }
}

pub(super) unsafe fn retain_retirement(ticket: AutonomousContinuationTicket,
    retirement: HeldAutonomousRetirement) -> Progress {
    match retirement {
        HeldAutonomousRetirement::Retryable(key) => {
            let parent = parent_ticket(ticket).expect("held retirement parent");
            let deadline = runtime::held_autonomous_retirement_next_deadline(key, parent);
            let row = row_mut(ticket).expect("reserved retirement owner");
            row.retirement = Some(key);
            if let Some(deadline) = deadline {
                row.phase = Phase::Retiring;
                let now = crate::monotonic_time_100ns();
                row.due = Some(if deadline <= now { now.saturating_add(RETRY_100NS) } else { deadline });
                return hold(ticket);
            }
            fence(ticket)
        }
        HeldAutonomousRetirement::Quarantined(key) => {
            row_mut(ticket).expect("reserved retirement owner").retirement = Some(key);
            fence(ticket)
        }
        _ => fence(ticket),
    }
}

unsafe fn defer(ticket: AutonomousContinuationTicket, phase: Phase) {
    if let Some(row) = row_mut(ticket) {
        row.phase = phase;
        row.due = Some(crate::monotonic_time_100ns().saturating_add(RETRY_100NS));
    }
}

/// Child completion hands its outer parent back to its existing restore/receive owner. Root
/// completion remains named until that exact root selector consumes its settlement.
unsafe fn settle(ticket: AutonomousContinuationTicket) {
    let parent = row_mut(ticket).and_then(|row| row.parent.take());
    if let Some(parent) = parent {
        match runtime::nested::finish_autonomous_service_await(parent) {
            Ok(_) => { let _ = release(ticket); }
            Err(parent) => {
                row_mut(ticket).expect("exact retained autonomous parent").parent = Some(parent);
                fence_chain(ticket);
            }
        }
    } else if let Some(row) = row_mut(ticket) {
        row.phase = Phase::Settled;
        row.due = None;
    }
}

unsafe fn redrive_retirement(ticket: AutonomousContinuationTicket) -> bool {
    let Some((key, parent)) = row(ticket).and_then(|row|
        Some((row.retirement, row.parent_ticket?))) else { fence_chain(ticket); return false; };
    if !runtime::nested::retained_autonomous_parent(parent) {
        fence_chain(ticket);
        return false;
    }
    if !runtime::nested::held_autonomous_parent(parent) {
        defer(ticket, Phase::Retiring);
        return false;
    }
    let result = match key {
        Some(key) => crate::driver_launch::retry_held_autonomous_retirement(key, parent),
        None => { fence_chain(ticket); return false; }
    };
    match result {
        HeldAutonomousRetirement::SharedRetired => { settle(ticket); true }
        other => { let _ = retain_retirement(ticket, other); false }
    }
}

unsafe fn redrive_inner(ticket: AutonomousContinuationTicket, phase: Phase) -> bool {
    let Some((channel, result)) = row(ticket).and_then(|row| row.snapshot) else {
        fence_chain(ticket); return false;
    };
    if phase == Phase::InnerRestore {
        match component_pump_restore_nested_parent(&channel, &result) {
            Ok(NestedParentRestoreOutcome::Restored) => {
                let row = row_mut(ticket).expect("exact restore owner");
                row.phase = Phase::InnerReceive;
                row.due = Some(crate::monotonic_time_100ns());
                return true;
            }
            Ok(NestedParentRestoreOutcome::Retryable) => { defer(ticket, phase); return false; }
            _ => { fence_chain(ticket); return false; }
        }
    }
    // The exact inner restore has acknowledged. Continue its already-entered receive, never
    // admit the original autonomous Call or recapture a service request.
    let received = component_pump_continue_autonomous_restore_receive(&channel, &result);
    match received {
        Ok(result) => {
            if autonomous_result_retained(&result) {
                let _ = retain_result(ticket, channel, result, true);
            } else if autonomous_result_finished(ticket.route, &result) {
                settle(ticket);
            } else {
                // Only the current autonomous worker's actual wall enters retirement.
                row_mut(ticket).expect("entered autonomous owner").snapshot = Some((channel, result));
                if let Some(parent) = parent_ticket(ticket) {
                    let retired = crate::driver_launch::terminate_failed_autonomous_service_held(ticket.route, parent);
                    if matches!(retired, HeldAutonomousRetirement::SharedRetired) { settle(ticket); }
                    else { let _ = retain_retirement(ticket, retired); }
                } else if autonomous_root_continuation_current(ticket)
                    && !runtime::nested::any_retained_parent()
                    && crate::executor::root_scheduling_witness().is_some()
                {
                    use crate::driver_launch::AutonomousRetirementOutcome;
                    match crate::driver_launch::terminate_failed_autonomous_service_scoped(ticket.route, true) {
                        AutonomousRetirementOutcome::SharedRetired => settle(ticket),
                        AutonomousRetirementOutcome::RootContained
                            if crate::executive_ingress::ordinary_autonomous_retirement_scope()
                                && autonomous_root_continuation_current(ticket) => settle(ticket),
                        _ => fence_chain(ticket),
                    }
                } else { fence_chain(ticket); }
            }
            true
        }
        Err(ReceiveContinueError::BusyNoEffect) => { defer(ticket, phase); false }
        Err(_) => { fence_chain(ticket); false }
    }
}

unsafe fn redrive(ticket: AutonomousContinuationTicket) -> bool {
    let Some(leaf) = leaf(ticket) else { fence_chain(ticket); publish(); return false; };
    let Some(row) = row(leaf) else { return false; };
    if !row.due.is_some_and(|due| due <= crate::monotonic_time_100ns()) { return false; }
    let phase = row.phase;
    if crate::executor::root_scheduling_witness().is_none() { defer(leaf, phase); publish(); return false; }
    let row = row_mut(leaf).expect("selected exact autonomous leaf");
    row.phase = Phase::Entered;
    row.due = None;
    let progressed = match phase {
        Phase::InnerRestore | Phase::InnerReceive => redrive_inner(leaf, phase),
        Phase::Retiring => redrive_retirement(leaf),
        _ => false,
    };
    publish();
    progressed
}

pub(crate) unsafe fn redrive_autonomous_continuation(parent: Option<NestedRestoreTicket>) -> bool {
    match parent {
        Some(parent) if autonomous_continuation_parent_due(parent) => child_for(parent)
            .is_some_and(|ticket| redrive(ticket)),
        // The parentless executor must present its exact retained ticket instead.
        _ => false,
    }
}

pub(crate) unsafe fn redrive_autonomous_root(ticket: AutonomousContinuationTicket)
    -> AutonomousRootContinuationProgress {
    use AutonomousRootContinuationProgress::*;
    if !autonomous_root_continuation_current(ticket) { return Fenced; }
    if row(ticket).is_some_and(|row| row.phase == Phase::Settled) {
        let _ = release(ticket);
        publish();
        return Settled;
    }
    if row(ticket).is_none_or(|row| row.phase == Phase::Fenced) { return Fenced; }
    let progressed = redrive(ticket);
    if !autonomous_root_continuation_current(ticket) { return Fenced; }
    match row(ticket).map(|row| row.phase) {
        Some(Phase::Settled) => { let _ = release(ticket); publish(); Settled }
        Some(Phase::Fenced) | None => Fenced,
        _ if progressed => Progressed,
        _ => Pending,
    }
}
