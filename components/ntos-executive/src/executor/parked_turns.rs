//! The root's parked turns (issue #382, item B): one owner for the AddDevice turn and the
//! queued-callback turns, their retry deadlines and the fences they raise.
//!
//! [`ParkedTurns`] lives in the service loop's state and is the only writer. Code without that
//! state (nested provider pumps, timer collection, admission gates) reads what the owner
//! publishes through [`parked_turn_snapshot`], and the timer consumes a due retry through the
//! two `*_retry_wake_due` functions. The published words sit in the executor-local block, so
//! this directory holds no static of its own.
//!
//! The AddDevice fence is derived: it is up exactly while the owner holds the AddDevice turn.
//! The queued-callback fence is not, because it outlives its turns. Settlement pops a retired
//! or quarantined turn while another callback can still be unsettled; the fence then stays up
//! (and the next parked receive refuses) until no callback is unsettled.
//!
//! This file is declared from `service_sec_image.rs`, like the other hoisted loop files.

use super::*;
use crate::executor::local;

/// The turn retains no ingress: a Call received while it is parked runs or is deferred to its
/// own ingress row like any other (#420).
pub(super) type RootAddDeviceTurn =
    nt_driver_start::AddDeviceRootTurn<RootAddDeviceOwner, core::convert::Infallible>;
pub(super) type RootQueuedCallbackTurn = nt_component_suspension::RootChildTurn<
    crate::driver_launch::QueuedCallbackSelector,
    Vec<crate::spawn_hosts::shared_ingress::owner::runtime::DeferredParkedIngress>,
>;

/// What [`ParkedTurns`] publishes for readers outside the service loop. The fields are private
/// to this file, so the owner is their only writer; a deadline of `u64::MAX` means no retry is
/// armed, and the PIT stays one-shot and idle without retained work.
pub(crate) struct ParkedTurnSignals {
    add_device_exclusive: AtomicBool,
    queued_callback_exclusive: AtomicBool,
    /// A wake request only. The exact batch reservation remains the sole parent authority.
    add_device_retry_deadline: AtomicU64,
    /// A wake request only; neither the timer nor another Call may replace the callback owner.
    queued_callback_retry_deadline: AtomicU64,
}

impl ParkedTurnSignals {
    pub(crate) const fn new() -> Self {
        Self {
            add_device_exclusive: AtomicBool::new(false),
            queued_callback_exclusive: AtomicBool::new(false),
            add_device_retry_deadline: AtomicU64::new(u64::MAX),
            queued_callback_retry_deadline: AtomicU64::new(u64::MAX),
        }
    }
}

/// A copy of the published parked-turn state. It grants no authority over either turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParkedTurnSnapshot {
    /// An AddDevice turn is parked on the root.
    pub(crate) add_device_exclusive: bool,
    /// A root-owned queued callback is physically retained while its selected child is absent.
    pub(crate) queued_callback_exclusive: bool,
    pub(crate) add_device_retry_deadline: Option<u64>,
    pub(crate) queued_callback_retry_deadline: Option<u64>,
}

pub(crate) fn parked_turn_snapshot() -> ParkedTurnSnapshot {
    let signals = &local().parked_turns;
    let deadline = |word: &AtomicU64| {
        let deadline = word.load(Ordering::Acquire);
        (deadline != u64::MAX).then_some(deadline)
    };
    ParkedTurnSnapshot {
        add_device_exclusive: signals.add_device_exclusive.load(Ordering::Acquire),
        queued_callback_exclusive: signals.queued_callback_exclusive.load(Ordering::Acquire),
        add_device_retry_deadline: deadline(&signals.add_device_retry_deadline),
        queued_callback_retry_deadline: deadline(&signals.queued_callback_retry_deadline),
    }
}

/// Consume a due deadline once. The turn's own deadline is consumed by its next arrival.
fn retry_wake_due(word: &AtomicU64, now: u64) -> u64 {
    let deadline = word.load(Ordering::Acquire);
    if deadline == u64::MAX || now < deadline { return 0 }
    u64::from(word.compare_exchange(deadline, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok())
}

pub(crate) fn root_add_device_retry_wake_due(now: u64) -> u64 {
    retry_wake_due(&local().parked_turns.add_device_retry_deadline, now)
}

pub(crate) fn root_queued_callback_retry_wake_due(now: u64) -> u64 {
    retry_wake_due(&local().parked_turns.queued_callback_retry_deadline, now)
}

/// The root's parked turns. Every change to a turn, a deadline or a fence goes through here.
pub(super) struct ParkedTurns {
    add_device: Option<RootAddDeviceTurn>,
    /// The parked AddDevice's child awaits a lane going idle (#420): its turn arms no retry shot.
    add_device_awaiting_lane: bool,
    /// Newest last. Each turn is one queue claim's exact physical parent.
    queued_callbacks: Vec<RootQueuedCallbackTurn>,
}

impl ParkedTurns {
    pub(super) const fn new() -> Self {
        Self { add_device: None, add_device_awaiting_lane: false, queued_callbacks: Vec::new() }
    }

    pub(super) fn add_device(&self) -> Option<&RootAddDeviceTurn> {
        self.add_device.as_ref()
    }

    pub(super) fn add_device_mut(&mut self) -> Option<&mut RootAddDeviceTurn> {
        self.add_device.as_mut()
    }

    pub(super) fn queued_callbacks(&self) -> &[RootQueuedCallbackTurn] {
        &self.queued_callbacks
    }

    pub(super) fn queued_callback_top_mut(&mut self) -> Option<&mut RootQueuedCallbackTurn> {
        self.queued_callbacks.last_mut()
    }

    /// Park the root on `owner`'s AddDevice. The caller has checked that no turn is held.
    pub(super) fn install_add_device(&mut self, owner: RootAddDeviceOwner) {
        self.add_device = Some(nt_driver_start::AddDeviceRootTurn::new(owner));
        self.publish_add_device();
    }

    /// Whether the parked turn's next receive waits for a lane to go idle rather than a retry
    /// shot.
    pub(super) fn set_add_device_awaiting_lane(&mut self, awaiting: bool) {
        self.add_device_awaiting_lane = awaiting;
    }

    fn publish_add_device(&self) {
        local().parked_turns.add_device_exclusive
            .store(self.add_device.is_some(), Ordering::Release);
    }

    fn push_queued_callback(&mut self, turn: RootQueuedCallbackTurn) {
        self.queued_callbacks.push(turn);
        local().parked_turns.queued_callback_exclusive.store(true, Ordering::Release);
    }
}

fn publish_add_device_retry(deadline: u64) {
    local().parked_turns.add_device_retry_deadline.store(deadline, Ordering::Release);
}

fn publish_queued_callback_retry(deadline: u64) {
    local().parked_turns.queued_callback_retry_deadline.store(deadline, Ordering::Release);
}

/// No callback is unsettled and no turn is left: the callback no longer owns the root.
fn lower_queued_callback_fence() {
    publish_queued_callback_retry(u64::MAX);
    local().parked_turns.queued_callback_exclusive.store(false, Ordering::Release);
}

/// End the root's exclusive AddDevice turn for `owner`, or name the exit reason.
pub(super) unsafe fn release_root_add_device_turn(
    current: &mut ParkedTurns,
    owner: RootAddDeviceOwner,
) -> Result<(), &'static [u8]> {
    use nt_driver_start::{root_add_device_stop_action as action, RootAddDeviceStop as Stop};
    let Some(turn) = current.add_device.take() else { return Err(b"add-device-settle") };
    match turn.settle(owner) {
        Ok(None) => {}
        Ok(Some(never)) => match never {},
        Err(turn) => {
            current.add_device = Some(turn);
            debug_assert_eq!(action(Stop::Settle), nt_driver_start::RootAddDeviceStopAction::Terminal);
            return Err(b"add-device-settle");
        }
    }
    publish_add_device_retry(u64::MAX);
    current.add_device_awaiting_lane = false;
    current.publish_add_device();
    Ok(())
}

/// The parked parent owns an explicit PIT one-shot. General timer reconciliation may select an
/// unrelated overdue source whose callback writes this retained bank, so only the exact retry
/// shot is programmed until the parent has settled. Nested pump ticks are already ACKed there.
pub(super) unsafe fn prepare_parked_add_device_receive(current: &mut ParkedTurns) -> bool {
    let awaiting_lane = current.add_device_awaiting_lane;
    let Some(turn) = current.add_device.as_mut() else { return false };
    let owner = turn.owner();
    let pending = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
    if pending != 0 {
        PUMP_TIMER_TICKS_DRAINED.fetch_add(pending, Ordering::Relaxed);
        let now = monotonic_time_100ns();
        let _ = root_add_device_retry_wake_due(now);
        if turn.observe_arrival(owner, nt_driver_start::RootArrival::Timer { now }).is_err() {
            return false;
        }
    }
    if !nt_driver_start::arm_add_device_retry_shot(awaiting_lane) {
        // The refused child reruns when a lane goes idle; a retry shot could only poll the
        // busy lane (#420). A shot already programmed wakes the root once, harmlessly.
        publish_add_device_retry(u64::MAX);
        return true;
    }
    let now = monotonic_time_100ns();
    let deadline = match turn.retry_deadline(owner) {
        Ok(Some(deadline)) if deadline > now => deadline,
        Ok(_) => match turn.arm_retry(turn.owner(), now, 1_000_000) {
            Ok(deadline) => deadline,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    publish_add_device_retry(deadline);
    delay_timer_program(deadline, DELAY_TIMER_SOURCE_ROOT_ADD_DEVICE_RETRY)
}

/// A queue claim owns its root turn across every Reply its resumed parent refreshes. Follow
/// only the exact selector that claim's own row yields now; the turn keeps its deferred
/// ingress tickets, retry deadline, and single retirement watch.
unsafe fn refresh_queued_callback_turn_witness(turn: &mut RootQueuedCallbackTurn) -> bool {
    let retired = turn.owner();
    let Some(current) = crate::driver_launch::queued_callback_refreshed_selector(retired) else {
        return true;
    };
    turn.advance_owner(retired, current).is_ok()
}

/// Whether the newest queued-callback turn is the owner of a parkable root action (a child it
/// needs or a restore it may retry). Read-only; `prepare_parked_queued_callback_receive`
/// re-checks under its own witness.
pub(super) unsafe fn queued_callback_turn_can_park(current: &ParkedTurns) -> bool {
    let Some(turn) = current.queued_callbacks.last() else { return false };
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    matches!(crate::driver_launch::queued_callback_root_action(),
        Some(Action::NeedsChild(selector) | Action::RetryRestore(selector))
            if selector == turn.owner())
}

/// The queued callback's physical parent owns the root until its selected child or restore
/// completes. A short one-shot wakes the root without dispatching unrelated timer providers.
pub(super) unsafe fn prepare_parked_queued_callback_receive(current: &mut ParkedTurns) -> bool {
    let Some(turn) = current.queued_callbacks.last_mut() else { return false };
    if !refresh_queued_callback_turn_witness(turn) { return false; }
    let owner = turn.owner();
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    if !matches!(crate::driver_launch::queued_callback_root_action(),
        Some(Action::NeedsChild(selector) | Action::RetryRestore(selector))
            if selector == owner)
    { return false; }
    let pending = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
    if pending != 0 {
        PUMP_TIMER_TICKS_DRAINED.fetch_add(pending, Ordering::Relaxed);
        let now = monotonic_time_100ns();
        let _ = root_queued_callback_retry_wake_due(now);
        if turn.observe_arrival(owner, nt_driver_start::RootArrival::Timer { now }).is_err() {
            return false;
        }
    }
    let now = monotonic_time_100ns();
    let deadline = match turn.retry_deadline(owner) {
        Ok(Some(deadline)) if deadline > now => deadline,
        Ok(_) => match turn.arm_retry(owner, now, 1_000_000) {
            Ok(deadline) => deadline,
            Err(_) => return false,
        },
        Err(_) => return false,
    };
    publish_queued_callback_retry(deadline);
    delay_timer_program(deadline, DELAY_TIMER_SOURCE_ROOT_QUEUED_CALLBACK_RETRY)
}

/// Synchronize the retained parent stack to the newest exact queue action before any current
/// Call is returned to ingress. The same queue claim continues its turn under a refreshed
/// Reply; a newer callback must get its own root turn and ACK witness.
pub(super) unsafe fn ensure_queued_callback_root_turn(
    current: &mut ParkedTurns,
    permit: &ParkedRootQueuedCallbackPermit,
) -> bool {
    if !permit.is_exact() {
        trace_queued_callback_root_failure("permit-inexact", &current.queued_callbacks, Some(permit));
        return false;
    }
    if !settle_parked_queued_callback_turn(current) {
        trace_queued_callback_root_failure(
            "prior-turn-settlement", &current.queued_callbacks, Some(permit));
        return false;
    }
    if current.queued_callbacks.last_mut().is_some_and(|turn| !refresh_queued_callback_turn_witness(turn)) {
        trace_queued_callback_root_failure("witness-refresh", &current.queued_callbacks, Some(permit));
        return false;
    }
    if current.queued_callbacks.last().is_some_and(|turn| turn.owner() == permit.0) { return true; }
    if current.queued_callbacks.last().is_some_and(|turn|
        !crate::driver_launch::queued_callback_newer_root_child(turn.owner(), permit.0))
    {
        trace_queued_callback_root_failure("not-newer-child", &current.queued_callbacks, Some(permit));
        return false;
    }
    if current.queued_callbacks.try_reserve(1).is_err() {
        trace_queued_callback_root_failure("reserve", &current.queued_callbacks, Some(permit));
        return false;
    }
    let mut turn = RootQueuedCallbackTurn::new(permit.0);
    if turn.retain_ingress(permit.0, Vec::new()).is_err() {
        trace_queued_callback_root_failure("retain-ingress", &current.queued_callbacks, Some(permit));
        return false;
    }
    if !crate::driver_launch::watch_queued_callback_root_retirement(permit.0) {
        trace_queued_callback_root_failure("watch-retirement", &current.queued_callbacks, Some(permit));
        return false;
    }
    current.push_queued_callback(turn);
    true
}

/// Reserve before touching the physical ingress row. Every deferred Call stays owned by CALLS;
/// the root turn retains an exact ticket so no later Call can overtake it at release.
pub(super) unsafe fn retain_parked_queued_callback_ingress(
    current: &mut ParkedTurns,
    permit: &ParkedRootQueuedCallbackPermit,
    reply: u64,
    badge: u64,
) -> bool {
    if !ensure_queued_callback_root_turn(current, permit) { return false; }
    let Some(turn) = current.queued_callbacks.last_mut() else { return false };
    if turn.owner() != permit.0 { return false; }
    let owner = turn.owner();
    if turn.observe_arrival(owner, nt_driver_start::RootArrival::RetainedCall).is_err() {
        return false;
    }
    let Ok(Some(tickets)) = turn.retained_ingress_mut(owner) else { return false };
    if tickets.try_reserve(1).is_err() { return false; }
    let Ok(ticket) = crate::spawn_hosts::shared_ingress::owner::runtime::
        defer_hosted_delivery_for_queued_callback(reply, badge, permit)
    else { return false };
    tickets.push(ticket);
    true
}

pub(super) unsafe fn transfer_selected_queued_callback_ingress(current: &mut ParkedTurns) -> bool {
    for turn in current.queued_callbacks.iter_mut() {
        let owner = turn.owner();
        let Ok(Some(tickets)) = turn.retained_ingress_mut(owner) else { return false };
        tickets.retain(|ticket| unsafe {
            !crate::spawn_hosts::shared_ingress::owner::runtime::
                deferred_queued_ingress_selected(ticket)
        });
    }
    true
}

pub(super) unsafe fn settle_parked_queued_callback_turn(current: &mut ParkedTurns) -> bool {
    let turns = &mut current.queued_callbacks;
    while let Some(turn) = turns.last() {
        let owner = turn.owner();
        // A quarantined claim keeps its row, pump, Reply and retirement watch, but can no
        // longer own the root: end its turn. Its deferred Calls stay owned by ingress.
        let retired = crate::driver_launch::queued_callback_root_retired(owner);
        if !retired && !crate::driver_launch::queued_callback_claim_quarantined(owner) { break; }
        let tickets = match turn.retained_ingress(owner) {
            Ok(Some(tickets)) => tickets,
            _ => {
                trace_queued_callback_root_failure("retired-ingress-missing", turns, None);
                return false;
            }
        };
        if tickets.iter().any(|ticket|
            !crate::spawn_hosts::shared_ingress::owner::runtime::
                deferred_parked_ingress_is_exact(ticket))
        {
            trace_queued_callback_root_failure("retired-ticket-inexact", turns, None);
            return false;
        }
        let turn = turns.pop().expect("watched callback turn");
        if retired && !crate::driver_launch::consume_queued_callback_root_retirement(owner) {
            turns.push(turn);
            trace_queued_callback_root_failure("consume-retirement", turns, None);
            return false;
        }
        if let Err(turn) = turn.settle(owner) {
            turns.push(turn);
            trace_queued_callback_root_failure("settle-turn", turns, None);
            return false;
        }
    }
    if !crate::driver_launch::unsettled_queued_callback() {
        if !turns.is_empty() {
            trace_queued_callback_root_failure("orphaned-turn", turns, None);
            return false;
        }
        lower_queued_callback_fence();
    }
    true
}
