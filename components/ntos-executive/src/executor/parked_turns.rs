//! The root's parked turns (issue #382, item B): one owner for the AddDevice turn and the
//! queued-callback turns, their wake record and the fences they raise.
//!
//! [`ParkedTurns`] lives in the service loop's state and is the only writer. Code without that
//! state (nested provider pumps, timer collection, admission gates) reads what the owner
//! publishes through [`parked_turn_snapshot`], and the timer consumes a due CONNECT-child retry
//! through `root_connect_child_retry_wake_due`. The published words sit in the executor-local
//! block, so this directory holds no static of its own.
//!
//! A parked turn wakes on events (#382 step D). Endpoint messages and IRQs wake the root
//! directly. Progress the root makes itself while a turn is parked (a lane going idle, a queued
//! callback retiring or being quarantined, a provider completing an IRP) advances an exact epoch.
//! The wake record snapshots the epochs where a pass parks its turn, after the pass's own work,
//! and compares them before every parked receive; a spent START budget does
//! the same. Either makes that receive poll, and an empty poll ends the turn with
//! `Turn::Rescan`: a selection pass with no message. The one state no root event is known to
//! end, a CONNECT pump's empty child observation under AddDevice, keeps a single-purpose shot.
//!
//! The queued-callback fence stays an explicit published word rather than being derived from
//! the queue owner's unsettled census: that census also counts callbacks that never parked a
//! root turn, which the fence must not cover, so only this owner knows when it was raised.
//!
//! The AddDevice fence is derived: it is up exactly while the owner holds the AddDevice turn.
//! The owner also decides StartDevice admission under that fence ([`start_device_admission`]).
//! The queued-callback fence is not, because it outlives its turns. Settlement pops a retired
//! or quarantined turn while another callback can still be unsettled; the fence then stays up
//! (and the next parked receive refuses) until no callback is unsettled.
//!
//! This file is declared from `service_sec_image.rs`, like the other hoisted loop files.

use super::*;
use crate::executor::local;

/// A Call received while the turn is parked runs or is deferred to its own ingress row like
/// any other (#420).
pub(super) type RootAddDeviceTurn = nt_driver_start::AddDeviceRootTurn<RootAddDeviceOwner>;
/// Like the AddDevice turn, an unrelated Call runs or returns to its own row (#382), and the
/// parked provider's lane admission refuses one aimed at that provider.
pub(super) type RootQueuedCallbackTurn =
    nt_component_suspension::RootChildTurn<crate::driver_launch::QueuedCallbackSelector>;

/// A copy of the published parked-turn state. It grants no authority over either turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParkedTurnSnapshot {
    /// An AddDevice turn is parked on the root.
    pub(crate) add_device_exclusive: bool,
    /// A root-owned queued callback is physically retained while its selected child is absent.
    pub(crate) queued_callback_exclusive: bool,
    pub(crate) connect_child_retry_deadline: Option<u64>,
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
        connect_child_retry_deadline: deadline(&signals.connect_child_retry_deadline),
    }
}

/// Consume a due deadline once. The turn's own deadline is consumed by its next arrival.
fn retry_wake_due(word: &AtomicU64, now: u64) -> u64 {
    let deadline = word.load(Ordering::Acquire);
    if deadline == u64::MAX || now < deadline { return 0 }
    u64::from(word.compare_exchange(deadline, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok())
}

pub(crate) fn root_connect_child_retry_wake_due(now: u64) -> u64 {
    retry_wake_due(&local().parked_turns.connect_child_retry_deadline, now)
}

/// The exact epochs a parked turn's wake record compares.
pub(super) unsafe fn wake_epochs() -> nt_driver_start::WakeEpochs {
    let (callback_retired, callback_quarantined) =
        crate::driver_launch::queued_callback_settlement_epochs();
    nt_driver_start::WakeEpochs {
        lane_idle: crate::spawn_hosts::shared_ingress::owner::runtime::lane_idle_epoch(),
        callback_retired,
        callback_quarantined,
        completion: crate::driver_launch::io_manager_mut().completion_sequence(),
    }
}

/// One batch drive's standing toward the parked AddDevice turn (#658). Every batch drive
/// enters one; `turn_owner` is true only for the flat-root AddDevice phase's drive, which
/// drives only the turn owner's batch. Dropping it restores the enclosing drive's standing,
/// so a batch a nested pump drives inside the owner's drive is not the owner.
#[must_use = "the standing lasts only while the drive holds it"]
pub(crate) struct StartAdmissionDrive {
    enclosing: bool,
}

impl StartAdmissionDrive {
    pub(crate) fn enter(turn_owner: bool) -> Self {
        let enclosing = local().parked_turns.add_device_owner_drive
            .swap(turn_owner, Ordering::AcqRel);
        Self { enclosing }
    }
}

impl Drop for StartAdmissionDrive {
    fn drop(&mut self) {
        local().parked_turns.add_device_owner_drive.store(self.enclosing, Ordering::Release);
    }
}

/// The root's one decision whether an unentered StartDevice is dispatched now (#658). While
/// an AddDevice turn is parked, only the turn owner's drive starts a devnode. Every other
/// START stays unentered in its batch, and the turn's release redrives it.
pub(crate) fn start_device_admission() -> nt_driver_start::StartDeviceAdmission {
    let signals = &local().parked_turns;
    let admission = nt_driver_start::start_device_admission(
        signals.add_device_exclusive.load(Ordering::Acquire),
        signals.add_device_owner_drive.load(Ordering::Acquire),
    );
    if admission == nt_driver_start::StartDeviceAdmission::AfterAddDeviceTurn {
        signals.start_deferred.store(true, Ordering::Release);
    }
    admission
}

/// Whether a START deferred behind the AddDevice turn is admissible again: work ready now.
pub(super) fn deferred_start_ready() -> bool {
    let signals = &local().parked_turns;
    !signals.add_device_exclusive.load(Ordering::Acquire)
        && signals.start_deferred.load(Ordering::Acquire)
}

/// Consume the wake of a START deferred behind the AddDevice turn, once that turn is gone.
/// The root then redrives its batches before it waits for another event.
pub(super) fn take_deferred_start_wake() -> bool {
    let signals = &local().parked_turns;
    !signals.add_device_exclusive.load(Ordering::Acquire)
        && signals.start_deferred.swap(false, Ordering::AcqRel)
}

/// The root's parked turns. Every change to a turn, its wake record or a fence goes through
/// here.
pub(super) struct ParkedTurns {
    add_device: Option<RootAddDeviceTurn>,
    /// The parked AddDevice's CONNECT pump yielded with no child to run: the one state that
    /// keeps a retry shot.
    add_device_awaiting_connect_child: bool,
    /// Newest last. Each turn is one queue claim's exact physical parent.
    queued_callbacks: Vec<RootQueuedCallbackTurn>,
    wake: nt_driver_start::ParkedTurnWake,
    /// The last parked receive polled and found nothing: the next turn is a selection pass
    /// with no message.
    rescan: bool,
    /// Polls taken, for the bounded receipt.
    wakes: u64,
}

impl ParkedTurns {
    pub(super) const fn new() -> Self {
        Self {
            add_device: None,
            add_device_awaiting_connect_child: false,
            queued_callbacks: Vec::new(),
            wake: nt_driver_start::ParkedTurnWake::new(),
            rescan: false,
            wakes: 0,
        }
    }

    /// The pass parks its turn here: what it decided is current as of the epochs now. Its own
    /// earlier work is not a wake, so a pass that drives a pump and parks again blocks.
    pub(super) unsafe fn observe_park(&mut self) {
        self.wake.observe_park(wake_epochs());
    }

    /// The pass spent its START budget with ready work left.
    pub(super) fn note_budget_remaining(&mut self) {
        self.wake.note_budget_remaining();
    }

    /// Whether the root's next receive may block. A parked turn polls instead when an epoch
    /// advanced since its pass began, its budget left work, or `ready` holds work it has not
    /// polled for (#656); each poll consumes its cause.
    pub(super) unsafe fn receive_blocks(&mut self, ready: nt_driver_start::ReadyNow) -> bool {
        if self.add_device.is_none() && self.queued_callbacks.is_empty() { return true; }
        match self.wake.before_receive(wake_epochs(), ready) {
            nt_driver_start::ParkedReceive::Block => true,
            nt_driver_start::ParkedReceive::Poll(source) => {
                self.wakes = self.wakes.saturating_add(1);
                if self.wakes <= 8 || self.wakes.is_power_of_two() {
                    print_str(b"[parked-turn-wake] source=");
                    print_str(source.name());
                    print_str(b" count=");
                    print_u64(self.wakes);
                    print_str(b"\n");
                }
                false
            }
        }
    }

    /// The poll found no message: run the turn's selection pass next.
    pub(super) fn begin_rescan(&mut self) {
        self.rescan = true;
    }

    /// Whether this turn is a no-message selection pass. Consumed once.
    pub(super) fn take_rescan(&mut self) -> bool {
        core::mem::take(&mut self.rescan)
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

    /// Whether the parked AddDevice's CONNECT pump yielded with no child to run.
    pub(super) fn set_add_device_awaiting_connect_child(&mut self, awaiting: bool) {
        self.add_device_awaiting_connect_child = awaiting;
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

fn publish_connect_child_retry(deadline: u64) {
    local().parked_turns.connect_child_retry_deadline.store(deadline, Ordering::Release);
}

/// Count a Call a parked queued-callback turn admitted (#382). The total saturates; its receipt
/// is bounded to the first eight admissions, then powers of two.
pub(super) fn note_queued_callback_turn_admission() {
    let word = &local().parked_turns.queued_callback_admitted;
    let admitted = word.load(Ordering::Relaxed).saturating_add(1);
    word.store(admitted, Ordering::Relaxed);
    if admitted > 8 && !admitted.is_power_of_two() { return; }
    print_str(b"[queued-callback-turn] admitted=");
    print_u64(admitted);
    print_str(b"\n");
}

/// No callback is unsettled and no turn is left: the callback no longer owns the root.
fn lower_queued_callback_fence() {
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
        Ok(()) => {}
        Err(turn) => {
            current.add_device = Some(turn);
            debug_assert_eq!(action(Stop::Settle), nt_driver_start::RootAddDeviceStopAction::Terminal);
            return Err(b"add-device-settle");
        }
    }
    publish_connect_child_retry(u64::MAX);
    current.add_device_awaiting_connect_child = false;
    current.publish_add_device();
    Ok(())
}

/// A parked AddDevice programs no timer of its own except in the one state no root event is
/// known to end (#382): its CONNECT pump's empty child observation. That single-purpose shot
/// is the only one programmed until the parent has settled, because general timer
/// reconciliation may select an unrelated overdue source whose callback writes this retained
/// bank. Nested pump ticks are already ACKed there.
pub(super) unsafe fn prepare_parked_add_device_receive(current: &mut ParkedTurns) -> bool {
    let awaiting_connect_child = current.add_device_awaiting_connect_child;
    let Some(turn) = current.add_device.as_mut() else { return false };
    let owner = turn.owner();
    let pending = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
    if pending != 0 {
        PUMP_TIMER_TICKS_DRAINED.fetch_add(pending, Ordering::Relaxed);
        let now = monotonic_time_100ns();
        let _ = root_connect_child_retry_wake_due(now);
        if turn.observe_arrival(owner, nt_driver_start::RootArrival::Timer { now }).is_err() {
            return false;
        }
    }
    if !nt_driver_start::arm_connect_child_retry_shot(awaiting_connect_child) {
        // Every other parked state wakes on a message, the turn's wake record or a nested
        // runner's deadline. A shot already programmed wakes the root once, harmlessly.
        publish_connect_child_retry(u64::MAX);
        return arm_nested_retry_shot();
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
    publish_connect_child_retry(deadline);
    delay_timer_program(deadline, DELAY_TIMER_SOURCE_ROOT_CONNECT_CHILD_RETRY)
        && arm_nested_retry_shot()
}

/// A parked turn's child step drives the nested runners, and a time-gated runner polls work
/// whose completion raises no root event: the directory broker's Object Manager ring request,
/// a capture retry (#656). Arm one shot at that runner's own next deadline, so the root wakes
/// and its pass runs the runner. This is a documented gap, like the CONNECT child shot, not a
/// general timer: a due deadline is the current pass's work and arms nothing, and the timer's
/// arrival is ACKed without entering any other source.
unsafe fn arm_nested_retry_shot() -> bool {
    match nested_hosted_file_work_next_deadline(monotonic_time_100ns()) {
        Some(deadline) => delay_timer_program(deadline, DELAY_TIMER_SOURCE_ROOT_NESTED_RETRY),
        None => true,
    }
}

/// A queue claim owns its root turn across every Reply its resumed parent refreshes. Follow
/// only the exact selector that claim's own row yields now; the turn keeps its single
/// retirement watch.
unsafe fn refresh_queued_callback_turn_witness(turn: &mut RootQueuedCallbackTurn) -> bool {
    let retired = turn.owner();
    let Some(current) = crate::driver_launch::queued_callback_refreshed_selector(retired) else {
        return true;
    };
    turn.advance_owner(retired, current).is_ok()
}

/// What the newest queued-callback turn parks on, if it owns a parkable root action: a child
/// it needs, or a restore it may retry. Read-only; `prepare_parked_queued_callback_receive`
/// re-checks under its own witness.
pub(super) unsafe fn queued_callback_turn_wait(
    current: &ParkedTurns,
) -> Option<nt_driver_start::ParkedWait> {
    let turn = current.queued_callbacks.last()?;
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    match crate::driver_launch::queued_callback_root_action()? {
        Action::NeedsChild(selector) if selector == turn.owner() =>
            Some(nt_driver_start::ParkedWait::ChildCall),
        Action::RetryRestore(selector) if selector == turn.owner() =>
            Some(nt_driver_start::ParkedWait::RestoreRetry),
        _ => None,
    }
}

/// Whether the newest queued-callback turn owns a parkable root action.
pub(super) unsafe fn queued_callback_turn_can_park(current: &ParkedTurns) -> bool {
    queued_callback_turn_wait(current).is_some()
}

/// The queued callback's physical parent owns the root until its selected child or restore
/// completes. It programs no retry timer of its own (#382): its child's next Call wakes the
/// root, a lane going idle or a callback settling advances the epochs its wake record compares,
/// and a refused restore is retried after every root event (`settle_queued_fence_before_receive`).
/// Only a time-gated nested runner its child step drives arms that runner's own deadline (#656).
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
        if turn.observe_arrival(owner, nt_driver_start::RootArrival::Timer { now }).is_err() {
            return false;
        }
    }
    arm_nested_retry_shot()
}

/// Synchronize the retained parent stack to the newest exact queue action before the current
/// Call is admitted or returned to ingress. The same queue claim continues its turn under a refreshed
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
    let turn = RootQueuedCallbackTurn::new(permit.0);
    if !crate::driver_launch::watch_queued_callback_root_retirement(permit.0) {
        trace_queued_callback_root_failure("watch-retirement", &current.queued_callbacks, Some(permit));
        return false;
    }
    current.push_queued_callback(turn);
    true
}

pub(super) unsafe fn settle_parked_queued_callback_turn(current: &mut ParkedTurns) -> bool {
    let turns = &mut current.queued_callbacks;
    while let Some(turn) = turns.last() {
        let owner = turn.owner();
        // A quarantined claim keeps its row, pump, Reply and retirement watch, but can no
        // longer own the root: end its turn.
        let retired = crate::driver_launch::queued_callback_root_retired(owner);
        if !retired && !crate::driver_launch::queued_callback_claim_quarantined(owner) { break; }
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
