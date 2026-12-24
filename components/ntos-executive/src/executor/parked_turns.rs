//! The root's parked turns (issue #382, item B): one owner for the AddDevice turn and the
//! queued-callback turns, their wake record and the fences they raise.
//!
//! [`ParkedTurns`] lives in the service loop's state and is the only writer. Code without that
//! state (nested provider pumps, timer collection, admission gates) reads what the owner
//! publishes through [`parked_turn_snapshot`]. The published words sit in the executor-local
//! block, so this directory holds no static of its own.
//!
//! A parked turn wakes on events (#382 step D). Endpoint messages and IRQs wake the root
//! directly. Progress the root makes itself while a turn is parked (a lane going idle, a queued
//! callback retiring or being quarantined, a provider completing an IRP) advances an exact epoch.
//! The wake record snapshots the epochs where a pass parks its turn, after the pass's own work,
//! and compares them before every parked receive; a spent START budget does
//! the same. Either makes that receive poll, and an empty poll ends the turn with
//! `Turn::Rescan`: a selection pass with no message. A CONNECT pump's empty child observation
//! under AddDevice waits on the identity of its decision's inputs (#652): a child becoming
//! ready, a nested child parked, or File admission being released.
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
use crate::executor::{local, root_scheduling_witness, ParkedTurnPublisher, RootSchedulingWitness};

/// A queued-callback turn is its queue claim's exact selector. Like the AddDevice turn, an
/// unrelated Call runs or returns to its own row (#382), and the parked provider's lane
/// admission refuses one aimed at that provider.
pub(super) type QueuedCallbackSelector = crate::driver_launch::QueuedCallbackSelector;

/// A copy of the published parked-turn state. It grants no authority over either turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParkedTurnSnapshot {
    /// An AddDevice turn is parked on the root.
    pub(crate) add_device_exclusive: bool,
    /// A root-owned queued callback is physically retained while its selected child is absent.
    pub(crate) queued_callback_exclusive: bool,
}

pub(crate) fn parked_turn_snapshot() -> ParkedTurnSnapshot {
    let signals = local().parked_turns;
    ParkedTurnSnapshot {
        add_device_exclusive: signals.add_device_exclusive(),
        queued_callback_exclusive: signals.queued_callback_exclusive(),
    }
}

/// The exact epochs a parked turn's wake record compares.
unsafe fn wake_epochs() -> nt_driver_start::WakeEpochs {
    let (callback_retired, callback_quarantined) =
        crate::driver_launch::queued_callback_settlement_epochs();
    nt_driver_start::WakeEpochs {
        lane_idle: crate::spawn_hosts::shared_ingress::owner::runtime::lane_idle_epoch(),
        callback_retired,
        callback_quarantined,
        completion: crate::driver_launch::io_manager_mut().completion_sequence(),
        file_blocked: crate::driver_launch::file_row_block_epoch(),
        connect_quarantined: crate::driver_launch::connect_row_quarantine_epoch(),
        local_child: nt_driver_start::local_child_identity(local_child_inputs()),
        member_released: crate::executor::member_release_epoch(),
    }
}

/// One batch drive's standing toward the parked AddDevice turn (#658). Every batch drive
/// enters one; `turn_owner` is true only for the flat-root AddDevice phase's drive, which
/// drives only the turn owner's batch. Dropping it restores the enclosing drive's standing,
/// so a batch a nested pump drives inside the owner's drive is not the owner.
#[must_use = "the standing lasts only while the drive holds it"]
pub(crate) struct StartAdmissionDrive {
    publisher: ParkedTurnPublisher,
    enclosing: bool,
}

impl StartAdmissionDrive {
    pub(crate) fn enter(root: &RootSchedulingWitness, turn_owner: bool) -> Self {
        let publisher = ParkedTurnPublisher::for_root(root);
        let enclosing = publisher.swap_add_device_owner_drive(turn_owner);
        Self { publisher, enclosing }
    }
}

impl Drop for StartAdmissionDrive {
    fn drop(&mut self) {
        self.publisher.restore_add_device_owner_drive(self.enclosing);
    }
}

/// Root's witness for work only root may do: a START batch drive and its admission decision
/// (#382 step 2c). Another executor reaching one is a protocol violation, not a service
/// failure: no status is invented for the caller. The executor stops at once with a named
/// receipt, and a pool member's fault supervisor then ends its turn while every Call it held
/// stays retained. Making this a root-required yield is #692.
pub(crate) fn require_root(site: &'static [u8]) -> RootSchedulingWitness {
    if let Some(root) = root_scheduling_witness() {
        return root;
    }
    print_str(b"[executor-turn] root-required site=");
    print_str(site);
    print_str(b"\n");
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}

/// The root's one decision whether an unentered StartDevice is dispatched now (#658). While
/// an AddDevice turn is parked, only the turn owner's drive starts a devnode. While a queued
/// callback is held, no drive does (#850). A deferred START stays unentered in its batch, and
/// the end of what held it redrives it.
pub(crate) fn start_device_admission(
    root: &RootSchedulingWitness,
) -> nt_driver_start::StartDeviceAdmission {
    let signals = local().parked_turns;
    let admission = nt_driver_start::start_device_admission(
        signals.add_device_exclusive(),
        signals.add_device_owner_drive(),
        queued_callback_held(),
    );
    if admission == nt_driver_start::StartDeviceAdmission::AfterParkedTurn {
        ParkedTurnPublisher::for_root(root).defer_start();
    }
    admission
}

/// A queued callback is unsettled, or its fence outlives it.
fn queued_callback_held() -> bool {
    local().parked_turns.queued_callback_exclusive()
        || unsafe { crate::driver_launch::unsettled_queued_callback() }
}

/// Nothing parked on the root keeps a START unentered.
fn starts_released() -> bool {
    !local().parked_turns.add_device_exclusive() && !queued_callback_held()
}

/// Whether a deferred START is admissible again: work ready now.
pub(super) fn deferred_start_ready() -> bool {
    local().parked_turns.start_deferred() && starts_released()
}

/// Consume the wake of a deferred START, once nothing holds it back.
/// The root then redrives its batches before it waits for another event.
pub(super) fn take_deferred_start_wake(turns: &ParkedTurns) -> bool {
    starts_released() && turns.publisher.take_start_deferred()
}

/// One prepared receive belongs to this exact File entry parent. Fence the
/// receipt before an uncertain physical notification ACK can enter.
#[derive(Clone, Copy)]
enum FileEntryReceiveState {
    Armed(crate::driver_launch::GenericFileEntryWaitSelector),
    Fenced(crate::driver_launch::GenericFileEntryWaitSelector),
}

/// The root's parked turns. Every change to a turn, its wake record or a fence goes through
/// here.
pub(super) struct ParkedTurns {
    /// The AddDevice turn: its exact batch reservation. A Call received while it is parked runs
    /// or is deferred to its own ingress row like any other (#420).
    add_device: Option<RootAddDeviceOwner>,
    /// Newest last. Each turn is one queue claim's exact physical parent.
    queued_callbacks: Vec<QueuedCallbackSelector>,
    file_entry_receive: Option<FileEntryReceiveState>,
    wake: nt_driver_start::ParkedTurnWake,
    /// The last parked receive polled and found nothing: the next turn is a selection pass
    /// with no message.
    rescan: bool,
    /// Polls taken, for the bounded receipt.
    wakes: u64,
    /// The due root-polled owners the last parked receive saw (#656).
    due_owners: nt_driver_start::DueOwnerGuard,
    /// Root's writer of the published signals: this owner is built on root.
    publisher: ParkedTurnPublisher,
}

impl ParkedTurns {
    pub(super) const fn new(publisher: ParkedTurnPublisher) -> Self {
        Self {
            publisher,
            add_device: None,
            queued_callbacks: Vec::new(),
            file_entry_receive: None,
            wake: nt_driver_start::ParkedTurnWake::new(),
            rescan: false,
            wakes: 0,
            due_owners: nt_driver_start::DueOwnerGuard::new(),
        }
    }

    pub(super) fn file_entry_receive_pending(&self) -> bool {
        self.file_entry_receive.is_some()
    }

    pub(super) fn file_entry_receive_token(&self) -> Option<u64> {
        match self.file_entry_receive {
            Some(FileEntryReceiveState::Armed(selector)) => Some(selector.token()),
            _ => None,
        }
    }

    pub(super) unsafe fn queued_zw_wait_receive_scope(&self)
        -> Result<Option<crate::executive_ingress::ReceiveScope>, ()>
    {
        if self.add_device.is_some() { return Ok(None); }
        let Some(selector) = self.queued_callback_top() else { return Ok(None); };
        crate::driver_launch::queued_zw_wait_receive_scope(selector)
    }

    /// A no-message readiness result keeps the same root owner; the normal
    /// selection pass still owns all Reply reconciliation/restore effects.
    pub(super) unsafe fn retained_zw_wait_receipt_exact(
        &self, scope: crate::executive_ingress::ReceiveScope,
    ) -> bool {
        use crate::executive_ingress::ReceiveScope;
        use crate::driver_launch::GenericFileEntryReceiveScope as Scope;
        match scope {
            ReceiveScope::FileEntryZwWait(token) =>
                self.add_device.is_none() && self.queued_callbacks.is_empty()
                    && matches!(self.file_entry_receive,
                        Some(FileEntryReceiveState::Armed(selector))
                            if selector.token() == token
                                && crate::driver_launch::generic_file_entry_receive_scope()
                                    == Scope::Exact(selector)),
            ReceiveScope::QueuedZwWait(_) | ReceiveScope::QueuedFileEntryZwWait { .. } =>
                self.file_entry_receive.is_none() && self.queued_zw_wait_receive_scope() == Ok(Some(scope)),
            _ => false,
        }
    }

    /// Consume one received event against the exact File-owned receipt. A
    /// changed owner, or a failed physical ACK, keeps an explicit fence; a
    /// later invocation cannot mistake it for a new unconsumed notification.
    pub(super) unsafe fn consume_file_entry_receive_event(
        &mut self, badge: u64, rescan: bool,
    ) -> Result<Option<bool>, nt_status::NtStatus> {
        use crate::driver_launch::GenericFileEntryReceiveScope as Scope;
        let Some(receipt) = self.file_entry_receive else { return Ok(None); };
        let FileEntryReceiveState::Armed(selector) = receipt else {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        };
        if self.add_device.is_some() || !self.queued_callbacks.is_empty()
            || crate::driver_launch::generic_file_entry_receive_scope() != Scope::Exact(selector)
        {
            self.file_entry_receive = Some(FileEntryReceiveState::Fenced(selector));
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        let notification = !rescan &&
            (badge_has_delay_timer(badge) || hosted_irq_lines_from_badge(badge) != 0);
        if notification {
            self.file_entry_receive = Some(FileEntryReceiveState::Fenced(selector));
            ack_parked_file_entry_notification(badge)?;
            // IRQ handling may have changed a physical owner. Do not turn a
            // consumed notification into permission for a foreign File receive.
            if crate::driver_launch::generic_file_entry_receive_scope() != Scope::Exact(selector) {
                return Err(nt_status::NtStatus::DEVICE_BUSY);
            }
        }
        self.file_entry_receive = None;
        Ok(Some(notification))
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

    /// Whether the root's next receive may block. A parked turn, or a settlement owner held
    /// with no turn parked (#382 S3d), polls instead when an epoch advanced since its pass
    /// parked, its budget left work, or `ready` holds work it has not polled for (#656); each
    /// poll consumes its cause. With nothing held, root-owned settlement work may still poll.
    pub(super) unsafe fn receive_blocks(&mut self, ready: nt_driver_start::ReadyNow) -> bool {
        let hold = if self.add_device.is_some() || !self.queued_callbacks.is_empty() {
            Some(nt_driver_start::RootHold::Turn)
        } else {
            held_settlement_owner().map(nt_driver_start::RootHold::Owner)
        };
        if !nt_driver_start::wake_record_consulted(hold, ready) {
            self.wake.forget_ready();
            return true;
        }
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

    /// The parked AddDevice's owner.
    pub(super) fn add_device(&self) -> Option<RootAddDeviceOwner> {
        self.add_device
    }

    pub(super) fn queued_callbacks(&self) -> &[QueuedCallbackSelector] {
        &self.queued_callbacks
    }

    /// The newest queued-callback turn's owner.
    pub(super) fn queued_callback_top(&self) -> Option<QueuedCallbackSelector> {
        self.queued_callbacks.last().copied()
    }

    /// A serviced notification may resume this parent and park the same claim under a new
    /// Reply. Reselect only that claim's exact current action before the caller grants any
    /// notification credit or runs scheduler service. A different top or claim is a refusal.
    pub(super) unsafe fn refresh_queued_callback_after_notification(
        &mut self,
        expected: QueuedCallbackSelector,
    ) -> Option<ParkedRootQueuedCallbackPermit> {
        if self.queued_callback_top() != Some(expected) { return None; }
        let permit = ParkedRootQueuedCallbackPermit::retained()?;
        if !permit.is_exact() || !(permit.0 == expected || permit.0.refreshes(expected)) {
            return None;
        }
        *self.queued_callbacks.last_mut()? = permit.0;
        Some(permit)
    }

    /// Park the root on `owner`'s AddDevice. The caller has checked that no turn is held.
    pub(super) fn install_add_device(&mut self, owner: RootAddDeviceOwner) {
        self.add_device = Some(owner);
        self.publish_add_device();
    }

    fn publish_add_device(&self) {
        self.publisher.set_add_device_exclusive(self.add_device.is_some());
    }

    fn push_queued_callback(&mut self, turn: QueuedCallbackSelector) {
        self.queued_callbacks.push(turn);
        self.publisher.set_queued_callback_exclusive(true);
    }
}

/// Count a Call a parked queued-callback turn admitted (#382). The total saturates; its receipt
/// is bounded to the first eight admissions, then powers of two.
pub(super) fn note_queued_callback_turn_admission(turns: &ParkedTurns) {
    let admitted = turns.publisher.note_queued_callback_admitted();
    if admitted > 8 && !admitted.is_power_of_two() { return; }
    print_str(b"[queued-callback-turn] admitted=");
    print_u64(admitted);
    print_str(b"\n");
}

/// No callback is unsettled and no turn is left: the callback no longer owns the root.
fn lower_queued_callback_fence(publisher: &ParkedTurnPublisher) {
    publisher.set_queued_callback_exclusive(false);
}

/// End the root's exclusive AddDevice turn for `owner`, or name the exit reason.
pub(super) unsafe fn release_root_add_device_turn(
    current: &mut ParkedTurns,
    owner: RootAddDeviceOwner,
) -> Result<(), &'static [u8]> {
    use nt_driver_start::{root_add_device_stop_action as action, RootAddDeviceStop as Stop};
    // Only the same reservation ends the turn; another one leaves it in place.
    if current.add_device != Some(owner) {
        debug_assert_eq!(action(Stop::Settle), nt_driver_start::RootAddDeviceStopAction::Terminal);
        return Err(b"add-device-settle");
    }
    current.add_device = None;
    current.publish_add_device();
    Ok(())
}

/// A parked AddDevice wakes on a message, its wake record or a root-polled owner's deadline,
/// a CONNECT pump's empty child observation included (#652). Its receive arms from the root's
/// registry of polled owners (#656). A timer arrival is ACKed into the turn, never delivered to
/// an owner whose callback could write this retained bank. Nested pump ticks are ACKed there too.
pub(super) unsafe fn prepare_parked_add_device_receive(
    current: &mut ParkedTurns,
    handler: &ExecNtHandler,
) -> bool {
    if current.add_device.is_none() { return false; }
    let pending = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
    if pending != 0 {
        PUMP_TIMER_TICKS_DRAINED.fetch_add(pending, Ordering::Relaxed);
    }
    arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners))
}

/// A turn whose queued fence settled to `Retained` waits on its owner's native completion,
/// which arrives on the root's endpoint. Its receive still arms the root's polled owners.
pub(super) unsafe fn prepare_parked_retained_receive(
    current: &mut ParkedTurns,
    handler: &ExecNtHandler,
) -> bool {
    // A service-owned wait can return with a new physical Reply while its queue claim
    // still owns this turn. The retained receive must not carry the old witness into
    // the notification path; only that claim's authenticated replacement may follow it.
    if current.queued_callbacks.last_mut()
        .is_some_and(|turn| !refresh_queued_callback_turn_witness(turn))
    {
        return false;
    }
    arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners))
}

/// A nonqueued Hook File with an exact retained Zw wait owns this receive
/// boundary. Keep that owner even after the child's Reply is ACKed, when no
/// Parked-only timer remains. A candidate with unproved custody fences ingress.
pub(super) unsafe fn prepare_parked_file_entry_receive(
    current: &mut ParkedTurns,
    handler: &ExecNtHandler,
) -> Option<bool> {
    use crate::driver_launch::GenericFileEntryReceiveScope as Scope;
    if current.file_entry_receive.is_some() { return Some(false); }
    if current.add_device.is_some() || !current.queued_callbacks.is_empty() {
        return None;
    }
    let selector = match crate::driver_launch::generic_file_entry_receive_scope() {
        Scope::Absent => return None,
        Scope::Fenced => return Some(false),
        Scope::Exact(selector) => selector,
    };
    current.file_entry_receive = Some(FileEntryReceiveState::Armed(selector));
    let prepared = arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners));
    if !prepared {
        current.file_entry_receive = Some(FileEntryReceiveState::Fenced(selector));
    }
    Some(prepared)
}

/// A queue claim owns its root turn across every Reply its resumed parent refreshes. Follow
/// only the exact selector that claim's own row yields now; the turn keeps its single
/// retirement watch.
unsafe fn refresh_queued_callback_turn_witness(turn: &mut QueuedCallbackSelector) -> bool {
    let retired = *turn;
    let Some(current) = crate::driver_launch::queued_callback_refreshed_selector(retired) else {
        return true;
    };
    // Only a changed witness of the same claim continues the turn.
    if !current.refreshes(retired) { return false; }
    *turn = current;
    true
}

/// The notification credit belongs to the queue claim and its current physical Reply.
/// Refresh only that claim's authenticated witness before a timer or IRQ can credit it;
/// a different claim, a resuming row, or a missing action is not permission to transfer
/// the received notification.
pub(super) unsafe fn queued_callback_notification_owner(
    current: &mut ParkedTurns,
) -> Option<QueuedCallbackSelector> {
    let turn = current.queued_callbacks.last_mut()?;
    if !refresh_queued_callback_turn_witness(turn) {
        return None;
    }
    let owner = *turn;
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    match crate::driver_launch::queued_callback_root_action() {
        Some(Action::NeedsChild(selected) | Action::ResumeRecordedStep(selected)
            | Action::RetryRestore(selected) | Action::ServiceOwnedWait(selected))
            if selected == owner => Some(owner),
        _ => None,
    }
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
        Action::NeedsChild(selector) if selector == *turn =>
            Some(nt_driver_start::ParkedWait::ChildCall),
        Action::RetryRestore(selector) if selector == *turn =>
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
/// Its receive arms the root's polled owners, whose work raises no root event (#656).
pub(super) unsafe fn prepare_parked_queued_callback_receive(
    current: &mut ParkedTurns,
    handler: &ExecNtHandler,
) -> bool {
    let Some(turn) = current.queued_callbacks.last_mut() else { return false };
    if !refresh_queued_callback_turn_witness(turn) { return false; }
    let owner = *turn;
    use crate::driver_launch::QueuedCallbackRootAction as Action;
    if !matches!(crate::driver_launch::queued_callback_root_action(),
        Some(Action::NeedsChild(selector) | Action::RetryRestore(selector))
            if selector == owner)
    { return false; }
    // Nested pump ticks are already ACKed; the turn has no deadline for them to consume.
    let pending = DELAY_TIMER_TICKS_PENDING.swap(0, Ordering::AcqRel);
    PUMP_TIMER_TICKS_DRAINED.fetch_add(pending, Ordering::Relaxed);
    arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners))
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
    if current.queued_callbacks.last().is_some_and(|turn| *turn == permit.0) { return true; }
    if current.queued_callbacks.last().is_some_and(|turn|
        !crate::driver_launch::queued_callback_newer_root_child(*turn, permit.0))
    {
        trace_queued_callback_root_failure("not-newer-child", &current.queued_callbacks, Some(permit));
        return false;
    }
    if current.queued_callbacks.try_reserve(1).is_err() {
        trace_queued_callback_root_failure("reserve", &current.queued_callbacks, Some(permit));
        return false;
    }
    if !crate::driver_launch::watch_queued_callback_root_retirement(permit.0) {
        trace_queued_callback_root_failure("watch-retirement", &current.queued_callbacks, Some(permit));
        return false;
    }
    current.push_queued_callback(permit.0);
    true
}

pub(super) unsafe fn settle_parked_queued_callback_turn(current: &mut ParkedTurns) -> bool {
    let turns = &mut current.queued_callbacks;
    while let Some(&owner) = turns.last() {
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
    }
    if !crate::driver_launch::unsettled_queued_callback() {
        if !turns.is_empty() {
            trace_queued_callback_root_failure("orphaned-turn", turns, None);
            return false;
        }
        lower_queued_callback_fence(&current.publisher);
    }
    true
}
