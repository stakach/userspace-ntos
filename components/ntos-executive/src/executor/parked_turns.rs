//! The root's parked turns (issue #382, item B): one owner for the AddDevice turn, its wake
//! record and the fence it raises.
//!
//! [`ParkedTurns`] lives in the service loop's state and is the only writer. Code without that
//! state (nested provider pumps, timer collection, admission gates) reads what the owner
//! publishes through [`parked_turn_snapshot`]. The published words sit in the executor-local
//! block, so this directory holds no static of its own.
//!
//! A parked turn wakes on events (#382 step D). Endpoint messages and IRQs wake the root
//! directly. Progress the root makes itself while a turn is parked (a lane going idle, a
//! provider completing an IRP) advances an exact epoch.
//! The wake record snapshots the epochs where a pass parks its turn, after the pass's own work,
//! and compares them before every parked receive; a spent START budget does
//! the same. Either makes that receive poll, and an empty poll ends the turn with
//! `Turn::Rescan`: a selection pass with no message. A CONNECT pump's empty child observation
//! under AddDevice waits on the identity of its decision's inputs (#652): a child becoming
//! ready, a nested child parked, or File admission being released.
//!
//! The AddDevice fence is derived: it is up exactly while the owner holds the AddDevice turn.
//! The owner also decides StartDevice admission under that fence ([`start_device_admission`]).
//!
//! This file is declared from `service_sec_image.rs`, like the other hoisted loop files.

use super::*;
use crate::executor::{local, root_scheduling_witness, ParkedTurnPublisher, RootSchedulingWitness};

/// A copy of the published parked-turn state. It grants no authority over the turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParkedTurnSnapshot {
    /// An AddDevice turn is parked on the root.
    pub(crate) add_device_exclusive: bool,
}

pub(crate) fn parked_turn_snapshot() -> ParkedTurnSnapshot {
    let signals = local().parked_turns;
    ParkedTurnSnapshot {
        add_device_exclusive: signals.add_device_exclusive(),
    }
}

/// The exact epochs a parked turn's wake record compares.
unsafe fn wake_epochs() -> nt_driver_start::WakeEpochs {
    nt_driver_start::WakeEpochs {
        lane_idle: crate::spawn_hosts::shared_ingress::owner::runtime::lane_idle_epoch(),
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
/// an AddDevice turn is parked, only the turn owner's drive starts a devnode. A deferred START
/// stays unentered in its batch, and the end of the turn redrives it.
pub(crate) fn start_device_admission(
    root: &RootSchedulingWitness,
) -> nt_driver_start::StartDeviceAdmission {
    let signals = local().parked_turns;
    let admission = nt_driver_start::start_device_admission(
        signals.add_device_exclusive(),
        signals.add_device_owner_drive(),
    );
    if admission == nt_driver_start::StartDeviceAdmission::AfterParkedTurn {
        ParkedTurnPublisher::for_root(root).defer_start();
    }
    admission
}

/// Nothing parked on the root keeps a START unentered.
fn starts_released() -> bool {
    !local().parked_turns.add_device_exclusive()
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

/// The root's parked turns. Every change to a turn, its wake record or its fence goes through
/// here.
pub(super) struct ParkedTurns {
    /// The AddDevice turn: its exact batch reservation. A Call received while it is parked runs
    /// or is deferred to its own ingress row like any other (#420).
    add_device: Option<RootAddDeviceOwner>,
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

    /// A no-message readiness result keeps the same root owner; the normal
    /// selection pass still owns all Reply reconciliation/restore effects.
    pub(super) unsafe fn retained_zw_wait_receipt_exact(
        &self, scope: crate::executive_ingress::ReceiveScope,
    ) -> bool {
        use crate::executive_ingress::ReceiveScope;
        use crate::driver_launch::GenericFileEntryReceiveScope as Scope;
        match scope {
            ReceiveScope::FileEntryZwWait(token) =>
                self.add_device.is_none()
                    && matches!(self.file_entry_receive,
                        Some(FileEntryReceiveState::Armed(selector))
                            if selector.token() == token
                                && crate::driver_launch::generic_file_entry_receive_scope()
                                    == Scope::Exact(selector)),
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
        if self.add_device.is_some()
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
        let hold = if self.add_device.is_some() {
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

    /// Park the root on `owner`'s AddDevice. The caller has checked that no turn is held.
    pub(super) fn install_add_device(&mut self, owner: RootAddDeviceOwner) {
        self.add_device = Some(owner);
        self.publish_add_device();
    }

    fn publish_add_device(&self) {
        self.publisher.set_add_device_exclusive(self.add_device.is_some());
    }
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

/// A Hook File with an exact retained Zw wait owns this receive
/// boundary. Keep that owner even after the child's Reply is ACKed, when no
/// Parked-only timer remains. A candidate with unproved custody fences ingress.
pub(super) unsafe fn prepare_parked_file_entry_receive(
    current: &mut ParkedTurns,
    handler: &ExecNtHandler,
) -> Option<bool> {
    use crate::driver_launch::GenericFileEntryReceiveScope as Scope;
    if current.file_entry_receive.is_some() { return Some(false); }
    if current.add_device.is_some() { return None; }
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
