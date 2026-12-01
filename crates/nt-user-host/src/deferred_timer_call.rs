//! Exact hosted Call and queue ownership while a delay waits without occupying a worker.
//!
//! CALLS retains the physical Reply and this move-only owner. A copied `TimerCallId` selects
//! a row; neither it nor the queue's due timestamp authorizes a private Call or hosted Reply.

use nt_component_suspension::{
    ReplyBindingObservation, RootReplyIdentity, RootReplySlotState, RootReplySlotTable,
};
use nt_delay_execution::{
    CancelClaim, Deadline, DueClaim, ExecutorWaitReservation, Queue, WaitActivation,
    WaitDiagnostic, WaitOwner, Waiter,
};

use crate::thread_binding::ThreadBinding;
use crate::thread_physical_placement::PlacementIdentity;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerCallId<R> {
    caller: ThreadBinding<R>,
    placement: PlacementIdentity,
    reply: RootReplyIdentity,
    admission_sequence: u64,
    activation: WaitActivation,
}

impl<R: Copy> TimerCallId<R> {
    pub const fn caller(self) -> ThreadBinding<R> {
        self.caller
    }
    pub const fn placement(self) -> PlacementIdentity {
        self.placement
    }
    pub const fn reply(self) -> RootReplyIdentity {
        self.reply
    }
    pub const fn admission_sequence(self) -> u64 {
        self.admission_sequence
    }
    pub const fn activation(self) -> WaitActivation {
        self.activation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerCallError {
    WrongCaller,
    WrongReply,
    WrongActivation,
    WrongSelector,
    Queue,
}

/// Minted only after the exact root park returned success and the original hosted Reply stayed
/// bound to its physical caller. The native adapter must retain the CALLS row that holds `id`.
#[must_use = "activate only the reservation owned by this checked CALLS park"]
pub struct TimerReplyParkReceipt<R> {
    id: TimerCallId<R>,
}

impl<R: Copy + Eq> TimerReplyParkReceipt<R> {
    /// # Safety
    /// `RootReplyPark::try_commit` must have returned `Ok(())` for this exact CALLS row.
    /// `binding` must come from a fresh physical query of `id`'s Reply and TCB after that park;
    /// the Reply and published runtime remain retained until terminal or cancellation.
    pub unsafe fn after_checked_native_commit(
        id: TimerCallId<R>,
        replies: &RootReplySlotTable,
        selected_reply: u64,
        binding: ReplyBindingObservation,
    ) -> Option<Self> {
        (selected_reply == 0
            && binding == ReplyBindingObservation::BoundToTarget
            && replies.state(id.reply) == Ok(RootReplySlotState::Used))
        .then_some(Self { id })
    }
}

/// Fresh physical observations of the same CALLS row before entering due or cancellation.
/// Copied fields by themselves are never Reply or worker authority.
#[derive(Clone, Copy)]
pub struct TimerCallObservation<R> {
    pub caller: ThreadBinding<R>,
    pub placement: PlacementIdentity,
    pub reply: RootReplyIdentity,
    pub admission_sequence: u64,
    pub selected_reply: u64,
    pub binding: ReplyBindingObservation,
}

/// Must be stored in the exact CALLS row before detaching the root Reply selector.
#[must_use = "retain in CALLS until checked park or proven no-effect rollback"]
pub struct PreparedTimerCall<R> {
    id: TimerCallId<R>,
    reservation: ExecutorWaitReservation<TimerCallId<R>>,
}

/// The root Reply and queue row remain retained while any number of delays wait. The slot-2
/// worker is free to process other due requests; this owner does not borrow its live job.
#[must_use = "settle the exact hosted Reply and queue claim or retain for cancellation"]
pub struct ParkedTimerCall<R> {
    id: TimerCallId<R>,
    waiter: Waiter<TimerCallId<R>>,
}

impl<R: Copy + Eq> PreparedTimerCall<R> {
    /// Prepare all fallible storage before the native root Reply park. This is only a memory
    /// reservation; the caller must publish this move-only value in CALLS before that effect.
    pub fn prepare(
        caller: ThreadBinding<R>,
        published: ThreadBinding<R>,
        placement: PlacementIdentity,
        replies: &RootReplySlotTable,
        reply: RootReplyIdentity,
        admission_sequence: u64,
        selected_reply: u64,
        activation: WaitActivation,
        queue: &mut Queue<TimerCallId<R>>,
        deadline: Deadline,
        diagnostic: Option<WaitDiagnostic>,
    ) -> Result<Self, TimerCallError> {
        if caller != published
            || !caller.process.is_valid()
            || caller.tid == 0
            || caller.tcb <= 1
            || placement.process != caller.process
            || placement.tid != caller.tid
            || placement.tcb != caller.tcb
            || placement.sched_context <= 1
            || admission_sequence == 0
        {
            return Err(TimerCallError::WrongCaller);
        }
        if activation.process != caller.process || activation.thread_generation == 0 {
            return Err(TimerCallError::WrongActivation);
        }
        if reply.cap() == 0 || replies.state(reply) != Ok(RootReplySlotState::Used) {
            return Err(TimerCallError::WrongReply);
        }
        if selected_reply != reply.cap() {
            return Err(TimerCallError::WrongSelector);
        }
        let id = TimerCallId {
            caller,
            placement,
            reply,
            admission_sequence,
            activation,
        };
        let waiter = Waiter {
            deadline,
            sequence: 0,
            owner: WaitOwner::Executor(id),
            thread_id: caller.tid,
            badge: caller.badge,
            activation,
            observation: diagnostic,
        };
        let reservation = queue
            .reserve_executor_wait(waiter)
            .map_err(|_| TimerCallError::Queue)?;
        Ok(Self { id, reservation })
    }

    pub const fn id(&self) -> TimerCallId<R> {
        self.id
    }

    /// Convert the reserved row only after the exact native park receipt. A refusal returns
    /// this owner; it never drops the reserved row or Reply.
    pub fn after_checked_reply_park(
        self,
        receipt: TimerReplyParkReceipt<R>,
        queue: &mut Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        selected_reply: u64,
    ) -> Result<ParkedTimerCall<R>, (TimerCallError, Self)> {
        if receipt.id != self.id {
            return Err((TimerCallError::WrongCaller, self));
        }
        if selected_reply != 0 {
            return Err((TimerCallError::WrongSelector, self));
        }
        if replies.state(self.id.reply) != Ok(RootReplySlotState::Used) {
            return Err((TimerCallError::WrongReply, self));
        }
        let Self { id, reservation } = self;
        match unsafe { queue.activate_reserved_executor_after_park(reservation, id, id.activation) }
        {
            Ok(waiter) => Ok(ParkedTimerCall { id, waiter }),
            Err(reservation) => Err((TimerCallError::Queue, Self { id, reservation })),
        }
    }

    /// Roll back only when the root Reply park and all private Calls are proven to have had
    /// no effect. The queue sequence remains spent and cannot alias a replacement.
    ///
    /// # Safety
    /// The original Reply must still be selected and bound to this CALLS row; no worker Call,
    /// timer wake or hosted Reply send may have entered.
    pub unsafe fn abort_no_effect(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        selected_reply: u64,
        binding: ReplyBindingObservation,
    ) -> Result<Waiter<TimerCallId<R>>, (TimerCallError, Self)> {
        if selected_reply != self.id.reply.cap()
            || replies.state(self.id.reply) != Ok(RootReplySlotState::Used)
            || binding != ReplyBindingObservation::BoundToTarget
        {
            return Err((TimerCallError::WrongSelector, self));
        }
        let Self { id, reservation } = self;
        match unsafe { queue.remove_reserved_executor_no_effect(reservation, id, id.activation) } {
            Ok(waiter) => Ok(waiter),
            Err(reservation) => Err((TimerCallError::Queue, Self { id, reservation })),
        }
    }
}

impl<R: Copy + Eq> ParkedTimerCall<R> {
    pub const fn id(&self) -> TimerCallId<R> {
        self.id
    }
    pub const fn waiter(&self) -> Waiter<TimerCallId<R>> {
        self.waiter
    }

    fn matches_retained_fields(
        &self,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
    ) -> bool {
        observed.caller == self.id.caller
            && observed.placement == self.id.placement
            && observed.reply == self.id.reply
            && observed.admission_sequence == self.id.admission_sequence
            && observed.selected_reply == 0
            && replies.state(self.id.reply) == Ok(RootReplySlotState::Used)
    }

    /// Checks admission to a due Call only. The claim does not authorize hosted Reply or queue
    /// settlement; those require an exact worker terminal and Reply effect receipt.
    pub fn checked_due(
        &self,
        queue: &Queue<TimerCallId<R>>,
        claim: DueClaim<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
    ) -> Option<DueClaim<TimerCallId<R>>> {
        (self.matches_retained_fields(replies, observed)
            && observed.binding == ReplyBindingObservation::BoundToTarget
            && queue.due_claim_is_current(claim)
            && claim.waiter() == self.waiter
            && claim.waiter().owner == WaitOwner::Executor(self.id))
        .then_some(claim)
    }

    /// Checks admission to cancellation only. The claim does not authorize hosted Reply or queue
    /// settlement; those require an exact cancellation terminal and Reply effect receipt.
    pub fn checked_cancel(
        &self,
        queue: &Queue<TimerCallId<R>>,
        claim: CancelClaim<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
    ) -> Option<CancelClaim<TimerCallId<R>>> {
        (self.matches_retained_fields(replies, observed)
            && observed.binding == ReplyBindingObservation::BoundToTarget
            && queue.cancel_claim_is_current(claim)
            && claim.waiter() == self.waiter
            && claim.waiter().owner == WaitOwner::Executor(self.id))
        .then_some(claim)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_delay_execution::TimeSnapshot;
    use nt_types::{ProcessGeneration, ProcessIdentity};

    fn caller(tid: u64) -> ThreadBinding<()> {
        ThreadBinding {
            pi: 3,
            process: ProcessIdentity {
                pid: 42,
                generation: ProcessGeneration::Hosted(7),
            },
            tid,
            badge: tid + 100,
            role: (),
            tcb: tid + 0x100,
            reservations: None,
        }
    }

    fn placement(caller: ThreadBinding<()>) -> PlacementIdentity {
        PlacementIdentity {
            process: caller.process,
            tid: caller.tid,
            tcb: caller.tcb,
            sched_context: caller.tcb + 0x100,
        }
    }

    fn activation(caller: ThreadBinding<()>, generation: u64) -> WaitActivation {
        WaitActivation {
            process: caller.process,
            thread_generation: generation,
        }
    }

    fn prepare(
        queue: &mut Queue<TimerCallId<()>>,
        replies: &RootReplySlotTable,
        reply: RootReplyIdentity,
        caller: ThreadBinding<()>,
        admission: u64,
        generation: u64,
    ) -> PreparedTimerCall<()> {
        PreparedTimerCall::prepare(
            caller,
            caller,
            placement(caller),
            replies,
            reply,
            admission,
            reply.cap(),
            activation(caller, generation),
            queue,
            Deadline::Relative {
                monotonic_100ns: 200,
            },
            None,
        )
        .ok()
        .expect("exact CALLS reservation")
    }

    fn now() -> TimeSnapshot {
        TimeSnapshot {
            monotonic_100ns: 200,
            system_time_100ns: 1000,
            clock_generation: 0,
        }
    }

    fn receipt(id: TimerCallId<()>, replies: &RootReplySlotTable) -> TimerReplyParkReceipt<()> {
        // The fixture models a positive native RootReplyPark::try_commit followed by a fresh
        // physical query of the same Reply and TCB. The constructor still checks both receipts.
        unsafe {
            TimerReplyParkReceipt::after_checked_native_commit(
                id,
                replies,
                0,
                ReplyBindingObservation::BoundToTarget,
            )
        }
        .expect("checked park receipt")
    }

    fn park(
        prepared: PreparedTimerCall<()>,
        queue: &mut Queue<TimerCallId<()>>,
        replies: &RootReplySlotTable,
    ) -> ParkedTimerCall<()> {
        let proof = receipt(prepared.id(), replies);
        prepared
            .after_checked_reply_park(proof, queue, replies, 0)
            .ok()
            .unwrap()
    }

    fn observed(id: TimerCallId<()>) -> TimerCallObservation<()> {
        TimerCallObservation {
            caller: id.caller(),
            placement: id.placement(),
            reply: id.reply(),
            admission_sequence: id.admission_sequence(),
            selected_reply: 0,
            binding: ReplyBindingObservation::BoundToTarget,
        }
    }

    #[test]
    fn two_parked_calls_are_due_without_occupying_a_worker_job() {
        let mut replies = RootReplySlotTable::new(2).unwrap();
        let first_reply = replies.insert_used(0x150).unwrap();
        let second_reply = replies.insert_used(0x151).unwrap();
        let mut queue = Queue::new();
        let first = prepare(&mut queue, &replies, first_reply, caller(10), 1, 11);
        let second = prepare(&mut queue, &replies, second_reply, caller(20), 2, 21);
        assert_eq!(
            queue.next_deadline(now()),
            None,
            "reserved rows are not timer-visible"
        );
        let first = park(first, &mut queue, &replies);
        let second = park(second, &mut queue, &replies);
        assert_eq!(queue.next_deadline(now()), Some(200));
        let due_first = queue.begin_executor_due(now()).unwrap();
        assert_eq!(
            first.checked_due(&queue, due_first, &replies, observed(first.id())),
            Some(due_first)
        );
        assert_eq!(
            second.checked_due(&queue, due_first, &replies, observed(second.id())),
            None
        );
        let mut drifted = observed(first.id());
        drifted.placement.sched_context += 1;
        assert_eq!(
            first.checked_due(&queue, due_first, &replies, drifted),
            None
        );
        let mut alien_binding = observed(first.id());
        alien_binding.binding = ReplyBindingObservation::BoundElsewhere;
        assert_eq!(
            first.checked_due(&queue, due_first, &replies, alien_binding),
            None
        );
        let mut wrong_generation = observed(first.id());
        wrong_generation.admission_sequence += 1;
        assert_eq!(
            first.checked_due(&queue, due_first, &replies, wrong_generation),
            None
        );
        let mut foreign_replies = RootReplySlotTable::new(1).unwrap();
        let foreign_reply = foreign_replies
            .insert_used(first.id().reply().cap())
            .unwrap();
        let mut reused_cap = observed(first.id());
        reused_cap.reply = foreign_reply;
        assert_eq!(
            first.checked_due(&queue, due_first, &replies, reused_cap),
            None
        );
        let due_second = queue.begin_executor_due(now()).unwrap();
        assert_eq!(
            second.checked_due(&queue, due_second, &replies, observed(second.id())),
            Some(due_second)
        );
        assert_eq!(
            first.checked_due(&queue, due_second, &replies, observed(first.id())),
            None
        );
        assert_eq!(
            replies.state(first.id().reply()),
            Ok(RootReplySlotState::Used)
        );
        assert_eq!(
            replies.state(second.id().reply()),
            Ok(RootReplySlotState::Used)
        );
    }

    #[test]
    fn admission_rejects_foreign_reply_caller_and_activation_before_reserving() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut foreign_replies = RootReplySlotTable::new(1).unwrap();
        let foreign = foreign_replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let c = caller(10);
        let deadline = Deadline::Relative {
            monotonic_100ns: 200,
        };
        let make = |queue: &mut Queue<TimerCallId<()>>, published, selected, activation| {
            PreparedTimerCall::prepare(
                c,
                published,
                placement(c),
                &replies,
                reply,
                1,
                selected,
                activation,
                queue,
                deadline,
                None,
            )
            .err()
            .expect("refused before reserve")
        };
        assert_eq!(
            make(&mut queue, caller(11), reply.cap(), activation(c, 11)),
            TimerCallError::WrongCaller
        );
        assert_eq!(
            make(&mut queue, c, reply.cap(), activation(c, 0)),
            TimerCallError::WrongActivation
        );
        assert_eq!(
            make(&mut queue, c, 0, activation(c, 11)),
            TimerCallError::WrongSelector
        );
        assert_eq!(
            PreparedTimerCall::prepare(
                c,
                c,
                placement(c),
                &replies,
                foreign,
                1,
                foreign.cap(),
                activation(c, 11),
                &mut queue,
                deadline,
                None
            )
            .err(),
            Some(TimerCallError::WrongReply)
        );
        assert_eq!(queue.len(), 0);
    }

    #[test]
    fn no_effect_abort_spends_sequence_and_uncertain_park_retains_row() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let first = prepare(&mut queue, &replies, reply, caller(10), 1, 11);
        let first_id = first.id();
        assert!(
            unsafe {
                TimerReplyParkReceipt::after_checked_native_commit(
                    first_id,
                    &replies,
                    0,
                    ReplyBindingObservation::BoundElsewhere,
                )
            }
            .is_none()
        );
        let proof = receipt(first.id(), &replies);
        let first = first
            .after_checked_reply_park(proof, &mut queue, &replies, 0x151)
            .err()
            .expect("another selected Reply is not this park")
            .1;
        let first = unsafe {
            first.abort_no_effect(
                &mut queue,
                &replies,
                0,
                ReplyBindingObservation::BoundToTarget,
            )
        }
        .err()
        .expect("detached selector cannot certify no effect")
        .1;
        let first = unsafe {
            first.abort_no_effect(
                &mut queue,
                &replies,
                reply.cap(),
                ReplyBindingObservation::BoundElsewhere,
            )
        }
        .err()
        .expect("foreign physical binding cannot certify no effect")
        .1;
        let removed = unsafe {
            first.abort_no_effect(
                &mut queue,
                &replies,
                reply.cap(),
                ReplyBindingObservation::BoundToTarget,
            )
        }
        .ok()
        .unwrap();
        assert_eq!(removed.owner, WaitOwner::Executor(first_id));
        assert_eq!(queue.len(), 0);
        let next = prepare(&mut queue, &replies, reply, caller(10), 2, 11);
        assert_ne!(first_id, next.id());
        let next = park(next, &mut queue, &replies);
        assert_ne!(removed.sequence, next.waiter().sequence);
        let due = queue.begin_executor_due(now()).unwrap();
        assert_eq!(
            next.checked_due(&queue, due, &replies, observed(next.id())),
            Some(due)
        );
        assert_ne!(due.waiter().owner, WaitOwner::Executor(first_id));
    }

    #[test]
    fn exact_cancel_supersedes_due_and_reused_slot_cannot_restore_old_claim() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let pending = prepare(&mut queue, &replies, reply, caller(10), 1, 11);
        let parked = park(pending, &mut queue, &replies);
        let due = queue.begin_executor_due(now()).unwrap();
        assert_eq!(
            parked.checked_due(&queue, due, &replies, observed(parked.id())),
            Some(due)
        );
        let cancel = queue.begin_cancel_exact(due.waiter()).unwrap();
        assert_eq!(
            parked.checked_due(&queue, due, &replies, observed(parked.id())),
            None
        );
        assert_eq!(
            parked.checked_cancel(&queue, cancel, &replies, observed(parked.id())),
            Some(cancel)
        );
        let mut changed_thread = observed(parked.id());
        changed_thread.caller.process.generation = ProcessGeneration::Hosted(8);
        assert_eq!(
            parked.checked_cancel(&queue, cancel, &replies, changed_thread),
            None
        );
        assert_eq!(queue.finish_due_exact(due, true), None);
        assert_eq!(
            queue.finish_cancel_exact(cancel, true),
            Some(parked.waiter())
        );
        let pending = prepare(&mut queue, &replies, reply, caller(10), 2, 12);
        let replacement = park(pending, &mut queue, &replies);
        let new_due = queue.begin_executor_due(now()).unwrap();
        assert_eq!(
            replacement.checked_due(&queue, new_due, &replies, observed(replacement.id())),
            Some(new_due)
        );
        assert_eq!(
            parked.checked_due(&queue, new_due, &replies, observed(parked.id())),
            None
        );
    }
}
