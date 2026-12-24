//! Exact hosted Call and queue ownership while a delay waits without occupying a worker.
//!
//! CALLS retains the physical Reply and this move-only owner. A copied `TimerCallId` selects
//! a row; neither it nor the queue's due timestamp authorizes a private Call or hosted Reply.

use nt_component_suspension::{
    LiveJobId, LiveJobNoEffect, LiveJobSettlement, ReplyBindingObservation, RootReplyIdentity,
    RootReplySlotState, RootReplySlotTable,
};
use nt_delay_execution::{
    CancelClaim, Deadline, DueClaim, ExecutorWaitReservation, Queue, WaitActivation,
    WaitDiagnostic, Waiter,
};
use core::num::NonZeroU64;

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
    WrongJob,
    WrongSettlement,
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
    queue_identity: NonZeroU64,
}

/// Due entered for one queue generation before a private table job has been bound. CALLS
/// retains this owner through physical preflight and a table no-effect abort; it cannot be
/// selected by another timer scan while the claim is current.
#[must_use = "bind to an exact table job or reoffer after proven no-effect"]
pub struct ClaimedTimerCall<R> {
    parked: ParkedTimerCall<R>,
    claim: DueClaim<TimerCallId<R>>,
}

/// A table-issued proof that a bound private job never entered its Call. The queue claim and
/// hosted owner are checked again before restoring the timer to Waiting.
#[must_use = "consume with the exact claimed timer or retain"]
pub struct TimerUnstartedNoEffect<R> {
    id: TimerCallId<R>,
    claim: DueClaim<TimerCallId<R>>,
    no_effect: LiveJobNoEffect,
}

impl<R: Copy + Eq> TimerUnstartedNoEffect<R> {
    pub fn after_table_abort(
        id: TimerCallId<R>,
        claim: DueClaim<TimerCallId<R>>,
        job: LiveJobId,
        no_effect: LiveJobNoEffect,
    ) -> Result<Self, (TimerCallError, LiveJobNoEffect)> {
        if no_effect.job() != job
            || job.nonce() == 0
            || claim.waiter().owner != id
            || claim.waiter().activation != id.activation
            || !job.origin().matches(
                id.caller.pi, id.caller.process, id.caller.tid, id.caller.badge,
                id.caller.tcb, id.placement.sched_context,
            )
        {
            return Err((TimerCallError::WrongJob, no_effect));
        }
        Ok(Self { id, claim, no_effect })
    }

    /// Return the table's receipt after a refused reoffer, so the caller keeps retaining it.
    pub fn into_table_no_effect(self) -> LiveJobNoEffect {
        self.no_effect
    }
}

/// A due claim bound to one table-issued private job. CALLS must retain this move-only owner
/// through uncertain Call effects and until the exact hosted Reply is acknowledged.
#[must_use = "retain the due job until no-effect reoffer or exact Reply settlement"]
pub struct TimerDueJob<R> {
    parked: ParkedTimerCall<R>,
    claim: DueClaim<TimerCallId<R>>,
    job: LiveJobId,
}

/// A waiting timer row whose exact cancellation has entered. CALLS retains this owner while
/// native Stop or Reply cancellation is refused or uncertain; it cannot be selected for a due
/// worker. Teardown remains requested after a pre-effect refusal, so no reoffer to Waiting is
/// valid. A later attempt may redo only proven pre-effect checks, never an uncertain Stop.
#[must_use = "retain through positive Stop and cancelled Call acknowledgement"]
pub struct TimerCancelJob<R> {
    parked: ParkedTimerCall<R>,
    claim: CancelClaim<TimerCallId<R>>,
}

/// Native has positively stopped and cancelled this exact CALLS admission. A copied timer ID
/// cannot mint this receipt; the unsafe constructor is called only from the physical owner.
#[must_use = "consume with the exact retained timer cancellation job"]
pub struct TimerCancelReceipt<R> {
    id: TimerCallId<R>,
}

impl<R: Copy> TimerCancelReceipt<R> {
    /// # Safety
    /// `stopped` and `cancelled` must be positive effects for this exact retained CALLS row,
    /// its physical TCB, Reply generation, and admission sequence. Neither an uncertain Stop
    /// nor a merely requested cancellation may issue this receipt.
    pub unsafe fn after_checked_native_stop_and_cancel(
        id: TimerCallId<R>, stopped: bool, cancelled: bool,
    ) -> Option<Self> {
        (stopped && cancelled).then_some(Self { id })
    }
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
            owner: id,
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
        let queue_identity = NonZeroU64::new(reservation.queue_identity())
            .expect("issued executor reservation has a queue identity");
        match unsafe { queue.activate_reserved_executor_after_park(reservation, id, id.activation) }
        {
            Ok(waiter) => Ok(ParkedTimerCall { id, waiter, queue_identity }),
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

    /// Whether this row's wait can end now, by deadline or alert.
    pub fn is_due(
        &self,
        queue: &Queue<TimerCallId<R>>,
        now: nt_delay_execution::TimeSnapshot,
    ) -> bool {
        queue.identity() == Some(self.queue_identity) && queue.is_due_exact(self.waiter, now)
    }

    /// End this wait early. It stays parked here until its ordinary due claim.
    pub fn alert(&self, queue: &mut Queue<TimerCallId<R>>) -> bool {
        queue.alert_executor_waiting_exact(self.queue_identity, self.waiter)
    }

    /// Atomically enter only this CALLS owner's due row. A foreign queue with copied fields
    /// cannot claim or strand another wait; a refusal returns the still-parked owner.
    pub fn begin_due_exact(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        now: nt_delay_execution::TimeSnapshot,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
    ) -> Result<ClaimedTimerCall<R>, (TimerCallError, Self)> {
        if !self.matches_retained_fields(replies, observed)
            || observed.binding != ReplyBindingObservation::BoundToTarget
            || queue.identity() != Some(self.queue_identity)
            || queue.waiting_by_sequence(self.waiter.sequence) != Some(self.waiter)
        {
            return Err((TimerCallError::Queue, self));
        }
        let Some(claim) = queue.begin_executor_due_exact(
            self.queue_identity, now, self.waiter,
        ) else {
            return Err((TimerCallError::Queue, self));
        };
        Ok(ClaimedTimerCall { parked: self, claim })
    }

    /// Root keeps receiving after the park, so another hosted Call's Reply may be selected.
    /// Only this owner's own Reply being selected again refuses, as for processor queries.
    fn matches_retained_fields(
        &self,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
    ) -> bool {
        observed.caller == self.id.caller
            && observed.placement == self.id.placement
            && observed.reply == self.id.reply
            && observed.admission_sequence == self.id.admission_sequence
            && observed.selected_reply != self.id.reply.cap()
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
            && queue.identity() == Some(self.queue_identity)
            && queue.due_claim_is_current(claim)
            && claim.waiter() == self.waiter
            && claim.waiter().owner == self.id)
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
            && queue.identity() == Some(self.queue_identity)
            && queue.cancel_claim_is_current(claim)
            && claim.waiter() == self.waiter
            && claim.waiter().owner == self.id)
        .then_some(claim)
    }

    /// Enter only this exact waiting executor row. The returned owner remains in CALLS until
    /// a positive Stop and cancelled Call receipt settles it. A due-entered or foreign row is
    /// left with its original owner; this path cannot invalidate an active due claim.
    pub fn begin_cancel_waiting_exact(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
    ) -> Result<TimerCancelJob<R>, (TimerCallError, Self)> {
        if !self.matches_retained_fields(replies, observed)
            || observed.binding != ReplyBindingObservation::BoundToTarget
            || queue.waiting_by_sequence(self.waiter.sequence) != Some(self.waiter)
        {
            return Err((TimerCallError::Queue, self));
        }
        let Some(claim) = queue.begin_executor_cancel_waiting_exact(
            self.queue_identity, self.waiter,
        ) else {
            return Err((TimerCallError::Queue, self));
        };
        Ok(TimerCancelJob { parked: self, claim })
    }

    /// Bind the exact entered queue claim to a live job already bound by the executor table
    /// to this CALLS row's hosted Reply and physical worker endpoint.
    ///
    /// # Safety
    /// Native must have bound `job` with this exact `id.reply` and revalidated the published
    /// caller, physical placement, Reply generation, and queue claim before private Call entry.
    pub unsafe fn bind_due_job(
        self,
        queue: &Queue<TimerCallId<R>>,
        claim: DueClaim<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
        job: LiveJobId,
    ) -> Result<TimerDueJob<R>, (TimerCallError, Self)> {
        if self.checked_due(queue, claim, replies, observed) != Some(claim) {
            return Err((TimerCallError::Queue, self));
        }
        if job.nonce() == 0
            || !job.origin().matches(
                self.id.caller.pi,
                self.id.caller.process,
                self.id.caller.tid,
                self.id.caller.badge,
                self.id.caller.tcb,
                self.id.placement.sched_context,
            )
        {
            return Err((TimerCallError::WrongJob, self));
        }
        Ok(TimerDueJob {
            parked: self,
            claim,
            job,
        })
    }
}

impl<R: Copy + Eq> ClaimedTimerCall<R> {
    pub const fn id(&self) -> TimerCallId<R> {
        self.parked.id
    }

    pub const fn claim(&self) -> DueClaim<TimerCallId<R>> {
        self.claim
    }

    /// Bind a table-issued job to this retained claim. A refusal returns the move-only claim
    /// to CALLS; it must not silently leave the queue in DueEntered without an owner.
    ///
    /// # Safety
    /// Native must have bound `job` to this exact hosted Reply and physical worker endpoint,
    /// and must retain the table job through a checked no-effect abort or entered terminal.
    pub unsafe fn bind_due_job(
        self,
        queue: &Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
        job: LiveJobId,
    ) -> Result<TimerDueJob<R>, (TimerCallError, Self)> {
        let Self { parked, claim } = self;
        match unsafe { parked.bind_due_job(queue, claim, replies, observed, job) } {
            Ok(due) => Ok(due),
            Err((error, parked)) => Err((error, Self { parked, claim })),
        }
    }

    /// Restore only this unentered attempt after the exact table job returned its move-only
    /// no-effect receipt and a fresh observation still binds the hosted Reply to this CALLS row.
    pub fn reoffer_unstarted_no_effect(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
        receipt: TimerUnstartedNoEffect<R>,
    ) -> Result<ParkedTimerCall<R>, (TimerCallError, Self, TimerUnstartedNoEffect<R>)> {
        if receipt.id != self.parked.id || receipt.claim != self.claim
            || receipt.no_effect.job().nonce() == 0
        {
            return Err((TimerCallError::WrongSettlement, self, receipt));
        }
        if self.parked.checked_due(queue, self.claim, replies, observed) != Some(self.claim)
            || !unsafe { queue.reoffer_executor_due_no_effect(self.claim) }
        {
            return Err((TimerCallError::Queue, self, receipt));
        }
        Ok(self.parked)
    }
}

impl<R: Copy + Eq> TimerCancelJob<R> {
    pub const fn id(&self) -> TimerCallId<R> {
        self.parked.id
    }

    /// Retire the queue row only after a positive native Stop and cancelled Call for the exact
    /// admission. A foreign receipt or stale queue claim returns both owners to CALLS.
    pub fn finish_after_cancel_ack(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        receipt: TimerCancelReceipt<R>,
    ) -> Result<(TimerCallId<R>, Waiter<TimerCallId<R>>),
        (TimerCallError, Self, TimerCancelReceipt<R>)> {
        if receipt.id != self.parked.id {
            return Err((TimerCallError::WrongSettlement, self, receipt));
        }
        if !queue.cancel_claim_is_current(self.claim)
            || self.claim.waiter() != self.parked.waiter
        {
            return Err((TimerCallError::Queue, self, receipt));
        }
        let Some(waiter) = queue.finish_cancel_exact(self.claim, true) else {
            return Err((TimerCallError::Queue, self, receipt));
        };
        Ok((self.parked.id, waiter))
    }
}

impl<R: Copy + Eq> TimerDueJob<R> {
    pub const fn id(&self) -> TimerCallId<R> {
        self.parked.id
    }
    pub const fn job(&self) -> LiveJobId {
        self.job
    }

    /// Words the private timer worker checks against its due request. They select this job's
    /// entered queue row; this owner still holds the claim and the hosted Reply.
    pub fn published_ticket(&self) -> crate::timer_worker_protocol::PublishedTimerTicket {
        let waiter = self.claim.waiter();
        crate::timer_worker_protocol::PublishedTimerTicket::from_words(
            self.job.nonce(),
            self.parked.queue_identity.get(),
            waiter.sequence,
            waiter.activation.thread_generation,
        )
    }

    /// The table's move-only no-effect receipt permits the exact due claim to become waiting
    /// again. Its next due attempt will get a fresh generation, invalidating this claim.
    pub fn reoffer_after_no_effect(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
        no_effect: LiveJobNoEffect,
    ) -> Result<ParkedTimerCall<R>, (TimerCallError, Self, LiveJobNoEffect)> {
        if no_effect.job() != self.job {
            return Err((TimerCallError::WrongJob, self, no_effect));
        }
        if self
            .parked
            .checked_due(queue, self.claim, replies, observed)
            != Some(self.claim)
            || !unsafe { queue.reoffer_executor_due_no_effect(self.claim) }
        {
            return Err((TimerCallError::Queue, self, no_effect));
        }
        Ok(self.parked)
    }

    /// Only the table's one-use settlement for the same job, issued after its checked private
    /// terminal and exact hosted Reply ACK, may retire this queue attempt. A refusal returns
    /// both move-only owners so CALLS retains the uncertain or superseded effect.
    pub fn finish_after_ack(
        self,
        queue: &mut Queue<TimerCallId<R>>,
        replies: &RootReplySlotTable,
        observed: TimerCallObservation<R>,
        settlement: LiveJobSettlement,
    ) -> Result<(TimerCallId<R>, Waiter<TimerCallId<R>>), (TimerCallError, Self, LiveJobSettlement)>
    {
        if settlement.job() != self.job {
            return Err((TimerCallError::WrongSettlement, self, settlement));
        }
        if !self.parked.matches_retained_fields(replies, observed)
            || !queue.due_claim_is_current(self.claim)
            || self.claim.waiter() != self.parked.waiter
        {
            return Err((TimerCallError::Queue, self, settlement));
        }
        let Some(waiter) = queue.finish_due_exact(self.claim, true) else {
            return Err((TimerCallError::Queue, self, settlement));
        };
        Ok((self.parked.id, waiter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_component_suspension::executor_local::{
        PhysicalTcbClaim, PhysicalWorkerEndpointClaim, TcbIdentity,
    };
    use nt_component_suspension::{
        ExactPassiveReceiveProof, ExecutorFaultBinding, ExecutorResume, ExecutorRun, ExecutorTable,
        HostedIngressClaim, IngressReplyObservation, LiveHostedReplySettlementObservation,
        LiveNormalTerminal,
    };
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

    struct TimerJobFixture {
        table: ExecutorTable,
        run: ExecutorRun,
        endpoint: PhysicalWorkerEndpointClaim,
        _tcb: PhysicalTcbClaim,
        _private_owner: RootReplySlotTable,
        _supervisor_owner: RootReplySlotTable,
        private_reply: RootReplyIdentity,
        job: LiveJobId,
    }

    fn timer_job(
        caller: ThreadBinding<()>,
        hosted_owner: &RootReplySlotTable,
        hosted_reply: RootReplyIdentity,
        entered: bool,
    ) -> TimerJobFixture {
        let (mut table, token) = ExecutorTable::try_new(1).unwrap();
        unsafe { table.register(&token) }.unwrap();
        let run = table.resume(token, ExecutorResume::Unrouted).ok().unwrap();
        let tcb = unsafe { PhysicalTcbClaim::new(TcbIdentity::new(0x20, 7), 0x120).unwrap() };
        let mut private_owner = RootReplySlotTable::new(1).unwrap();
        let private_reply = private_owner.insert_used(0x130).unwrap();
        let mut supervisor_owner = RootReplySlotTable::new(1).unwrap();
        let supervisor_reply = supervisor_owner.insert_used(0x140).unwrap();
        let fault = unsafe {
            ExecutorFaultBinding::from_native(run.executor(), &tcb, private_reply, supervisor_reply)
                .unwrap()
        };
        table.bind_fault(&run, fault).unwrap();
        let endpoint = unsafe { PhysicalWorkerEndpointClaim::from_native(&tcb, 0x180, 1).unwrap() };
        let ingress = unsafe {
            HostedIngressClaim::after_checked_native_ingress(
                caller.pi,
                caller.process,
                caller.tid,
                caller.badge,
                caller.tcb,
                placement(caller).sched_context,
                hosted_reply,
            )
            .unwrap()
        };
        let job = table
            .bind_live_job(&run, hosted_owner, hosted_reply, &endpoint, ingress)
            .unwrap();
        if entered {
            table
                .mark_live_job_call_entered(&run, job, hosted_owner, hosted_reply, &endpoint)
                .unwrap();
        }
        TimerJobFixture {
            table,
            run,
            endpoint,
            _tcb: tcb,
            _private_owner: private_owner,
            _supervisor_owner: supervisor_owner,
            private_reply,
            job,
        }
    }

    impl TimerJobFixture {
        fn settle(
            mut self,
            hosted_owner: &RootReplySlotTable,
            hosted_reply: RootReplyIdentity,
        ) -> LiveJobSettlement {
            let executor = self.run.executor();
            let rearm = unsafe {
                ExactPassiveReceiveProof::after_checked_query(
                    executor,
                    &self.endpoint,
                    self.private_reply,
                )
                .unwrap()
            };
            let terminal = unsafe {
                LiveNormalTerminal::acknowledged(self.job, 0, self.private_reply, rearm).unwrap()
            };
            let (token, result) = self
                .table
                .accept_live_terminal(self.run, terminal)
                .ok()
                .unwrap();
            assert_eq!(result, 0);
            let ack = unsafe {
                LiveHostedReplySettlementObservation::after_checked_native_completion(
                    hosted_owner,
                    hosted_reply,
                    IngressReplyObservation::Acknowledged,
                )
                .unwrap()
            };
            self.table
                .observe_live_hosted_reply_settlement(&token, executor, self.job, ack)
                .unwrap()
        }

        fn abort(
            mut self,
            hosted_owner: &RootReplySlotTable,
            hosted_reply: RootReplyIdentity,
        ) -> LiveJobNoEffect {
            unsafe {
                self.table.abort_live_job_before_native(
                    self.run,
                    self.job,
                    hosted_owner,
                    hosted_reply,
                    &self.endpoint,
                )
            }
            .ok()
            .unwrap()
            .1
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
        let due_first = queue.begin_due(now()).unwrap();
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
        let due_second = queue.begin_due(now()).unwrap();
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
        assert_eq!(removed.owner, first_id);
        assert_eq!(queue.len(), 0);
        let next = prepare(&mut queue, &replies, reply, caller(10), 2, 11);
        assert_ne!(first_id, next.id());
        let next = park(next, &mut queue, &replies);
        assert_ne!(removed.sequence, next.waiter().sequence);
        let due = queue.begin_due(now()).unwrap();
        assert_eq!(
            next.checked_due(&queue, due, &replies, observed(next.id())),
            Some(due)
        );
        assert_ne!(due.waiter().owner, first_id);
    }

    #[test]
    fn exact_cancel_supersedes_due_and_reused_slot_cannot_restore_old_claim() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let pending = prepare(&mut queue, &replies, reply, caller(10), 1, 11);
        let parked = park(pending, &mut queue, &replies);
        let due = queue.begin_due(now()).unwrap();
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
        let new_due = queue.begin_due(now()).unwrap();
        assert_eq!(
            replacement.checked_due(&queue, new_due, &replies, observed(replacement.id())),
            Some(new_due)
        );
        assert_eq!(
            parked.checked_due(&queue, new_due, &replies, observed(parked.id())),
            None
        );
    }

    #[test]
    fn due_job_requires_exact_origin_and_move_only_terminal_plus_hosted_ack() {
        let mut replies = RootReplySlotTable::new(2).unwrap();
        let first_reply = replies.insert_used(0x150).unwrap();
        let second_reply = replies.insert_used(0x151).unwrap();
        let mut queue = Queue::new();
        let first = park(
            prepare(&mut queue, &replies, first_reply, caller(10), 1, 11),
            &mut queue,
            &replies,
        );
        let second = park(
            prepare(&mut queue, &replies, second_reply, caller(20), 2, 21),
            &mut queue,
            &replies,
        );
        let first_claim = queue.begin_due(now()).unwrap();
        let second_claim = queue.begin_due(now()).unwrap();
        let first_job = timer_job(caller(10), &replies, first_reply, true);
        let second_job = timer_job(caller(20), &replies, second_reply, true);
        let first_observed = observed(first.id());
        let first = unsafe {
            first.bind_due_job(
                &queue,
                first_claim,
                &replies,
                first_observed,
                second_job.job,
            )
        }
        .err()
        .expect("foreign job cannot take this row")
        .1;
        let due = unsafe {
            first.bind_due_job(&queue, first_claim, &replies, first_observed, first_job.job)
        }
        .ok()
        .unwrap();
        let foreign_settlement = second_job.settle(&replies, second_reply);
        let due_observed = observed(due.id());
        let (error, due, _foreign_settlement) = due
            .finish_after_ack(&mut queue, &replies, due_observed, foreign_settlement)
            .err()
            .expect("another job's acknowledged Reply cannot settle this due claim");
        assert_eq!(error, TimerCallError::WrongSettlement);
        assert!(queue.due_claim_is_current(first_claim));
        assert!(queue.due_claim_is_current(second_claim));
        let settlement = first_job.settle(&replies, first_reply);
        let mut after_ack = observed(due.id());
        after_ack.binding = ReplyBindingObservation::Free;
        let (id, waiter) = due
            .finish_after_ack(&mut queue, &replies, after_ack, settlement)
            .ok()
            .unwrap();
        assert_eq!(id.reply(), first_reply);
        assert_eq!(waiter, first_claim.waiter());
        assert!(!queue.due_claim_is_current(first_claim));
        assert!(queue.due_claim_is_current(second_claim));
        assert_eq!(second.waiter(), second_claim.waiter());
    }

    #[test]
    fn no_effect_job_reoffers_with_new_due_attempt_and_old_claim_stays_stale() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue,
            &replies,
        );
        let first_claim = queue.begin_due(now()).unwrap();
        let job = timer_job(caller(10), &replies, reply, false);
        let parked_observed = observed(parked.id());
        let due =
            unsafe { parked.bind_due_job(&queue, first_claim, &replies, parked_observed, job.job) }
                .ok()
                .unwrap();
        let no_effect = job.abort(&replies, reply);
        let due_observed = observed(due.id());
        let parked = due
            .reoffer_after_no_effect(&mut queue, &replies, due_observed, no_effect)
            .ok()
            .unwrap();
        let next_claim = queue.begin_due(now()).unwrap();
        assert_ne!(first_claim, next_claim);
        assert_eq!(next_claim.waiter(), parked.waiter());
        assert!(!queue.due_claim_is_current(first_claim));
        assert_eq!(queue.finish_due_exact(first_claim, true), None);
        assert!(queue.due_claim_is_current(next_claim));
    }

    #[test]
    fn cancel_entered_after_due_prevents_ack_from_removing_wait() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue,
            &replies,
        );
        let claim = queue.begin_due(now()).unwrap();
        let job = timer_job(caller(10), &replies, reply, true);
        let parked_observed = observed(parked.id());
        let due = unsafe { parked.bind_due_job(&queue, claim, &replies, parked_observed, job.job) }
            .ok()
            .unwrap();
        let cancel = queue.begin_cancel_exact(claim.waiter()).unwrap();
        let settlement = job.settle(&replies, reply);
        let due_observed = observed(due.id());
        let (error, _due, _settlement) = due
            .finish_after_ack(&mut queue, &replies, due_observed, settlement)
            .err()
            .expect("cancellation retains the due owner and ACK receipt");
        assert_eq!(error, TimerCallError::Queue);
        assert!(queue.cancel_claim_is_current(cancel));
        assert!(!queue.due_claim_is_current(claim));
    }

    #[test]
    fn timer_cancel_requires_waiting_row_and_exact_positive_native_ack() {
        let mut replies = RootReplySlotTable::new(2).unwrap();
        let first_reply = replies.insert_used(0x150).unwrap();
        let second_reply = replies.insert_used(0x151).unwrap();
        let mut queue = Queue::new();
        let first = park(
            prepare(&mut queue, &replies, first_reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let second = park(
            prepare(&mut queue, &replies, second_reply, caller(20), 2, 21),
            &mut queue, &replies,
        );
        let first_waiter = first.waiter();
        let second_waiter = second.waiter();
        let first_observed = observed(first.id());
        let first = first.begin_cancel_waiting_exact(
            &mut queue, &replies, first_observed,
        ).ok().unwrap();
        let second_due = queue.begin_due(now()).expect("unrelated row can become due");
        assert_eq!(second_due.waiter(), second_waiter,
            "entered cancellation stays unavailable even when native Stop has no effect");
        assert!(unsafe { TimerCancelReceipt::after_checked_native_stop_and_cancel(
            first.id(), false, true,
        ) }.is_none(), "a refused Stop cannot settle the cancellation");
        assert!(unsafe { TimerCancelReceipt::after_checked_native_stop_and_cancel(
            first.id(), true, false,
        ) }.is_none(), "an uncertain Reply cancellation cannot settle the row");
        let foreign = unsafe { TimerCancelReceipt::after_checked_native_stop_and_cancel(
            second.id(), true, true,
        ) }.unwrap();
        let (error, first, _foreign) = first.finish_after_cancel_ack(&mut queue, foreign)
            .err().expect("foreign Stop/cancel must not retire this timer row");
        assert_eq!(error, TimerCallError::WrongSettlement);
        assert!(queue.waiting_by_sequence(first_waiter.sequence).is_none());
        assert!(queue.due_claim_is_current(second_due));
        let receipt = unsafe { TimerCancelReceipt::after_checked_native_stop_and_cancel(
            first.id(), true, true,
        ) }.unwrap();
        let (id, retired) = first.finish_after_cancel_ack(&mut queue, receipt).ok().unwrap();
        assert_eq!(id.reply(), first_reply);
        assert_eq!(retired, first_waiter);
        assert!(queue.due_claim_is_current(second_due));
    }

    #[test]
    fn due_entered_timer_cannot_be_cancelled_as_a_waiting_row() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let due = queue.begin_due(now()).unwrap();
        let parked_observed = observed(parked.id());
        let (error, parked) = parked.begin_cancel_waiting_exact(
            &mut queue, &replies, parked_observed,
        ).err().expect("entered due must retain its exact worker path");
        assert_eq!(error, TimerCallError::Queue);
        assert!(queue.due_claim_is_current(due));
        assert_eq!(parked.waiter(), due.waiter());
    }

    #[test]
    fn claimed_timer_bind_refusal_keeps_exact_due_row_and_reply_owned() {
        let mut replies = RootReplySlotTable::new(2).unwrap();
        let first_reply = replies.insert_used(0x150).unwrap();
        let second_reply = replies.insert_used(0x151).unwrap();
        let mut queue = Queue::new();
        let first = park(
            prepare(&mut queue, &replies, first_reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let second = park(
            prepare(&mut queue, &replies, second_reply, caller(20), 2, 21),
            &mut queue, &replies,
        );
        let first_id = first.id();
        let claim = first.begin_due_exact(&mut queue, now(), &replies, observed(first_id))
            .ok().expect("exact first parked Call becomes a retained claim");
        let first_due = claim.claim();
        let foreign_job = timer_job(caller(20), &replies, second_reply, false);
        let (error, claim) = unsafe {
            claim.bind_due_job(&queue, &replies, observed(first_id), foreign_job.job)
        }.err().expect("foreign table job cannot take the entered claim");
        assert_eq!(error, TimerCallError::WrongJob);
        assert_eq!(claim.id(), first_id);
        assert!(queue.due_claim_is_current(first_due));
        assert_eq!(replies.state(first_reply), Ok(RootReplySlotState::Used));
        assert_eq!(queue.waiting_by_sequence(second.waiter().sequence), Some(second.waiter()));
    }

    #[test]
    fn alerted_timer_is_due_before_its_deadline_on_its_own_queue_only() {
        let early = TimeSnapshot { monotonic_100ns: 0, ..now() };
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        assert!(!parked.is_due(&queue, early));
        assert!(!parked.alert(&mut Queue::new()));
        assert!(!parked.is_due(&queue, early));
        assert!(parked.alert(&mut queue));
        assert!(parked.is_due(&queue, early));
        assert!(parked.begin_due_exact(&mut queue, early, &replies, observed(id)).is_ok());
    }

    #[test]
    fn claimed_timer_unstarted_no_effect_reoffers_with_new_attempt() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        let original = claimed.claim();
        let job = timer_job(caller(10), &replies, reply, false);
        let job_id = job.job;
        let table_no_effect = job.abort(&replies, reply);
        let no_effect = TimerUnstartedNoEffect::after_table_abort(
            id, original, job_id, table_no_effect,
        ).expect("table proved no private Call entered for this hosted owner");
        let parked = claimed.reoffer_unstarted_no_effect(
            &mut queue, &replies, observed(id), no_effect,
        ).ok().unwrap();
        assert_eq!(queue.waiting_by_sequence(parked.waiter().sequence), Some(parked.waiter()));
        let next = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        assert_ne!(original, next.claim(), "the reoffered attempt spends a generation");
        assert!(!queue.due_claim_is_current(original));
        assert_eq!(queue.finish_due_exact(original, true), None);
        assert!(queue.due_claim_is_current(next.claim()));
    }

    #[test]
    fn foreign_queue_and_foreign_no_effect_receipt_cannot_reoffer_timer() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        let mut foreign_queue = Queue::new();
        let (error, parked) = parked.begin_due_exact(
            &mut foreign_queue, now(), &replies, observed(id),
        ).err().expect("a copied waiter cannot claim another queue");
        assert_eq!(error, TimerCallError::Queue);
        assert_eq!(foreign_queue.len(), 0);
        let foreign_parked = park(
            prepare(&mut foreign_queue, &replies, reply, caller(10), 1, 11),
            &mut foreign_queue, &replies,
        );
        // A copied owner ID can match when the same admission fields are supplied; the
        // queue identity still keeps the two generations distinct.
        assert_eq!(foreign_parked.id(), id);
        let foreign_claimed = foreign_parked.begin_due_exact(
            &mut foreign_queue, now(), &replies, observed(id),
        ).ok().unwrap();
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        let exact = claimed.claim();
        let job = timer_job(caller(10), &replies, reply, false);
        let job_id = job.job;
        let table_no_effect = job.abort(&replies, reply);
        let foreign = TimerUnstartedNoEffect::after_table_abort(
            id, foreign_claimed.claim(), job_id, table_no_effect,
        ).expect("table no-effect is bound to the foreign queue's copied claim");
        let (error, claimed, _foreign) = claimed.reoffer_unstarted_no_effect(
            &mut queue, &replies, observed(id), foreign,
        ).err().expect("foreign receipt must retain the entered owner");
        assert_eq!(error, TimerCallError::WrongSettlement);
        assert!(queue.due_claim_is_current(exact));
        assert_eq!(claimed.claim(), exact);
    }

    #[test]
    fn entered_or_uncertain_private_call_cannot_restore_claim_as_no_effect() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        let exact = claimed.claim();
        let mut job = timer_job(caller(10), &replies, reply, true);
        let due = unsafe { claimed.bind_due_job(&queue, &replies, observed(id), job.job) }
            .ok().unwrap();
        assert!(unsafe { job.table.abort_live_job_before_native(
            job.run, job.job, &replies, reply, &job.endpoint,
        ) }.is_err(), "entered private Call cannot be undone as a no-effect job");
        assert_eq!(due.id(), id);
        assert!(queue.due_claim_is_current(exact));
        assert_eq!(replies.state(reply), Ok(RootReplySlotState::Used));
    }

    #[test]
    fn deferred_timer_sequence_binds_table_job_before_claim_and_reoffers_refusal() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        let waiter = parked.waiter();
        let job = timer_job(caller(10), &replies, reply, false);
        assert_eq!(queue.waiting_by_sequence(waiter.sequence), Some(waiter),
            "binding the table job has no queue effect");
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        let original = claimed.claim();
        let mut selected = observed(id);
        selected.selected_reply = reply.cap();
        let (error, claimed) = unsafe { claimed.bind_due_job(&queue, &replies, selected, job.job) }
            .err().expect("pre-native refusal keeps the claimed owner");
        assert_eq!(error, TimerCallError::Queue);
        assert!(queue.due_claim_is_current(original));
        let job_id = job.job;
        let table_no_effect = job.abort(&replies, reply);
        let receipt = TimerUnstartedNoEffect::after_table_abort(
            id, original, job_id, table_no_effect,
        ).expect("table proved the private Call never entered");
        let parked = claimed.reoffer_unstarted_no_effect(&mut queue, &replies, observed(id), receipt)
            .ok().unwrap();
        assert_eq!(queue.waiting_by_sequence(waiter.sequence), Some(waiter));
        assert!(!queue.due_claim_is_current(original));
        assert_eq!(replies.state(reply), Ok(RootReplySlotState::Used));

        let retry = timer_job(caller(10), &replies, reply, false);
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        assert_ne!(claimed.claim(), original);
        let due = unsafe { claimed.bind_due_job(&queue, &replies, observed(id), retry.job) }
            .ok().unwrap();
        assert_eq!(due.job(), retry.job);
    }

    /// Root keeps receiving after a park, so another hosted Call's Reply is normally
    /// selected at maintenance. Only this owner's own Reply being selected refuses.
    #[test]
    fn deferred_timer_transitions_admit_another_selected_reply_but_not_their_own() {
        let mut replies = RootReplySlotTable::new(2).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let other = replies.insert_used(0x151).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        let mut own = observed(id);
        own.selected_reply = reply.cap();
        let (error, parked) = parked.begin_due_exact(&mut queue, now(), &replies, own)
            .err().expect("this owner's own selected Reply is not parked");
        assert_eq!(error, TimerCallError::Queue);
        let mut newer = observed(id);
        newer.selected_reply = other.cap();
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, newer)
            .ok().expect("a newer Call's selected Reply does not block this timer");
        let job = timer_job(caller(10), &replies, reply, true);
        let due = unsafe { claimed.bind_due_job(&queue, &replies, newer, job.job) }
            .ok().expect("bind under a newer selected Reply");
        let settlement = job.settle(&replies, reply);
        due.finish_after_ack(&mut queue, &replies, newer, settlement)
            .ok().expect("settle under a newer selected Reply");
    }

    #[test]
    fn deferred_timer_published_ticket_names_bound_job_and_entered_queue_row() {
        let mut replies = RootReplySlotTable::new(1).unwrap();
        let reply = replies.insert_used(0x150).unwrap();
        let mut queue = Queue::new();
        let parked = park(
            prepare(&mut queue, &replies, reply, caller(10), 1, 11),
            &mut queue, &replies,
        );
        let id = parked.id();
        let sequence = parked.waiter().sequence;
        let job = timer_job(caller(10), &replies, reply, false);
        let claimed = parked.begin_due_exact(&mut queue, now(), &replies, observed(id))
            .ok().unwrap();
        let due = unsafe { claimed.bind_due_job(&queue, &replies, observed(id), job.job) }
            .ok().unwrap();
        let ticket = due.published_ticket();
        assert!(ticket.valid());
        assert_eq!(ticket, crate::timer_worker_protocol::PublishedTimerTicket::from_words(
            job.job.nonce(), queue.identity().unwrap().get(), sequence, 11,
        ));
    }
}
