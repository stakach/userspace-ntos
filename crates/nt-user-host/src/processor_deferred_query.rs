//! Move-only ownership of a processor-number Call parked before a private worker effect.
//!
//! The native adapter retains the physical caller and hosted Reply. This model prevents a
//! transient admission or placement refusal from becoming a status-shaped ULONG result.

use nt_component_suspension::{
    LiveJobId, LiveJobNoEffect, RootReplyIdentity, RootReplySlotState, RootReplySlotTable,
};

use crate::thread_binding::ThreadBinding;
use crate::thread_physical_placement::{PlacementError, PlacementIdentity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeferredProcessorError {
    WrongIdentity,
    WrongReply,
    WrongIngress,
    ReplyStillSelected,
    WrongJob,
    WorkerUnavailable,
    CancelUncertain,
    Placement(PlacementError),
}

/// One exact hosted Call whose Reply has been parked without entering a private worker Call.
/// Dropping this value does not release the native Reply or its physical caller.
#[must_use = "redrive against the exact caller or retain the hosted Reply"]
#[derive(Debug)]
pub struct DeferredProcessorQuery<R> {
    caller: ThreadBinding<R>,
    placement: PlacementIdentity,
    reply: RootReplyIdentity,
    admission_sequence: u64,
}

/// Store this in the existing CALLS row before changing the root Reply selector. No allocation
/// or new owner lookup is needed after native park; a refused park returns this same value.
#[must_use = "finish an exact park or cancel its proven no-effect refusal"]
#[derive(Debug)]
pub struct PreparedProcessorQuery<R> {
    candidate: DeferredProcessorQuery<R>,
}

/// A single checked attempt for one table-issued job. It cannot be cloned or redriven twice.
#[must_use = "enter the private Call or return it with an exact no-effect receipt"]
#[derive(Debug)]
pub struct ReadyProcessorQuery<R> {
    deferred: DeferredProcessorQuery<R>,
    job: LiveJobId,
    core: u8,
}

/// A parked Call whose exact caller is being physically stopped. This state has no worker
/// redrive method; an uncertain Stop retains it until the native owner settles or retires.
#[must_use = "retain until exact physical Stop and hosted Call cancellation acknowledge"]
#[derive(Debug)]
pub struct CancellingProcessorQuery<R> {
    deferred: DeferredProcessorQuery<R>,
}

impl<R: Copy + Eq> PreparedProcessorQuery<R> {
    /// # Safety
    /// Root checked the physical Reply binding to `caller.tcb` and retains the published
    /// runtime, TCB and SC. The existing CALLS row must retain this value before native park.
    pub unsafe fn prepare_exact_hosted(
        caller: ThreadBinding<R>,
        published: ThreadBinding<R>,
        placement: PlacementIdentity,
        replies: &RootReplySlotTable,
        reply: RootReplyIdentity,
        admission_sequence: u64,
        main_selector: u64,
    ) -> Result<Self, DeferredProcessorError> {
        if caller != published || !caller.process.is_valid() || caller.tid == 0 || caller.tcb <= 1
            || placement.process != caller.process || placement.tid != caller.tid
            || placement.tcb != caller.tcb || placement.sched_context <= 1
        {
            return Err(DeferredProcessorError::WrongIdentity);
        }
        if reply.cap() == 0 || replies.state(reply) != Ok(RootReplySlotState::Used) {
            return Err(DeferredProcessorError::WrongReply);
        }
        if admission_sequence == 0 {
            return Err(DeferredProcessorError::WrongIngress);
        }
        if main_selector != reply.cap() {
            return Err(DeferredProcessorError::ReplyStillSelected);
        }
        Ok(Self { candidate: DeferredProcessorQuery {
            caller, placement, reply, admission_sequence,
        } })
    }

    /// Positive native park made the main selector zero while the old Reply stays Used.
    pub fn after_checked_native_park(
        self,
        replies: &RootReplySlotTable,
        main_selector: u64,
    ) -> Result<DeferredProcessorQuery<R>, (DeferredProcessorError, Self)> {
        if main_selector != 0 {
            return Err((DeferredProcessorError::ReplyStillSelected, self));
        }
        if replies.state(self.candidate.reply) != Ok(RootReplySlotState::Used) {
            return Err((DeferredProcessorError::WrongReply, self));
        }
        Ok(self.candidate)
    }

    /// A refused park may discard prepared intent only while the original selector and Used
    /// Reply are both unchanged. An uncertain park leaves this move-only value retained.
    pub fn cancel_no_effect(
        self,
        replies: &RootReplySlotTable,
        main_selector: u64,
    ) -> Result<(), (DeferredProcessorError, Self)> {
        if main_selector != self.candidate.reply.cap() {
            return Err((DeferredProcessorError::ReplyStillSelected, self));
        }
        if replies.state(self.candidate.reply) != Ok(RootReplySlotState::Used) {
            return Err((DeferredProcessorError::WrongReply, self));
        }
        Ok(())
    }
}

impl<R: Copy + Eq> DeferredProcessorQuery<R> {
    pub fn caller(&self) -> ThreadBinding<R> { self.caller }
    pub fn placement(&self) -> PlacementIdentity { self.placement }
    pub fn reply(&self) -> RootReplyIdentity { self.reply }
    pub fn admission_sequence(&self) -> u64 { self.admission_sequence }

    /// Begin cancellation only for the same published caller and original hosted Reply.
    pub fn begin_cancel(
        self,
        published: ThreadBinding<R>,
        placement: PlacementIdentity,
        replies: &RootReplySlotTable,
        reply: RootReplyIdentity,
        admission_sequence: u64,
        main_selector: u64,
    ) -> Result<CancellingProcessorQuery<R>, (DeferredProcessorError, Self)> {
        if self.caller != published || self.placement != placement {
            return Err((DeferredProcessorError::WrongIdentity, self));
        }
        if self.reply != reply || replies.state(reply) != Ok(RootReplySlotState::Used) {
            return Err((DeferredProcessorError::WrongReply, self));
        }
        if self.admission_sequence != admission_sequence {
            return Err((DeferredProcessorError::WrongIngress, self));
        }
        if main_selector == self.reply.cap() {
            return Err((DeferredProcessorError::ReplyStillSelected, self));
        }
        Ok(CancellingProcessorQuery { deferred: self })
    }

    /// An unavailable worker or unresolved placement returns the same owner for a later
    /// transition-driven attempt. Only a known core and matching table job yield one permit.
    pub fn redrive_once(
        self,
        published: ThreadBinding<R>,
        placement: PlacementIdentity,
        replies: &RootReplySlotTable,
        reply: RootReplyIdentity,
        admission_sequence: u64,
        main_selector: u64,
        job: Option<LiveJobId>,
        core: Result<u8, PlacementError>,
    ) -> Result<ReadyProcessorQuery<R>, (DeferredProcessorError, Self)> {
        if self.caller != published || self.placement != placement {
            return Err((DeferredProcessorError::WrongIdentity, self));
        }
        if self.reply != reply || replies.state(reply) != Ok(RootReplySlotState::Used) {
            return Err((DeferredProcessorError::WrongReply, self));
        }
        if self.admission_sequence != admission_sequence {
            return Err((DeferredProcessorError::WrongIngress, self));
        }
        // A newer, unrelated Call may now own main. Selecting this old Reply again would
        // permit a duplicate delivery of the parked processor request.
        if main_selector == self.reply.cap() {
            return Err((DeferredProcessorError::ReplyStillSelected, self));
        }
        let Some(job) = job else {
            return Err((DeferredProcessorError::WorkerUnavailable, self));
        };
        if !job.origin().matches(self.caller.pi, self.caller.process, self.caller.tid,
            self.caller.badge, self.caller.tcb, self.placement.sched_context)
        {
            return Err((DeferredProcessorError::WrongJob, self));
        }
        let core = match core {
            Ok(core) => core,
            Err(error) => return Err((DeferredProcessorError::Placement(error), self)),
        };
        Ok(ReadyProcessorQuery { deferred: self, job, core })
    }
}

impl<R: Copy + Eq> CancellingProcessorQuery<R> {
    pub fn reply(&self) -> RootReplyIdentity { self.deferred.reply }

    /// # Safety
    /// `stopped` must come from a positive Stop acknowledgement for this exact physical TCB,
    /// and `cancelled` from checked cancellation of this exact hosted admission and Reply.
    /// An attempted or uncertain effect cannot release the owner.
    pub unsafe fn after_checked_native_cancel(
        self,
        stopped: bool,
        cancelled: bool,
    ) -> Result<(), (DeferredProcessorError, Self)> {
        if !stopped || !cancelled {
            return Err((DeferredProcessorError::CancelUncertain, self));
        }
        Ok(())
    }
}

impl<R: Copy + Eq> ReadyProcessorQuery<R> {
    pub fn job(&self) -> LiveJobId { self.job }
    pub fn core(&self) -> u8 { self.core }
    pub fn reply(&self) -> RootReplyIdentity { self.deferred.reply }

    /// The table's move-only receipt proves this exact job never entered a native Call.
    pub fn defer_no_effect(
        self,
        no_effect: LiveJobNoEffect,
    ) -> Result<DeferredProcessorQuery<R>, (DeferredProcessorError, Self, LiveJobNoEffect)> {
        if no_effect.job() != self.job {
            return Err((DeferredProcessorError::WrongJob, self, no_effect));
        }
        Ok(self.deferred)
    }
}
