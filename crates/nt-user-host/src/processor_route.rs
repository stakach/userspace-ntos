//! Exact, move-only placement read for the first production executor syscall route.
//!
//! Root checks the hosted caller against the published runtime before lending the read. The
//! worker sees only the immutable loan and job identity. The loan stays pinned until the executor
//! table proves both its private terminal/rearm and the hosted Reply owner's completion.

use nt_component_suspension::{LiveJobId, LiveJobNoEffect, LiveJobSettlement};

use crate::thread_binding::ThreadBinding;
use crate::thread_physical_placement::{
    checked_processor_query_result, PlacementError, PlacementIdentity, PlacementReadLoan,
    PlacementReadOwner,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessorRouteError {
    WrongIdentity,
    WrongJob,
    Placement(PlacementError),
}

/// This is the only authority a live worker needs for `NtGetCurrentProcessorNumber`.
/// It cannot mutate placement or release the hosted Reply.
#[must_use = "settle after the hosted Reply or retain after an uncertain effect"]
#[derive(Debug)]
pub struct ProcessorReadRoute {
    loan: PlacementReadLoan,
    placement: PlacementIdentity,
    job: LiveJobId,
    core: u8,
}

impl ProcessorReadRoute {
    pub fn job(&self) -> LiveJobId { self.job }

    /// Check the original move-only loan against its retained physical owner and live job.
    /// A copied binding, placement, or nonce cannot attest an active route.
    pub fn matches_retained_owner<R: Copy + Eq>(
        &self,
        owner: &PlacementReadOwner,
        caller: ThreadBinding<R>,
        placement: PlacementIdentity,
        job: LiveJobId,
    ) -> bool {
        self.placement == placement
            && self.job == job
            && job.origin().matches(caller.pi, caller.process, caller.tid,
                caller.badge, caller.tcb, placement.sched_context)
            && owner.owns_active_loan(&self.loan, placement, job.nonce())
    }

    /// Root must call this after binding the exact live job and while holding the published
    /// runtime and its physical TCB/SC. `worker_placement` is the identity sent with the Call.
    ///
    /// # Safety
    /// The owner, runtime row, TCB and SC remain retained until the route is settled or
    /// explicitly quarantined. Root serializes placement mutation while the worker can read.
    pub unsafe fn acquire<R: Copy + Eq>(
        owner: &mut PlacementReadOwner,
        caller: ThreadBinding<R>,
        published: ThreadBinding<R>,
        published_placement: PlacementIdentity,
        worker_placement: PlacementIdentity,
        job: LiveJobId,
    ) -> Result<Self, ProcessorRouteError> {
        if caller != published
            || !published.process.is_valid()
            || published.tid == 0
            || published.tcb <= 1
            || published_placement != worker_placement
            || published_placement.process != published.process
            || published_placement.tid != published.tid
            || published_placement.tcb != published.tcb
            || published_placement.sched_context <= 1
            || !job.origin().matches(
                published.pi,
                published.process,
                published.tid,
                published.badge,
                published.tcb,
                published_placement.sched_context,
            )
        {
            return Err(ProcessorRouteError::WrongIdentity);
        }
        // Root alone mutates this placement owner. A pending physical transition cannot
        // produce a processor number and must not enter the private worker Call.
        let core = owner.current_core(published_placement)
            .map_err(ProcessorRouteError::Placement)?;
        let loan = unsafe { owner.acquire(published_placement, job.nonce()) }
            .map_err(ProcessorRouteError::Placement)?;
        Ok(Self {
            loan,
            placement: published_placement,
            job,
            core,
        })
    }

    /// The worker reads its own exact loan and checks that root's admitted core stayed stable.
    pub fn result(&self) -> Result<u32, PlacementError> {
        checked_processor_query_result(self.core,
            self.loan.current_core(self.placement, self.job.nonce()))
    }

    /// Return the loan before a worker Call has entered the kernel. The hosted Reply stays with
    /// its original owner and must be answered or retained separately.
    ///
    pub fn cancel_before_native(
        self,
        owner: &mut PlacementReadOwner,
        no_effect: LiveJobNoEffect,
    ) -> Result<LiveJobNoEffect, (ProcessorRouteError, Self, LiveJobNoEffect)> {
        if no_effect.job() != self.job {
            return Err((ProcessorRouteError::WrongJob, self, no_effect));
        }
        let Self { loan, placement, job, core } = self;
        // SAFETY: the move-only receipt can only follow an exact table abort before native Call.
        match unsafe { owner.cancel_no_effects(loan, placement, job.nonce()) } {
            Ok(()) => Ok(no_effect),
            Err((error, loan)) => Err((
                ProcessorRouteError::Placement(error),
                Self { loan, placement, job, core },
                no_effect,
            )),
        }
    }

    /// A private worker terminal alone is insufficient. This proof can only be issued after
    /// the exact hosted Reply was settled against the table's live job record.
    pub fn settle_checked_normal(
        self,
        owner: &mut PlacementReadOwner,
        settlement: LiveJobSettlement,
    ) -> Result<(), (ProcessorRouteError, Self, LiveJobSettlement)> {
        if settlement.job() != self.job {
            return Err((ProcessorRouteError::WrongJob, self, settlement));
        }
        let Self { loan, placement, job, core } = self;
        // SAFETY: the table-issued move-only proof is available only after exact normal terminal,
        // next-receive proof, and Reply-owner completion for this same job.
        match unsafe { owner.settle_checked_normal(loan, placement, job.nonce()) } {
            Ok(()) => Ok(()),
            Err((error, loan)) => Err((
                ProcessorRouteError::Placement(error),
                Self { loan, placement, job, core },
                settlement,
            )),
        }
    }

    /// Keep the original loan and owner pinned after fault, mismatch or uncertain Call.
    /// Physical retirement and Reply teardown are separate checked native effects.
    pub fn retain_unresolved(
        self,
        owner: &mut PlacementReadOwner,
    ) -> Result<(), (ProcessorRouteError, Self)> {
        let Self { loan, placement, job, core } = self;
        match owner.retain_unresolved(loan, placement, job.nonce()) {
            Ok(()) => Ok(()),
            Err((error, loan)) => Err((
                ProcessorRouteError::Placement(error),
                Self { loan, placement, job, core },
            )),
        }
    }
}
