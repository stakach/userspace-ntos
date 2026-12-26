//! Value-only admission proof for an independently banked worker beside a retained child parent.
//!
//! The native adapter owns the physical parent, Call, Reply and source. These observations do
//! not authorize a new Call themselves; they only decide whether that exact owner makes worker
//! selection eligible. The worker still needs its own admissible route and bank.

use crate::LanePhase;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrimaryChildWorkObservation<R, D> {
    pub route: R,
    pub dispatch: Option<D>,
    pub reply: u64,
    /// The nested scope that the parent's row owns.
    pub scope_sequence: u64,
    pub lane_phase: LanePhase,
    pub physical_primary: bool,
    pub stored_admitted_reply: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedChildWorkParent<R, D> {
    pub route: R,
    pub dispatch: D,
    pub reply: u64,
    pub retained_child_work: bool,
    pub physical_held: bool,
    pub canonical_pending: bool,
}

/// A scheduling hint. Native code must revalidate every physical owner immediately before
/// selecting and admitting an independent worker; no Reply or bank may be borrowed from here.
pub fn primary_child_work_divertible<R: Eq, D: Eq>(
    observation: PrimaryChildWorkObservation<R, D>,
    parent: Option<RetainedChildWorkParent<R, D>>,
) -> bool {
    observation.scope_sequence != 0
        && observation.lane_phase == LanePhase::NestedExecution(observation.scope_sequence)
        && observation.physical_primary
        && observation.stored_admitted_reply
        && parent.is_some_and(|parent| {
            parent.retained_child_work
                && parent.physical_held
                && parent.canonical_pending
                && parent.route == observation.route
                && Some(parent.dispatch) == observation.dispatch
                && parent.reply != 0
                && parent.reply == observation.reply
        })
}

/// A provider primary whose exact dispatch was parked for an in-stack child step.
/// Native code supplies authenticated physical identities, not the diagnostic receive trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransientNestedPrimary<R, D> {
    pub route: R,
    pub dispatch: D,
    pub reply: u64,
    pub scope_sequence: u64,
    pub lane_phase: LanePhase,
    pub physical_primary: bool,
    pub stored_admitted_reply: bool,
    pub executor_tcb: u64,
    pub request_bank: u64,
    pub capability_space: u64,
    pub provider_domain: (u64, u64),
}

/// The unique exact physical parent row retained while the child is entered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransientNestedParent<R, D> {
    pub route: R,
    pub dispatch: D,
    pub reply: u64,
    pub scope_sequence: u64,
    pub unique: bool,
    pub parked: bool,
    pub physical_held: bool,
    pub canonical_pending: bool,
}

/// A separately authenticated worker with its own Call, bank, TCB and CSpace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndependentDispatchWorker<R> {
    pub route: R,
    pub executor_tcb: u64,
    pub request_bank: u64,
    pub capability_space: u64,
    pub provider_domain: (u64, u64),
    pub authenticated: bool,
    pub admissible: bool,
}

/// Which proof kept an IRP from a worker while its primary is parked under a nested child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum NestedWorkerRefusal {
    NoParent = 1,
    NoWorker,
    /// The primary's lane does not run the child of this parent.
    PrimaryNotNested,
    /// The primary's own Call is not kept as an admitted Reply.
    PrimaryReplyNotKept,
    /// The parent row and the primary describe different dispatches.
    ParentMismatch,
    /// The parent's execution hold is gone.
    ParentNotHeld,
    WorkerNotReady,
    /// The worker would share a physical resource with the primary, or serve another driver.
    WorkerNotIndependent,
    PrimaryEnrollment,
    WorkerEnrollment,
}

/// Scheduling policy only; native admission must revalidate the parent and worker identities.
pub fn transient_nested_primary_worker<R: Eq, D: Eq>(
    primary: TransientNestedPrimary<R, D>,
    parent: Option<TransientNestedParent<R, D>>,
    worker: Option<IndependentDispatchWorker<R>>,
) -> Result<(), NestedWorkerRefusal> {
    use NestedWorkerRefusal::*;
    let parent = parent.ok_or(NoParent)?;
    let worker = worker.ok_or(NoWorker)?;
    let require = |proof: bool, refusal| if proof { Ok(()) } else { Err(refusal) };
    require(
        primary.scope_sequence != 0
            && primary.physical_primary
            && primary.lane_phase == LanePhase::NestedExecution(primary.scope_sequence),
        PrimaryNotNested,
    )?;
    require(primary.reply != 0 && primary.stored_admitted_reply, PrimaryReplyNotKept)?;
    require(
        parent.unique
            && parent.parked
            && parent.route == primary.route
            && parent.dispatch == primary.dispatch
            && parent.reply == primary.reply
            && parent.scope_sequence == primary.scope_sequence,
        ParentMismatch,
    )?;
    require(parent.physical_held && parent.canonical_pending, ParentNotHeld)?;
    require(worker.authenticated && worker.admissible, WorkerNotReady)?;
    require(
        worker.provider_domain == primary.provider_domain
            && worker.route != primary.route
            && worker.executor_tcb != 0
            && worker.request_bank != 0
            && worker.capability_space != 0
            && worker.executor_tcb != primary.executor_tcb
            && worker.request_bank != primary.request_bank
            && worker.capability_space != primary.capability_space,
        WorkerNotIndependent,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exact() -> (PrimaryChildWorkObservation<u64, u64>, RetainedChildWorkParent<u64, u64>) {
        (PrimaryChildWorkObservation {
            route: 0x101, dispatch: Some(0x222), reply: 0x333,
            scope_sequence: 0x51, lane_phase: LanePhase::NestedExecution(0x51),
            physical_primary: true, stored_admitted_reply: true,
        }, RetainedChildWorkParent {
            route: 0x101, dispatch: 0x222, reply: 0x333,
            retained_child_work: true, physical_held: true, canonical_pending: true,
        })
    }

    #[test]
    fn exact_retained_child_parent_permits_worker_selection() {
        let (observation, parent) = exact();
        assert!(primary_child_work_divertible(observation, Some(parent)));
    }

    #[test]
    fn unrelated_or_unsettled_parent_cannot_divert() {
        let (observation, parent) = exact();
        assert!(!primary_child_work_divertible(observation, None));
        for stale in [
            RetainedChildWorkParent { route: 0x102, ..parent },
            RetainedChildWorkParent { dispatch: 0x223, ..parent },
            RetainedChildWorkParent { reply: 0x334, ..parent },
            RetainedChildWorkParent { retained_child_work: false, ..parent },
            RetainedChildWorkParent { physical_held: false, ..parent },
            RetainedChildWorkParent { canonical_pending: false, ..parent },
        ] {
            assert!(!primary_child_work_divertible(observation, Some(stale)));
        }
        for stale in [
            PrimaryChildWorkObservation { dispatch: None, ..observation },
            PrimaryChildWorkObservation { lane_phase: LanePhase::Running, ..observation },
            PrimaryChildWorkObservation { lane_phase: LanePhase::Suspended, ..observation },
            // A later scope of the same lane belongs to another parent.
            PrimaryChildWorkObservation {
                lane_phase: LanePhase::NestedExecution(0x52), ..observation
            },
            PrimaryChildWorkObservation { physical_primary: false, ..observation },
            PrimaryChildWorkObservation { stored_admitted_reply: false, ..observation },
        ] {
            assert!(!primary_child_work_divertible(stale, Some(parent)));
        }
    }

    fn exact_transient() -> (
        TransientNestedPrimary<u64, u64>,
        TransientNestedParent<u64, u64>,
        IndependentDispatchWorker<u64>,
    ) {
        (TransientNestedPrimary {
            route: 0x101, dispatch: 0x222, reply: 0x333,
            scope_sequence: 0x51, lane_phase: LanePhase::NestedExecution(0x51),
            physical_primary: true, stored_admitted_reply: true,
            executor_tcb: 0x444, request_bank: 0x555, capability_space: 0x666,
            provider_domain: (7, 8),
        }, TransientNestedParent {
            route: 0x101, dispatch: 0x222, reply: 0x333,
            scope_sequence: 0x51, unique: true, parked: true,
            physical_held: true, canonical_pending: true,
        }, IndependentDispatchWorker {
            route: 0x102, executor_tcb: 0x777, request_bank: 0x888,
            capability_space: 0x999, provider_domain: (7, 8),
            authenticated: true, admissible: true,
        })
    }

    #[test]
    fn exact_transient_nested_parent_admits_only_an_independent_worker() {
        let (primary, parent, worker) = exact_transient();
        assert_eq!(transient_nested_primary_worker(
            primary, Some(parent), Some(worker)), Ok(()),
            "an exact parked ancestor needs a separate admissible worker to make its child run");
    }

    #[test]
    fn transient_parent_and_worker_mismatches_refuse_without_borrowing_primary_resources() {
        let (primary, parent, worker) = exact_transient();
        assert_eq!(transient_nested_primary_worker(primary, None, Some(worker)),
            Err(NestedWorkerRefusal::NoParent));
        assert_eq!(transient_nested_primary_worker(primary, Some(parent), None),
            Err(NestedWorkerRefusal::NoWorker));
        assert_eq!(transient_nested_primary_worker(
            TransientNestedPrimary { stored_admitted_reply: false, ..primary },
            Some(parent), Some(worker)), Err(NestedWorkerRefusal::PrimaryReplyNotKept));
        for stale in [
            TransientNestedParent { route: 0x103, ..parent },
            TransientNestedParent { dispatch: 0x223, ..parent },
            TransientNestedParent { reply: 0x334, ..parent },
            TransientNestedParent { scope_sequence: 0x52, ..parent },
            TransientNestedParent { unique: false, ..parent },
            TransientNestedParent { parked: false, ..parent },
            TransientNestedParent { physical_held: false, ..parent },
            TransientNestedParent { canonical_pending: false, ..parent },
        ] {
            assert!(transient_nested_primary_worker(
                primary, Some(stale), Some(worker)).is_err());
        }
        for stale in [
            TransientNestedPrimary { lane_phase: LanePhase::Running, ..primary },
            TransientNestedPrimary { lane_phase: LanePhase::NestedExecution(0), ..primary },
            TransientNestedPrimary { scope_sequence: 0x52, ..primary },
            TransientNestedPrimary { physical_primary: false, ..primary },
            TransientNestedPrimary { stored_admitted_reply: false, ..primary },
        ] {
            assert!(transient_nested_primary_worker(
                stale, Some(parent), Some(worker)).is_err());
        }
        for aliased in [
            IndependentDispatchWorker { route: primary.route, ..worker },
            IndependentDispatchWorker { executor_tcb: primary.executor_tcb, ..worker },
            IndependentDispatchWorker { request_bank: primary.request_bank, ..worker },
            IndependentDispatchWorker { capability_space: primary.capability_space, ..worker },
            IndependentDispatchWorker { provider_domain: (7, 9), ..worker },
            IndependentDispatchWorker { authenticated: false, ..worker },
            IndependentDispatchWorker { admissible: false, ..worker },
        ] {
            assert!(transient_nested_primary_worker(
                primary, Some(parent), Some(aliased)).is_err());
        }
    }
}
