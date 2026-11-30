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
    observation.lane_phase == LanePhase::Suspended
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

#[cfg(test)]
mod tests {
    use super::*;

    fn exact() -> (PrimaryChildWorkObservation<u64, u64>, RetainedChildWorkParent<u64, u64>) {
        (PrimaryChildWorkObservation {
            route: 0x101, dispatch: Some(0x222), reply: 0x333,
            lane_phase: LanePhase::Suspended, physical_primary: true,
            stored_admitted_reply: true,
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
            PrimaryChildWorkObservation { physical_primary: false, ..observation },
            PrimaryChildWorkObservation { stored_admitted_reply: false, ..observation },
        ] {
            assert!(!primary_child_work_divertible(stale, Some(parent)));
        }
    }
}
