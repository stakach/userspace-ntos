//! When a hosted instance's primary lane counts as parked for ordinary-IRP admission (#427).

use crate::{ComponentSuspensionLanes, LaneDispatchIdentity, LaneHandle, LanePhase};

/// The primary lane is suspended under the exact dispatch that owns a wait.
/// The caller must separately validate that wait's phase, Reply, and token.
pub fn primary_dispatch_suspended_with_wait<C, R, T>(
    lanes: &ComponentSuspensionLanes<C, R, T>,
    primary: LaneHandle,
    waiting_dispatch: Option<LaneDispatchIdentity>,
) -> bool {
    lanes.phase(primary) == Ok(LanePhase::Suspended)
        && matches!(lanes.active_dispatch_identity(primary),
            Ok(Some(dispatch)) if waiting_dispatch == Some(dispatch))
}

/// The primary lane is parked in its own dispatch. A waiter of a system thread
/// or DPC that happens to share its route cannot divert its IRPs to a worker.
pub fn primary_dispatch_parked<C, R, T>(
    lanes: &ComponentSuspensionLanes<C, R, T>,
    primary: LaneHandle,
    parked_wait: Option<LaneDispatchIdentity>,
) -> bool {
    primary_dispatch_suspended_with_wait(lanes, primary, parked_wait)
}
