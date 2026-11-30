//! Select an exact retained START that can free a refused AddDevice child's provider lane.
//!
//! A File child refused before provider entry cannot make progress until its target lane
//! becomes available. If that lane is held by a different retained START that itself has
//! ready child work, the root may advance that START while it keeps the AddDevice turn.
//! These values are selection metadata, not physical Reply or dispatch authority. The
//! native adapter must authenticate the parked AddDevice, the post-discard no-entry
//! witness, and the selected START's exact kept ticket before any effect.

use nt_component_suspension::{peer_registry::PeerRoute, RootChildTurn};

/// The outcome of one File child attempt. Only `NoEntry` may justify a prerequisite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusedFileChild {
    /// The File owner discarded this exact IRP before entering its provider.
    NoEntry {
        irp_id: u64,
        route: PeerRoute,
        epoch: u64,
    },
    /// An effect might have occurred; the child and its Reply remain retained.
    Indeterminate,
}

/// A retained START's captured ingress route and read-only child readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartChildCandidate {
    pub ticket: u64,
    pub route: PeerRoute,
    pub child_ready: bool,
    pub refused_at_epoch: Option<u64>,
}

/// A root selection. `DriveExactStart` names a candidate to claim and revalidate; it does
/// not release the AddDevice turn or authorize replay of either parent's entered effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddDeviceStartPrerequisite {
    AwaitLaneIdle,
    DriveExactStart { ticket: u64, route: PeerRoute },
}

/// Choose one START only when one certain no-entry refusal identifies its exact route.
///
/// `exact_parked` is the native adapter's current validation of the retained AddDevice
/// reservation, generation, wait stage and exclusive turn. A stale or ambiguous snapshot
/// cannot authorize any child work. The adapter must revalidate after claiming the ticket.
pub fn select_add_device_start_prerequisite<O: Copy + Eq, I>(
    turn: &RootChildTurn<O, I>,
    observed_owner: O,
    exact_parked: bool,
    epoch: u64,
    refusals: &[RefusedFileChild],
    starts: &[StartChildCandidate],
) -> AddDeviceStartPrerequisite {
    use AddDeviceStartPrerequisite::*;

    if !exact_parked || turn.owner() != observed_owner {
        return AwaitLaneIdle;
    }
    let [RefusedFileChild::NoEntry {
        irp_id,
        route,
        epoch: refused_epoch,
    }] = refusals
    else {
        return AwaitLaneIdle;
    };
    if *irp_id == 0 || *refused_epoch != epoch {
        return AwaitLaneIdle;
    }

    let mut matches = starts.iter().filter(|start| {
        start.ticket != 0
            && start.child_ready
            && start.refused_at_epoch != Some(epoch)
            && start.route == *route
    });
    let Some(start) = matches.next() else {
        return AwaitLaneIdle;
    };
    if matches.next().is_some() {
        return AwaitLaneIdle;
    }
    DriveExactStart {
        ticket: start.ticket,
        route: start.route,
    }
}
