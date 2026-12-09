//! Select an exact retained START that can free a refused AddDevice child's provider lane.
//!
//! A File child refused before provider entry cannot make progress until its target lane
//! becomes available. If that lane is held by a different retained START that itself has
//! ready child work, the root may advance that START while it keeps the AddDevice turn.
//! These values are selection metadata, not physical Reply or dispatch authority. The
//! native adapter must authenticate the parked AddDevice, the post-discard no-entry
//! witness, and the selected START's exact kept ticket before any effect.

use nt_component_suspension::peer_registry::PeerRoute;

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

/// A retained START's captured ingress route and read-only work readiness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartChildCandidate {
    pub ticket: u64,
    pub route: PeerRoute,
    pub child_ready: bool,
    pub parent_retryable: bool,
    pub refused_at_epoch: Option<u64>,
}

/// A root selection. `DriveExactStart` names a candidate to claim and revalidate; it does
/// not release the AddDevice turn or authorize replay of either parent's entered effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddDeviceStartPrerequisite {
    AwaitLaneIdle,
    /// Deposit one no-entry File observation into this exact START child wait.
    DriveExactStart {
        ticket: u64,
        route: PeerRoute,
    },
    /// Consume this START's own ready provider Call without a new child receipt.
    DriveExactStartParent {
        ticket: u64,
        route: PeerRoute,
    },
}

/// A START that remained unfinished after exact progress justified by an AddDevice
/// child's no-entry refusal. The refusal cannot be replayed; this retained
/// selection permits only the same kept START's later child or parent work.
///
/// This is selection metadata, not a Reply or native dispatch authority. The native
/// adapter must retain the AddDevice turn and revalidate the exact kept START before
/// each step. It must construct this only after that exact START progressed.
#[must_use = "retain the exact START until it returns or its AddDevice owner retires"]
pub struct RetainedStartPrerequisite<O> {
    add_device_owner: O,
    ticket: u64,
    route: PeerRoute,
}

impl<O: Copy + Eq> RetainedStartPrerequisite<O> {
    /// Metadata for a read-only candidate probe; the native kept row still grants authority.
    pub fn selected_start(&self) -> (u64, PeerRoute) {
        (self.ticket, self.route)
    }

    /// Keep one certain, exact refusal's selected START after its child observation
    /// was transferred or its own ready parent Call was redriven. A stale or
    /// uncertain witness cannot seed a continuation.
    pub fn after_progress(
        parked: O,
        observed_owner: O,
        exact_parked: bool,
        epoch: u64,
        refusal: RefusedFileChild,
        selected: AddDeviceStartPrerequisite,
    ) -> Option<Self> {
        if !exact_parked || parked != observed_owner {
            return None;
        }
        let RefusedFileChild::NoEntry {
            irp_id,
            route,
            epoch: refused_epoch,
        } = refusal
        else {
            return None;
        };
        let (ticket, selected_route) = match selected {
            AddDeviceStartPrerequisite::DriveExactStart { ticket, route }
            | AddDeviceStartPrerequisite::DriveExactStartParent { ticket, route } => {
                (ticket, route)
            }
            AddDeviceStartPrerequisite::AwaitLaneIdle => return None,
        };
        if irp_id == 0 || refused_epoch != epoch || ticket == 0 || route != selected_route {
            return None;
        }
        Some(Self {
            add_device_owner: observed_owner,
            ticket,
            route,
        })
    }

    /// Retain a START after a no-entry child receipt was deposited into it.
    pub fn after_transfer(
        parked: O,
        observed_owner: O,
        exact_parked: bool,
        epoch: u64,
        refusal: RefusedFileChild,
        selected: AddDeviceStartPrerequisite,
    ) -> Option<Self> {
        if !matches!(selected, AddDeviceStartPrerequisite::DriveExactStart { .. }) {
            return None;
        }
        Self::after_progress(
            parked,
            observed_owner,
            exact_parked,
            epoch,
            refusal,
            selected,
        )
    }

    /// Select at most the exact kept START after it yielded another child. A changed
    /// AddDevice reservation, physical route, duplicate ticket, or same-epoch refusal
    /// leaves both owners parked. Admission epoch may advance while this owner waits.
    pub fn select_next_child(
        &self,
        parked: O,
        observed_owner: O,
        exact_parked: bool,
        epoch: u64,
        starts: &[StartChildCandidate],
    ) -> AddDeviceStartPrerequisite {
        use AddDeviceStartPrerequisite::*;
        if !exact_parked
            || parked != self.add_device_owner
            || observed_owner != self.add_device_owner
        {
            return AwaitLaneIdle;
        }
        let mut same_ticket = starts.iter().filter(|start| start.ticket == self.ticket);
        let Some(start) = same_ticket.next() else {
            return AwaitLaneIdle;
        };
        if same_ticket.next().is_some()
            || start.route != self.route
            || !(start.child_ready || start.parent_retryable)
            || start.refused_at_epoch == Some(epoch)
        {
            return AwaitLaneIdle;
        }
        if start.child_ready {
            DriveExactStart {
                ticket: self.ticket,
                route: self.route,
            }
        } else {
            DriveExactStartParent {
                ticket: self.ticket,
                route: self.route,
            }
        }
    }
}

/// Choose one START only when one certain no-entry refusal identifies its exact route.
///
/// `exact_parked` is the native adapter's current validation of the retained AddDevice
/// reservation, generation, wait stage and exclusive turn. A stale or ambiguous snapshot
/// cannot authorize any child work. The adapter must revalidate after claiming the ticket.
pub fn select_add_device_start_prerequisite<O: Copy + Eq>(
    parked: O,
    observed_owner: O,
    exact_parked: bool,
    epoch: u64,
    refusals: &[RefusedFileChild],
    starts: &[StartChildCandidate],
) -> AddDeviceStartPrerequisite {
    use AddDeviceStartPrerequisite::*;

    if !exact_parked || parked != observed_owner {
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
            && (start.child_ready || start.parent_retryable)
            && start.refused_at_epoch != Some(epoch)
            && start.route == *route
    });
    let Some(start) = matches.next() else {
        return AwaitLaneIdle;
    };
    if matches.next().is_some() {
        return AwaitLaneIdle;
    }
    if start.child_ready {
        DriveExactStart {
            ticket: start.ticket,
            route: start.route,
        }
    } else {
        DriveExactStartParent {
            ticket: start.ticket,
            route: start.route,
        }
    }
}

/// A certain no-entry refusal kept by its parked AddDevice batch, with the one-use
/// child observation it certifies, while that batch waits on the refused lane-idle
/// epoch (#758). The root offers it on every batch drive, so the selection follows
/// the current START candidates: a START on the refused route that becomes
/// retryable or child-ready later in the same epoch is still found.
#[must_use = "the no-entry observation stays with its AddDevice batch until spent or stale"]
pub struct RetainedRefusal<S> {
    step: S,
    irp_id: u64,
    route: PeerRoute,
    epoch: u64,
}

/// What a retained refusal selects from the current START candidates. Offering only
/// reads the refusal, so its owner keeps it in place until it is spent or stale.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalOffer {
    /// One exact START was selected; spend the observation on it with `into_parts`.
    Selected(AddDeviceStartPrerequisite),
    /// No START is selectable now; the batch keeps the refusal for its next drive.
    Retain,
    /// The lane-idle epoch moved, so the refused child reruns and this observation
    /// certifies nothing.
    Stale,
}

impl<S> RetainedRefusal<S> {
    /// Only a certain no-entry refusal of a real IRP can be retained.
    pub fn new(step: S, refusal: RefusedFileChild) -> Result<Self, S> {
        match refusal {
            RefusedFileChild::NoEntry {
                irp_id,
                route,
                epoch,
            } if irp_id != 0 => Ok(Self {
                step,
                irp_id,
                route,
                epoch,
            }),
            _ => Err(step),
        }
    }

    pub fn route(&self) -> PeerRoute {
        self.route
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn refusal(&self) -> RefusedFileChild {
        RefusedFileChild::NoEntry {
            irp_id: self.irp_id,
            route: self.route,
            epoch: self.epoch,
        }
    }

    /// Select from the candidates as they are now. Nothing selectable leaves the
    /// refusal with its owner; an empty selection never consumes it.
    pub fn offer<O: Copy + Eq>(
        &self,
        parked: O,
        observed_owner: O,
        exact_parked: bool,
        epoch: u64,
        starts: &[StartChildCandidate],
    ) -> RefusalOffer {
        if epoch != self.epoch {
            return RefusalOffer::Stale;
        }
        match select_add_device_start_prerequisite(
            parked,
            observed_owner,
            exact_parked,
            epoch,
            &[self.refusal()],
            starts,
        ) {
            AddDeviceStartPrerequisite::AwaitLaneIdle => RefusalOffer::Retain,
            selected => RefusalOffer::Selected(selected),
        }
    }

    /// Spend the refusal: its one-use observation and the witness it certifies.
    pub fn into_parts(self) -> (S, RefusedFileChild) {
        let refusal = self.refusal();
        (self.step, refusal)
    }
}

/// A running lane may be owned by a retained START even while an unrelated AddDevice
/// turn is parked. Select only one parent that can continue its own already-entered
/// receive. This does not create a no-entry child observation or grant Reply authority;
/// the native adapter rechecks the current physical dispatch and kept ticket.
pub fn select_running_lane_start_parent<O: Copy + Eq>(
    parked: O,
    observed_owner: O,
    exact_parked: bool,
    running_route: PeerRoute,
    starts: &[StartChildCandidate],
) -> AddDeviceStartPrerequisite {
    use AddDeviceStartPrerequisite::*;
    if !exact_parked || parked != observed_owner {
        return AwaitLaneIdle;
    }
    select_exact_running_start_parent(running_route, starts)
}

/// Select only a unique retained parent for the current running route. Native
/// callers must supply candidates authenticated against the current physical
/// dispatch, Reply, TCB and address space, then recheck before the receive.
/// This pure decision does not itself grant physical authority.
pub fn select_exact_running_start_parent(
    running_route: PeerRoute,
    starts: &[StartChildCandidate],
) -> AddDeviceStartPrerequisite {
    use AddDeviceStartPrerequisite::*;
    let mut matches = starts
        .iter()
        .filter(|start| start.ticket != 0 && start.route == running_route);
    let Some(start) = matches.next() else {
        return AwaitLaneIdle;
    };
    if matches.next().is_some() || !start.parent_retryable || start.child_ready {
        return AwaitLaneIdle;
    }
    DriveExactStartParent {
        ticket: start.ticket,
        route: running_route,
    }
}

/// A retained CONNECT may have stopped before its next receive because this
/// other lane still owns execution. Only that typed defer, rechecked against
/// the same current dispatch, permits one unreserved running START candidate.
/// The native caller still checks the physical candidate and root turn again.
pub fn select_running_start_after_cross_lane_defer(
    root_unreserved: bool,
    defer_matches_current: bool,
    running_route: PeerRoute,
    starts: &[StartChildCandidate],
) -> AddDeviceStartPrerequisite {
    if !root_unreserved || !defer_matches_current {
        return AddDeviceStartPrerequisite::AwaitLaneIdle;
    }
    select_exact_running_start_parent(running_route, starts)
}
