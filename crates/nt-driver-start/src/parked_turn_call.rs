//! Which root Calls a parked root turn admits (#420, #382).
//!
//! NT serialises only PnP enumeration of the devnode in AddDevice (the PnP worker runs
//! `PiDevNodeStateMachine` for one devnode at a time). Every other thread and driver keeps
//! running. That includes the driver a nested child targets, which may need the root to
//! service its own Calls before it can admit that child. A parked parent's physical hold is
//! its own Reply, its leased bank pages and its lane. A Call from another lane touches none of
//! these, so the turn admits it. It defers only what the root defers for every Call, and the
//! held parent's own selected Receive child.

/// The root turn, or the held settlement owner, that is parked while the Call arrived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedTurn {
    /// A devnode's AddDevice awaits a nested child.
    AddDevice,
    /// A queued work-item callback awaits a nested child or a restore.
    QueuedCallback,
    /// A port CONNECT pump holds its provider parent and Reply (#382 S2).
    ConnectPump,
    /// A Hook or generic File pump holds its File owner's physical command (#382 S2).
    FilePump,
}

impl ParkedTurn {
    /// Whether this owner's own awaited local child or retryable restore parks the root as a
    /// held owner (#382 S3d). A File or CONNECT pump holds only its own row, and the root's
    /// receive compares its child decision's inputs while it is held. A queued callback parks
    /// its own only under its exact selector permit: without one its identity is lost, which
    /// is its queue owner's to contain (#382 S3a). An AddDevice turn parks through its own turn.
    pub const fn parks_own_child(self) -> bool {
        matches!(self, Self::FilePump | Self::ConnectPump)
    }
}

/// What a parked turn does with an unexecuted Call it received.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedTurnCall {
    /// Run it now, as the ordinary loop would.
    Admit,
    /// Return it to its ingress row; the root delivers it once its own gate clears.
    Defer,
}

/// `win32k_publication_busy`: a win32k Call while the shared publication is being settled.
/// `journal_owns_volume`: the registry journal owns the mounted volume.
/// `held_receive_child`: the Call is the selected Receive child of a held parent.
///
/// Every kind holds only its own Reply, banks and lane, so none defers an unrelated Call more
/// than the root does for every Call. A Call aimed at the held provider is refused by that
/// provider's own lane admission (`LaneNotIdle`) with no effect, not by this policy.
///
/// A held queued callback, CONNECT pump or File pump returns its selected Receive child to
/// its row as a handback: no settlement runs that child. The root's very next receive
/// re-imports it, and the next pass, which skips every settlement while a Receive child is
/// pending, admits it alone. An AddDevice turn admits its child directly (#420).
pub const fn parked_turn_call(
    turn: ParkedTurn,
    win32k_publication_busy: bool,
    journal_owns_volume: bool,
    held_receive_child: bool,
) -> ParkedTurnCall {
    let settlement_child = held_receive_child && !matches!(turn, ParkedTurn::AddDevice);
    if settlement_child || win32k_publication_busy || journal_owns_volume {
        ParkedTurnCall::Defer
    } else {
        ParkedTurnCall::Admit
    }
}
