//! Which root Calls a parked root turn admits (#420, #382).
//!
//! NT serialises only PnP enumeration of the devnode in AddDevice (the PnP worker runs
//! `PiDevNodeStateMachine` for one devnode at a time). Every other thread and driver keeps
//! running. That includes the driver a nested child targets, which may need the root to
//! service its own Calls before it can admit that child. A parked parent's physical hold is
//! its own Reply, its leased bank pages and its lane. A Call from another lane touches none of
//! these, so the turn admits it. It defers only what the root defers for every Call.

/// The root turn that is parked while the Call arrived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedTurn {
    /// A devnode's AddDevice awaits a nested child.
    AddDevice,
    /// A queued work-item callback awaits a nested child or a restore.
    QueuedCallback,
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
///
/// Both turn kinds hold only their own Reply, banks and lane, so neither defers more than the
/// root does for every Call. A queued callback's provider lane refuses a Call aimed at it
/// through its own lane admission, not through this policy (#382).
pub const fn parked_turn_call(
    turn: ParkedTurn,
    win32k_publication_busy: bool,
    journal_owns_volume: bool,
) -> ParkedTurnCall {
    match turn {
        ParkedTurn::AddDevice | ParkedTurn::QueuedCallback
            if win32k_publication_busy || journal_owns_volume =>
        {
            ParkedTurnCall::Defer
        }
        ParkedTurn::AddDevice | ParkedTurn::QueuedCallback => ParkedTurnCall::Admit,
    }
}
