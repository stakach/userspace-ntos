//! Event-driven wakes for the root's parked turns (#382).
//!
//! A parked turn blocks the root in Receive. The root wakes from an endpoint message (Call,
//! Reply or fault) or its bound notification (timer, IRQ). Progress the root itself makes
//! while serving a turn's admitted Calls raises no such message: a lane going idle, a queued
//! callback retiring or being quarantined, a provider completing an IRP. Each of those
//! advances an exact epoch. A turn snapshots the epochs at the point its pass parks it, after
//! the pass's own work, and compares them before it blocks: if one advanced, or its finite START budget left work, the
//! receive does not block, and an empty receive runs another selection pass with no message.

/// Exact progress counters the root's parked turns wait on.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WakeEpochs {
    /// Hosted lanes that became admissible again.
    pub lane_idle: u64,
    /// Queued callbacks whose return retired their queue row.
    pub callback_retired: u64,
    /// Queued callbacks whose uncertain child quarantined their row.
    pub callback_quarantined: u64,
    /// IRPs a provider completed.
    pub completion: u64,
}

/// Why a parked turn's receive did not block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeSource {
    LaneIdle,
    CallbackRetire,
    Quarantine,
    Completion,
    /// The turn's START budget ended with ready work left.
    Budget,
}

impl WakeSource {
    /// The receipt name, ASCII.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::LaneIdle => b"lane-idle",
            Self::CallbackRetire => b"callback-retire",
            Self::Quarantine => b"quarantine",
            Self::Completion => b"completion",
            Self::Budget => b"budget",
        }
    }
}

/// How a parked turn receives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedReceive {
    /// Nothing the last pass saw has changed: wait for the next message.
    Block,
    /// Take a pending message if there is one; otherwise run another selection pass.
    Poll(WakeSource),
}

/// The wake record a parked turn's owner holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ParkedTurnWake {
    observed: Option<WakeEpochs>,
    budget_remaining: bool,
}

impl ParkedTurnWake {
    pub const fn new() -> Self {
        Self {
            observed: None,
            budget_remaining: false,
        }
    }

    /// The pass parks its turn: everything it decided is current as of `epochs`. Progress
    /// the pass itself made before this point is not a wake, so a pass that drives work and
    /// parks again cannot poll itself into a loop. A spent budget survives the snapshot.
    pub fn observe_park(&mut self, epochs: WakeEpochs) {
        self.observed = Some(epochs);
    }

    /// The pass spent its START budget with ready work left.
    pub fn note_budget_remaining(&mut self) {
        self.budget_remaining = true;
    }

    /// Decide the receive a parked turn is about to make. A poll consumes what caused it, so
    /// every further poll needs a distinct advance or a newly spent budget: no busy loop.
    pub fn before_receive(&mut self, current: WakeEpochs) -> ParkedReceive {
        let source = if self.budget_remaining {
            Some(WakeSource::Budget)
        } else {
            self.observed.and_then(|seen| advanced(seen, current))
        };
        self.budget_remaining = false;
        match source {
            Some(source) => {
                self.observed = Some(current);
                ParkedReceive::Poll(source)
            }
            None => ParkedReceive::Block,
        }
    }
}

/// The first epoch that moved since `seen`.
fn advanced(seen: WakeEpochs, current: WakeEpochs) -> Option<WakeSource> {
    [
        (seen.lane_idle != current.lane_idle, WakeSource::LaneIdle),
        (
            seen.callback_retired != current.callback_retired,
            WakeSource::CallbackRetire,
        ),
        (
            seen.callback_quarantined != current.callback_quarantined,
            WakeSource::Quarantine,
        ),
        (
            seen.completion != current.completion,
            WakeSource::Completion,
        ),
    ]
    .into_iter()
    .find_map(|(moved, source)| moved.then_some(source))
}

/// What a parked turn waits on when it blocks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedWait {
    /// Its selected child's provider sends its next Call.
    ChildCall,
    /// A hosted IRQ line fires.
    Irq,
    /// A lane busy with another dispatch becomes admissible.
    LaneIdle,
    /// A queued callback the turn fenced on retires.
    CallbackRetire,
    /// A queued callback the turn fenced on is quarantined.
    CallbackQuarantine,
    /// A provider completes the IRP the parent waits for.
    ProviderCompletion,
    /// The pass spent its START budget with ready work left.
    StartBudget,
    /// A CONNECT pump yielded with no child to run (its sealed empty child observation).
    ConnectChild,
    /// A Call the turn admitted was refused by its busy provider lane and waits, retained, in
    /// its own ingress row until that lane is released.
    BusyLaneCall,
    /// The queued fence's owner settled to `Retained` at the receive boundary: it waits on its
    /// own native completion, which arrives on the root's endpoint.
    RetainedOwner,
    /// A queued callback's child yielded and the root's retry of its restore was refused (by
    /// another lane's execution, a projection hold, a newer nested ticket or a service wait not
    /// yet ready). Each refusal is root state, released only while the root handles an event:
    /// the turn's pass retries once after every root event, so that event is its wake.
    RestoreRetry,
    /// A parked AddDevice's parent restore (`ParkedAddDeviceDisposition::RetryParent`) was
    /// refused with no effect. Like a queued callback's restore retry, every refusal is root
    /// state released only while the root handles an event; the root's maintenance runs the
    /// AddDevice pass, which redrives the selected parent, at the start of every turn.
    ParentRetry,
    /// The turn's child step waits on a time-gated nested runner: the directory broker's poll
    /// of an Object Manager ring request, or a capture retry. That work completes with no root
    /// event, and the runner becomes ready only at its own retry deadline (#656).
    NestedRunnerDeadline,
}

/// The lifecycle states of a parked turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedTurnState {
    /// The turn is claimed and its own selection pass is running.
    Claimed,
    Parked(ParkedWait),
    /// Its claim was quarantined: the turn ends while the row stays retained.
    Quarantined,
    Released,
    /// The parent's outcome is indeterminate: its devnode fails and the turn is released.
    Uncertain,
}

/// What ends a state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnWake {
    /// The turn's own pass is still running.
    CurrentPass,
    /// A message on the root's endpoint or bound notification.
    Endpoint,
    /// An exact epoch the turn's next receive compares.
    Epoch(WakeSource),
    /// No root event is known to follow the CONNECT pump's empty child observation; it keeps
    /// one single-purpose retry shot (a documented gap, not a fallback).
    ConnectChildRetry,
    /// A shot at the nested runner's own next deadline. Like the CONNECT shot it is a
    /// documented gap, and arms nothing once that deadline is due (#656).
    NestedRunnerDeadline,
    Terminal,
}

/// The event that leaves `state`, or `None` if nothing does: a strandable turn.
pub const fn parked_turn_wake(state: ParkedTurnState) -> Option<TurnWake> {
    match state {
        ParkedTurnState::Claimed => Some(TurnWake::CurrentPass),
        ParkedTurnState::Parked(
            ParkedWait::ChildCall
            | ParkedWait::Irq
            | ParkedWait::RetainedOwner
            | ParkedWait::RestoreRetry
            | ParkedWait::ParentRetry,
        ) => Some(TurnWake::Endpoint),
        ParkedTurnState::Parked(ParkedWait::ConnectChild) => Some(TurnWake::ConnectChildRetry),
        ParkedTurnState::Parked(ParkedWait::NestedRunnerDeadline) => {
            Some(TurnWake::NestedRunnerDeadline)
        }
        ParkedTurnState::Parked(ParkedWait::LaneIdle | ParkedWait::BusyLaneCall) => {
            Some(TurnWake::Epoch(WakeSource::LaneIdle))
        }
        ParkedTurnState::Parked(ParkedWait::CallbackRetire) => {
            Some(TurnWake::Epoch(WakeSource::CallbackRetire))
        }
        ParkedTurnState::Parked(ParkedWait::CallbackQuarantine) => {
            Some(TurnWake::Epoch(WakeSource::Quarantine))
        }
        ParkedTurnState::Parked(ParkedWait::ProviderCompletion) => {
            Some(TurnWake::Epoch(WakeSource::Completion))
        }
        ParkedTurnState::Parked(ParkedWait::StartBudget) => {
            Some(TurnWake::Epoch(WakeSource::Budget))
        }
        ParkedTurnState::Quarantined | ParkedTurnState::Released | ParkedTurnState::Uncertain => {
            Some(TurnWake::Terminal)
        }
    }
}
