//! Event-driven wakes for the root's parked turns (#382).
//!
//! A parked turn blocks the root in Receive. The root wakes from an endpoint message (Call,
//! Reply or fault) or its bound notification (timer, IRQ). Progress the root itself makes
//! while serving a turn's admitted Calls raises no such message: a lane going idle, a queued
//! callback retiring or being quarantined, a provider completing an IRP. Each of those
//! advances an exact epoch. A turn snapshots the epochs at the point its pass parks it, after
//! the pass's own work, and compares them before it blocks: if one advanced, or its finite START budget left work, the
//! receive does not block, and an empty receive runs another selection pass with no message.
//!
//! The root also never blocks while work is ready now (#656): work a pass left runnable with no
//! event to follow, such as a kept service pump its lane replied to after the pass drove the
//! pumps. Each kind of ready work carries an identity. A turn polls once for each identity;
//! work a full pass then left with the same identity was refused, and waits on its own event.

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
    /// File rows that blocked: a blocked Hook pump row is quarantined and stops owning the
    /// root (#382 S3b).
    pub file_blocked: u64,
    /// CONNECT rows quarantined: a quarantined port pump stops owning the root (#382 S3c).
    pub connect_quarantined: u64,
    /// The identity of a CONNECT pump's empty child decision's inputs
    /// ([`local_child_identity`]).
    pub local_child: u64,
    /// Driver-turn pool members released back to idle (#382 T3).
    pub member_released: u64,
}

/// The inputs of a CONNECT pump's empty child decision (#382, #652): its nested child step
/// returned `NoReady`, so either no retained child was ready or every ready one was refused
/// admission. The decision is a function of exactly these inputs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LocalChildInputs {
    /// The nested runners' readiness bits: one sets when a retained child becomes ready.
    pub ready: u64,
    /// The nested parents' allocation generation: a pump parked a new nested child, even into
    /// a runner whose readiness bit was already set.
    pub nested_parked: u64,
    /// The File admission epoch: a lane went idle, a worker claim ended, or a never-admitted
    /// queue head retired, so a lane that refused the child may admit it.
    pub admission: u64,
    /// The shared execution fence: a running lane or an invoking terminal.
    pub execution_busy: bool,
    /// The fresh-dispatch fence: a returning pump not yet settled.
    pub fresh_dispatch_busy: bool,
}

/// The identity a parked CONNECT child compares. Equal inputs give the same decision, so an
/// unchanged identity is no wake; every transition that can make the child runnable changes it.
pub const fn local_child_identity(inputs: LocalChildInputs) -> u64 {
    let words = [
        inputs.ready,
        inputs.nested_parked,
        inputs.admission,
        inputs.execution_busy as u64 | (inputs.fresh_dispatch_busy as u64) << 1,
    ];
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut index = 0;
    while index < words.len() {
        hash = (hash ^ words[index]).wrapping_mul(0x0000_0100_0000_01b3);
        index += 1;
    }
    hash
}

/// Why a parked turn's receive did not block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeSource {
    LaneIdle,
    CallbackRetire,
    Quarantine,
    Completion,
    /// A File row blocked.
    FileBlock,
    /// A CONNECT row's port pump was quarantined.
    ConnectQuarantine,
    /// The turn's START budget ended with ready work left.
    Budget,
    /// A kept service pump or tail its lane replied to is drivable.
    KeptPump,
    /// An exact retained plain File restore is ready for its next root pass.
    PlainFileRestore,
    /// An exact acknowledged backend START wait with its next Call already held.
    KeptStartReceive,
    /// A time-gated nested runner's deadline is due.
    NestedRunner,
    /// The parked AddDevice's child at the cursor is ready to run.
    AddDeviceChild,
    /// A START deferred behind the AddDevice turn is admissible again.
    DeferredStart,
    /// An input of a CONNECT pump's empty child decision changed.
    LocalChild,
    /// The queued-callback settlement spent its budget on progress with work left (#700).
    QueuedSettlement,
    /// A typed pre-entry Ps PROCESS_EXIT refusal whose shared page is free.
    PsExitRetry,
    /// A driver-turn pool member was released back to idle (#382 T3).
    MemberRelease,
}

impl WakeSource {
    /// The receipt name, ASCII.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::LaneIdle => b"lane-idle",
            Self::CallbackRetire => b"callback-retire",
            Self::Quarantine => b"quarantine",
            Self::Completion => b"completion",
            Self::FileBlock => b"file-block",
            Self::ConnectQuarantine => b"connect-quarantine",
            Self::Budget => b"budget",
            Self::KeptPump => b"kept-pump",
            Self::PlainFileRestore => b"plain-file-restore",
            Self::KeptStartReceive => b"kept-start-receive",
            Self::NestedRunner => b"nested-runner",
            Self::AddDeviceChild => b"add-device-child",
            Self::DeferredStart => b"deferred-start",
            Self::LocalChild => b"local-child",
            Self::QueuedSettlement => b"queued-settlement",
            Self::PsExitRetry => b"ps-exit-retry",
            Self::MemberRelease => b"member-release",
        }
    }
}

/// Work the root can run now with no further event (#656). Each field is the identity of one
/// kind of ready work, or `None` when that kind has none. An identity changes only with
/// progress, never with a refusal, so polling once per identity cannot spin.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadyNow {
    /// Drivable kept service pumps and tails: the registry's progress sequence.
    pub kept_pumps: Option<u64>,
    /// Due time-gated nested runners: a digest of their deadlines.
    pub nested_runner: Option<u64>,
    /// The parked AddDevice's `RunChild` disposition: its readiness bits.
    pub add_device_child: Option<u64>,
    /// A START deferred behind a released AddDevice turn.
    pub deferred_start: Option<u64>,
    /// The queued-callback settlement spent its budget with work left: the count of spent
    /// budgets. Each needs a full budget of progress, so a refusal never changes it (#700).
    pub queued_settlement: Option<u64>,
    /// One exact no-effect Ps exit retry. Its sequence is stable across refusals.
    pub ps_exit_retry: Option<u64>,
    /// The live ordinary File rows with exact ready scheduler restore tickets.
    pub plain_file_restore: Option<u64>,
    /// Ready backend START receive owners, keyed by their exact retained identity.
    pub kept_start_receive: Option<u64>,
}

impl ReadyNow {
    /// Nothing is ready.
    pub const NONE: Self = Self {
        kept_pumps: None,
        nested_runner: None,
        add_device_child: None,
        deferred_start: None,
        queued_settlement: None,
        ps_exit_retry: None,
        plain_file_restore: None,
        kept_start_receive: None,
    };

    /// The first kind of ready work, if any.
    pub const fn source(&self) -> Option<WakeSource> {
        if self.kept_pumps.is_some() {
            Some(WakeSource::KeptPump)
        } else if self.nested_runner.is_some() {
            Some(WakeSource::NestedRunner)
        } else if self.add_device_child.is_some() {
            Some(WakeSource::AddDeviceChild)
        } else if self.deferred_start.is_some() {
            Some(WakeSource::DeferredStart)
        } else if self.queued_settlement.is_some() {
            Some(WakeSource::QueuedSettlement)
        } else if self.ps_exit_retry.is_some() {
            Some(WakeSource::PsExitRetry)
        } else if self.plain_file_restore.is_some() {
            Some(WakeSource::PlainFileRestore)
        } else if self.kept_start_receive.is_some() {
            Some(WakeSource::KeptStartReceive)
        } else {
            None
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
    /// The ready work the last poll covered. Its pass ran it, so the same identity again is
    /// refused work, not new work.
    ready_polled: Option<ReadyNow>,
}

impl ParkedTurnWake {
    pub const fn new() -> Self {
        Self {
            observed: None,
            budget_remaining: false,
            ready_polled: None,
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

    /// The unheld root did not consult the wake record because no root-owned settlement
    /// was ready. Forget only the previously covered ready work, so a later eligible interval
    /// can poll again. The parked turn's progress epochs and spent budget remain untouched.
    pub fn forget_ready(&mut self) {
        self.ready_polled = None;
    }

    /// Decide the receive a parked turn is about to make. A poll consumes what caused it, so
    /// every further poll needs a distinct advance, a newly spent budget or ready work with a
    /// new identity: no busy loop.
    pub fn before_receive(&mut self, current: WakeEpochs, ready: ReadyNow) -> ParkedReceive {
        let fresh_ready = if self.ready_polled == Some(ready) {
            None
        } else {
            ready.source()
        };
        let source = if self.budget_remaining {
            Some(WakeSource::Budget)
        } else {
            self.observed
                .and_then(|seen| advanced(seen, current))
                .or(fresh_ready)
        };
        self.budget_remaining = false;
        // Ready work is covered by whichever poll runs the next pass; consumed work is forgotten.
        self.ready_polled = match (source, ready.source()) {
            (_, None) => None,
            (Some(_), Some(_)) => Some(ready),
            (None, Some(_)) => self.ready_polled,
        };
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
        (
            seen.file_blocked != current.file_blocked,
            WakeSource::FileBlock,
        ),
        (
            seen.connect_quarantined != current.connect_quarantined,
            WakeSource::ConnectQuarantine,
        ),
        (
            seen.local_child != current.local_child,
            WakeSource::LocalChild,
        ),
        (
            seen.member_released != current.member_released,
            WakeSource::MemberRelease,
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
    /// A CONNECT or File pump yielded with no child to run (its sealed empty child
    /// observation): no retained child was ready, or every ready one was refused admission
    /// (#652, #382 S3d).
    PumpChild,
    /// A Call the turn admitted was refused by its busy provider lane and waits, retained, in
    /// its own ingress row until that lane is released.
    BusyLaneCall,
    /// The queued fence's owner settled to `Retained` at the receive boundary: a File pump newer
    /// than its claim waits on its own native completion, which arrives on the root's endpoint.
    /// A refused terminal ACK is never such an owner: the ACK is a local CAS on the provider
    /// ring that no completion follows, so its row quarantines instead (#652).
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
    /// The turn's child step waits on a root-polled owner: the directory broker's poll of an
    /// Object Manager ring request, a capture retry, a native directory open, the WAL fold.
    /// That work completes with no root event, and the owner runs only at its own deadline
    /// (#656).
    OwnerDeadline,
    /// A held parent returned the current Call, its own selected Receive child, to its ingress
    /// row (#382 S2). No settlement runs that child: while a Receive child is pending, the
    /// root's pass skips every settlement and admits only that child. The very next receive
    /// re-imports it from its row, ahead of any native arrival, so that receive is its wake.
    /// Withholding it until other progress moves would leave it no wake at all.
    DeferredChild,
    /// The turn's step found no admissible driver-turn pool member (#382 T3). Its step stays in
    /// its row, never run on the root; a member's release to idle is its event.
    PoolMember,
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
    /// A shot at a root-polled owner's own next deadline, armed from the root's registry of
    /// those owners (#656). A due deadline arms once per identity ([`DueOwnerGuard`]).
    OwnerDeadline,
    Terminal,
}

/// What holds the root while it receives (#382 S3d).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootHold {
    /// A parked AddDevice or queued-callback turn.
    Turn,
    /// A settlement owner that holds a physical parent and its Reply with no turn parked on it.
    Owner(super::ParkedTurn),
}

/// Whether the root's next receive consults the parked-turn wake record. Whatever holds the
/// root does: a parked turn, or a held settlement owner with no turn parked, whose wait can be
/// an epoch too (a pump's empty child observation, [`ParkedWait::PumpChild`]; #382 S3d). With
/// nothing held, root-owned settlement work may still poll: that work belongs to no turn.
pub const fn wake_record_consulted(hold: Option<RootHold>, ready: ReadyNow) -> bool {
    hold.is_some()
        || ready.queued_settlement.is_some()
        || ready.ps_exit_retry.is_some()
        || ready.plain_file_restore.is_some()
        || ready.kept_start_receive.is_some()
}

/// Whether the root honours `wake` while `hold` holds it. An epoch is compared only by the wake
/// record; every other wake is a root event, the current pass or a terminal transition.
pub const fn turn_wake_honoured(hold: RootHold, wake: TurnWake) -> bool {
    match wake {
        TurnWake::Epoch(_) => wake_record_consulted(Some(hold), ReadyNow::NONE),
        TurnWake::CurrentPass
        | TurnWake::Endpoint
        | TurnWake::OwnerDeadline
        | TurnWake::Terminal => true,
    }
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
            | ParkedWait::ParentRetry
            | ParkedWait::DeferredChild,
        ) => Some(TurnWake::Endpoint),
        ParkedTurnState::Parked(ParkedWait::PoolMember) => {
            Some(TurnWake::Epoch(WakeSource::MemberRelease))
        }
        ParkedTurnState::Parked(ParkedWait::PumpChild) => {
            Some(TurnWake::Epoch(WakeSource::LocalChild))
        }
        ParkedTurnState::Parked(ParkedWait::OwnerDeadline) => Some(TurnWake::OwnerDeadline),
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

/// A parked receive's memory of the due root-polled owners it last saw (#656).
///
/// Every parked receive arms from the root's whole registry of polled owners, the same set the
/// idle receive arms. A future deadline is armed as it is. A due one names work a parked pass
/// may be fenced from: the turn's timer arrivals are ACKed, not delivered to the owners. So
/// the due set is armed only when its identity moved since the last parked arm, like
/// [`ReadyNow`]: a wake that left it unchanged was fruitless, and the owner then waits for its
/// own deadline to move or for the turn to end.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DueOwnerGuard {
    seen: Option<u64>,
}

impl DueOwnerGuard {
    pub const fn new() -> Self {
        Self { seen: None }
    }

    /// The (deadline, source) a parked receive arms from `owners`, the registry's
    /// (next deadline, source) pairs at `now`, or `None` when it arms nothing.
    pub fn select(&mut self, now: u64, owners: &[(Option<u64>, u64)]) -> Option<(u64, u64)> {
        self.select_with_publication(now, owners, None)
    }

    /// A root-polled owner may publish a replacement at the same deadline. Include
    /// its publication in the due identity without changing the deadline or timer
    /// source. A future or absent owner contributes no new due identity.
    pub fn select_with_publication(
        &mut self,
        now: u64,
        owners: &[(Option<u64>, u64)],
        publication: Option<(u64, u64)>,
    ) -> Option<(u64, u64)> {
        self.select_with_publications(now, owners, &[publication])
    }

    /// Independent due owners may each replace their publication without
    /// changing their timestamp. Only the corresponding due source contributes.
    pub fn select_with_publications(
        &mut self,
        now: u64,
        owners: &[(Option<u64>, u64)],
        publications: &[Option<(u64, u64)>],
    ) -> Option<(u64, u64)> {
        let armed = || {
            owners
                .iter()
                .filter_map(|&(deadline, source)| Some((deadline?, source)))
        };
        let due = armed().filter(|&(deadline, _)| deadline <= now).fold(
            None,
            |identity: Option<u64>, (deadline, source)| {
                let hash = [deadline, source]
                    .into_iter()
                    .fold(identity.unwrap_or(0xcbf2_9ce4_8422_2325), |hash, word| {
                        (hash ^ word).wrapping_mul(0x100_0000_01b3)
                    });
                Some(
                    match publications
                        .iter()
                        .flatten()
                        .find_map(|&(owner_source, epoch)| {
                            (owner_source == source).then_some(epoch)
                        }) {
                        Some(epoch) => (hash ^ epoch).wrapping_mul(0x100_0000_01b3),
                        None => hash,
                    },
                )
            },
        );
        let fresh_due = due.is_some() && due != self.seen;
        self.seen = due;
        armed()
            .filter(|&(deadline, _)| deadline > now || fresh_due)
            .min_by_key(|&(deadline, _)| deadline)
    }
}
