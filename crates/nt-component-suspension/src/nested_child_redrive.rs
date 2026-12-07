//! The outcome of one nested child redrive while its parent invocation is parked (#427).

/// What one nested child redrive achieved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedChildRedrive {
    /// A child made progress.
    Progressed,
    /// No child progressed because no lane could admit its request yet. Nothing reached a
    /// driver, so nothing is uncertain; it is retried when a lane becomes idle.
    Waiting,
    /// The exact child still owns an entered asynchronous effect and its retained Reply.
    /// It waits for that effect's terminal observation; the effect must not be replayed.
    OwnedPending,
    /// A child was ready but neither progressed, was refused admission, nor proved an exact
    /// owned completion: its effect is uncertain.
    Uncertain,
}

/// What the parked parent does next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedChildDecision {
    RestoreParent,
    Quarantine,
}

/// Classify a redrive of a ready child from whether it progressed and whether a request was
/// refused admission (not entered) during it.
pub const fn nested_child_redrive(progressed: bool, refused_admission: bool) -> NestedChildRedrive {
    if progressed {
        NestedChildRedrive::Progressed
    } else if refused_admission {
        NestedChildRedrive::Waiting
    } else {
        NestedChildRedrive::Uncertain
    }
}

/// Identity of one retained asynchronous child completion. Callers must validate that this
/// exact owner remains parked and that its effect returned Pending before offering it here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedOwnedCompletion<Route, Dispatch> {
    pub route: Route,
    pub dispatch: Dispatch,
    pub reply: u64,
    pub token: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedOwnedEffectPhase {
    CanonicalStart,
    CanonicalPending,
    ReadyReply,
    ReplyEntered,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedRetainedReplyPhase {
    Parked,
    ReplyEntered,
    Acknowledged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedOwnedEffectRow<Route, Dispatch, Kind> {
    pub owner: NestedOwnedCompletion<Route, Dispatch>,
    pub object_identity: u64,
    pub kind: Kind,
    pub phase: NestedOwnedEffectPhase,
    pub reply_phase: NestedRetainedReplyPhase,
}

/// One directory publication retained across a nested broker pass. The reservation includes
/// the native request identity when a backend effect has actually entered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedOwnedPublicationRow<Route, Dispatch, Canonical, Reservation> {
    pub owner: NestedOwnedCompletion<Route, Dispatch>,
    pub canonical_reservation: Canonical,
    pub reservation: Reservation,
    pub phase: NestedOwnedPublicationPhase,
    pub reply_phase: NestedRetainedReplyPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedOwnedPublicationPhase {
    Start,
    BusyNoEffect,
    PendingEffect,
    ReadyReply,
    ReplyEntered,
    Indeterminate,
}

/// Evidence from the selected row's one native attempt, not a phase label inferred later.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedPublicationObservation {
    CertifiedNoEffect,
    PolledPendingEffect,
}

fn same_effect_identity<Route: Eq, Dispatch: Eq, Kind: Eq>(
    left: &NestedOwnedEffectRow<Route, Dispatch, Kind>,
    right: &NestedOwnedEffectRow<Route, Dispatch, Kind>,
) -> bool {
    left.owner == right.owner
        && left.object_identity == right.object_identity
        && left.kind == right.kind
}

fn owned_effect_reply_is_safe<Route, Dispatch, Kind>(
    before: &NestedOwnedEffectRow<Route, Dispatch, Kind>,
    after: &NestedOwnedEffectRow<Route, Dispatch, Kind>,
) -> bool {
    use NestedOwnedEffectPhase as Effect;
    use NestedRetainedReplyPhase as Reply;
    if before.phase != after.phase { return false; }
    match before.phase {
        Effect::CanonicalStart | Effect::CanonicalPending | Effect::ReadyReply =>
            before.reply_phase == Reply::Parked && after.reply_phase == Reply::Parked,
        // ReplyEntered is set before native send. Only the exact stored ACK proves that
        // the send took effect; an unacknowledged phase cannot authorize a parent restore.
        Effect::ReplyEntered =>
            matches!(before.reply_phase, Reply::ReplyEntered | Reply::Acknowledged)
                && after.reply_phase == Reply::Acknowledged,
        Effect::Indeterminate => false,
    }
}

/// An idle broker turn may have several independent retained directory effects. The exact
/// observed Pending row must survive, every selected row must retain its object and physical
/// completion owner, and no other row may hide an uncertain native effect or Reply send.
/// Row order is irrelevant because the broker rotates its scan cursor.
fn effect_rows_stable<Route: Eq, Dispatch: Eq, Kind: Eq>(
    before: &[NestedOwnedEffectRow<Route, Dispatch, Kind>],
    after: &[NestedOwnedEffectRow<Route, Dispatch, Kind>],
) -> bool {
    if before.len() != after.len() { return false; }
    for (index, selected) in before.iter().enumerate() {
        // A Reply or canonical object cannot be used as authority for two effect rows.
        if before[index + 1..].iter().any(|other|
            selected.owner == other.owner || selected.owner.reply == other.owner.reply
                || selected.object_identity == other.object_identity)
        {
            return false;
        }
        let mut matches = after.iter().filter(|current| same_effect_identity(selected, current));
        let Some(current) = matches.next() else { return false; };
        if matches.next().is_some() || !owned_effect_reply_is_safe(selected, current) {
            return false;
        }
    }
    true
}

pub fn nested_child_redrive_for_owned_effect_rows<Route: Eq, Dispatch: Eq, Kind: Eq>(
    progressed: bool,
    refused_admission: bool,
    before: &[NestedOwnedEffectRow<Route, Dispatch, Kind>],
    after: &[NestedOwnedEffectRow<Route, Dispatch, Kind>],
    observed: Option<NestedOwnedCompletion<Route, Dispatch>>,
    uncertain_publication: bool,
) -> NestedChildRedrive {
    if progressed { return NestedChildRedrive::Progressed; }
    if refused_admission { return NestedChildRedrive::Waiting; }
    if uncertain_publication || before.is_empty() || !effect_rows_stable(before, after) {
        return NestedChildRedrive::Uncertain;
    }
    let Some(observed) = observed else { return NestedChildRedrive::Uncertain; };
    if !before.iter().any(|row| row.owner == observed
        && row.phase == NestedOwnedEffectPhase::CanonicalPending
        && row.reply_phase == NestedRetainedReplyPhase::Parked)
    {
        return NestedChildRedrive::Uncertain;
    }
    NestedChildRedrive::OwnedPending
}

/// Classify a selected directory publication only after the broker has authenticated the
/// canonical no-effect or pending-request receipt and its retained service Reply.
pub fn nested_child_redrive_for_owned_publication_rows<
    Route: Eq, Dispatch: Eq, Canonical: Eq, Reservation: Eq, Kind: Eq,
>(
    progressed: bool,
    before: &[NestedOwnedPublicationRow<Route, Dispatch, Canonical, Reservation>],
    after: &[NestedOwnedPublicationRow<Route, Dispatch, Canonical, Reservation>],
    observed: Option<(NestedOwnedCompletion<Route, Dispatch>, NestedPublicationObservation)>,
    effects_before: &[NestedOwnedEffectRow<Route, Dispatch, Kind>],
    effects_after: &[NestedOwnedEffectRow<Route, Dispatch, Kind>],
) -> NestedChildRedrive {
    if progressed { return NestedChildRedrive::Progressed; }
    if before.is_empty() || before.len() != after.len()
        || !effect_rows_stable(effects_before, effects_after)
    {
        return NestedChildRedrive::Uncertain;
    }
    for (index, selected) in before.iter().enumerate() {
        if before[index + 1..].iter().any(|other|
            selected.owner == other.owner || selected.owner.reply == other.owner.reply
                || selected.canonical_reservation == other.canonical_reservation)
            || effects_before.iter().any(|effect|
                selected.owner == effect.owner || selected.owner.reply == effect.owner.reply)
        {
            return NestedChildRedrive::Uncertain;
        }
        let mut matches = after.iter().filter(|current|
            selected.owner == current.owner
                && selected.canonical_reservation == current.canonical_reservation
                && selected.reservation == current.reservation);
        let Some(current) = matches.next() else { return NestedChildRedrive::Uncertain; };
        if matches.next().is_some() || selected.phase != current.phase
            || selected.phase == NestedOwnedPublicationPhase::Indeterminate
        {
            return NestedChildRedrive::Uncertain;
        }
        let reply_safe = match selected.phase {
            NestedOwnedPublicationPhase::ReplyEntered =>
                matches!(selected.reply_phase, NestedRetainedReplyPhase::ReplyEntered
                    | NestedRetainedReplyPhase::Acknowledged)
                    && current.reply_phase == NestedRetainedReplyPhase::Acknowledged,
            _ => selected.reply_phase == NestedRetainedReplyPhase::Parked
                && current.reply_phase == NestedRetainedReplyPhase::Parked,
        };
        if !reply_safe { return NestedChildRedrive::Uncertain; }
    }
    let Some((owner, observation)) = observed else { return NestedChildRedrive::Uncertain; };
    let phase = match observation {
        NestedPublicationObservation::CertifiedNoEffect => NestedOwnedPublicationPhase::BusyNoEffect,
        NestedPublicationObservation::PolledPendingEffect => NestedOwnedPublicationPhase::PendingEffect,
    };
    if !before.iter().any(|row| row.owner == owner && row.phase == phase) {
        return NestedChildRedrive::Uncertain;
    }
    match observation {
        NestedPublicationObservation::CertifiedNoEffect => NestedChildRedrive::Waiting,
        NestedPublicationObservation::PolledPendingEffect => NestedChildRedrive::OwnedPending,
    }
}

impl From<bool> for NestedChildRedrive {
    fn from(progressed: bool) -> Self { nested_child_redrive(progressed, false) }
}

impl NestedChildRedrive {
    pub const fn decision(self) -> NestedChildDecision {
        match self {
            Self::Progressed | Self::Waiting | Self::OwnedPending =>
                NestedChildDecision::RestoreParent,
            Self::Uncertain => NestedChildDecision::Quarantine,
        }
    }
}

/// Fold one runner's redrive into a pass. Any progress is progress (an uncertain runner's work
/// stays retained); otherwise one uncertain runner makes the pass uncertain, and only a pass in
/// which every tried runner was refused admission is waiting. An owned pending completion
/// remains distinct from both a no-effect wait and an uncertain effect.
pub const fn fold_nested_child_redrive(
    pass: Option<NestedChildRedrive>,
    runner: NestedChildRedrive,
) -> Option<NestedChildRedrive> {
    Some(match (pass, runner) {
        (Some(NestedChildRedrive::Progressed), _) | (_, NestedChildRedrive::Progressed) =>
            NestedChildRedrive::Progressed,
        (Some(NestedChildRedrive::Uncertain), _) | (_, NestedChildRedrive::Uncertain) =>
            NestedChildRedrive::Uncertain,
        (Some(NestedChildRedrive::OwnedPending), _) | (_, NestedChildRedrive::OwnedPending) =>
            NestedChildRedrive::OwnedPending,
        _ => NestedChildRedrive::Waiting,
    })
}

/// The outcome of a pass over the runners it tried; a ready pass that tried none is uncertain.
pub fn combine_nested_child_redrives(tried: &[NestedChildRedrive]) -> NestedChildRedrive {
    tried.iter().fold(None, |pass, runner| fold_nested_child_redrive(pass, *runner))
        .unwrap_or(NestedChildRedrive::Uncertain)
}

/// Dispatch admission counters sampled around one row attempt (#427).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdmissionCounts {
    /// Dispatches refused admission by every lane, with nothing entered.
    pub refusals: u64,
    /// Admitted dispatches that returned or yielded from their provider.
    pub admitted: u64,
}

/// Whether a runner actually advanced a retained row on this turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedRowAttempt {
    /// No row entered its advance step, so this turn made no provider effect.
    NotAttempted,
    /// A row entered its advance step; a false result still needs admission evidence.
    Attempted { progressed: bool },
}

/// Existing boolean runners always represent an attempted row. In particular, a false result
/// cannot establish that no row was selected.
impl From<bool> for NestedRowAttempt {
    fn from(progressed: bool) -> Self { Self::Attempted { progressed } }
}

/// One runner's pass over up to `attempts` retained rows, classifying each row attempt by its
/// own admission (#427). A row attempt advances one row by one stage, so it makes at most one
/// dispatch. A refused dispatch is decided before anything enters, so nothing nests inside it:
/// the attempt was refused only if a refusal was counted and no admitted dispatch returned.
/// A refusal on one row never excuses another row, and a refusal nested inside an admitted
/// dispatch is not that row's own. Stops at the first progressed row or when no further row was
/// attempted. `None` means no row was attempted.
pub fn nested_rows_pass<R: Into<NestedRowAttempt>>(
    attempts: usize,
    counts: impl Fn() -> AdmissionCounts,
    mut redrive_one: impl FnMut() -> R,
) -> (bool, Option<NestedChildRedrive>) {
    let mut pass = None;
    for _ in 0..attempts {
        let before = counts();
        let progressed = match redrive_one().into() {
            NestedRowAttempt::NotAttempted => break,
            NestedRowAttempt::Attempted { progressed } => progressed,
        };
        let after = counts();
        let refused = after.refusals != before.refusals && after.admitted == before.admitted;
        pass = fold_nested_child_redrive(pass, nested_child_redrive(progressed, refused));
        if progressed { return (true, pass); }
    }
    (false, pass)
}
