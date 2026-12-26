//! When a nested wait gives a forwarded control request a turn.
//!
//! A nested wait asks again after every turn, so a turn that has nothing to do must not be
//! offered: it would keep the waiting lane from blocking.

use crate::lower_control_cancel::LowerControlDecision;

/// How far the request to the lower driver has got.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LowerControlPhase {
    /// The lower driver has not been entered.
    Unsent,
    /// The lower driver keeps the request.
    AwaitingProvider,
    /// A returned dispatch or acknowledgement still has local work to do.
    Settling,
    /// There is an answer for the source, or a refusal.
    Decided,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LowerControlTurn {
    pub decision: LowerControlDecision,
    pub phase: LowerControlPhase,
    pub reply_entered: bool,
    /// For a source that acknowledges its answer: whether the reply to that was sent.
    pub acknowledgement_entered: Option<bool>,
}

pub fn turn_is_due(
    turn: LowerControlTurn,
    provider_admits: impl FnOnce() -> bool,
    provider_completed: impl FnOnce() -> bool,
) -> bool {
    if let Some(entered) = turn.acknowledgement_entered {
        return !entered;
    }
    match turn.decision {
        LowerControlDecision::RetainLiveCallback => return false,
        LowerControlDecision::RetireStoppedSource
        | LowerControlDecision::RetireAfterNativeCompletion => return true,
        LowerControlDecision::MayDispatch => {}
    }
    if turn.reply_entered {
        return false;
    }
    match turn.phase {
        LowerControlPhase::Unsent => provider_admits(),
        LowerControlPhase::AwaitingProvider => provider_completed(),
        LowerControlPhase::Settling | LowerControlPhase::Decided => true,
    }
}
