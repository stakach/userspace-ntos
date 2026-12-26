//! Source Reply/callback admission for a foreign lower POWER request.
//!
//! A source-visible Reply is not proof that its native completion callback returned. The
//! forwarding pin stays live across that interval even if the source service is cancelled.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LowerControlProgress {
    pub cancelled: bool,
    pub reply_entered: bool,
    pub source_published: bool,
    pub native_completed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LowerControlDecision {
    MayDispatch,
    RetainLiveCallback,
    RetireStoppedSource,
    RetireAfterNativeCompletion,
}

pub const fn decision(progress: LowerControlProgress) -> LowerControlDecision {
    if !progress.cancelled {
        return LowerControlDecision::MayDispatch;
    }
    if progress.reply_entered && progress.source_published && !progress.native_completed {
        return LowerControlDecision::RetainLiveCallback;
    }
    if progress.native_completed {
        LowerControlDecision::RetireAfterNativeCompletion
    } else {
        LowerControlDecision::RetireStoppedSource
    }
}
