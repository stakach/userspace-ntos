//! #732: the last operation that made a lane running, and the last that stopped it.
//! Read-only evidence for a root that finds a lane running with nothing driving it; no
//! decision reads it.

use crate::LaneHandle;

/// A lane-table operation that changes which lane is running.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunningOp {
    BeginDispatch,
    FinishDispatch,
    Suspend,
    ResumeExternal,
    ReparkExternal,
    CompleteExternal,
    RetireServiceWaitExternal,
    ReplaceExternal,
    TransferExternalToSuspension,
    AdmitRunning,
    RollbackAdmission,
    BeginResume,
    Rearm,
    QuarantineStoppedDispatch,
}

impl RunningOp {
    pub const fn name(self) -> &'static str {
        match self {
            Self::BeginDispatch => "begin-dispatch",
            Self::FinishDispatch => "finish-dispatch",
            Self::Suspend => "suspend",
            Self::ResumeExternal => "resume-external",
            Self::ReparkExternal => "repark-external",
            Self::CompleteExternal => "complete-external",
            Self::RetireServiceWaitExternal => "retire-service-wait-external",
            Self::ReplaceExternal => "replace-external",
            Self::TransferExternalToSuspension => "transfer-external-to-suspension",
            Self::AdmitRunning => "admit-running",
            Self::RollbackAdmission => "rollback-admission",
            Self::BeginResume => "begin-resume",
            Self::Rearm => "rearm",
            Self::QuarantineStoppedDispatch => "quarantine-stopped-dispatch",
        }
    }
}

/// One change: the operation, the lane it started or stopped, that lane's dispatch epoch
/// when recorded, and the table-wide order of the change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunningTransition {
    pub op: RunningOp,
    pub lane: LaneHandle,
    pub dispatch_epoch: Option<u64>,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RunningTransitions {
    pub last_set: Option<RunningTransition>,
    pub last_clear: Option<RunningTransition>,
    sequence: u64,
}

impl RunningTransitions {
    pub const fn new() -> Self {
        Self {
            last_set: None,
            last_clear: None,
            sequence: 0,
        }
    }

    /// Record a change from `previous` to `next`, each with its lane's dispatch epoch.
    pub(crate) fn record(
        &mut self,
        op: RunningOp,
        previous: Option<(LaneHandle, Option<u64>)>,
        next: Option<(LaneHandle, Option<u64>)>,
    ) {
        let (slot, (lane, dispatch_epoch)) = match (previous, next) {
            (_, Some(next)) => (&mut self.last_set, next),
            (Some(previous), None) => (&mut self.last_clear, previous),
            (None, None) => return,
        };
        self.sequence = self.sequence.wrapping_add(1);
        *slot = Some(RunningTransition {
            op,
            lane,
            dispatch_epoch,
            sequence: self.sequence,
        });
    }
}
