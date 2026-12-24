//! The order in which `NtGetNextProcess` and `NtGetNextThread` visit processes and threads.
//!
//! Ascending client id, which is creation order until an id is reused. The previous object only
//! marks a position, so a walk continues past an object that has gone meanwhile.

use crate::{ProcessId, ProcessManager, ThreadId, STATUS_INVALID_PARAMETER};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IterationOrder {
    Forward,
    Backward,
}

impl IterationOrder {
    /// `PROCESS_GET_NEXT_FLAGS_PREVIOUS_PROCESS` is the only flag either service has.
    pub fn from_flags(flags: u32) -> Result<Self, u32> {
        match flags {
            0 => Ok(Self::Forward),
            1 => Ok(Self::Backward),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    /// The id after `previous`, or the first one, of `ids` in ascending order.
    fn next(self, mut ids: impl DoubleEndedIterator<Item = u32>, previous: Option<u32>) -> Option<u32> {
        match self {
            Self::Forward => ids.find(|&id| previous.is_none_or(|previous| id > previous)),
            Self::Backward => ids.rfind(|&id| previous.is_none_or(|previous| id < previous)),
        }
    }
}

impl ProcessManager {
    pub fn next_process(
        &self,
        previous: Option<ProcessId>,
        order: IterationOrder,
    ) -> Option<ProcessId> {
        order.next(self.processes.iter().map(|(&id, _)| id), previous)
    }

    pub fn next_thread(
        &self,
        process: ProcessId,
        previous: Option<ThreadId>,
        order: IterationOrder,
    ) -> Option<ThreadId> {
        order.next(self.processes.get(&process)?.threads.iter().copied(), previous)
    }
}
