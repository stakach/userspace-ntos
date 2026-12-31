//! `NtWaitForDebugEvent` for a caller that has to wait.
//!
//! The caller parks on the debug object's event like any other wait. The end of its wait takes the
//! debug event, so the wait goes on if another thread was faster.

use crate::*;
use nt_process::dbgk::{DebugObjectId, DBGUI_WAIT_STATE_CHANGE_SIZE, STATUS_DEBUGGER_INACTIVE};

/// What a parked caller waits for.
#[derive(Clone, Copy)]
pub(crate) struct DebugEventWait {
    pub(crate) object: DebugObjectId,
    /// The caller's `DBGUI_WAIT_STATE_CHANGE`.
    pub(crate) state_change: u64,
    /// The event that ended the wait, until it is in the caller's memory.
    pub(crate) event: Option<[u8; DBGUI_WAIT_STATE_CHANGE_SIZE]>,
}

impl DebugEventWait {
    pub(crate) fn new(object: DebugObjectId, state_change: u64) -> Self {
        Self { object, state_change, event: None }
    }

    /// Take the next event for the debugger `pid`. Returns the status of the wait, or `None` if
    /// there is nothing to report and the wait goes on.
    pub(crate) fn take(&mut self, handler: &mut ExecNtHandler, pid: nt_process::ProcessId)
        -> Option<u32>
    {
        if handler.pm.debug_object(self.object).is_none() {
            // Its last handle was closed during the wait.
            return Some(STATUS_DEBUGGER_INACTIVE);
        }
        let taken = handler.pm.wait_for_debug_event(self.object, pid);
        handler.sync_debug_object_signal(self.object);
        match taken {
            Ok(Some(result)) => {
                self.event = Some(result.state_change);
                Some(nt_process::STATUS_SUCCESS)
            }
            Ok(None) => None,
            Err(status) => Some(status),
        }
    }

    /// Write the taken event, if any, into process `pi`. `Err` means that memory work has to end
    /// first; an address that cannot be written is the status of the wait.
    pub(crate) unsafe fn publish(&self, handler: &mut ExecNtHandler, pi: usize, status: u64)
        -> Result<u64, u32>
    {
        let Some(event) = &self.event else { return Ok(status) };
        match handler.process_memory_write_checked(pi, self.state_change, event) {
            Ok(()) => {
                DBGK_WAITS_SERVED.fetch_add(1, Ordering::Relaxed);
                Ok(status)
            }
            Err(nt_address_space::copy::MemoryCopyFailure::Retry(status)) => Err(status),
            Err(failure) => Ok(u64::from(failure.status())),
        }
    }
}
