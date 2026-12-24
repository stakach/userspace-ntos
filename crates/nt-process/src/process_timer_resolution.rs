//! `EPROCESS.SetTimerResolution`: the one timer-resolution request a process can hold.

use crate::{ProcessId, ProcessManager, STATUS_INVALID_HANDLE, STATUS_SUCCESS};

pub const STATUS_TIMER_RESOLUTION_NOT_SET: u32 = 0xC000_0245;

impl ProcessManager {
    /// Record (`set`) or clear the process's request, as `NtSetTimerResolution` does. Clearing a
    /// request that was never made is reported, not ignored.
    pub fn request_timer_resolution(&mut self, pid: ProcessId, set: bool) -> u32 {
        let Some(process) = self.processes.get_mut(&pid) else {
            return STATUS_INVALID_HANDLE;
        };
        let held = core::mem::replace(&mut process.timer_resolution_requested, set);
        if set || held {
            STATUS_SUCCESS
        } else {
            STATUS_TIMER_RESOLUTION_NOT_SET
        }
    }
}
