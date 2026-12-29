//! `NtSuspendProcess` and `NtResumeProcess`: every thread of a process is suspended or resumed once.

use super::*;
use nt_process::thread_suspend::ThreadSuspendOperation;

const PROCESS_SUSPEND_RESUME: u32 = 0x0800;

impl ExecNtHandler {
    pub(super) unsafe fn nt_control_process_threads(
        &mut self,
        handle: u64,
        operation: ThreadSuspendOperation,
    ) -> u32 {
        match self.control_process_threads(handle, operation) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }

    /// The caller may be one of the threads: it stops when it gets its reply.
    unsafe fn control_process_threads(
        &mut self,
        handle: u64,
        operation: ThreadSuspendOperation,
    ) -> Result<(), u32> {
        // An ended process still has its object, but no address space.
        let caller = self.pm_pid_for_pi(self.pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let pid = self.pm.resolve_process_handle(caller, handle, PROCESS_SUSPEND_RESUME)?;
        let mut result = Ok(());
        let mut next = self.pm.next_thread_to_control(pid, None)?;
        while let Some(tid) = next {
            match crate::thread_suspend::control(self, tid, operation) {
                // A thread at the limit stays suspended.
                Ok(_) | Err(nt_process::STATUS_SUSPEND_COUNT_EXCEEDED) => {}
                // NT cannot fail here. The others are still done, but the caller must know.
                Err(status) => result = result.and(Err(status)),
            }
            if operation == ThreadSuspendOperation::Resume
                && self.pm.thread(tid).is_some_and(|thread| thread.suspend_count == 0)
            {
                self.observe_desktop_thread_activation(u64::from(tid));
            }
            next = self.pm.next_thread_to_control(pid, Some(tid))?;
        }
        result
    }
}
