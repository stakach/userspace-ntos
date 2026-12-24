//! NtCompareObjects, NtSetTimerResolution and NtQueryTimerResolution. `nt-process` owns object
//! identity and each process's resolution request; this adapter resolves the caller and moves the
//! arguments.
//!
//! The kernel clock has one fixed interval, so the coarsest, finest and current resolutions are
//! all `SYSTEM_TIME_INCREMENT_100NS`. `ExSetTimerResolution` returns the current interval when it
//! cannot be made finer, which here is always.

use super::*;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;

impl ExecNtHandler {
    /// NtCompareObjects(FirstObjectHandle, SecondObjectHandle).
    pub(super) fn nt_compare_objects(
        &self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        match self.native_handle_caller(previous_mode) {
            Ok(caller) => self.pm.compare_native_objects(caller, args[0], args[1]),
            Err(status) => status,
        }
    }

    /// NtSetTimerResolution(DesiredResolution, BOOLEAN SetResolution, *CurrentResolution).
    pub(super) fn nt_set_timer_resolution(&mut self, args: &[u64]) -> u32 {
        let Some(pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        if !unsafe { self.xas_write_u32(args[2], SYSTEM_TIME_INCREMENT_100NS) } {
            return STATUS_ACCESS_VIOLATION;
        }
        self.pm.request_timer_resolution(pid, args[1] as u8 != 0)
    }

    /// NtQueryTimerResolution(*MinimumResolution, *MaximumResolution, *ActualResolution).
    pub(super) fn nt_query_timer_resolution(&mut self, args: &[u64]) -> u32 {
        let outputs = [args[0], args[1], args[2]];
        for output in outputs {
            if !unsafe { self.probe_user_output(output, core::mem::size_of::<u32>()) } {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        for output in outputs {
            if !unsafe { self.xas_write_u32(output, SYSTEM_TIME_INCREMENT_100NS) } {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        0
    }
}
