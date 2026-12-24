//! `NtAlertThread`, `NtAlertResumeThread` and `NtTestAlert`: alerts that end alertable waits.
//!
//! The per-thread-ID alerts behind `RtlWaitOnAddress` are a separate mechanism (`thread_alert`).

use super::*;
use nt_process::thread_alert::{AlertMode, WaitInterruption};

pub(crate) const STATUS_ALERTED: u32 = 0x0000_0101;
const THREAD_SUSPEND_RESUME: u32 = 0x0002;

impl ExecNtHandler {
    /// What ends the current thread's alertable wait before it starts: the status to return, or
    /// `None` to go on waiting.
    pub(crate) unsafe fn interrupt_alertable_wait(&mut self) -> Result<Option<u32>, u32> {
        let tid = self.current_tid as nt_process::ThreadId;
        match self.pm.take_wait_interruption(tid) {
            Some(WaitInterruption::Alerted) => Ok(Some(STATUS_ALERTED)),
            Some(WaitInterruption::UserApc) => {
                let status = crate::delay_apc::STATUS_USER_APC;
                Ok(self.try_deliver_current_user_apc(status)?.then_some(status))
            }
            None => Ok(None),
        }
    }

    /// NtTestAlert(): take a user alert, or else run a queued APC.
    pub(super) unsafe fn nt_test_alert(&mut self) -> u32 {
        let tid = self.current_tid as nt_process::ThreadId;
        if self.pm.take_thread_alert(tid, AlertMode::User) {
            return STATUS_ALERTED;
        }
        self.try_deliver_current_user_apc(0).map_or_else(|status| status, |_| 0)
    }

    /// `KeTestAlertThread` as `NtContinue` restores `context`: a user alert is taken, or else a
    /// queued APC interrupts the restored context. Returns the context to restore.
    pub(super) unsafe fn test_alert_on_continue(
        &mut self,
        tcb: u64,
        context: nt_thread_start::amd64_context::LegacyContextRestore,
    ) -> Result<nt_thread_start::amd64_context::LegacyContextRestore, u32> {
        let tid = self.current_tid as nt_process::ThreadId;
        if self.pm.take_thread_alert(tid, AlertMode::User) {
            return Ok(context);
        }
        crate::user_apc::interrupt_continue(self, tcb, context)
    }

    /// NtContinueEx(*Context, *ContinueArgument).
    pub(super) unsafe fn nt_continue_ex(&mut self, args: &[u64]) -> u32 {
        let test_alert = nt_thread_start::amd64_context::continue_tests_alert(args[1], |flags| {
            self.capture_user_u32(flags)
        });
        match test_alert {
            Ok(test_alert) => self.nt_continue(args[0], test_alert),
            Err(status) => status,
        }
    }

    /// NtAlertThread(ThreadHandle).
    pub(super) unsafe fn nt_alert_thread(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let mode = match previous_mode {
            nt_syscall::ProcessorMode::KernelMode => AlertMode::Kernel,
            nt_syscall::ProcessorMode::UserMode => AlertMode::User,
        };
        match self.alert_target(args[0]) {
            Ok(tid) => {
                self.alert_thread(tid, mode);
                0
            }
            Err(status) => status,
        }
    }

    /// NtAlertResumeThread(ThreadHandle, *PreviousSuspendCount).
    pub(super) unsafe fn nt_alert_resume_thread(&mut self, args: &[u64]) -> u32 {
        let target = match self.alert_target(args[0]) {
            Ok(tid) => tid,
            Err(status) => return status,
        };
        let status =
            self.nt_resume_thread_with_user_memory(args, SyscallUserMemory::CurrentProcess);
        if status == 0 {
            self.alert_thread(target, AlertMode::Kernel);
        }
        status
    }

    /// NtAlertMultipleThreadByThreadId(*ThreadIds, Count, Boost, BoostArgument). Every thread is
    /// checked before any is alerted.
    pub(super) unsafe fn nt_alert_multiple_thread_by_thread_id(&mut self, args: &[u64]) -> u32 {
        let mut targets = Vec::new();
        for index in 0..u64::from(nt_ulong_arg(args[1])) {
            let target = args[0]
                .checked_add(index * 8)
                .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)
                .and_then(|pointer| self.capture_user_u64(pointer))
                .and_then(|tid| crate::thread_alert::check_target(self, tid).map(|()| tid));
            match target {
                Ok(_) if targets.try_reserve(1).is_err() => return STATUS_INSUFFICIENT_RESOURCES,
                Ok(tid) => targets.push(tid),
                Err(status) => return status,
            }
        }
        for tid in targets {
            let status = crate::thread_alert::alert(self, tid);
            if status != 0 {
                return status;
            }
        }
        0
    }

    fn alert_target(&self, handle: u64) -> Result<nt_process::ThreadId, u32> {
        let caller = self.pm_pid_for_pi(self.pi).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let current = self.current_tid as nt_process::ThreadId;
        self.pm.resolve_thread_handle(caller, current, handle, THREAD_SUSPEND_RESUME)
    }

    /// `KeAlertThread`: end the thread's alertable wait, or leave the alert for its next one. A
    /// wait for file I/O is not ended; it returns with the I/O and the alert stays.
    unsafe fn alert_thread(&mut self, tid: nt_process::ThreadId, mode: AlertMode) {
        if self.pm.is_thread_alerted(tid, mode) {
            return;
        }
        let thread = u64::from(tid);
        let ended = crate::object_wait_apc::alert(self, thread)
            || crate::delay_apc::alert(self, thread)
            || crate::io_completion_apc::alert(self, thread);
        if !ended {
            self.pm.set_thread_alert(tid, mode);
        }
    }
}
