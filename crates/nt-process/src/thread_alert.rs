//! `KTHREAD.Alerted`: alerts that wait for a thread's next alertable wait.

use super::*;

/// Whose alert it is: `NtAlertThread` from user mode alerts user mode, `NtAlertResumeThread`
/// always alerts kernel mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertMode {
    Kernel,
    User,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ThreadAlerts {
    kernel: bool,
    user: bool,
}

impl ThreadAlerts {
    fn flag(&mut self, mode: AlertMode) -> &mut bool {
        match mode {
            AlertMode::Kernel => &mut self.kernel,
            AlertMode::User => &mut self.user,
        }
    }
}

/// What ends a user-mode alertable wait before it starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitInterruption {
    Alerted,
    UserApc,
}

impl ProcessManager {
    /// Leave an alert for the thread's next alertable wait. Alerts do not add up.
    pub fn set_thread_alert(&mut self, tid: ThreadId, mode: AlertMode) {
        if let Some(thread) = self.threads.get_mut(&tid) {
            *thread.alerts.flag(mode) = true;
        }
    }

    pub fn is_thread_alerted(&mut self, tid: ThreadId, mode: AlertMode) -> bool {
        self.threads.get_mut(&tid).is_some_and(|thread| *thread.alerts.flag(mode))
    }

    /// `KeTestAlertThread`: take the alert left for one mode.
    pub fn take_thread_alert(&mut self, tid: ThreadId, mode: AlertMode) -> bool {
        self.threads
            .get_mut(&tid)
            .is_some_and(|thread| core::mem::take(thread.alerts.flag(mode)))
    }

    /// `KiCheckAlertability` for a user-mode alertable wait. A user alert precedes a queued APC,
    /// and a kernel alert follows it. An alert is taken; the APC stays queued.
    pub fn take_wait_interruption(&mut self, tid: ThreadId) -> Option<WaitInterruption> {
        if self.take_thread_alert(tid, AlertMode::User) {
            Some(WaitInterruption::Alerted)
        } else if self.peek_user_apc(tid).is_some() {
            Some(WaitInterruption::UserApc)
        } else if self.take_thread_alert(tid, AlertMode::Kernel) {
            Some(WaitInterruption::Alerted)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thread() -> (ProcessManager, ProcessId, ThreadId) {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("alert.exe", None, None);
        let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
        (pm, pid, tid)
    }

    #[test]
    fn an_alert_ends_one_wait_however_often_it_was_sent() {
        let (mut pm, _, tid) = thread();
        assert_eq!(pm.take_wait_interruption(tid), None);
        pm.set_thread_alert(tid, AlertMode::User);
        pm.set_thread_alert(tid, AlertMode::User);
        assert_eq!(pm.take_wait_interruption(tid), Some(WaitInterruption::Alerted));
        assert_eq!(pm.take_wait_interruption(tid), None);
    }

    #[test]
    fn a_queued_apc_goes_between_the_user_and_the_kernel_alert() {
        let (mut pm, pid, tid) = thread();
        let apc = UserApc {
            routine: 1, normal_context: 2, system_argument1: 3, system_argument2: 4,
        };
        pm.queue_user_apc(pid, tid, u64::MAX - 1, apc).unwrap();
        pm.set_thread_alert(tid, AlertMode::Kernel);
        pm.set_thread_alert(tid, AlertMode::User);
        assert_eq!(pm.take_wait_interruption(tid), Some(WaitInterruption::Alerted));
        assert_eq!(pm.take_wait_interruption(tid), Some(WaitInterruption::UserApc));
        assert_eq!(pm.take_user_apc(tid), Some(apc));
        assert_eq!(pm.take_wait_interruption(tid), Some(WaitInterruption::Alerted));
        assert_eq!(pm.take_wait_interruption(tid), None);
    }

    #[test]
    fn testing_for_an_alert_sees_only_the_callers_mode() {
        let (mut pm, _, tid) = thread();
        pm.set_thread_alert(tid, AlertMode::Kernel);
        assert!(!pm.take_thread_alert(tid, AlertMode::User));
        assert!(pm.is_thread_alerted(tid, AlertMode::Kernel));
        assert!(pm.take_thread_alert(tid, AlertMode::Kernel));
    }
}
