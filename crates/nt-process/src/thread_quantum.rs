//! A thread's quantum, charged with the time spent on its behalf.
//!
//! NT charges a clock interval to the running thread, also while it runs inside a system call.
//! At the end of the quantum the thread goes behind the ready threads of its own priority.

use super::*;

/// What one clock interval takes from a quantum.
const CLOCK_QUANTUM_DECREMENT: i8 = 3;
/// The shortest quantum of NT's tables, for a thread whose process was given none yet.
const DEFAULT_QUANTUM: u8 = 6;

pub(crate) fn full_quantum(quantum_reset: u8) -> i8 {
    match quantum_reset {
        0 => DEFAULT_QUANTUM as i8,
        reset => reset.min(i8::MAX as u8) as i8,
    }
}

impl ProcessManager {
    /// Charge `elapsed_100ns` to `tid`. True when its quantum ended, however long the time was:
    /// the quantum is full again then, a boosted thread is one level lower, and the caller gives
    /// the scheduler that priority, which puts the thread behind its peers.
    pub fn charge_thread_quantum(
        &mut self,
        tid: ThreadId,
        elapsed_100ns: u64,
        clock_interval_100ns: u64,
    ) -> Result<bool, u32> {
        if clock_interval_100ns == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let thread = self.threads.get_mut(&tid).ok_or(STATUS_INVALID_HANDLE)?;
        if thread.quantum <= 0 {
            thread.quantum = full_quantum(thread.quantum_reset);
        }
        let charge = thread.quantum_charge_100ns.saturating_add(elapsed_100ns);
        let intervals = charge / clock_interval_100ns;
        let left = i64::from(thread.quantum) - i64::from(CLOCK_QUANTUM_DECREMENT)
            * i64::try_from(intervals).unwrap_or(i64::MAX / 4).min(i64::MAX / 4);
        if left > 0 {
            thread.quantum = left as i8;
            thread.quantum_charge_100ns = charge % clock_interval_100ns;
            return Ok(false);
        }
        let mut state = thread.scheduling_state();
        state.end_quantum();
        thread.set_scheduling_state(state);
        thread.quantum_charge_100ns = 0;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: u64 = 10_000;

    fn thread() -> (ProcessManager, ThreadId) {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("busy.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        (pm, tid)
    }

    #[test]
    fn short_calls_add_up_to_the_end_of_the_quantum() {
        let (mut pm, tid) = thread();
        for _ in 0..19 {
            assert_eq!(pm.charge_thread_quantum(tid, INTERVAL / 10, INTERVAL), Ok(false));
        }
        assert_eq!(pm.charge_thread_quantum(tid, INTERVAL / 10, INTERVAL), Ok(true));
        assert_eq!(pm.charge_thread_quantum(tid, INTERVAL / 10, INTERVAL), Ok(false));
    }

    #[test]
    fn one_long_call_ends_one_quantum() {
        let (mut pm, tid) = thread();
        assert_eq!(pm.charge_thread_quantum(tid, u64::MAX, INTERVAL), Ok(true));
        assert_eq!(pm.charge_thread_quantum(tid, INTERVAL, INTERVAL), Ok(false));
        assert_eq!(pm.charge_thread_quantum(tid, INTERVAL, INTERVAL), Ok(true));
    }

    #[test]
    fn the_quantum_of_its_process_is_used_once_one_is_set() {
        let (mut pm, tid) = thread();
        pm.threads.get_mut(&tid).unwrap().quantum_reset = 18;
        for _ in 0..5 {
            assert_eq!(pm.charge_thread_quantum(tid, INTERVAL, INTERVAL), Ok(false));
        }
        assert_eq!(pm.charge_thread_quantum(tid, INTERVAL, INTERVAL), Ok(true));
        assert_eq!(pm.thread_scheduling_state(tid).unwrap().quantum, 18);
    }

    #[test]
    fn an_unknown_thread_or_clock_is_refused() {
        let (mut pm, tid) = thread();
        assert_eq!(pm.charge_thread_quantum(tid, 1, 0), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(pm.charge_thread_quantum(0xffff, 1, INTERVAL), Err(STATUS_INVALID_HANDLE));
    }
}
