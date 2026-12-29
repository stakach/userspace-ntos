//! Input lengths of `NtSetInformationThread` and the ideal processor.

use crate::{
    ProcessManager, ThreadId, MAXIMUM_PROCESSORS, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER,
};

/// The exact input length of a class whose value fits one register.
pub fn thread_set_information_length(information_class: u32) -> Result<usize, u32> {
    match information_class {
        // ThreadPriority, ThreadBasePriority, ThreadZeroTlsCell
        2 | 3 | 10 => Ok(4),
        // ThreadAffinityMask, ThreadQuerySetWin32StartAddress
        4 | 9 => Ok(8),
        // ThreadIdealProcessor, ThreadPriorityBoost: a ULONG, as kernel32 passes it. (ReactOS
        // asks for a ULONG_PTR.)
        13 | 14 => Ok(4),
        // ThreadHideFromDebugger
        17 => Ok(0),
        // ThreadBreakOnTermination
        18 => Ok(4),
        // ThreadGroupInformation
        38 => Ok(0x10),
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

impl ProcessManager {
    /// `KeSetIdealProcessorThread`: the previous ideal processor, which the service returns as its
    /// status. A processor outside the thread's affinity changes nothing, so
    /// `MAXIMUM_PROCESSORS` only asks.
    pub fn set_thread_ideal_processor(&mut self, tid: ThreadId, ideal: u64) -> Result<u32, u32> {
        if ideal > MAXIMUM_PROCESSORS {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let thread = self.threads.get_mut(&tid).ok_or(STATUS_INVALID_HANDLE)?;
        let previous = thread.ideal_processor as u32;
        if ideal < MAXIMUM_PROCESSORS && thread.affinity_mask & (1 << ideal) != 0 {
            thread.ideal_processor = ideal;
        }
        Ok(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boost_switch_and_the_ideal_processor_are_a_ulong() {
        assert_eq!(thread_set_information_length(13), Ok(4));
        assert_eq!(thread_set_information_length(14), Ok(4));
        assert_eq!(thread_set_information_length(4), Ok(8));
        assert_eq!(thread_set_information_length(12), Err(STATUS_INVALID_INFO_CLASS));
    }

    #[test]
    fn the_ideal_processor_stays_inside_the_affinity() {
        let mut pm = ProcessManager::new_with_active_processor_count(4).unwrap();
        let pid = pm.create_process("ideal.exe", None, None);
        let tid = pm.create_thread(pid, 0x1000, 0, false).unwrap();
        assert_eq!(pm.set_thread_ideal_processor(tid, 2), Ok(0));
        // Asking, and a processor that does not exist, change nothing.
        assert_eq!(pm.set_thread_ideal_processor(tid, MAXIMUM_PROCESSORS), Ok(2));
        assert_eq!(pm.set_thread_ideal_processor(tid, 5), Ok(2));
        assert_eq!(pm.thread_ideal_processor(tid), Some(2));
        assert_eq!(
            pm.set_thread_ideal_processor(tid, MAXIMUM_PROCESSORS + 1),
            Err(STATUS_INVALID_PARAMETER)
        );
    }
}
