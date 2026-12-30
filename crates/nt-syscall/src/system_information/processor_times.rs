//! `SystemProcessorPerformanceInformation` and `SystemProcessorIdleCycleTimeInformation`.

pub const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_SIZE: usize = 0x30;

/// What the kernel and the thread samples say about one processor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessorTime {
    /// Without a thread to run.
    pub idle_us: u64,
    pub total_us: u64,
    /// Of the threads of processes, in user mode.
    pub user_100ns: u64,
}

impl ProcessorTime {
    pub const fn idle_100ns(self) -> u64 {
        self.idle_us.saturating_mul(10)
    }

    /// `SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION`. The kernel time includes the idle time. Nothing
    /// accounts for DPCs and interrupts: those fields are zero, and the time is kernel time.
    pub fn encode(self) -> [u8; SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_SIZE] {
        let total = self.total_us.saturating_mul(10);
        // The samples are taken at different moments.
        let user = self.user_100ns.min(total.saturating_sub(self.idle_100ns()));
        let mut output = [0; SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_SIZE];
        for (index, value) in [self.idle_100ns(), total - user, user].into_iter().enumerate() {
            output[index * 8..][..8].copy_from_slice(&value.to_le_bytes());
        }
        output
    }

    /// The idle time in cycles of a time stamp counter with this frequency.
    pub fn idle_cycles(self, frequency_hz: u64) -> u64 {
        let cycles = u128::from(self.idle_us) * u128::from(frequency_hz) / 1_000_000;
        cycles.min(u128::from(u64::MAX)) as u64
    }
}

/// How many processors a buffer of `length` bytes takes: as many as fit, at least one.
pub const fn performance_records(length: usize, processors: usize) -> Option<usize> {
    match length / SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_SIZE {
        0 => None,
        fit if fit < processors => Some(fit),
        _ => Some(processors),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times(record: &[u8]) -> [u64; 3] {
        [0, 8, 16].map(|at| u64::from_le_bytes(record[at..at + 8].try_into().unwrap()))
    }

    #[test]
    fn idle_time_is_part_of_the_kernel_time() {
        let time = ProcessorTime { idle_us: 700, total_us: 1000, user_100ns: 2000 };
        let record = time.encode();
        assert_eq!(times(&record), [7000, 8000, 2000]);
        assert!(record[24..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn user_time_never_exceeds_the_busy_time() {
        let time = ProcessorTime { idle_us: 700, total_us: 1000, user_100ns: 9000 };
        assert_eq!(times(&time.encode()), [7000, 7000, 3000]);
        assert_eq!(times(&ProcessorTime::default().encode()), [0; 3]);
    }

    #[test]
    fn cycles_follow_the_counter_frequency() {
        let time = ProcessorTime { idle_us: 2_000_000, ..Default::default() };
        assert_eq!(time.idle_cycles(2_450_000_000), 4_900_000_000);
        let long = ProcessorTime { idle_us: u64::MAX, ..Default::default() };
        assert_eq!(long.idle_cycles(4_000_000_000), u64::MAX);
    }

    #[test]
    fn a_buffer_takes_the_processors_that_fit() {
        assert_eq!(performance_records(0x2f, 4), None);
        assert_eq!(performance_records(0x30, 4), Some(1));
        assert_eq!(performance_records(0x100, 4), Some(4));
        assert_eq!(performance_records(0x1000, 4), Some(4));
    }
}
