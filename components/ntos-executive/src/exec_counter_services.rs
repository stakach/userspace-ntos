//! Services about counters and clocks that the machine may not have.

use super::*;

static mut PROFILE_INTERVALS: nt_time::ProfileIntervals = nt_time::ProfileIntervals::new();

impl ExecNtHandler {
    /// NtConvertBetweenAuxiliaryCounterAndPerformanceCounter(ToPerformanceCounter, *From, *To,
    /// *Error). There is no auxiliary counter, so only the source is looked at.
    pub(super) unsafe fn nt_convert_auxiliary_counter(&mut self, args: &[u64]) -> u32 {
        const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
        match self.capture_user_u64(args[1]) {
            Ok(_) => STATUS_NOT_SUPPORTED,
            Err(status) => status,
        }
    }

    /// NtQueryIntervalProfile(ProfileSource, *Interval).
    pub(super) unsafe fn nt_query_interval_profile(&mut self, args: &[u64]) -> u32 {
        let intervals = &*core::ptr::addr_of!(PROFILE_INTERVALS);
        let interval = intervals.get(nt_ulong_arg(args[0])).to_le_bytes();
        self.process_memory_write_status(self.pi, args[1], &interval)
            .err()
            .unwrap_or(0)
    }

    /// NtSetIntervalProfile(Interval, Source).
    pub(super) unsafe fn nt_set_interval_profile(&mut self, args: &[u64]) -> u32 {
        let intervals = &mut *core::ptr::addr_of_mut!(PROFILE_INTERVALS);
        intervals.set(nt_ulong_arg(args[1]), nt_ulong_arg(args[0]));
        0
    }
}
