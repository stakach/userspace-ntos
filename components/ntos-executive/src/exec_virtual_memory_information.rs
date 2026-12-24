//! `NtSetInformationVirtualMemory`.

use super::*;
use nt_address_space::range_information::{check_request, MemoryRange, VmInformation};

const PROCESS_VM_OPERATION: u32 = 0x0008;

impl ExecNtHandler {
    /// `NtSetInformationVirtualMemory(ProcessHandle[0], VmInformationClass[1], NumberOfEntries[2],
    /// VirtualAddresses[3], VmInformation[4], VmInformationLength[5])`.
    pub(super) unsafe fn nt_set_information_virtual_memory(&mut self, args: &[u64]) -> u32 {
        let (count, ranges, information) = (args[2], args[3], args[4]);
        let request =
            match check_request(nt_ulong_arg(args[1]), count, information, nt_ulong_arg(args[5])) {
                Ok(request) => request,
                Err(status) => return status,
            };
        if let Err(status) = self.resolve_process_for_access(args[0], PROCESS_VM_OPERATION) {
            return status;
        }
        // The prefetch flags are reserved; they only have to be readable.
        if let Err(status) = self.capture_user_u32(information) {
            return status;
        }
        if let Err(status) = self.check_memory_ranges(ranges, count) {
            return status;
        }
        match request {
            // A prefetch is a hint that promises no page is brought in, and an unmapped range is
            // not an error. Nothing is read ahead: a page is still read when it is first touched.
            VmInformation::Prefetch => 0,
        }
    }

    unsafe fn check_memory_ranges(&mut self, ranges: u64, count: u64) -> Result<(), u32> {
        count
            .checked_mul(MemoryRange::BYTES as u64)
            .and_then(|length| ranges.checked_add(length))
            .ok_or(STATUS_ACCESS_VIOLATION)?;
        for index in 0..count {
            let entry = self.capture_user(ranges + index * MemoryRange::BYTES as u64)?;
            MemoryRange::parse(&entry)?;
        }
        Ok(())
    }
}
