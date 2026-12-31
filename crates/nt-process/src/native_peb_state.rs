//! Exact process PEB projections for kernel Ps imports.

use crate::{ProcessManager, STATUS_INVALID_HANDLE};

impl ProcessManager {
    /// Return the PEB recorded for this published EPROCESS, including the genuine null PEB of
    /// the initial System process. An unrelated or retired body has no authority.
    pub fn peb_for_kernel_process_object(&self, eprocess: u64) -> Result<u64, u32> {
        let pid = self
            .pid_for_kernel_process_object(eprocess)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let process = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?;
        Ok(process.peb_base_address)
    }

    /// The 32-bit PEB of a WOW64 process, null for a native one. A process without
    /// architecture proof cannot inherit a fabricated null PEB32.
    pub fn peb32_for_kernel_process_object(&self, eprocess: u64) -> Result<u64, u32> {
        self.wow64_pointer_for_kernel_process_object(eprocess)
    }
}
