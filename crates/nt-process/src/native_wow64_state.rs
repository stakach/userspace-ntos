//! Process image architecture authority for Ps WOW64 projections.

use crate::{ProcessId, ProcessManager, STATUS_INVALID_HANDLE, STATUS_INVALID_IMAGE_FORMAT};
use nt_pe_loader::PeFile;

/// What the image of one exact process says about the code it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcessArchitectureProof {
    /// The exact designated initial System process is the kernel's own native process.
    NativeKernel,
    Amd64Image,
    /// A WOW64 process. It has a 32-bit PEB once its address space is built.
    I386Image { peb32: Option<u32> },
}

impl ProcessManager {
    /// Admit architecture only after the caller has parsed the process's own image with
    /// `nt-pe-loader`.
    pub fn admit_validated_process_image(
        &mut self,
        pid: ProcessId,
        validated_image: &PeFile<'_>,
    ) -> Result<(), u32> {
        let process = self.processes.get_mut(&pid).ok_or(STATUS_INVALID_HANDLE)?;
        process.architecture_proof = Some(match validated_image.headers().machine {
            nt_pe_loader::IMAGE_FILE_MACHINE_AMD64 => ProcessArchitectureProof::Amd64Image,
            nt_pe_loader::IMAGE_FILE_MACHINE_I386 => {
                ProcessArchitectureProof::I386Image { peb32: None }
            }
            _ => return Err(STATUS_INVALID_IMAGE_FORMAT),
        });
        Ok(())
    }

    /// Record the 32-bit PEB of a WOW64 process. Returns `false` for any other process.
    pub fn set_wow64_peb(&mut self, pid: ProcessId, address: u32) -> bool {
        match self.processes.get_mut(&pid).map(|process| &mut process.architecture_proof) {
            Some(Some(ProcessArchitectureProof::I386Image { peb32 })) => {
                *peb32 = Some(address);
                true
            }
            _ => false,
        }
    }

    /// `PsGetProcessMachine`: the machine whose code one exact process runs.
    pub fn process_machine(&self, pid: ProcessId) -> Result<u16, u32> {
        let process = self.processes.get(&pid).ok_or(STATUS_INVALID_HANDLE)?;
        match process.architecture_proof {
            Some(ProcessArchitectureProof::NativeKernel | ProcessArchitectureProof::Amd64Image) =>
                Ok(nt_pe_loader::IMAGE_FILE_MACHINE_AMD64),
            Some(ProcessArchitectureProof::I386Image { .. }) =>
                Ok(nt_pe_loader::IMAGE_FILE_MACHINE_I386),
            None => Err(STATUS_INVALID_IMAGE_FORMAT),
        }
    }

    /// `ProcessWow64Information`: the 32-bit PEB of one exact process, zero for a native one. A
    /// process without an admitted image, or whose 32-bit PEB does not exist yet, is refused.
    pub fn process_wow64_pointer(&self, pid: ProcessId) -> Result<u64, u32> {
        let process = self.processes.get(&pid).ok_or(STATUS_INVALID_HANDLE)?;
        match process.architecture_proof {
            Some(ProcessArchitectureProof::NativeKernel | ProcessArchitectureProof::Amd64Image) => Ok(0),
            Some(ProcessArchitectureProof::I386Image { peb32: Some(address) }) =>
                Ok(u64::from(address)),
            Some(ProcessArchitectureProof::I386Image { peb32: None }) | None => Err(STATUS_INVALID_IMAGE_FORMAT),
        }
    }

    /// Resolve the published EPROCESS first so a stale or foreign pointer cannot inherit the
    /// current process's native-image proof.
    pub fn wow64_pointer_for_kernel_process_object(&self, eprocess: u64) -> Result<u64, u32> {
        let pid = self
            .pid_for_kernel_process_object(eprocess)
            .ok_or(STATUS_INVALID_HANDLE)?;
        self.process_wow64_pointer(pid)
    }
}
