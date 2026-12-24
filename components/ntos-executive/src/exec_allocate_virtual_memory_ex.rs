//! `NtAllocateVirtualMemoryEx`: `NtAllocateVirtualMemory` with extended parameters in place of
//! `ZeroBits`, and placeholder reservations.

use super::*;
use nt_address_space::extended_allocation::{service_status, ExtendedParameters};
use nt_address_space::placeholder::PlaceholderUse;

impl ExecNtHandler {
    /// `NtAllocateVirtualMemoryEx(ProcessHandle[0], *BaseAddress[1], *RegionSize[2],
    /// AllocationType[3], Protect[4], ExtendedParameters[5], Count[6])`.
    pub(super) unsafe fn nt_allocate_virtual_memory_ex(&mut self, args: &[u64]) -> u32 {
        let allocated = self.allocate_virtual_memory_ex(args);
        allocated.map_or_else(service_status, |()| 0)
    }

    unsafe fn allocate_virtual_memory_ex(&mut self, args: &[u64]) -> Result<(), u32> {
        let (allocation_type, protection) = (nt_ulong_arg(args[3]), nt_ulong_arg(args[4]));
        let parameters = self.capture_extended_parameters(args[5], nt_ulong_arg(args[6]))?;
        let (placeholder, allocation_type) = PlaceholderUse::split(allocation_type, protection)?;
        nt_address_space::validate_allocate_parameters(0, allocation_type, protection)?;
        let memory = SyscallUserMemory::CurrentProcess;
        let output = nt_address_space::native_output::VmRangeOutput {
            base_pointer: args[1],
            size_pointer: args[2],
        };
        let (base, size) =
            self.capture_vm_range(memory, output.base_pointer, output.size_pointer, None)?;
        if base != 0 && !parameters.allows_fixed_base() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.allocate_captured_range(
            args[0],
            memory,
            output,
            (base, size),
            PrivatePlacement::Within(parameters.placement(PRIVATE_VM_LIMIT), placeholder),
            allocation_type,
            protection,
        )
    }

    pub(super) unsafe fn capture_extended_parameters(
        &mut self,
        entries: u64,
        count: u32,
    ) -> Result<ExtendedParameters, u32> {
        let mut parameters = ExtendedParameters::default();
        if count != 0 && entries == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        // A type is valid once, so a long list ends at its first repeat.
        for index in 0..u64::from(count) {
            let address = entries
                .checked_add(index * ExtendedParameters::ENTRY_BYTES as u64)
                .ok_or(STATUS_ACCESS_VIOLATION)?;
            let entry = self.capture_user(address)?;
            if let Some(requirements) = parameters.admit(&entry)? {
                let requirements = self.capture_user(requirements)?;
                parameters.set_requirements(&requirements)?;
            }
        }
        Ok(parameters)
    }
}
