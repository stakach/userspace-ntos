//! The processors the kernel started, and how CPUID says they share the hardware. CPUID needs no
//! privilege, so every component reads it for itself.

use super::*;
use nt_kernel_exec::logical_processors::{Cpuid, LogicalProcessors};
use nt_kernel_exec::processor_topology::ProcessorIdentityMap;

/// The APIC ids of the started processors. None before the boot information has been read.
pub(crate) fn identities() -> Option<ProcessorIdentityMap> {
    if !SYSTEM_PROCESSOR_TOPOLOGY_READY.load(Ordering::Acquire) {
        return None;
    }
    let count = SYSTEM_PROCESSOR_COUNT.load(Ordering::Acquire) as usize;
    let mut apic_ids = [0; SYSTEM_PROCESSOR_CAPACITY];
    let started = apic_ids.get_mut(..count)?;
    for (id, stored) in started.iter_mut().zip(&SYSTEM_PROCESSOR_APIC_IDS) {
        *id = stored.load(Ordering::Relaxed);
    }
    ProcessorIdentityMap::new(started).ok()
}

pub(crate) fn current() -> Option<LogicalProcessors> {
    Some(LogicalProcessors::new(identities()?, |leaf, index| {
        let registers = core::arch::x86_64::__cpuid_count(leaf, index);
        Cpuid {
            eax: registers.eax,
            ebx: registers.ebx,
            ecx: registers.ecx,
            edx: registers.edx,
        }
    }))
}
