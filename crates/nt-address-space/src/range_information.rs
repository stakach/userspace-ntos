//! Argument checks of `NtSetInformationVirtualMemory`
//! (`references/wine/dlls/ntdll/unix/virtual.c`).

use crate::{
    STATUS_INVALID_PARAMETER_2, STATUS_INVALID_PARAMETER_3, STATUS_INVALID_PARAMETER_4,
    STATUS_INVALID_PARAMETER_5, STATUS_INVALID_PARAMETER_6,
};

const VM_PREFETCH_INFORMATION: u32 = 0;

/// What a request asks for its ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmInformation {
    Prefetch,
}

/// Judge the arguments that can be judged without reading memory, the data pointer first.
pub fn check_request(
    class: u32,
    range_count: u64,
    information: u64,
    information_length: u32,
) -> Result<VmInformation, u32> {
    if class != VM_PREFETCH_INFORMATION {
        return Err(STATUS_INVALID_PARAMETER_2);
    }
    if information == 0 {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    if information_length != 4 {
        return Err(STATUS_INVALID_PARAMETER_6);
    }
    if range_count == 0 {
        return Err(STATUS_INVALID_PARAMETER_3);
    }
    Ok(VmInformation::Prefetch)
}

/// `MEMORY_RANGE_ENTRY`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryRange {
    pub base: u64,
    pub size: u64,
}

impl MemoryRange {
    pub const BYTES: usize = 16;

    pub fn parse(bytes: &[u8; Self::BYTES]) -> Result<Self, u32> {
        let word = |offset: usize| {
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("eight bytes"))
        };
        let range = Self { base: word(0), size: word(8) };
        if range.size == 0 {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        Ok(range)
    }
}
