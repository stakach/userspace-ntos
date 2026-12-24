//! `NtAllocateVirtualMemoryEx` parameters (`get_extended_params` in
//! `references/wine/dlls/ntdll/unix/virtual.c`) and where they let an allocation go.
//!
//! Wine accepts and ignores what it does not implement. Here a parameter that cannot be honoured
//! is refused.

use crate::{ALLOCATION_GRANULARITY, PAGE_SIZE, STATUS_INVALID_PARAMETER};

pub(crate) const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
/// One past `MmHighestUserAddress`, the maximum application address reported to user mode.
const USER_SPACE_END: u64 = 0x7ff_ffff_0000;

/// Where automatic placement may put a VAD: `[lowest, limit)`, at a multiple of `alignment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmPlacement {
    pub lowest: u64,
    pub limit: u64,
    /// A power of two, at least the allocation granularity.
    pub alignment: u64,
}

impl VmPlacement {
    pub const fn below(limit: u64) -> Self {
        Self { lowest: 0, limit, alignment: ALLOCATION_GRANULARITY }
    }

    pub fn contains(&self, base: u64, size: u64) -> bool {
        base >= self.lowest && base.checked_add(size).is_some_and(|end| end <= self.limit)
    }

    /// The part of this placement inside `[lowest, limit)`; it may be empty.
    pub fn within(self, lowest: u64, limit: u64) -> Self {
        Self { lowest: self.lowest.max(lowest), limit: self.limit.min(limit), ..self }
    }
}

/// The parameters of one call, judged one entry at a time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtendedParameters {
    present: u32,
    lowest: u64,
    /// Exclusive; zero when there is no limit.
    limit: u64,
    alignment: u64,
}

impl ExtendedParameters {
    /// `sizeof(MEM_EXTENDED_PARAMETER)`
    pub const ENTRY_BYTES: usize = 16;
    /// `sizeof(MEM_ADDRESS_REQUIREMENTS)`
    pub const REQUIREMENTS_BYTES: usize = 24;

    /// Judge one entry. `Some` is the address of requirements to read for
    /// [`Self::set_requirements`].
    pub fn admit(&mut self, entry: &[u8; Self::ENTRY_BYTES]) -> Result<Option<u64>, u32> {
        const ADDRESS_REQUIREMENTS: u8 = 1;
        const NUMA_NODE: u8 = 2;
        const PARTITION_HANDLE: u8 = 3;
        const USER_PHYSICAL_HANDLE: u8 = 4;
        const ATTRIBUTE_FLAGS: u8 = 5;
        const IMAGE_MACHINE: u8 = 6;
        const ZERO_PAGES_OPTIONAL: u32 = 0x04;
        const EC_CODE: u32 = 0x40;
        const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;

        let kind = entry[0];
        let value = word(entry, 1);
        if !(ADDRESS_REQUIREMENTS..=IMAGE_MACHINE).contains(&kind)
            || self.present & (1 << kind) != 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.present |= 1 << kind;
        match (kind, value as u32) {
            (ADDRESS_REQUIREMENTS, _) => Ok(Some(value)),
            // There is one node.
            (NUMA_NODE, 0) | (IMAGE_MACHINE, 0 | IMAGE_FILE_MACHINE_AMD64) => Ok(None),
            (NUMA_NODE | IMAGE_MACHINE, _) => Err(STATUS_INVALID_PARAMETER),
            // The pages are zeroed regardless, which the optional flag permits.
            (ATTRIBUTE_FLAGS, flags) if flags & !ZERO_PAGES_OPTIONAL == 0 => Ok(None),
            (ATTRIBUTE_FLAGS, flags) if flags & EC_CODE != 0 => Err(STATUS_INVALID_PARAMETER),
            (ATTRIBUTE_FLAGS | PARTITION_HANDLE | USER_PHYSICAL_HANDLE, _) => {
                Err(STATUS_NOT_SUPPORTED)
            }
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    pub fn set_requirements(
        &mut self,
        bytes: &[u8; Self::REQUIREMENTS_BYTES],
    ) -> Result<(), u32> {
        let (lowest, highest, alignment) = (word(bytes, 0), word(bytes, 1), word(bytes, 2));
        if alignment != 0 && (!alignment.is_power_of_two() || alignment < ALLOCATION_GRANULARITY) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if lowest >= USER_SPACE_END || lowest % ALLOCATION_GRANULARITY != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let limit = match highest {
            0 => 0,
            _ if highest >= USER_SPACE_END || highest <= lowest => {
                return Err(STATUS_INVALID_PARAMETER);
            }
            _ if (highest + 1) % PAGE_SIZE != 0 => return Err(STATUS_INVALID_PARAMETER),
            _ => highest + 1,
        };
        (self.lowest, self.limit, self.alignment) = (lowest, limit, alignment);
        Ok(())
    }

    /// Requirements steer automatic placement only; a caller that names an address may set none.
    pub fn allows_fixed_base(&self) -> bool {
        (self.lowest, self.limit, self.alignment) == (0, 0, 0)
    }

    pub fn sets_alignment(&self) -> bool {
        self.alignment != 0
    }

    pub fn placement(&self, limit: u64) -> VmPlacement {
        VmPlacement {
            lowest: self.lowest,
            limit: if self.limit == 0 { limit } else { limit.min(self.limit) },
            alignment: self.alignment.max(ALLOCATION_GRANULARITY),
        }
    }
}

/// `NtAllocateVirtualMemory` numbers the parameter it refuses. The extended service does not.
pub fn service_status(status: u32) -> u32 {
    const FIRST_NUMBERED: u32 = 0xC000_00EF;
    const LAST_NUMBERED: u32 = 0xC000_00FA;
    match status {
        FIRST_NUMBERED..=LAST_NUMBERED => STATUS_INVALID_PARAMETER,
        _ => status,
    }
}

fn word(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().expect("eight bytes"))
}
