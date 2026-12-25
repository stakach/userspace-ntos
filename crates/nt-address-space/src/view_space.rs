//! Where a section view may go: `ZeroBits` for `NtMapViewOfSection`, extended parameters and
//! placeholders for `NtMapViewOfSectionEx` (`references/wine/dlls/ntdll/unix/virtual.c`).

use crate::extended_allocation::{ExtendedParameters, VmPlacement};
use crate::image_view_placement::x64_map_view_zero_bits_count;
use crate::{
    ALLOCATION_GRANULARITY, MEM_LARGE_PAGES, MEM_RESERVE, MEM_TOP_DOWN, PAGE_SIZE,
    STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_3, STATUS_INVALID_PARAMETER_4,
    STATUS_INVALID_PARAMETER_8, STATUS_INVALID_PARAMETER_9,
};

const MEM_REPLACE_PLACEHOLDER: u32 = 0x4000;
const STATUS_INVALID_VIEW_SIZE: u32 = 0xC000_001F;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_MAPPED_ALIGNMENT: u32 = 0xC000_0220;
/// `MM_HIGHEST_VAD_ADDRESS` for x64 user space.
const HIGHEST_VAD_ADDRESS: u64 = 0x0000_07ff_fffd_ffff;

/// Judge what `NtMapViewOfSection` checks before it captures anything
/// (`references/reactos/ntoskrnl/mm/ARM3/section.c`). Both arguments are 32 bits wide, so the
/// upper half of `inherit`'s register is ignored. x64 refuses `MEM_DOS_LIM`, as Wine's
/// `test_NtMapViewOfSection` expects.
pub fn admit_map_view_arguments(inherit: u64, allocation_type: u32) -> Result<(), u32> {
    const VIEW_SHARE: u32 = 1;
    const VIEW_UNMAP: u32 = 2;
    const SEC_NO_CHANGE: u32 = 0x0040_0000;
    if !matches!(inherit as u32, VIEW_SHARE | VIEW_UNMAP) {
        return Err(STATUS_INVALID_PARAMETER_8);
    }
    if allocation_type & !(MEM_TOP_DOWN | MEM_LARGE_PAGES | MEM_RESERVE | SEC_NO_CHANGE) != 0 {
        return Err(STATUS_INVALID_PARAMETER_9);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewSpace {
    /// Raw x64 `ZeroBits`: a count below 32, a mask at or above 32.
    ZeroBits(u64),
    Extended { parameters: ExtendedParameters, replace_placeholder: bool },
}

/// What becomes of a view's addresses when it is unmapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmappedSpace {
    Free,
    /// `MEM_PRESERVE_PLACEHOLDER`: they are held for another replacement.
    Placeholder,
}

impl UnmappedSpace {
    /// `NtUnmapViewOfSectionEx`'s flags. The transient boost is a scheduling hint.
    pub fn from_flags(flags: u32) -> Result<Self, u32> {
        const MEM_UNMAP_WITH_TRANSIENT_BOOST: u32 = 1;
        match flags & !MEM_UNMAP_WITH_TRANSIENT_BOOST {
            0 => Ok(Self::Free),
            crate::placeholder::MEM_PRESERVE_PLACEHOLDER => Ok(Self::Placeholder),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }
}

impl ViewSpace {
    /// Judge `NtMapViewOfSectionEx`'s allocation type and parameters. Returns the allocation type
    /// without its placeholder flag.
    pub fn extended(
        allocation_type: u32,
        parameters: ExtendedParameters,
    ) -> Result<(Self, u32), u32> {
        const UNSUPPORTED: u32 = MEM_RESERVE | MEM_LARGE_PAGES;
        if parameters.sets_alignment()
            || allocation_type & !(MEM_TOP_DOWN | MEM_REPLACE_PLACEHOLDER | UNSUPPORTED) != 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if allocation_type & UNSUPPORTED != 0 {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let replace_placeholder = allocation_type & MEM_REPLACE_PLACEHOLDER != 0;
        Ok((
            Self::Extended { parameters, replace_placeholder },
            allocation_type & !MEM_REPLACE_PLACEHOLDER,
        ))
    }

    pub fn replaces_placeholder(self) -> bool {
        matches!(self, Self::Extended { replace_placeholder: true, .. })
    }

    /// Judge the captured base (zero for none), view size and section offset.
    pub fn admit(self, base: u64, view_size: u64, section_offset: u64) -> Result<(), u32> {
        if base > HIGHEST_VAD_ADDRESS || HIGHEST_VAD_ADDRESS - base < view_size {
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        let unit = match self {
            Self::ZeroBits(raw) => {
                let highest = u64::MAX >> x64_map_view_zero_bits_count(raw)?;
                if base + view_size > highest {
                    return Err(STATUS_INVALID_PARAMETER_4);
                }
                ALLOCATION_GRANULARITY
            }
            Self::Extended { parameters, replace_placeholder } => {
                if base != 0 && !parameters.allows_fixed_base()
                    || base == 0 && replace_placeholder
                {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if replace_placeholder { PAGE_SIZE } else { ALLOCATION_GRANULARITY }
            }
        };
        if (base | section_offset) & (unit - 1) != 0 {
            return Err(STATUS_MAPPED_ALIGNMENT);
        }
        Ok(())
    }

    /// The addresses below `limit` a view may use.
    pub fn placement(self, base: u64, limit: u64) -> Result<VmPlacement, u32> {
        match self {
            Self::ZeroBits(raw) => {
                let count = x64_map_view_zero_bits_count(raw)?;
                Ok(VmPlacement::below(if base == 0 && count != 0 {
                    limit.min((u64::MAX >> count).saturating_add(1))
                } else {
                    limit
                }))
            }
            Self::Extended { parameters, .. } => Ok(parameters.placement(limit)),
        }
    }

    /// The bytes to map when `remaining` follow the section offset.
    pub fn view_size(self, requested: u64, remaining: u64) -> Result<u64, u32> {
        match self {
            _ if requested == 0 => Ok(remaining),
            Self::ZeroBits(_) => Ok(requested.min(remaining)),
            Self::Extended { .. } if requested > remaining => Err(STATUS_INVALID_VIEW_SIZE),
            Self::Extended { .. } => Ok(requested),
        }
    }
}
