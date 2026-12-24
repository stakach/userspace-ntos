//! The `NtQueryVirtualMemory` classes that describe an allocation or a page rather than a run of
//! equal pages.

use crate::*;

/// `STATUS_INVALID_ADDRESS`: nothing is allocated there.
pub const STATUS_INVALID_ADDRESS: u32 = 0xC000_0141;
/// Requests up to here lack CommitSize and are still served.
pub const REGION_MINIMUM_BYTES: u64 = 0x18;
pub const REGION_BYTES: usize = 0x30;
pub const IMAGE_BYTES: usize = 0x18;
/// `MEMORY_WORKING_SET_EX_INFORMATION`: an address, then its attributes.
pub const WORKING_SET_EX_BYTES: usize = 0x10;

/// A whole allocation, from its base to the last page that names it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AllocationInformation {
    pub base: u64,
    pub protect: u32,
    pub type_: u32,
    pub size: u64,
    /// Bytes charged to the process: committed private pages, and the pages of a view that would
    /// become private when written.
    pub commit: u64,
}

impl AllocationInformation {
    /// Walk the allocation that holds `address`. `query` answers like `MemoryBasicInformation`.
    pub fn walk(
        address: u64,
        mut query: impl FnMut(u64) -> Result<VmBasicInformation, u32>,
    ) -> Result<Self, u32> {
        let first = query(address)?;
        if first.state == MEM_FREE {
            return Err(STATUS_INVALID_ADDRESS);
        }
        let mut allocation = Self {
            base: first.allocation_base,
            protect: first.allocation_protect,
            type_: first.type_,
            size: 0,
            commit: 0,
        };
        let mut cursor = allocation.base;
        while let Ok(run) = query(cursor) {
            if run.state == MEM_FREE || run.allocation_base != allocation.base {
                break;
            }
            if run.state == MEM_COMMIT
                && (run.type_ == MEM_PRIVATE
                    || run.protect & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) != 0)
            {
                allocation.commit += run.region_size;
            }
            cursor += run.region_size;
        }
        allocation.size = cursor - allocation.base;
        Ok(allocation)
    }

    /// `MEMORY_REGION_INFORMATION`. Windows leaves RegionType zero for every kind of allocation.
    pub fn encode_region(&self) -> [u8; REGION_BYTES] {
        let mut out = [0; REGION_BYTES];
        out[..8].copy_from_slice(&self.base.to_le_bytes());
        out[8..12].copy_from_slice(&self.protect.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&self.size.to_le_bytes());
        out[0x18..0x20].copy_from_slice(&self.commit.to_le_bytes());
        out
    }

    /// `MEMORY_IMAGE_INFORMATION`: all zero unless the allocation is an image. The signing level
    /// is `SE_SIGNING_LEVEL_UNCHECKED`.
    pub fn encode_image(&self) -> [u8; IMAGE_BYTES] {
        let mut out = [0; IMAGE_BYTES];
        if self.type_ == MEM_IMAGE {
            out[..8].copy_from_slice(&self.base.to_le_bytes());
            out[8..16].copy_from_slice(&self.size.to_le_bytes());
        }
        out
    }
}

/// `MEMORY_WORKING_SET_EX_BLOCK` for one page. `private` is whether a resident page belongs to
/// this process alone; `None` is a page that is not resident.
pub fn working_set_attributes(page: &VmBasicInformation, private: Option<bool>) -> u64 {
    const VALID: u64 = 1;
    const SHARE_COUNT_ONE: u64 = 1 << 1;
    const PROTECTION_SHIFT: u32 = 4;
    const PROTECTION_MASK: u64 = 0x7ff;
    const SHARED: u64 = 1 << 15;

    if page.state != MEM_COMMIT || page.protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 {
        return 0;
    }
    let Some(private) = private else {
        return 0;
    };
    let shared = if private { 0 } else { SHARED | SHARE_COUNT_ONE };
    VALID | shared | (u64::from(page.protect) & PROTECTION_MASK) << PROTECTION_SHIFT
}
