//! Placeholder reservations: address space that is held until it is replaced
//! (`free_pages_preserve_placeholder` and `coalesce_placeholders` in
//! `references/wine/dlls/ntdll/unix/virtual.c`).
//!
//! A free placeholder is one reserved allocation. Splitting and coalescing change which
//! allocation a page belongs to, never which pages are held.

use crate::view_space::UnmappedSpace;
use crate::{
    VmAllocatePlan, VmExtent, VmExtentState, VmFreePlan, VmRegionMap, MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE,
    MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_SIZE, STATUS_CONFLICTING_ADDRESSES,
    STATUS_FREE_VM_NOT_AT_BASE, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_3,
    STATUS_INVALID_PARAMETER_4, STATUS_MEMORY_NOT_ALLOCATED, STATUS_UNABLE_TO_DELETE_SECTION,
};

pub const MEM_COALESCE_PLACEHOLDERS: u32 = 0x1;
pub const MEM_PRESERVE_PLACEHOLDER: u32 = 0x2;
const MEM_REPLACE_PLACEHOLDER: u32 = 0x4000;
const MEM_RESERVE_PLACEHOLDER: u32 = 0x4_0000;

/// An allocation's relation to placeholders. Every extent of an allocation has the same one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Placeholder {
    #[default]
    Never,
    /// It replaced a placeholder and may become one again.
    Replaced,
    /// It holds address space only.
    Free,
}

/// What `NtAllocateVirtualMemoryEx` asks of placeholders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceholderUse {
    None,
    Reserve,
    Replace,
}

impl PlaceholderUse {
    /// Separate the placeholder flags from an allocation type.
    pub fn split(allocation_type: u32, protection: u32) -> Result<(Self, u32), u32> {
        const FLAGS: u32 = MEM_REPLACE_PLACEHOLDER | MEM_RESERVE_PLACEHOLDER;
        let rest = allocation_type & !FLAGS;
        let using = match allocation_type & FLAGS {
            0 => return Ok((Self::None, rest)),
            MEM_RESERVE_PLACEHOLDER if protection == PAGE_NOACCESS && rest & MEM_COMMIT == 0 => {
                Self::Reserve
            }
            MEM_REPLACE_PLACEHOLDER => Self::Replace,
            _ => return Err(STATUS_INVALID_PARAMETER),
        };
        if rest & MEM_RESERVE == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok((using, rest))
    }
}

impl<const N: usize> VmRegionMap<N> {
    /// Make the reservation just placed at `base` a free placeholder.
    pub fn mark_placeholder(&mut self, base: u64) {
        for extent in self.extents.iter_mut().flatten() {
            if extent.allocation_base == base {
                extent.placeholder = Placeholder::Free;
            }
        }
    }

    /// Replace the free placeholder that is exactly the named pages with memory of `type_`.
    pub fn replace_placeholder(
        &mut self,
        requested_base: u64,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
        type_: u32,
    ) -> Result<VmAllocatePlan, u32> {
        let (base, end) = Self::page_range(requested_base, requested_size)?;
        let extent = self.extent_at(base).ok_or(STATUS_INVALID_PARAMETER)?;
        if extent.allocation_base != base || self.allocation_end(base) != Some(end) {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        if extent.placeholder != Placeholder::Free {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let state = if allocation_type & MEM_COMMIT != 0 {
            VmExtentState::Committed
        } else {
            VmExtentState::Reserved
        };
        self.rewrite_range(base, end, None)?;
        self.insert(VmExtent {
            state,
            protection,
            type_,
            placeholder: Placeholder::Replaced,
            ..Self::free_placeholder(base, end)
        })?;
        self.normalize();
        self.clear_protection_overrides(base, end);
        Ok(VmAllocatePlan { base, size: end - base })
    }

    /// Remove the mapped view that contains `address`, leaving its pages free or held.
    pub fn retire_mapped(
        &mut self,
        address: u64,
        space: UnmappedSpace,
    ) -> Result<VmFreePlan, u32> {
        let extent = self.extent_at(address & !(PAGE_SIZE - 1));
        let plan = match space {
            UnmappedSpace::Placeholder
                if extent.is_some_and(|extent| {
                    extent.type_ == MEM_MAPPED && extent.placeholder != Placeholder::Replaced
                }) =>
            {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            UnmappedSpace::Free | UnmappedSpace::Placeholder => self.unmap_mapped(address)?,
        };
        if space == UnmappedSpace::Placeholder {
            self.insert(Self::free_placeholder(plan.base, plan.base + plan.size))?;
        }
        Ok(plan)
    }

    /// `NtFreeVirtualMemory` with `MEM_PRESERVE_PLACEHOLDER` or `MEM_COALESCE_PLACEHOLDERS`.
    pub(crate) fn free_to_placeholder(
        &mut self,
        requested_base: u64,
        requested_size: u64,
        free_type: u32,
    ) -> Result<VmFreePlan, u32> {
        let (base, end) = Self::page_range(requested_base, requested_size)?;
        let extent = self.extent_at(base).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        if extent.type_ != MEM_PRIVATE {
            return Err(STATUS_UNABLE_TO_DELETE_SECTION);
        }
        if requested_size == 0 {
            return Err(if base == extent.allocation_base {
                STATUS_INVALID_PARAMETER_3
            } else {
                STATUS_FREE_VM_NOT_AT_BASE
            });
        }
        match free_type & !MEM_RELEASE {
            MEM_PRESERVE_PLACEHOLDER => self.preserve_placeholder(extent, base, end)?,
            MEM_COALESCE_PLACEHOLDERS => self.coalesce_placeholders(base, end)?,
            _ => return Err(STATUS_INVALID_PARAMETER_4),
        }
        Ok(VmFreePlan { base, size: end - base, free_type: MEM_RELEASE })
    }

    /// Turn part or all of a placeholder's allocation into a free placeholder of its own.
    fn preserve_placeholder(&mut self, extent: VmExtent, base: u64, end: u64) -> Result<(), u32> {
        let allocation = extent.allocation_base;
        self.allocation_for_range(base, end)?;
        let whole = base == allocation && self.allocation_end(allocation) == Some(end);
        match extent.placeholder {
            Placeholder::Never => return Err(STATUS_CONFLICTING_ADDRESSES),
            Placeholder::Free if whole => return Err(STATUS_CONFLICTING_ADDRESSES),
            Placeholder::Free | Placeholder::Replaced => {}
        }
        self.rewrite_range(base, end, None)?;
        self.insert(Self::free_placeholder(base, end))?;
        for extent in self.extents.iter_mut().flatten() {
            if extent.allocation_base == allocation && extent.base >= end {
                extent.allocation_base = end;
            }
        }
        self.normalize();
        self.clear_protection_overrides(base, end);
        Ok(())
    }

    /// Join two or more adjacent free placeholders that are exactly `[base, end)`.
    fn coalesce_placeholders(&mut self, base: u64, end: u64) -> Result<(), u32> {
        let mut position = base;
        let mut count = 0;
        while position < end {
            let extent = self
                .extent_at(position)
                .filter(|extent| {
                    extent.placeholder == Placeholder::Free && extent.allocation_base == position
                })
                .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
            position = extent.end();
            count += 1;
        }
        if count < 2 || position != end {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        for extent in self.extents.iter_mut().flatten() {
            if extent.base >= base && extent.end() <= end {
                extent.allocation_base = base;
            }
        }
        self.normalize();
        Ok(())
    }

    fn free_placeholder(base: u64, end: u64) -> VmExtent {
        VmExtent {
            base,
            size: end - base,
            allocation_base: base,
            protection: PAGE_NOACCESS,
            state: VmExtentState::Reserved,
            type_: MEM_PRIVATE,
            placeholder: Placeholder::Free,
        }
    }

    fn page_range(base: u64, size: u64) -> Result<(u64, u64), u32> {
        let end = base
            .checked_add(size)
            .and_then(|end| Self::align_up(end, PAGE_SIZE))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        Ok((base & !(PAGE_SIZE - 1), end))
    }
}
