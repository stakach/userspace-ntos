//! The allocations of a process (its VAD tree): what is reserved, what is committed and how it is
//! protected.

use crate::shared_list::{Draft, GlobalMemory, NoMemory, SharedList, TableMemory};
use crate::*;

/// Committed private pages whose protection differs from the one of their extent. As in ReactOS
/// (`MiProtectVirtualMemory`), a change of protection belongs to the pages and doesn't split the
/// extent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct ProtectedPages {
    base: u64,
    end: u64,
    protection: u32,
}

/// Both lists are sorted by address, without overlaps. Neighbours that differ in nothing are one
/// item.
#[derive(Clone, PartialEq, Eq)]
pub struct VmRegionMap<M = GlobalMemory> {
    lower_bound: u64,
    upper_bound: u64,
    /// Exclusive end of the addresses the system chooses by itself.
    automatic_limit: u64,
    extents: SharedList<VmExtent, M>,
    protected: SharedList<ProtectedPages, M>,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static VM_BASIC_EXTENT_INSPECTIONS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl VmExtent {
    fn continues_as(self, next: Self) -> bool {
        self.end() == next.base
            && self.allocation_base == next.allocation_base
            && self.protection == next.protection
            && self.state == next.state
            && self.type_ == next.type_
    }

    /// The extent as a part of the allocation at `new`, if it was one of the allocation at `old`.
    pub(crate) fn rebased(self, old: u64, new: u64) -> Self {
        if self.allocation_base == old {
            Self {
                allocation_base: new,
                ..self
            }
        } else {
            self
        }
    }

    /// The part of the extent in `[base, end)`.
    fn part(self, base: u64, end: u64) -> Option<Self> {
        let (base, end) = (self.base.max(base), self.end().min(end));
        (base < end).then(|| Self {
            base,
            size: end - base,
            ..self
        })
    }
}

fn push_extent<M: TableMemory>(draft: &mut Draft<VmExtent, M>, extent: VmExtent) {
    match draft.last_mut() {
        Some(last) if last.continues_as(extent) => last.size += extent.size,
        _ => draft.push(extent),
    }
}

fn push_protected<M: TableMemory>(draft: &mut Draft<ProtectedPages, M>, pages: ProtectedPages) {
    if pages.base >= pages.end {
        return;
    }
    match draft.last_mut() {
        Some(last) if last.end == pages.base && last.protection == pages.protection => {
            last.end = pages.end
        }
        _ => draft.push(pages),
    }
}

impl<M> VmRegionMap<M> {
    pub const fn new(lower_bound: u64, upper_bound: u64) -> Self {
        Self {
            lower_bound,
            upper_bound,
            automatic_limit: upper_bound,
            extents: SharedList::new(),
            protected: SharedList::new(),
        }
    }
}

impl<M: TableMemory> VmRegionMap<M> {
    /// A 32-bit process also has the whole user address space, but memory without a requested
    /// address must be where its own code can reach it.
    pub fn limit_automatic_placement(&mut self, limit: u64) {
        self.automatic_limit = limit;
    }

    /// Exclusive end of the addresses the system chooses.
    pub fn automatic_limit(&self) -> u64 {
        self.automatic_limit
    }

    /// The part of `placement` from which the system may choose an address.
    pub fn automatic_placement(&self, placement: VmPlacement) -> VmPlacement {
        placement.within(self.lower_bound, self.automatic_limit)
    }

    pub fn extent_count(&self) -> usize {
        self.extents.len()
    }

    pub fn committed_bytes(&self) -> u64 {
        self.extents
            .iter()
            .filter(|extent| extent.state == VmExtentState::Committed)
            .fold(0u64, |total, extent| total.saturating_add(extent.size))
    }

    /// Everything allocated or mapped, committed or not: `EPROCESS.VirtualSize`.
    pub fn virtual_bytes(&self) -> u64 {
        self.extents
            .iter()
            .fold(0u64, |total, extent| total.saturating_add(extent.size))
    }

    pub fn private_committed_bytes(&self) -> u64 {
        self.extents
            .iter()
            .filter(|extent| {
                extent.state == VmExtentState::Committed && extent.type_ == MEM_PRIVATE
            })
            .fold(0u64, |total, extent| total.saturating_add(extent.size))
    }

    /// The place of the first extent that ends after `address`.
    fn place_after(&self, address: u64) -> usize {
        self.extents.partition_point(|extent| extent.end() <= address)
    }

    pub fn extent_at(&self, address: u64) -> Option<VmExtent> {
        #[cfg(test)]
        VM_BASIC_EXTENT_INSPECTIONS.with(|count| count.set(count.get() + 1));
        let extent = *self.extents.get(self.place_after(address))?;
        (extent.base <= address).then_some(extent)
    }

    pub fn next_extent_base_after(&self, address: u64) -> Option<u64> {
        let next = self.extents.partition_point(|extent| extent.base <= address);
        self.extents.get(next).map(|extent| extent.base)
    }

    /// How many runs of pages have a protection of their own.
    pub fn protected_run_count(&self) -> usize {
        self.protected.len()
    }

    /// The first run of pages with their own protection that ends after `address`.
    fn protected_after(&self, address: u64) -> Option<ProtectedPages> {
        let place = self.protected.partition_point(|pages| pages.end <= address);
        self.protected.get(place).copied()
    }

    pub fn protection_at(&self, address: u64) -> Option<u32> {
        let extent = self.extent_at(address)?;
        (extent.state == VmExtentState::Committed).then(|| {
            self.protected_after(address)
                .filter(|pages| pages.base <= address)
                .map_or(extent.protection, |pages| pages.protection)
        })
    }

    pub fn is_committed(&self, address: u64) -> bool {
        self.extent_at(address)
            .is_some_and(|extent| extent.state == VmExtentState::Committed)
    }

    pub fn permits_read(&self, address: u64) -> bool {
        self.protection_at(address)
            .is_some_and(|protection| protection_allows_fault_access(protection, FaultAccess::Read))
    }

    pub fn permits_write(&self, address: u64) -> bool {
        self.protection_at(address).is_some_and(|protection| {
            protection_allows_fault_access(protection, FaultAccess::Write)
        })
    }

    pub(crate) fn align_up(value: u64, alignment: u64) -> Option<u64> {
        value
            .checked_add(alignment - 1)
            .map(|value| value & !(alignment - 1))
    }

    /// Query private VAD state for `address`, returning a ReactOS-compatible
    /// `MEMORY_BASIC_INFORMATION` view. `address_space_end` is the exclusive user VA ceiling used
    /// to size free gaps after the final VAD.
    pub fn query_basic(
        &self,
        address: u64,
        address_space_end: u64,
    ) -> Result<VmBasicInformation, u32> {
        let base = address & !(PAGE_SIZE - 1);
        if base >= address_space_end {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if let Some(extent) = self.extent_at(base) {
            let limit = extent.end().min(address_space_end);
            let (state, protect, end) = match extent.state {
                VmExtentState::Reserved => (MEM_RESERVE, 0, limit),
                VmExtentState::Committed => match self.protected_after(base) {
                    Some(pages) if pages.base <= base => {
                        (MEM_COMMIT, pages.protection, limit.min(pages.end))
                    }
                    next => {
                        let end = next.map_or(limit, |pages| limit.min(pages.base));
                        (MEM_COMMIT, extent.protection, end)
                    }
                },
            };
            Ok(VmBasicInformation {
                base_address: base,
                allocation_base: extent.allocation_base,
                allocation_protect: extent.protection,
                region_size: end - base,
                state,
                protect,
                type_: extent.type_,
            })
        } else {
            let next = self
                .next_extent_base_after(base)
                .unwrap_or(address_space_end)
                .min(address_space_end);
            Ok(VmBasicInformation {
                base_address: base,
                allocation_base: 0,
                allocation_protect: 0,
                region_size: next.saturating_sub(base),
                state: MEM_FREE,
                protect: PAGE_NOACCESS,
                type_: 0,
            })
        }
    }

    fn overlaps(&self, base: u64, end: u64) -> bool {
        self.extents
            .get(self.place_after(base))
            .is_some_and(|extent| extent.base < end)
    }

    /// Write the extents again: `inside` changes the parts in `[base, end)`, `added` comes to
    /// `base`, and `after` changes what is behind `end`. Pages in `[base, end)` lose the protection
    /// of their own. Without memory nothing changes.
    pub(crate) fn rewrite(
        &mut self,
        base: u64,
        end: u64,
        added: Option<VmExtent>,
        inside: impl Fn(VmExtent) -> Option<VmExtent>,
        after: impl Fn(VmExtent) -> VmExtent,
    ) -> Result<(), u32> {
        let write = || {
            let mut draft = Draft::new(self.extents.len() + 3)?;
            let mut added = added;
            for extent in self.extents.iter().copied() {
                if let Some(part) = extent.part(0, base) {
                    push_extent(&mut draft, part);
                }
                if extent.end() > base {
                    if let Some(added) = added.take() {
                        push_extent(&mut draft, added);
                    }
                }
                if let Some(part) = extent.part(base, end).and_then(&inside) {
                    push_extent(&mut draft, part);
                }
                if let Some(part) = extent.part(end, u64::MAX) {
                    push_extent(&mut draft, after(part));
                }
            }
            if let Some(added) = added {
                push_extent(&mut draft, added);
            }
            let first = self.protected_after(base);
            let protected = if first.is_none_or(|pages| pages.base >= end) {
                self.protected.clone()
            } else {
                self.protected_with(base, end, |_| {})?
            };
            Ok((draft.finish()?, protected))
        };
        (self.extents, self.protected) =
            write().map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(())
    }

    /// The protected pages with `[base, end)` taken out and replaced by what `add` puts there: no
    /// more runs than there are extents.
    fn protected_with(
        &self,
        base: u64,
        end: u64,
        add: impl FnOnce(&mut Draft<ProtectedPages, M>),
    ) -> Result<SharedList<ProtectedPages, M>, NoMemory> {
        let first = self.protected.partition_point(|pages| pages.end <= base);
        let extents = self.extents.partition_point(|extent| extent.base < end) - self.place_after(base);
        let mut draft = Draft::new(self.protected.len() + 1 + extents)?;
        for pages in &self.protected[..first] {
            push_protected(&mut draft, *pages);
        }
        if let Some(pages) = self.protected.get(first) {
            push_protected(&mut draft, ProtectedPages { end: pages.end.min(base), ..*pages });
        }
        add(&mut draft);
        for pages in &self.protected[first..] {
            push_protected(&mut draft, ProtectedPages { base: pages.base.max(end), ..*pages });
        }
        draft.finish()
    }

    fn find_free_between(
        &self,
        size: u64,
        placement: VmPlacement,
        top_down: bool,
    ) -> Option<u64> {
        let VmPlacement { lowest: lower_bound, limit: upper_bound, alignment } =
            placement.within(self.lower_bound, self.upper_bound);
        if lower_bound >= upper_bound {
            return None;
        }
        if top_down {
            let mut candidate = upper_bound.checked_sub(size)? & !(alignment - 1);
            loop {
                if candidate < lower_bound {
                    return None;
                }
                let end = candidate.checked_add(size)?;
                match self.extents.get(self.place_after(candidate)) {
                    Some(extent) if extent.base < end => {
                        candidate = extent.base.checked_sub(size)? & !(alignment - 1);
                    }
                    _ => return Some(candidate),
                }
            }
        }
        let mut candidate = Self::align_up(lower_bound, alignment)?;
        for extent in &self.extents[self.place_after(candidate)..] {
            if candidate.checked_add(size)? <= extent.base {
                break;
            }
            candidate = candidate.max(Self::align_up(extent.end(), alignment)?);
        }
        (candidate.checked_add(size)? <= upper_bound).then_some(candidate)
    }

    pub(crate) fn allocation_for_range(&self, base: u64, end: u64) -> Result<u64, u32> {
        let first = self.extent_at(base).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        let allocation_base = first.allocation_base;
        let mut position = base;
        while position < end {
            let extent = self.extent_at(position).ok_or(STATUS_UNABLE_TO_FREE_VM)?;
            if extent.allocation_base != allocation_base {
                return Err(STATUS_UNABLE_TO_FREE_VM);
            }
            position = extent.end().min(end);
        }
        Ok(allocation_base)
    }

    pub(crate) fn allocation_end(&self, allocation_base: u64) -> Option<u64> {
        self.extents[self.place_after(allocation_base)..]
            .iter()
            .take_while(|extent| extent.allocation_base == allocation_base)
            .last()
            .map(|extent| extent.end())
    }

    /// Apply `MEM_RESERVE`/`MEM_COMMIT` policy and return the page-normalized range to map.
    pub fn allocate(
        &mut self,
        requested_base: Option<u64>,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
    ) -> Result<VmAllocatePlan, u32> {
        self.allocate_below(
            requested_base,
            requested_size,
            allocation_type,
            protection,
            self.upper_bound,
        )
    }

    /// Allocate beneath an optional `ZeroBits` ceiling. The syscall layer performs the ordered
    /// argument validation first; this method owns range normalization and VAD mutation.
    pub fn allocate_below(
        &mut self,
        requested_base: Option<u64>,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
        upper_bound: u64,
    ) -> Result<VmAllocatePlan, u32> {
        self.allocate_between(
            requested_base,
            requested_size,
            allocation_type,
            protection,
            self.lower_bound,
            upper_bound,
        )
    }

    /// Allocate beneath `upper_bound` while starting automatic placement at `lower_bound`. The
    /// syscall layer uses this to retry around fixed-address authorities outside the private VAD
    /// map without teaching this crate about those authorities.
    pub fn allocate_between(
        &mut self,
        requested_base: Option<u64>,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
        lower_bound: u64,
        upper_bound: u64,
    ) -> Result<VmAllocatePlan, u32> {
        self.allocate_placed(
            requested_base,
            requested_size,
            allocation_type,
            protection,
            VmPlacement { lowest: lower_bound, ..VmPlacement::below(upper_bound) },
        )
    }

    /// Allocate a private VAD, placing it as `placement` allows when no address is requested.
    pub fn allocate_placed(
        &mut self,
        requested_base: Option<u64>,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
        placement: VmPlacement,
    ) -> Result<VmAllocatePlan, u32> {
        self.allocate_placed_type(
            requested_base,
            requested_size,
            allocation_type,
            protection,
            placement,
            MEM_PRIVATE,
        )
    }

    /// Reserve and commit a mapped-section VAD while sharing the private allocator's placement and
    /// overlap policy. Mapped VADs can be removed only through [`Self::unmap_mapped`].
    pub fn allocate_mapped_between(
        &mut self,
        requested_base: Option<u64>,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
        lower_bound: u64,
        upper_bound: u64,
    ) -> Result<VmAllocatePlan, u32> {
        self.allocate_placed_type(
            requested_base,
            requested_size,
            allocation_type,
            protection,
            VmPlacement { lowest: lower_bound, ..VmPlacement::below(upper_bound) },
            MEM_MAPPED,
        )
    }

    fn allocate_placed_type(
        &mut self,
        requested_base: Option<u64>,
        requested_size: u64,
        allocation_type: u32,
        protection: u32,
        placement: VmPlacement,
        type_: u32,
    ) -> Result<VmAllocatePlan, u32> {
        debug_assert!(matches!(type_, MEM_PRIVATE | MEM_MAPPED));
        validate_allocate_parameters(0, allocation_type, protection)?;
        let placement = placement.within(self.lower_bound, self.upper_bound);
        let VmPlacement { lowest: lower_bound, limit: upper_bound, .. } = placement;
        if requested_base.is_some_and(|address| address < lower_bound || address >= upper_bound) {
            return Err(STATUS_CONFLICTING_ADDRESSES);
        }
        let available = match requested_base {
            Some(address) => upper_bound - address,
            None => upper_bound,
        };
        if requested_size > available || requested_size == 0 {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        if allocation_type == MEM_RESET && requested_base.is_some() {
            let address = requested_base.unwrap();
            let base = address & !(PAGE_SIZE - 1);
            let end = Self::align_up(
                address
                    .checked_add(requested_size)
                    .ok_or(STATUS_INVALID_PARAMETER_4)?,
                PAGE_SIZE,
            )
            .ok_or(STATUS_INVALID_PARAMETER_4)?;
            if !self.overlaps(base, end) {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            return Ok(VmAllocatePlan {
                base,
                size: end - base,
            });
        }
        if allocation_type & MEM_RESERVE != 0 || requested_base.is_none() {
            let (base, end) = match requested_base {
                Some(address) => {
                    let base = address & !(ALLOCATION_GRANULARITY - 1);
                    let end = Self::align_up(
                        address
                            .checked_add(requested_size)
                            .ok_or(STATUS_INVALID_PARAMETER_4)?,
                        PAGE_SIZE,
                    )
                    .ok_or(STATUS_INVALID_PARAMETER_4)?;
                    (base, end)
                }
                None => {
                    let size = Self::align_up(requested_size, PAGE_SIZE)
                        .ok_or(STATUS_INVALID_PARAMETER_4)?;
                    let base = self
                        .find_free_between(
                            size,
                            placement,
                            allocation_type & MEM_TOP_DOWN != 0,
                        )
                        .ok_or(STATUS_NO_MEMORY)?;
                    (base, base + size)
                }
            };
            if end > upper_bound || end <= base {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            if base < self.lower_bound || self.overlaps(base, end) {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            let added = VmExtent {
                base,
                size: end - base,
                allocation_base: base,
                protection,
                state: if allocation_type & MEM_COMMIT != 0 {
                    VmExtentState::Committed
                } else {
                    VmExtentState::Reserved
                },
                type_,
                placeholder: Placeholder::Never,
            };
            self.rewrite(base, end, Some(added), Some, |extent| extent)?;
            Ok(VmAllocatePlan {
                base,
                size: end - base,
            })
        } else {
            let address = requested_base.unwrap();
            let base = address & !(PAGE_SIZE - 1);
            let end = Self::align_up(
                address
                    .checked_add(requested_size)
                    .ok_or(STATUS_INVALID_PARAMETER_4)?,
                PAGE_SIZE,
            )
            .ok_or(STATUS_INVALID_PARAMETER_4)?;
            if end > upper_bound || end <= base {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            if self.allocation_for_range(base, end).is_err() {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            if self
                .extent_at(base)
                .is_none_or(|extent| {
                    extent.type_ != type_ || extent.placeholder == Placeholder::Free
                })
            {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            let commit = |extent| {
                Some(VmExtent {
                    state: VmExtentState::Committed,
                    protection,
                    ..extent
                })
            };
            self.rewrite(base, end, None, commit, |extent| extent)?;
            Ok(VmAllocatePlan {
                base,
                size: end - base,
            })
        }
    }

    /// Apply ReactOS private-VAD release/decommit policy and return the normalized pages to unmap.
    pub fn free(
        &mut self,
        requested_base: u64,
        requested_size: u64,
        free_type: u32,
    ) -> Result<VmFreePlan, u32> {
        if !valid_free_type(free_type) {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        if free_type != MEM_RELEASE && free_type != MEM_DECOMMIT {
            return self.free_to_placeholder(requested_base, requested_size, free_type);
        }
        let base = requested_base & !(PAGE_SIZE - 1);
        let first = self.extent_at(base).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        if first.type_ != MEM_PRIVATE {
            return Err(STATUS_UNABLE_TO_DELETE_SECTION);
        }
        let allocation_base = first.allocation_base;
        let end = if requested_size == 0 {
            if base != first.base || first.base != allocation_base {
                return Err(STATUS_FREE_VM_NOT_AT_BASE);
            }
            self.allocation_end(allocation_base)
                .ok_or(STATUS_MEMORY_NOT_ALLOCATED)?
        } else {
            Self::align_up(
                requested_base
                    .checked_add(requested_size)
                    .ok_or(STATUS_UNABLE_TO_FREE_VM)?,
                PAGE_SIZE,
            )
            .ok_or(STATUS_UNABLE_TO_FREE_VM)?
        };
        self.allocation_for_range(base, end)?;
        if free_type == MEM_RELEASE {
            self.rewrite(base, end, None, |_| None, |extent| extent.rebased(allocation_base, end))?;
        } else {
            let decommit = |extent| {
                Some(VmExtent {
                    state: VmExtentState::Reserved,
                    ..extent
                })
            };
            self.rewrite(base, end, None, decommit, |extent| extent)?;
        }
        Ok(VmFreePlan {
            base,
            size: end - base,
            free_type,
        })
    }

    /// Remove an entire mapped section allocation. `NtUnmapViewOfSection` accepts an address within
    /// the view, while `NtFreeVirtualMemory` must refuse the same VAD.
    pub fn unmap_mapped(&mut self, address: u64) -> Result<VmFreePlan, u32> {
        let base = address & !(PAGE_SIZE - 1);
        let first = self.extent_at(base).ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        if first.type_ != MEM_MAPPED {
            return Err(STATUS_UNABLE_TO_DELETE_SECTION);
        }
        let allocation_base = first.allocation_base;
        let end = self
            .allocation_end(allocation_base)
            .ok_or(STATUS_MEMORY_NOT_ALLOCATED)?;
        self.rewrite(allocation_base, end, None, |_| None, |extent| extent)?;
        Ok(VmFreePlan {
            base: allocation_base,
            size: end - allocation_base,
            free_type: MEM_RELEASE,
        })
    }

    /// Apply ReactOS private-VAD protection policy and return the normalized pages to reprotect.
    pub fn protect(
        &mut self,
        requested_base: u64,
        requested_size: u64,
        new_protection: u32,
    ) -> Result<VmProtectPlan, u32> {
        validate_protect_parameters(new_protection)?;
        let new_base_protection = new_protection & 0xff;
        if matches!(new_base_protection, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY) {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        if requested_size == 0 {
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        let base = requested_base & !(PAGE_SIZE - 1);
        let end = Self::align_up(
            requested_base
                .checked_add(requested_size)
                .ok_or(STATUS_INVALID_PARAMETER_3)?,
            PAGE_SIZE,
        )
        .ok_or(STATUS_INVALID_PARAMETER_3)?;
        if end <= base {
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        let first = self.extent_at(base).ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        let allocation_base = first.allocation_base;
        let old_protection = self.protection_at(base).unwrap_or(first.protection);
        let mut position = base;
        while position < end {
            let extent = self
                .extent_at(position)
                .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
            if extent.allocation_base != allocation_base {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            if extent.state != VmExtentState::Committed {
                return Err(STATUS_NOT_COMMITTED);
            }
            position = extent.end().min(end);
        }
        self.protected = self
            .protected_with(base, end, |draft| {
                let first = self.place_after(base);
                for extent in self.extents[first..].iter().take_while(|extent| extent.base < end) {
                    if extent.protection != new_protection {
                        push_protected(
                            draft,
                            ProtectedPages {
                                base: extent.base.max(base),
                                end: extent.end().min(end),
                                protection: new_protection,
                            },
                        );
                    }
                }
            })
            .map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(VmProtectPlan {
            base,
            size: end - base,
            old_protection,
            new_protection,
        })
    }
}
