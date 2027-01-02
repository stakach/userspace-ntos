//! The committed pages a process has outside its private allocations: runtime pages, and views of
//! images and sections by protection.

use crate::shared_list::{Draft, GlobalMemory, NoMemory, SharedList, TableMemory};
use crate::*;

/// Sorted by address, without overlaps. Neighbours that differ in nothing are one range.
#[derive(Clone)]
pub struct VmCommittedRangeTable<M = GlobalMemory> {
    pub(crate) ranges: SharedList<VmCommittedRange, M>,
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static VM_COMMITTED_QUERY_INSPECTIONS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

fn push<M: TableMemory>(draft: &mut Draft<VmCommittedRange, M>, range: VmCommittedRange) {
    match draft.last_mut() {
        Some(last) if last.contiguous_with(range) => last.size += range.size,
        _ => draft.push(range),
    }
}

fn page_range(base: u64, size: u64) -> Result<(u64, u64), u32> {
    let end = base.checked_add(size).ok_or(STATUS_INVALID_PARAMETER)?;
    if (base | size) & (PAGE_SIZE - 1) != 0 || size == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok((base, end))
}

impl<M> VmCommittedRangeTable<M> {
    pub const fn new() -> Self {
        Self {
            ranges: SharedList::new(),
        }
    }
}

impl<M: TableMemory> VmCommittedRangeTable<M> {
    pub fn range_count(&self) -> usize {
        self.ranges.len()
    }

    /// The place of the first range that ends after `address`.
    fn place_after(&self, address: u64) -> usize {
        self.ranges.partition_point(|range| {
            #[cfg(test)]
            VM_COMMITTED_QUERY_INSPECTIONS.with(|count| count.set(count.get() + 1));
            range.end() <= address
        })
    }

    fn range_at(&self, page: u64) -> Option<VmCommittedRange> {
        let range = *self.ranges.get(self.place_after(page))?;
        range.contains(page).then_some(range)
    }

    /// The ranges of the allocation that `range` belongs to, from `range` on.
    fn allocation_from(&self, range: VmCommittedRange) -> impl Iterator<Item = &VmCommittedRange> {
        self.ranges[self.place_after(range.base)..]
            .iter()
            .take_while(move |next| next.allocation_base == range.allocation_base)
    }

    /// Write the table again with `[base, end)` changed by `replace`, and `added` in it.
    fn rewritten(
        &self,
        base: u64,
        end: u64,
        added: Option<VmCommittedRange>,
        replace: impl Fn(VmCommittedRange) -> Option<VmCommittedRange>,
    ) -> Result<SharedList<VmCommittedRange, M>, NoMemory> {
        let first = self.place_after(base);
        let mut draft = Draft::new(self.ranges.len() + 2)?;
        for range in &self.ranges[..first] {
            push(&mut draft, *range);
        }
        let mut added = added;
        for range in self.ranges[first..].iter().copied() {
            if range.base < base {
                push(&mut draft, VmCommittedRange { size: base - range.base, ..range });
            }
            let inside = (range.base.max(base), range.end().min(end));
            if inside.0 < inside.1 {
                let part = VmCommittedRange { base: inside.0, size: inside.1 - inside.0, ..range };
                if let Some(part) = replace(part) {
                    push(&mut draft, part);
                }
            }
            if range.end() > end {
                if let Some(added) = added.take() {
                    push(&mut draft, added);
                }
                let base = range.base.max(end);
                push(&mut draft, VmCommittedRange { base, size: range.end() - base, ..range });
            }
        }
        if let Some(added) = added {
            push(&mut draft, added);
        }
        draft.finish()
    }

    /// Commitment charged to a process for fixed mappings outside its private VAD allocator.
    /// Private mappings consume their full range; mapped/image ranges consume only their reserved
    /// copy-on-write charge. Shared writable/read-only section pages belong to the control area.
    pub fn process_commit_bytes(&self) -> u64 {
        self.ranges
            .iter()
            .filter(|range| {
                range.type_ == MEM_PRIVATE
                    || matches!(
                        base_protection(range.protect),
                        PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
                    )
            })
            .fold(0u64, |total, range| total.saturating_add(range.size))
    }

    pub fn allocation_process_commit_bytes(&self, allocation_base: u64) -> u64 {
        self.ranges
            .iter()
            .filter(|range| {
                range.allocation_base == allocation_base
                    && (range.type_ == MEM_PRIVATE
                        || matches!(
                            base_protection(range.protect),
                            PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
                        ))
            })
            .fold(0u64, |total, range| total.saturating_add(range.size))
    }

    pub fn register(&mut self, range: VmCommittedRange) -> Result<(), u32> {
        let (base, end) = page_range(range.base, range.size)?;
        if let Some(current) = self.overlapping(base, end) {
            return if current == range {
                Ok(())
            } else {
                Err(STATUS_CONFLICTING_ADDRESSES)
            };
        }
        self.ranges = self
            .rewritten(base, end, Some(range), Some)
            .map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(())
    }

    fn overlapping(&self, base: u64, end: u64) -> Option<VmCommittedRange> {
        let range = *self.ranges.get(self.place_after(base))?;
        (range.base < end).then_some(range)
    }

    pub fn overlaps_range(&self, base: u64, size: u64) -> Result<bool, u32> {
        Ok(self.first_overlap_range(base, size)?.is_some())
    }

    pub fn first_overlap_range(
        &self,
        base: u64,
        size: u64,
    ) -> Result<Option<VmCommittedRange>, u32> {
        let (base, end) = page_range(base, size)?;
        Ok(self.overlapping(base, end))
    }

    /// Returns how many ranges were in `[base, base + size)`.
    pub fn unregister_range(&mut self, base: u64, size: u64) -> Result<usize, u32> {
        let (base, end) = page_range(base, size)?;
        let first = self.place_after(base);
        let removed = self.ranges[first..].iter().take_while(|range| range.base < end).count();
        if removed != 0 {
            self.ranges = self
                .rewritten(base, end, None, |_| None)
                .map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
        }
        Ok(removed)
    }

    /// Returns how many ranges the allocation had.
    pub fn unregister_allocation_base(&mut self, allocation_base: u64) -> Result<usize, u32> {
        let of_it = |range: &&VmCommittedRange| range.allocation_base == allocation_base;
        let removed = self.ranges.iter().filter(of_it).count();
        if removed != 0 {
            let mut draft = Draft::new(self.ranges.len() - removed)
                .map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
            for range in self.ranges.iter().filter(|range| !of_it(range)) {
                push(&mut draft, *range);
            }
            self.ranges = draft.finish().map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
        }
        Ok(removed)
    }

    pub fn query_basic(&self, address: u64) -> Option<VmBasicInformation> {
        let page = address & !(PAGE_SIZE - 1);
        self.range_at(page).map(|range| range.info_at(page))
    }

    pub fn image_allocation_for_page(&self, address: u64) -> Option<VmImageAllocation> {
        let page = address & !(PAGE_SIZE - 1);
        let range = self.range_at(page).filter(|range| range.type_ == MEM_IMAGE)?;
        Some(VmImageAllocation {
            allocation_base: range.allocation_base,
            allocation_end: self.allocation_from(range).last()?.end(),
        })
    }

    /// The end of the allocation that the page at `address` belongs to.
    pub(crate) fn allocation_end_at(&self, address: u64) -> Option<u64> {
        Some(self.allocation_from(self.range_at(address)?).last()?.end())
    }

    pub fn protect(
        &mut self,
        address: u64,
        size: u64,
        new_protection: u32,
    ) -> Result<VmCommittedProtectPlan, u32> {
        validate_protect_parameters(new_protection)?;
        let base = address & !(PAGE_SIZE - 1);
        let Some(end_unrounded) = address.checked_add(size) else {
            return Err(STATUS_INVALID_PARAMETER_3);
        };
        let end = end_unrounded
            .checked_add(PAGE_SIZE - 1)
            .map(|value| value & !(PAGE_SIZE - 1))
            .ok_or(STATUS_INVALID_PARAMETER_3)?;
        if size == 0 || end <= base {
            return Err(STATUS_INVALID_PARAMETER_3);
        }
        let first = self
            .range_at(base)
            .ok_or(STATUS_CONFLICTING_ADDRESSES)?;
        if first.type_ != MEM_PRIVATE && new_protection & (PAGE_NOCACHE | PAGE_WRITECOMBINE) != 0 {
            return Err(STATUS_INVALID_PARAMETER_4);
        }
        let new_base_protection = new_protection & 0xff;
        if first.type_ == MEM_PRIVATE
            && matches!(new_base_protection, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)
        {
            return Err(STATUS_INVALID_PARAMETER_4);
        }

        let new_protection = if first.type_ == MEM_IMAGE {
            image_protection_request(new_protection)
        } else {
            new_protection
        };
        self.set_protection(base, end, first, new_protection)
    }

    /// Consume one guard without reinterpreting the existing protection as a new image request.
    pub fn clear_guard(&mut self, address: u64) -> Result<VmCommittedProtectPlan, u32> {
        let base = address & !(PAGE_SIZE - 1);
        let end = base.checked_add(PAGE_SIZE).ok_or(STATUS_ACCESS_VIOLATION)?;
        let first = self
            .range_at(base)
            .ok_or(STATUS_NOT_COMMITTED)?;
        if first.protect & PAGE_GUARD == 0 {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        self.set_protection(base, end, first, first.protect & !PAGE_GUARD)
    }

    fn set_protection(
        &mut self,
        base: u64,
        end: u64,
        first: VmCommittedRange,
        new_protection: u32,
    ) -> Result<VmCommittedProtectPlan, u32> {
        let mut cursor = base;
        for range in &self.ranges[self.place_after(base)..] {
            if range.base > cursor {
                break;
            }
            if range.allocation_base != first.allocation_base || range.type_ != first.type_ {
                return Err(STATUS_CONFLICTING_ADDRESSES);
            }
            cursor = range.end();
            if cursor >= end {
                break;
            }
        }
        if cursor < end {
            return Err(STATUS_NOT_COMMITTED);
        }
        self.ranges = self
            .rewritten(base, end, None, |range| {
                Some(VmCommittedRange {
                    protect: new_protection,
                    ..range
                })
            })
            .map_err(|NoMemory| STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(VmCommittedProtectPlan {
            base,
            size: end - base,
            old_protection: first.protect,
            new_protection,
        })
    }

    pub fn next_base_after(&self, address: u64) -> Option<u64> {
        let next = self.ranges.partition_point(|range| range.base <= address);
        self.ranges.get(next).map(|range| range.base)
    }
}
