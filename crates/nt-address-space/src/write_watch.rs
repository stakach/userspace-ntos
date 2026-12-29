//! Write watch: which pages of a `MEM_WRITE_WATCH` allocation were written since it was made or
//! last reset (`NtGetWriteWatch`, `NtResetWriteWatch`).
//!
//! A page nobody has written is mapped without write access. The first write to it therefore
//! reaches the memory manager, which records it here and gives the access back. A write the
//! system makes for the client is recorded before it is made.

use crate::{
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READONLY, PAGE_READWRITE, PAGE_SIZE,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
};
use alloc::vec::Vec;

/// `NtGetWriteWatch` also resets the pages it looked at.
pub const WRITE_WATCH_FLAG_RESET: u32 = 1;

const PAGES_PER_GROUP: u64 = 64;

/// Written pages of 64 consecutive ones. Only groups with a written page have a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Group {
    index: u64,
    written: u64,
}

struct Region {
    owner: u64,
    base: u64,
    end: u64,
    /// Ordered by index, which counts from address zero.
    groups: Vec<Group>,
}

/// Every watched region of every process. `owner` names the address space.
#[derive(Default)]
pub struct WriteWatchTable {
    regions: Vec<Region>,
}

fn position(page: u64) -> (u64, u64) {
    let number = page / PAGE_SIZE;
    (number / PAGES_PER_GROUP, 1 << (number % PAGES_PER_GROUP))
}

impl Region {
    fn is_written(&self, page: u64) -> bool {
        let (index, bit) = position(page);
        self.groups
            .binary_search_by_key(&index, |group| group.index)
            .is_ok_and(|at| self.groups[at].written & bit != 0)
    }

    fn record(&mut self, page: u64) -> Result<(), u32> {
        let (index, bit) = position(page);
        match self.groups.binary_search_by_key(&index, |group| group.index) {
            Ok(at) => self.groups[at].written |= bit,
            Err(at) => {
                self.groups
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                self.groups.insert(at, Group { index, written: bit });
            }
        }
        Ok(())
    }

    fn reset(&mut self, page: u64) {
        let (index, bit) = position(page);
        if let Ok(at) = self.groups.binary_search_by_key(&index, |group| group.index) {
            self.groups[at].written &= !bit;
            if self.groups[at].written == 0 {
                self.groups.remove(at);
            }
        }
    }

    fn next_written(&self, from: u64, end: u64) -> Option<u64> {
        let (first, _) = position(from);
        let start = self.groups.partition_point(|group| group.index < first);
        for group in &self.groups[start..] {
            let mut written = group.written;
            if group.index == first {
                written &= u64::MAX << (from / PAGE_SIZE % PAGES_PER_GROUP);
            }
            if written != 0 {
                let number = group.index * PAGES_PER_GROUP + u64::from(written.trailing_zeros());
                return Some(number * PAGE_SIZE).filter(|page| *page < end);
            }
        }
        None
    }
}

impl WriteWatchTable {
    pub const fn new() -> Self {
        Self { regions: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.regions.is_empty()
    }

    /// Watch a new allocation. None of its pages counts as written.
    pub fn watch(&mut self, owner: u64, base: u64, size: u64) -> Result<(), u32> {
        let end = base.checked_add(size).ok_or(STATUS_INVALID_PARAMETER)?;
        if size == 0
            || base % PAGE_SIZE != 0
            || size % PAGE_SIZE != 0
            || self
                .regions
                .iter()
                .any(|region| region.owner == owner && region.base < end && base < region.end)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.regions
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.regions.push(Region { owner, base, end, groups: Vec::new() });
        Ok(())
    }

    fn region(&self, owner: u64, page: u64) -> Option<&Region> {
        self.regions
            .iter()
            .find(|region| region.owner == owner && region.base <= page && page < region.end)
    }

    fn region_mut(&mut self, owner: u64, page: u64) -> Option<&mut Region> {
        self.regions
            .iter_mut()
            .find(|region| region.owner == owner && region.base <= page && page < region.end)
    }

    pub fn is_watched(&self, owner: u64, page: u64) -> bool {
        self.region(owner, page).is_some()
    }

    /// Record a write to a page. Returns whether the page is watched.
    pub fn record_write(&mut self, owner: u64, page: u64) -> Result<bool, u32> {
        match self.region_mut(owner, page) {
            Some(region) => region.record(page).map(|()| true),
            None => Ok(false),
        }
    }

    /// Forget that a page was written.
    pub fn reset_page(&mut self, owner: u64, page: u64) {
        if let Some(region) = self.region_mut(owner, page) {
            region.reset(page);
        }
    }

    /// The protection to map a page with. A watched page that was not written loses its write
    /// access, and nothing else.
    pub fn mapped_protection(&self, owner: u64, page: u64, protection: u32) -> u32 {
        if self.region(owner, page).is_none_or(|region| region.is_written(page)) {
            return protection;
        }
        let without_write = match protection & 0xff {
            PAGE_READWRITE => PAGE_READONLY,
            PAGE_EXECUTE_READWRITE => PAGE_EXECUTE_READ,
            other => other,
        };
        protection & !0xff | without_write
    }

    /// The first written page in `from..end`. Both must be within one watched region.
    pub fn next_written(&self, owner: u64, from: u64, end: u64) -> Option<u64> {
        self.region(owner, from)?.next_written(from, end)
    }

    /// Stop watching released memory. A release from the middle leaves two watched regions.
    pub fn release(&mut self, owner: u64, base: u64, size: u64) -> Result<(), u32> {
        let end = base.saturating_add(size);
        let splits = |region: &Region| region.owner == owner && region.base < base && end < region.end;
        // An allocation is one region, so at most one can be split.
        if let Some(at) = self.regions.iter().position(splits) {
            let upper = &self.regions[at];
            let mut groups = Vec::new();
            groups
                .try_reserve_exact(upper.groups.len())
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            groups.extend_from_slice(&upper.groups);
            let mut upper = Region { owner, base: end, end: upper.end, groups };
            upper.trim();
            self.regions
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            self.regions.push(upper);
            self.regions[at].end = base;
            self.regions[at].trim();
            return Ok(());
        }
        for region in self.regions.iter_mut().filter(|region| region.owner == owner) {
            if base <= region.base && region.base < end {
                region.base = end.min(region.end);
                region.trim();
            } else if region.base < base && base < region.end {
                region.end = base;
                region.trim();
            }
        }
        self.regions.retain(|region| region.base < region.end);
        Ok(())
    }

    /// The address space is gone.
    pub fn retire_owner(&mut self, owner: u64) {
        self.regions.retain(|region| region.owner != owner);
    }
}

impl Region {
    /// Drop records of pages outside the region.
    fn trim(&mut self) {
        let (base, end) = (self.base / PAGE_SIZE, self.end / PAGE_SIZE);
        for group in &mut self.groups {
            for bit in 0..PAGES_PER_GROUP {
                let number = group.index * PAGES_PER_GROUP + bit;
                if number < base || number >= end {
                    group.written &= !(1 << bit);
                }
            }
        }
        self.groups.retain(|group| group.written != 0);
    }
}

/// The page range one call covers: every page any byte of `base..base + size` is on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteWatchRange {
    pub base: u64,
    pub end: u64,
}

impl WriteWatchRange {
    /// The whole range must be in one watched allocation.
    pub fn resolve(
        table: &WriteWatchTable,
        owner: u64,
        base: u64,
        size: u64,
    ) -> Result<Self, u32> {
        let end = base
            .checked_add(size)
            .and_then(|end| end.checked_add(PAGE_SIZE - 1))
            .ok_or(STATUS_INVALID_PARAMETER)?
            & !(PAGE_SIZE - 1);
        let base = base & !(PAGE_SIZE - 1);
        if size == 0 || table.region(owner, base).is_none_or(|region| end > region.end) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(Self { base, end })
    }
}

/// One `NtGetWriteWatch` pass over a range, in batches.
///
/// The caller stores each batch before it asks for the next, and may reset those pages first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteWatchScan {
    owner: u64,
    next: u64,
    end: u64,
    found: u64,
    limit: u64,
}

impl WriteWatchScan {
    /// Report at most `limit` pages of `range`.
    pub fn new(owner: u64, range: WriteWatchRange, limit: u64) -> Self {
        let pages = (range.end - range.base) / PAGE_SIZE;
        Self { owner, next: range.base, end: range.end, found: 0, limit: limit.min(pages) }
    }

    /// The most pages this pass can report.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn found(&self) -> u64 {
        self.found
    }

    /// The next written pages, in ascending order. Empty when the pass is over.
    pub fn batch<'a>(&mut self, table: &WriteWatchTable, pages: &'a mut [u64]) -> &'a [u64] {
        let mut length = 0;
        while length < pages.len() && self.found < self.limit && self.next < self.end {
            let Some(page) = table.next_written(self.owner, self.next, self.end) else {
                self.next = self.end;
                break;
            };
            pages[length] = page;
            length += 1;
            self.found += 1;
            self.next = page + PAGE_SIZE;
        }
        &pages[..length]
    }
}
