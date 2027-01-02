//! # `nt-address-space` — Memory Manager address space + fault handling
//!
//! The demand-paging layer beneath the section objects (spec: NT Memory Manager Address Space +
//! Fault Handling): an [`AddressSpace`] with a VAD tree (64 KiB allocation granularity, 4 KiB
//! pages, first-fit VA allocation + overlap detection, commit accounting), demand-mode section /
//! anonymous view reservation, a page-**fault resolver** ([`AddressSpace::fault`]) that
//! materialises section-backed pages from the Cache Manager and zero-fills anonymous pages
//! (with protection + access-violation checks), dirty writeback on unmap, and
//! `MmProbeAndLockPages` MDL locking.
//!
//! Unlike the eager M24 view, a reserved view's pages start `CommittedNotResident` and only
//! become `Resident` on first touch (a fault) — real demand paging. The resolved page's bytes are
//! a host-side buffer; the Driver Host projects it into a real VA. `no_std` + `alloc`.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod copy;
pub mod native_output;
pub mod private_fault;
pub mod commitment;
pub mod committed_ranges;
pub mod extended_allocation;
pub mod memory_information;
pub mod section_extended_parameters;
pub mod protection;
pub mod query;
pub mod range_information;
pub mod region_map;
pub mod image_fault_cluster;
pub mod image_view_placement;
pub mod page_table_span;
pub mod placeholder;
pub mod scratch;
pub mod secure_range;
pub mod shared_list;
pub mod status_block;
pub mod view_space;
pub mod vm_lock_continuation;
pub mod write_watch;
pub mod zero_bits;

pub use committed_ranges::VmCommittedRangeTable;
pub use region_map::VmRegionMap;
use shared_list::TableMemory;

use extended_allocation::VmPlacement;
use placeholder::Placeholder;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use nt_cache_manager::{CachedStreamBacking, SharedCacheMap};

pub const PAGE_SIZE: u64 = 4096;
pub const ALLOCATION_GRANULARITY: u64 = 64 * 1024;
pub const PAGE_TABLE_SPAN: u64 = 2 * 1024 * 1024;

/// Access promise retained by `MmSecureVirtualMemory` until the matching opaque handle is released.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SecuredVirtualMemoryAccess {
    ReadOnly,
    ReadWrite,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SecuredVirtualMemoryRange {
    pub handle: u64,
    pub owner: u64,
    pub base: u64,
    pub size: u64,
    pub access: SecuredVirtualMemoryAccess,
}

/// Process-address-space security leases used by `MmSecureVirtualMemory`.
///
/// The table owns only lifetime and conflict policy. The executive validates that the requested
/// interval is one committed VAD with the promised access before inserting a lease.
pub struct SecuredVirtualMemoryTable {
    ranges: Vec<SecuredVirtualMemoryRange>,
    next_handle: u64,
}

impl Default for SecuredVirtualMemoryTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SecuredVirtualMemoryTable {
    pub const fn new() -> Self {
        Self {
            ranges: Vec::new(),
            next_handle: 1,
        }
    }

    pub fn secure(
        &mut self,
        owner: u64,
        base: u64,
        size: u64,
        access: SecuredVirtualMemoryAccess,
    ) -> Result<u64, u32> {
        if owner == 0 || size == 0 || base.checked_add(size).is_none() || self.next_handle == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.ranges
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let handle = self.next_handle;
        self.next_handle = self.next_handle.checked_add(1).unwrap_or(0);
        self.ranges.push(SecuredVirtualMemoryRange {
            handle,
            owner,
            base,
            size,
            access,
        });
        Ok(handle)
    }

    pub fn unsecure(&mut self, owner: u64, handle: u64) -> Result<SecuredVirtualMemoryRange, u32> {
        let index = self
            .ranges
            .iter()
            .position(|range| range.owner == owner && range.handle == handle)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        Ok(self.ranges.swap_remove(index))
    }

    pub fn conflicts_with_delete(&self, owner: u64, base: u64, size: u64) -> bool {
        self.ranges
            .iter()
            .any(|range| range.owner == owner && ranges_overlap(range.base, range.size, base, size))
    }

    pub fn permits_protection(&self, owner: u64, base: u64, size: u64, protection: u32) -> bool {
        self.ranges.iter().all(|range| {
            if range.owner != owner || !ranges_overlap(range.base, range.size, base, size) {
                return true;
            }
            match range.access {
                SecuredVirtualMemoryAccess::ReadOnly => {
                    protection_allows_fault_access(protection, FaultAccess::Read)
                }
                SecuredVirtualMemoryAccess::ReadWrite => {
                    mapped_protection_allows_fault_access(protection, FaultAccess::Write)
                }
            }
        })
    }

    /// Recommit can change protection just like `NtProtectVirtualMemory`. `MEM_RESET` only
    /// discards contents and leaves access intact; its ignored protection must not reject a lease.
    pub fn permits_allocation(
        &self,
        owner: u64,
        plan: VmAllocatePlan,
        allocation_type: u32,
        protection: u32,
    ) -> bool {
        allocation_type == MEM_RESET
            || self.permits_protection(owner, plan.base, plan.size, protection)
    }

    /// NT checks the whole VAD for a release, including a partial release which splits or rebases
    /// it. Decommit preserves the allocation identity and checks only the affected pages.
    pub fn permits_free<M: TableMemory>(
        &self,
        owner: u64,
        before: &VmRegionMap<M>,
        plan: VmFreePlan,
    ) -> bool {
        let Some((base, size)) = plan.ownership_range(before) else {
            return false;
        };
        !self.conflicts_with_delete(owner, base, size)
    }

    pub fn retire_owner(&mut self, owner: u64) -> usize {
        let before = self.ranges.len();
        self.ranges.retain(|range| range.owner != owner);
        before - self.ranges.len()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

fn ranges_overlap(left_base: u64, left_size: u64, right_base: u64, right_size: u64) -> bool {
    if left_size == 0 || right_size == 0 {
        return false;
    }
    let Some(left_end) = left_base.checked_add(left_size) else {
        return true;
    };
    let Some(right_end) = right_base.checked_add(right_size) else {
        return true;
    };
    left_base < right_end && right_base < left_end
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmPageTableOwnershipStats {
    pub records: usize,
    pub capacity: usize,
    pub high_water: usize,
    pub allocation_failures: u64,
}

/// One process-owned leaf page table and the capability which keeps it alive.
///
/// The Memory Manager owns the `(process, virtual window)` identity. The executive supplies the
/// opaque capability value only after the paging object has been mapped successfully.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmPageTableOwnershipRecord {
    pub process: u64,
    pub base: u64,
    pub capability: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmPageTableInsertPlan {
    process: u64,
    base: u64,
    generation: u64,
}

/// Dynamic authority for process-owned leaf page tables.
///
/// Insertion is a two-phase operation so the caller can reserve record storage before allocating
/// and mapping a paging capability. A committed record is the authoritative commitment source and
/// remains present until the capability owner confirms that teardown succeeded.
pub struct VmPageTableOwnership {
    records: Vec<VmPageTableOwnershipRecord>,
    generation: u64,
    high_water: usize,
    allocation_failures: u64,
}

impl Default for VmPageTableOwnership {
    fn default() -> Self {
        Self::new()
    }
}

impl VmPageTableOwnership {
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
            generation: 0,
            high_water: 0,
            allocation_failures: 0,
        }
    }

    pub fn clear(&mut self) {
        self.records.clear();
        self.generation = self.generation.wrapping_add(1);
        self.high_water = 0;
        self.allocation_failures = 0;
    }

    pub fn contains(&self, process: u64, address: u64) -> bool {
        let base = address & !(PAGE_TABLE_SPAN - 1);
        self.records
            .iter()
            .any(|record| record.process == process && record.base == base)
    }

    pub fn record(&self, process: u64, address: u64) -> Option<VmPageTableOwnershipRecord> {
        let base = address & !(PAGE_TABLE_SPAN - 1);
        self.records
            .iter()
            .copied()
            .find(|record| record.process == process && record.base == base)
    }

    pub fn prepare_insert(
        &mut self,
        process: u64,
        base: u64,
    ) -> Result<Option<VmPageTableInsertPlan>, u32> {
        if base & (PAGE_TABLE_SPAN - 1) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if self.contains(process, base) {
            return Ok(None);
        }
        if self.records.try_reserve(1).is_err() {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        Ok(Some(VmPageTableInsertPlan {
            process,
            base,
            generation: self.generation,
        }))
    }

    pub fn commit_insert(
        &mut self,
        plan: VmPageTableInsertPlan,
        capability: u64,
    ) -> Result<VmPageTableOwnershipRecord, u32> {
        if capability == 0
            || plan.generation != self.generation
            || self.contains(plan.process, plan.base)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let record = VmPageTableOwnershipRecord {
            process: plan.process,
            base: plan.base,
            capability,
        };
        self.records.push(record);
        self.generation = self.generation.wrapping_add(1);
        self.high_water = self.high_water.max(self.records.len());
        Ok(record)
    }

    pub fn remove(
        &mut self,
        process: u64,
        base: u64,
        capability: u64,
    ) -> Result<VmPageTableOwnershipRecord, u32> {
        if base & (PAGE_TABLE_SPAN - 1) != 0 || capability == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let Some(index) = self.records.iter().position(|record| {
            record.process == process && record.base == base && record.capability == capability
        }) else {
            return Err(STATUS_MEMORY_NOT_ALLOCATED);
        };
        let record = self.records.swap_remove(index);
        self.generation = self.generation.wrapping_add(1);
        Ok(record)
    }

    pub fn first_for_process(&self, process: u64) -> Option<VmPageTableOwnershipRecord> {
        self.records
            .iter()
            .copied()
            .find(|record| record.process == process)
    }

    pub fn process_count(&self, process: u64) -> usize {
        self.records
            .iter()
            .filter(|record| record.process == process)
            .count()
    }

    pub fn process_commit_bytes(&self, process: u64) -> u64 {
        (self.process_count(process) as u64).saturating_mul(PAGE_SIZE)
    }

    pub fn stats(&self) -> VmPageTableOwnershipStats {
        VmPageTableOwnershipStats {
            records: self.records.len(),
            capacity: self.records.capacity(),
            high_water: self.high_water,
            allocation_failures: self.allocation_failures,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RecycledFramePoolStats {
    pub live: usize,
    pub capacity: usize,
    pub high_water: usize,
    pub allocation_failures: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FramePoolError {
    InvalidFrame,
    AlreadyPublished,
    Full,
}

#[derive(Copy, Clone)]
struct RecycledFrameIndexSlot {
    frame: u64,
    count: usize,
}

impl RecycledFrameIndexSlot {
    const EMPTY: Self = Self { frame: 0, count: 0 };
}

/// Growable ownership store for unmapped frame capabilities. The caller retains responsibility for
/// deleting a capability returned by [`Self::try_recycle`] on allocation failure.
pub struct RecycledFramePool {
    frames: Vec<u64>,
    /// Exact membership for the LIFO stack. Empty slots have count zero; removal closes probe
    /// chains so repeated acquire/recycle cycles cannot accumulate tombstones.
    index: Vec<RecycledFrameIndexSlot>,
    high_water: usize,
    allocation_failures: u64,
    #[cfg(test)]
    inspected: core::cell::Cell<usize>,
}

impl Default for RecycledFramePool {
    fn default() -> Self {
        Self::new()
    }
}

impl RecycledFramePool {
    pub const fn new() -> Self {
        Self {
            frames: Vec::new(),
            index: Vec::new(),
            high_water: 0,
            allocation_failures: 0,
            #[cfg(test)]
            inspected: core::cell::Cell::new(0),
        }
    }

    pub fn available(&self) -> usize {
        self.frames.len()
    }

    pub fn acquire(&mut self) -> Option<u64> {
        let frame = self.frames.pop()?;
        self.remove_index(frame);
        Some(frame)
    }

    pub fn reserve(&mut self, additional: usize) -> bool {
        if !self.reserve_inner(additional) {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            false
        } else {
            true
        }
    }

    pub fn try_recycle(&mut self, frame: u64) -> Result<(), u64> {
        if !self.reserve(1) {
            return Err(frame);
        }
        self.add_index(frame);
        self.frames.push(frame);
        self.high_water = self.high_water.max(self.frames.len());
        Ok(())
    }

    /// Read-only preflight for retained cleanup. Capacity must be reserved before backend effects.
    /// This checks the pool, not capability type, mapping state or external ownership.
    pub fn check_reserved(&self, frame: u64) -> Result<(), FramePoolError> {
        if frame == 0 {
            return Err(FramePoolError::InvalidFrame);
        }
        if self.index_contains(frame) {
            return Err(FramePoolError::AlreadyPublished);
        }
        if self.frames.len() == self.frames.capacity()
            || self.index.len() / 2 < self.frames.capacity()
        {
            return Err(FramePoolError::Full);
        }
        Ok(())
    }

    /// Allocation-free ownership publication. Rejection leaves every pool field unchanged and
    /// transfers nothing; success must be acknowledged by the retained owner before allocator reuse.
    pub fn publish_reserved(&mut self, frame: u64) -> Result<(), FramePoolError> {
        self.check_reserved(frame)?;
        self.add_index(frame);
        self.frames.push(frame);
        self.high_water = self.high_water.max(self.frames.len());
        Ok(())
    }

    fn reserve_inner(&mut self, additional: usize) -> bool {
        if self.frames.len().checked_add(additional).is_none()
            || self.frames.try_reserve(additional).is_err()
        {
            return false;
        }
        if self.frames.capacity() == 0 {
            return true;
        }
        let Some(index_slots) = self.frames.capacity().checked_mul(2)
            .and_then(usize::checked_next_power_of_two) else {
            return false;
        };
        if index_slots > self.index.len() {
            let mut next = Vec::new();
            if next.try_reserve_exact(index_slots).is_err() {
                return false;
            }
            next.resize(index_slots, RecycledFrameIndexSlot::EMPTY);
            for slot in self.index.iter().copied().filter(|slot| slot.count != 0) {
                Self::insert_index_slot(&mut next, slot);
            }
            self.index = next;
        }
        true
    }

    fn index_start(frame: u64, slots: usize) -> usize {
        let mut hash = frame;
        hash ^= hash >> 30;
        hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash ^= hash >> 27;
        hash = hash.wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        (hash as usize) & (slots - 1)
    }

    fn index_position(&self, frame: u64) -> Result<usize, usize> {
        if self.index.is_empty() {
            return Err(0);
        }
        let mask = self.index.len() - 1;
        let mut at = Self::index_start(frame, self.index.len());
        loop {
            let slot = self.index[at];
            #[cfg(test)]
            self.inspected.set(self.inspected.get() + 1);
            if slot.count == 0 {
                return Err(at);
            }
            if slot.frame == frame {
                return Ok(at);
            }
            at = (at + 1) & mask;
        }
    }

    fn index_contains(&self, frame: u64) -> bool {
        self.index_position(frame).is_ok()
    }

    fn insert_index_slot(index: &mut [RecycledFrameIndexSlot], slot: RecycledFrameIndexSlot) {
        let mask = index.len() - 1;
        let mut at = Self::index_start(slot.frame, index.len());
        while index[at].count != 0 {
            at = (at + 1) & mask;
        }
        index[at] = slot;
    }

    fn add_index(&mut self, frame: u64) {
        match self.index_position(frame) {
            Ok(at) => self.index[at].count += 1,
            Err(at) => self.index[at] = RecycledFrameIndexSlot { frame, count: 1 },
        }
    }

    fn remove_index(&mut self, frame: u64) {
        let at = self.index_position(frame).expect("recycled frame index missing acquired frame");
        if self.index[at].count > 1 {
            self.index[at].count -= 1;
            return;
        }
        let mask = self.index.len() - 1;
        let mut hole = at;
        let mut next = (at + 1) & mask;
        while self.index[next].count != 0 {
            let home = Self::index_start(self.index[next].frame, self.index.len());
            if (next.wrapping_sub(home) & mask) > (hole.wrapping_sub(home) & mask) {
                self.index[hole] = self.index[next];
                hole = next;
            }
            next = (next + 1) & mask;
        }
        self.index[hole] = RecycledFrameIndexSlot::EMPTY;
    }

    pub fn stats(&self) -> RecycledFramePoolStats {
        RecycledFramePoolStats {
            live: self.frames.len(),
            capacity: self.frames.capacity(),
            high_water: self.high_water,
            allocation_failures: self.allocation_failures,
        }
    }
}

/// One contiguous part of a byte range that lies within a single native page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PageChunk {
    pub page_base: u64,
    pub page_offset: usize,
    pub length: usize,
}

/// Allocation-free iterator over the pages touched by a byte range.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PageChunks {
    next_address: u64,
    remaining: usize,
}

/// Split `[address, address + length)` into page-bounded chunks.
///
/// Returns `None` when the byte range would overflow the native address space.
pub fn page_chunks(address: u64, length: usize) -> Option<PageChunks> {
    let length_u64 = u64::try_from(length).ok()?;
    address.checked_add(length_u64)?;
    Some(PageChunks {
        next_address: address,
        remaining: length,
    })
}

impl Iterator for PageChunks {
    type Item = PageChunk;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let page_base = self.next_address & !(PAGE_SIZE - 1);
        let page_offset = (self.next_address - page_base) as usize;
        let length = (PAGE_SIZE as usize - page_offset).min(self.remaining);
        self.next_address += length as u64;
        self.remaining -= length;
        Some(PageChunk {
            page_base,
            page_offset,
            length,
        })
    }
}

// NTSTATUS
pub const STATUS_SUCCESS: u32 = 0x0000_0000;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_CONFLICTING_ADDRESSES: u32 = 0xC000_0018;
pub const STATUS_INVALID_PAGE_PROTECTION: u32 = 0xC000_0045;
pub const STATUS_COMMITMENT_LIMIT: u32 = 0xC000_012D;
pub const STATUS_NO_MEMORY: u32 = 0xC000_0017;
pub const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
pub const STATUS_UNABLE_TO_FREE_VM: u32 = 0xC000_001A;
pub const STATUS_UNABLE_TO_DELETE_SECTION: u32 = 0xC000_001B;
pub const STATUS_FREE_VM_NOT_AT_BASE: u32 = 0xC000_009F;
pub const STATUS_MEMORY_NOT_ALLOCATED: u32 = 0xC000_00A0;
pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
pub const STATUS_INVALID_PARAMETER_2: u32 = 0xC000_00F0;
pub const STATUS_INVALID_PARAMETER_3: u32 = 0xC000_00F1;
pub const STATUS_INVALID_PARAMETER_4: u32 = 0xC000_00F2;
pub const STATUS_INVALID_PARAMETER_5: u32 = 0xC000_00F3;
pub const STATUS_INVALID_PARAMETER_6: u32 = 0xC000_00F4;
pub const STATUS_INVALID_PARAMETER_8: u32 = 0xC000_00F6;
pub const STATUS_INVALID_PARAMETER_9: u32 = 0xC000_00F7;
pub const STATUS_NOT_COMMITTED: u32 = 0xC000_002D;
pub const STATUS_NOT_LOCKED: u32 = 0xC000_002A;
pub const STATUS_WAS_LOCKED: u32 = 0x4000_0019;

pub const MAP_PROCESS: u32 = 0x1;
pub const MAP_SYSTEM: u32 = 0x2;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_DECOMMIT: u32 = 0x4000;
pub const MEM_RELEASE: u32 = 0x8000;
pub const MEM_FREE: u32 = 0x0001_0000;
pub const MEM_PRIVATE: u32 = 0x0002_0000;
pub const MEM_MAPPED: u32 = 0x0004_0000;
pub const MEM_RESET: u32 = 0x0008_0000;
pub const MEM_TOP_DOWN: u32 = 0x0010_0000;
pub const MEM_WRITE_WATCH: u32 = 0x0020_0000;
pub const MEM_PHYSICAL: u32 = 0x0040_0000;
pub const MEM_IMAGE: u32 = 0x0100_0000;
pub const MEM_LARGE_PAGES: u32 = 0x2000_0000;

// Page protection
pub const PAGE_NOACCESS: u32 = 0x01;
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_WRITECOPY: u32 = 0x08;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;
pub const PAGE_NOCACHE: u32 = 0x200;
pub const PAGE_WRITECOMBINE: u32 = 0x400;
pub const MEMORY_BASIC_INFORMATION_X64_SIZE: usize = 0x30;

fn base_protection(p: u32) -> u32 {
    p & 0xff
}

fn readable(p: u32) -> bool {
    matches!(
        base_protection(p),
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

fn writable(p: u32) -> bool {
    matches!(base_protection(p), PAGE_READWRITE | PAGE_EXECUTE_READWRITE)
}

fn executable(p: u32) -> bool {
    matches!(
        base_protection(p),
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

fn protection_allows_fault_access(protection: u32, access: FaultAccess) -> bool {
    if protection & PAGE_GUARD != 0 || base_protection(protection) == PAGE_NOACCESS {
        return false;
    }
    match access {
        FaultAccess::Read | FaultAccess::Lock => readable(protection),
        FaultAccess::Write => writable(protection),
        FaultAccess::Execute => executable(protection),
    }
}

/// Return whether an already committed private or mapped page preserves the requested access.
pub fn protection_permits(protection: u32, access: FaultAccess) -> bool {
    protection_allows_fault_access(protection, access)
}

fn mapped_protection_allows_fault_access(protection: u32, access: FaultAccess) -> bool {
    if protection & PAGE_GUARD != 0 || base_protection(protection) == PAGE_NOACCESS {
        return false;
    }
    match access {
        // x64 PTEs cannot represent execute-only user pages: a mapped PAGE_EXECUTE
        // view is readable by the processor even though it grants no file read access.
        FaultAccess::Read | FaultAccess::Lock => {
            readable(protection) || base_protection(protection) == PAGE_EXECUTE
        }
        FaultAccess::Write => matches!(
            base_protection(protection),
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
        ),
        FaultAccess::Execute => executable(protection),
    }
}

fn image_protection_allows_fault_access(protection: u32, access: FaultAccess) -> bool {
    if protection & PAGE_GUARD != 0 || base_protection(protection) == PAGE_NOACCESS {
        return false;
    }
    match access {
        FaultAccess::Read | FaultAccess::Lock => readable(protection),
        FaultAccess::Write => matches!(
            base_protection(protection),
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
        ),
        FaultAccess::Execute => executable(protection),
    }
}
fn valid_prot(p: u32) -> bool {
    valid_allocate_protection(p)
}

fn valid_allocate_protection(protection: u32) -> bool {
    const BASE_MASK: u32 = 0xff;
    const MODIFIER_MASK: u32 = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;
    let base = protection & BASE_MASK;
    let valid_base = matches!(
        base,
        PAGE_NOACCESS
            | PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    );
    valid_base
        && protection & !(BASE_MASK | MODIFIER_MASK) == 0
        && !(base == PAGE_NOACCESS && protection & MODIFIER_MASK != 0)
        && !(protection & PAGE_NOCACHE != 0
            && protection & (PAGE_NOACCESS | PAGE_WRITECOMBINE) != 0)
        && !(protection & PAGE_WRITECOMBINE != 0 && base == PAGE_NOACCESS)
}

/// Validate the argument-only protection mask accepted by ReactOS `NtProtectVirtualMemory`.
pub fn validate_protect_parameters(protection: u32) -> Result<(), u32> {
    let base = protection & !(PAGE_GUARD | PAGE_NOCACHE);
    if matches!(
        base,
        PAGE_NOACCESS
            | PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    ) {
        Ok(())
    } else {
        Err(STATUS_INVALID_PAGE_PROTECTION)
    }
}

/// Validate the argument-only part of ReactOS `NtAllocateVirtualMemory`, before user-pointer
/// probing or process-handle lookup. Mechanism-dependent unsupported flags are rejected later,
/// after the handle check, at the same point ReactOS rejects them.
pub fn validate_allocate_parameters(
    zero_bits: u64,
    allocation_type: u32,
    protection: u32,
) -> Result<(), u32> {
    const ALLOWED: u32 = MEM_COMMIT
        | MEM_RESERVE
        | MEM_RESET
        | MEM_PHYSICAL
        | MEM_TOP_DOWN
        | MEM_WRITE_WATCH
        | MEM_LARGE_PAGES;

    if zero_bits::highest_address(zero_bits).is_none() {
        return Err(STATUS_INVALID_PARAMETER_3);
    }
    if allocation_type & !ALLOWED != 0
        || allocation_type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET) == 0
        || allocation_type & MEM_RESET != 0 && allocation_type != MEM_RESET
    {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    if allocation_type & MEM_LARGE_PAGES != 0 {
        if allocation_type & MEM_COMMIT == 0
            || allocation_type & (MEM_PHYSICAL | MEM_RESET | MEM_WRITE_WATCH) != 0
        {
            return Err(STATUS_INVALID_PARAMETER_5);
        }
    }
    if allocation_type & MEM_WRITE_WATCH != 0 && allocation_type & MEM_RESERVE == 0 {
        return Err(STATUS_INVALID_PARAMETER_5);
    }
    if allocation_type & MEM_PHYSICAL != 0 {
        if allocation_type & MEM_RESERVE == 0
            || allocation_type & !(MEM_RESERVE | MEM_TOP_DOWN | MEM_PHYSICAL) != 0
        {
            return Err(STATUS_INVALID_PARAMETER_5);
        }
        if protection != PAGE_READWRITE {
            return Err(STATUS_INVALID_PARAMETER_6);
        }
    }
    if !valid_allocate_protection(protection) {
        return Err(STATUS_INVALID_PAGE_PROTECTION);
    }
    Ok(())
}

/// Whether `NtFreeVirtualMemory` accepts `free_type`.
pub fn valid_free_type(free_type: u32) -> bool {
    const PRESERVE: u32 = MEM_RELEASE | placeholder::MEM_PRESERVE_PLACEHOLDER;
    const COALESCE: u32 = MEM_RELEASE | placeholder::MEM_COALESCE_PLACEHOLDERS;
    matches!(free_type, MEM_RELEASE | MEM_DECOMMIT | PRESERVE | COALESCE)
}

/// Reservation state for one private-memory extent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmExtentState {
    Reserved,
    Committed,
}

/// One contiguous part of a private allocation or mapped section view. Splitting an allocation
/// preserves its original `allocation_base` and mapping type, which lets release/decommit and
/// section unmap apply their distinct NT VAD rules without heap allocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmExtent {
    pub base: u64,
    pub size: u64,
    pub allocation_base: u64,
    pub protection: u32,
    pub state: VmExtentState,
    pub type_: u32,
    pub placeholder: Placeholder,
}

impl VmExtent {
    pub const fn end(self) -> u64 {
        self.base + self.size
    }
}

/// The normalized range produced after a successful reserve/commit policy mutation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmAllocatePlan {
    pub base: u64,
    pub size: u64,
}

/// The normalized range whose committed pages must be unmapped after a successful policy mutation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmFreePlan {
    pub base: u64,
    pub size: u64,
    pub free_type: u32,
}

impl VmFreePlan {
    /// Exclusions apply to the original allocation for release: even a partial release changes
    /// allocation identity outside the unmapped pages. Decommit affects only normalized pages.
    /// `before` must be the snapshot from which this plan was prepared.
    pub fn ownership_range<M: TableMemory>(self, before: &VmRegionMap<M>) -> Option<(u64, u64)> {
        match self.free_type {
            MEM_RELEASE => {
                let extent = before.extent_at(self.base)?;
                let end = before.allocation_end(extent.allocation_base)?;
                Some((extent.allocation_base, end.checked_sub(extent.allocation_base)?))
            }
            MEM_DECOMMIT => Some((self.base, self.size)),
            _ => None,
        }
    }
}

/// The normalized private-memory range changed by `NtProtectVirtualMemory`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmProtectPlan {
    pub base: u64,
    pub size: u64,
    pub old_protection: u32,
    pub new_protection: u32,
}

/// The x64 `MEMORY_BASIC_INFORMATION` payload returned by `NtQueryVirtualMemory`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmBasicInformation {
    pub base_address: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub region_size: u64,
    pub state: u32,
    pub protect: u32,
    pub type_: u32,
}

impl VmBasicInformation {
    pub fn encode_x64(self) -> [u8; MEMORY_BASIC_INFORMATION_X64_SIZE] {
        let mut out = [0u8; MEMORY_BASIC_INFORMATION_X64_SIZE];
        out[0x00..0x08].copy_from_slice(&self.base_address.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&self.allocation_base.to_le_bytes());
        out[0x10..0x14].copy_from_slice(&self.allocation_protect.to_le_bytes());
        out[0x18..0x20].copy_from_slice(&self.region_size.to_le_bytes());
        out[0x20..0x24].copy_from_slice(&self.state.to_le_bytes());
        out[0x24..0x28].copy_from_slice(&self.protect.to_le_bytes());
        out[0x28..0x2c].copy_from_slice(&self.type_.to_le_bytes());
        out
    }
}

/// The backing owner that must make a committed virtual page resident.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmResidencySource {
    Private,
    Mapped,
    Image,
}

/// One page in a normalized virtual-memory residency operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmResidencyPagePlan {
    pub access: FaultAccess,
    pub page: u64,
    pub source: VmResidencySource,
    pub protection: u32,
    pub map_protection: u32,
}

/// An allocation-free, page-aligned range for a residency or lock operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmResidencyRangePlan {
    pub base: u64,
    pub size: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmResidencyPages {
    next: u64,
    end: u64,
}

impl VmResidencyRangePlan {
    /// Normalize a non-empty user range against an exclusive, page-aligned user limit.
    pub fn new(address: u64, size: u64, user_limit: u64) -> Result<Self, u32> {
        if size == 0 || user_limit == 0 || user_limit & (PAGE_SIZE - 1) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let requested_end = address.checked_add(size).ok_or(STATUS_INVALID_PARAMETER)?;
        if address >= user_limit || requested_end > user_limit {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let base = address & !(PAGE_SIZE - 1);
        let end = requested_end
            .checked_add(PAGE_SIZE - 1)
            .ok_or(STATUS_INVALID_PARAMETER)?
            & !(PAGE_SIZE - 1);
        if end > user_limit || end <= base {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(Self {
            base,
            size: end - base,
        })
    }

    pub fn pages(self) -> VmResidencyPages {
        VmResidencyPages {
            next: self.base,
            end: self.base + self.size,
        }
    }
}

impl Iterator for VmResidencyPages {
    type Item = u64;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.end {
            return None;
        }
        let page = self.next;
        self.next += PAGE_SIZE;
        Some(page)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct VmPageLock {
    owner: u64,
    page: u64,
    classes: u8,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct VmPageLockStats {
    pub pages: usize,
    pub capacity: usize,
    pub process_locks: usize,
    pub system_locks: usize,
    pub allocation_failures: u64,
}

/// The process-address-space lock authority used by `NtLockVirtualMemory` and reclamation.
pub struct VmPageLockTable {
    locks: Vec<VmPageLock>,
    allocation_failures: u64,
}

impl Default for VmPageLockTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VmPageLockTable {
    pub const fn new() -> Self {
        Self {
            locks: Vec::new(),
            allocation_failures: 0,
        }
    }

    pub fn reset(&mut self) {
        self.locks.clear();
        self.allocation_failures = 0;
    }

    pub fn validate_map_type(map_type: u32) -> Result<u8, u32> {
        if map_type == 0 || map_type & !(MAP_PROCESS | MAP_SYSTEM) != 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(map_type as u8)
    }

    fn find(&self, owner: u64, page: u64) -> Option<usize> {
        self.locks
            .iter()
            .position(|lock| lock.owner == owner && lock.page == page)
    }

    /// Add the requested lock classes to every page. The caller must make the entire range resident
    /// before publishing this mutation.
    pub fn lock_range(
        &mut self,
        owner: u64,
        range: VmResidencyRangePlan,
        map_type: u32,
    ) -> Result<u32, u32> {
        let classes = Self::validate_map_type(map_type)?;
        let mut missing = 0usize;
        let mut was_locked = false;
        for page in range.pages() {
            match self.find(owner, page) {
                Some(index) => was_locked |= self.locks[index].classes & classes != 0,
                None => missing = missing.saturating_add(1),
            }
        }
        if self.locks.try_reserve(missing).is_err() {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        for page in range.pages() {
            if let Some(index) = self.find(owner, page) {
                self.locks[index].classes |= classes;
            } else {
                self.locks.push(VmPageLock {
                    owner,
                    page,
                    classes,
                });
            }
        }
        Ok(if was_locked {
            STATUS_WAS_LOCKED
        } else {
            STATUS_SUCCESS
        })
    }

    /// Remove only the requested lock classes. Validation precedes mutation, so a missing page or
    /// class leaves the complete range unchanged.
    pub fn unlock_range(
        &mut self,
        owner: u64,
        range: VmResidencyRangePlan,
        map_type: u32,
    ) -> Result<(), u32> {
        let classes = Self::validate_map_type(map_type)?;
        if range.pages().any(|page| {
            self.find(owner, page)
                .is_none_or(|index| self.locks[index].classes & classes != classes)
        }) {
            return Err(STATUS_NOT_LOCKED);
        }
        for page in range.pages() {
            let index = self
                .find(owner, page)
                .expect("validated page lock disappeared");
            self.locks[index].classes &= !classes;
            if self.locks[index].classes == 0 {
                self.locks.swap_remove(index);
            }
        }
        Ok(())
    }

    pub fn classes_at(&self, owner: u64, page: u64) -> u32 {
        self.find(owner, page)
            .map(|index| self.locks[index].classes as u32)
            .unwrap_or(0)
    }

    pub fn is_locked(&self, owner: u64, page: u64) -> bool {
        self.classes_at(owner, page) != 0
    }

    pub fn has_owner(&self, owner: u64) -> bool {
        self.locks.iter().any(|lock| lock.owner == owner)
    }

    pub fn retire_range(&mut self, owner: u64, base: u64, size: u64) -> usize {
        let Some(end) = base.checked_add(size) else {
            return 0;
        };
        let before = self.locks.len();
        self.locks
            .retain(|lock| lock.owner != owner || lock.page < base || lock.page >= end);
        before - self.locks.len()
    }

    pub fn retire_owner(&mut self, owner: u64) -> usize {
        let before = self.locks.len();
        self.locks.retain(|lock| lock.owner != owner);
        before - self.locks.len()
    }

    pub fn stats(&self) -> VmPageLockStats {
        VmPageLockStats {
            pages: self.locks.len(),
            capacity: self.locks.capacity(),
            process_locks: self
                .locks
                .iter()
                .filter(|lock| lock.classes & MAP_PROCESS as u8 != 0)
                .count(),
            system_locks: self
                .locks
                .iter()
                .filter(|lock| lock.classes & MAP_SYSTEM as u8 != 0)
                .count(),
            allocation_failures: self.allocation_failures,
        }
    }
}

/// Validate and classify one page before its backing owner is asked to make it resident.
pub fn vm_residency_page_plan(
    page: u64,
    info: VmBasicInformation,
) -> Result<VmResidencyPagePlan, u32> {
    vm_access_page_plan(page, info, FaultAccess::Lock)
}

/// Validate access before materializing a page, including COW and dirty-write admission.
pub fn vm_access_page_plan(
    page: u64,
    info: VmBasicInformation,
    access: FaultAccess,
) -> Result<VmResidencyPagePlan, u32> {
    let info_end = info
        .base_address
        .checked_add(info.region_size)
        .ok_or(STATUS_ACCESS_VIOLATION)?;
    if page & (PAGE_SIZE - 1) != 0
        || info.base_address & (PAGE_SIZE - 1) != 0
        || info.region_size == 0
        || page < info.base_address
        || page >= info_end
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    if info.state != MEM_COMMIT {
        return Err(STATUS_NOT_COMMITTED);
    }

    let (source, map_protection) = match info.type_ {
        MEM_PRIVATE => {
            if !protection_allows_fault_access(info.protect, access) {
                return Err(STATUS_ACCESS_VIOLATION);
            }
            (VmResidencySource::Private, info.protect)
        }
        MEM_MAPPED => {
            mapped_view_fault_access_status(info.protect, access)?;
            (
                VmResidencySource::Mapped,
                mapped_view_fault_plan(info.protect, access == FaultAccess::Write).map_protection,
            )
        }
        MEM_IMAGE => {
            image_view_fault_access_status(info.protect, access)?;
            (
                VmResidencySource::Image,
                image_view_fault_plan(info.protect, access == FaultAccess::Write).map_protection,
            )
        }
        _ => return Err(STATUS_ACCESS_VIOLATION),
    };

    Ok(VmResidencyPagePlan {
        access,
        page,
        source,
        protection: info.protect,
        map_protection,
    })
}

/// A committed user mapping that is not owned by the private VAD allocator.
///
/// This records process-lifetime runtime pages, mapped sections, and other fixed VA mappings at
/// the point the kernel actually maps them. It is deliberately separate from `VmRegionMap`: those
/// maps own the allocatable private heap range, while these ranges can live anywhere in user space.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmCommittedRange {
    pub base: u64,
    pub size: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub protect: u32,
    pub type_: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmImageAllocation {
    pub allocation_base: u64,
    pub allocation_end: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmCommittedProtectPlan {
    pub base: u64,
    pub size: u64,
    pub old_protection: u32,
    pub new_protection: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmMappedViewFaultPlan {
    pub map_protection: u32,
    pub mark_dirty: bool,
    pub copy_on_write: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmImageViewFaultPlan {
    pub map_protection: u32,
    pub copy_on_write: bool,
}

impl VmImageViewFaultPlan {
    /// Writable image mappings must survive eviction as private data, even when the page was
    /// initially materialized by a read. Later user writes need not fault on a writable mapping.
    pub fn requires_private_backing(self) -> bool {
        protection_permits(self.map_protection, FaultAccess::Write)
    }
}

pub fn mapped_view_fault_plan(protection: u32, write_fault: bool) -> VmMappedViewFaultPlan {
    let base = protection & 0xff;
    let modifiers = protection & !0xff;
    match base {
        PAGE_READWRITE => VmMappedViewFaultPlan {
            map_protection: if write_fault {
                protection
            } else {
                PAGE_READONLY | modifiers
            },
            mark_dirty: write_fault,
            copy_on_write: false,
        },
        PAGE_EXECUTE_READWRITE => VmMappedViewFaultPlan {
            map_protection: if write_fault {
                protection
            } else {
                PAGE_EXECUTE_READ | modifiers
            },
            mark_dirty: write_fault,
            copy_on_write: false,
        },
        PAGE_WRITECOPY => VmMappedViewFaultPlan {
            map_protection: if write_fault {
                PAGE_READWRITE | modifiers
            } else {
                PAGE_READONLY | modifiers
            },
            mark_dirty: false,
            copy_on_write: write_fault,
        },
        PAGE_EXECUTE_WRITECOPY => VmMappedViewFaultPlan {
            map_protection: if write_fault {
                PAGE_EXECUTE_READWRITE | modifiers
            } else {
                PAGE_EXECUTE_READ | modifiers
            },
            mark_dirty: false,
            copy_on_write: write_fault,
        },
        _ => VmMappedViewFaultPlan {
            map_protection: protection,
            mark_dirty: false,
            copy_on_write: false,
        },
    }
}

pub fn mapped_view_fault_access_status(protection: u32, access: FaultAccess) -> Result<(), u32> {
    if !mapped_protection_allows_fault_access(protection, access) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(())
}

pub fn image_view_fault_access_status(protection: u32, access: FaultAccess) -> Result<(), u32> {
    if !image_protection_allows_fault_access(protection, access) {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(())
}

/// A present fault can promote a legacy PE image only when a current resident mapping
/// supplies the bytes to copy. Missing-page faults retain the usual demand-fill path.
pub fn legacy_image_receive_fault_status(
    mapping: VmBasicInformation,
    allocation_base: u64,
    access: FaultAccess,
    observation: ImageFaultObservation,
    resident_mapping: bool,
) -> Result<(), u32> {
    if mapping.allocation_base != allocation_base
        || mapping.state != MEM_COMMIT
        || mapping.type_ != MEM_IMAGE
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    image_view_fault_access_status(mapping.protect, access)?;
    if observation == ImageFaultObservation::Protection
        && (access != FaultAccess::Write
            || !image_view_fault_plan(mapping.protect, true).copy_on_write
            || !resident_mapping)
    {
        return Err(STATUS_ACCESS_VIOLATION);
    }
    Ok(())
}

pub fn private_guard_page_fault_plan(protection: u32, access: FaultAccess) -> Option<u32> {
    if protection & PAGE_GUARD == 0 {
        return None;
    }
    let unguarded = protection & !PAGE_GUARD;
    protection_allows_fault_access(unguarded, access).then_some(unguarded)
}

/// Owned frames have already crossed the copy-on-write boundary. Preserve their private data
/// while changing protection; a write-copy request must not turn them back into shared backing.
pub fn private_backing_protection(protection: u32) -> u32 {
    let modifiers = protection & !0xff;
    match protection & 0xff {
        PAGE_WRITECOPY => PAGE_READWRITE | modifiers,
        PAGE_EXECUTE_WRITECOPY => PAGE_EXECUTE_READWRITE | modifiers,
        _ => protection,
    }
}

/// Image protection requests make writable shared pages copy-on-write. Initial PE mapping
/// protection is deliberately separate: shared-writable image sections remain valid at map time.
pub fn image_protection_request(protection: u32) -> u32 {
    let modifiers = protection & !0xff;
    match protection & 0xff {
        PAGE_READWRITE => PAGE_WRITECOPY | modifiers,
        PAGE_EXECUTE_READWRITE => PAGE_EXECUTE_WRITECOPY | modifiers,
        _ => protection,
    }
}

/// Project view protection onto existing backing without forgetting that a COW page is private.
pub fn resident_backing_protection(mapping_type: u32, protection: u32, owns_frame: bool) -> u32 {
    if owns_frame {
        return private_backing_protection(protection);
    }
    match mapping_type {
        MEM_IMAGE => image_view_fault_plan(protection, false).map_protection,
        MEM_MAPPED => mapped_view_fault_plan(protection, false).map_protection,
        _ => protection,
    }
}

pub fn image_view_fault_plan(protection: u32, write_fault: bool) -> VmImageViewFaultPlan {
    let base = protection & 0xff;
    let modifiers = protection & !0xff;
    match base {
        PAGE_WRITECOPY => VmImageViewFaultPlan {
            map_protection: if write_fault {
                PAGE_READWRITE | modifiers
            } else {
                PAGE_READONLY | modifiers
            },
            copy_on_write: write_fault,
        },
        PAGE_EXECUTE_WRITECOPY => VmImageViewFaultPlan {
            map_protection: if write_fault {
                PAGE_EXECUTE_READWRITE | modifiers
            } else {
                PAGE_EXECUTE_READ | modifiers
            },
            copy_on_write: write_fault,
        },
        _ => VmImageViewFaultPlan {
            map_protection: protection,
            copy_on_write: false,
        },
    }
}

/// True when a SEC_IMAGE page can be backed by one immutable shared cache frame for the current
/// fault plan. Plain write-copy data is intentionally excluded: ReactOS loader fixups and winsrv
/// initialization still require per-process ownership for those pages. Execute-writecopy read faults
/// remain cacheable because their read plan maps executable text as execute-read; a later write fault
/// promotes through the normal image COW path.
pub fn image_view_shared_cacheable(protection: u32, map_protection: u32) -> bool {
    if protection & PAGE_GUARD != 0 {
        return false;
    }
    matches!(
        base_protection(protection),
        PAGE_READONLY | PAGE_EXECUTE | PAGE_EXECUTE_READ
    ) || matches!(
        base_protection(map_protection),
        PAGE_EXECUTE | PAGE_EXECUTE_READ
    )
}

impl VmCommittedRange {
    pub const fn private(base: u64, size: u64, protect: u32) -> Self {
        Self {
            base,
            size,
            allocation_base: base,
            allocation_protect: protect,
            protect,
            type_: MEM_PRIVATE,
        }
    }

    pub const fn mapped(base: u64, size: u64, protect: u32) -> Self {
        Self {
            base,
            size,
            allocation_base: base,
            allocation_protect: protect,
            protect,
            type_: MEM_MAPPED,
        }
    }

    pub const fn image(base: u64, size: u64, protect: u32) -> Self {
        Self::image_region(base, size, base, protect)
    }

    pub const fn image_region(base: u64, size: u64, allocation_base: u64, protect: u32) -> Self {
        Self {
            base,
            size,
            allocation_base,
            allocation_protect: PAGE_EXECUTE_WRITECOPY,
            protect,
            type_: MEM_IMAGE,
        }
    }

    pub fn end(self) -> u64 {
        self.base.saturating_add(self.size)
    }

    fn contains(self, page: u64) -> bool {
        page >= self.base && page < self.end()
    }

    fn contiguous_with(self, next: Self) -> bool {
        self.end() == next.base
            && self.allocation_base == next.allocation_base
            && self.allocation_protect == next.allocation_protect
            && self.protect == next.protect
            && self.type_ == next.type_
    }

    fn info_at(self, page: u64) -> VmBasicInformation {
        VmBasicInformation {
            base_address: page,
            allocation_base: self.allocation_base,
            allocation_protect: self.allocation_protect,
            region_size: self.end() - page,
            state: MEM_COMMIT,
            protect: self.protect,
            type_: self.type_,
        }
    }
}

/// The kind of access that raised a fault (spec §12.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FaultAccess {
    Read,
    Write,
    Execute,
    Lock,
}

/// Decode the two user, not-present image faults that may request a page fill.
pub const fn x86_user_image_read_or_execute_not_present(error: u64) -> Option<FaultAccess> {
    match error {
        0x4 => Some(FaultAccess::Read),
        0x14 => Some(FaultAccess::Execute),
        _ => None,
    }
}

/// Why image residency was requested, independently of the requested access.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ImageFaultObservation {
    /// A checked software copy or residency request, not a hardware fault.
    CopyAccess,
    NotPresent,
    Protection,
}

impl ImageFaultObservation {
    /// Preserve x86 fault provenance; reserved-bit faults must never demand-fill.
    pub const fn from_x86_error(error: u64) -> Self {
        if error & ((1 << 0) | (1 << 3)) != 0 {
            Self::Protection
        } else {
            Self::NotPresent
        }
    }
}

/// A first routed image page must be read and acknowledged before either a hardware
/// not-present fault or a checked kernel copy can use its file-backed bytes.
pub const fn routed_image_pagein_required(observation: ImageFaultObservation) -> bool {
    matches!(
        observation,
        ImageFaultObservation::NotPresent | ImageFaultObservation::CopyAccess
    )
}

/// Decode only image faults the Receive child pager can service without changing the fault's
/// meaning. Present user writes require a committed writecopy image mapping at the caller.
pub const fn x86_user_image_receive_fault(
    error: u64,
    protection: u32,
) -> Option<(FaultAccess, ImageFaultObservation)> {
    if let Some(access) = x86_user_image_read_or_execute_not_present(error) {
        return Some((access, ImageFaultObservation::NotPresent));
    }
    if error == 0x7
        && protection & PAGE_GUARD == 0
        && matches!(protection & 0xff, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)
    {
        return Some((FaultAccess::Write, ImageFaultObservation::Protection));
    }
    None
}

/// Which access rights an MDL lock requires (spec §15.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockAccess {
    Read,
    Write,
}

/// What a VAD maps (spec §7.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ViewType {
    PrivateAnonymous,
    MappedDataSection,
    SystemMappedSection,
}

/// A page's residency state (spec §7.3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageState {
    CommittedNotResident,
    Resident,
}

pub type VadId = u32;
pub type SectionId = u32;

struct VadRegion {
    base: u64,
    size: u64,
    protection: u32,
    view_type: ViewType,
    section: Option<SectionId>,
    section_offset: u64,
}

impl VadRegion {
    fn end(&self) -> u64 {
        self.base + self.size
    }
    fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.end()
    }
}

struct VirtualPage {
    state: PageState,
    data: Vec<u8>, // PAGE_SIZE bytes once resident
    dirty: bool,
    locked_count: u32,
}

/// A locked page list returned by `MmProbeAndLockPages` (spec §15).
pub struct Mdl {
    base: u64,
    length: u64,
    locked: bool,
}

impl Mdl {
    pub fn is_locked(&self) -> bool {
        self.locked
    }
    pub fn page_count(&self) -> u64 {
        self.length.div_ceil(PAGE_SIZE)
    }
}

/// A process/system/driver-host virtual address space (spec §7.1).
pub struct AddressSpace {
    lower_bound: u64,
    upper_bound: u64,
    vads: Vec<Option<VadRegion>>,
    pages: BTreeMap<u64, VirtualPage>, // keyed by virtual page number
    commit_charge: u64,
    commit_limit: u64,
}

impl AddressSpace {
    /// A synthetic test/driver-host address space spanning `[lower, upper)` with a commit limit.
    pub fn new(lower_bound: u64, upper_bound: u64, commit_limit: u64) -> Self {
        AddressSpace {
            lower_bound,
            upper_bound,
            vads: Vec::new(),
            pages: BTreeMap::new(),
            commit_charge: 0,
            commit_limit,
        }
    }

    pub fn commit_charge(&self) -> u64 {
        self.commit_charge
    }
    pub fn resident_page_count(&self) -> usize {
        self.pages
            .values()
            .filter(|p| p.state == PageState::Resident)
            .count()
    }
    pub fn vad_count(&self) -> usize {
        self.vads.iter().filter(|v| v.is_some()).count()
    }
    /// The section a VAD maps (spec §7.2), or `None` for a private-anonymous VAD.
    pub fn vad_section(&self, vad: VadId) -> Option<SectionId> {
        self.vads.get(vad as usize)?.as_ref()?.section
    }

    fn vad_at(&self, addr: u64) -> Option<&VadRegion> {
        self.vads
            .iter()
            .filter_map(|v| v.as_ref())
            .find(|v| v.contains(addr))
    }
    fn overlaps(&self, base: u64, size: u64) -> bool {
        self.vads
            .iter()
            .filter_map(|v| v.as_ref())
            .any(|v| base < v.end() && v.base < base + size)
    }

    /// First-fit free-region search (spec §9.3), aligned to the allocation granularity.
    fn find_free(&self, size: u64) -> Option<u64> {
        let aligned = size.div_ceil(ALLOCATION_GRANULARITY) * ALLOCATION_GRANULARITY;
        let mut base = self.lower_bound.div_ceil(ALLOCATION_GRANULARITY) * ALLOCATION_GRANULARITY;
        while base + aligned <= self.upper_bound {
            if !self.overlaps(base, aligned) {
                return Some(base);
            }
            base += ALLOCATION_GRANULARITY;
        }
        None
    }

    fn push_vad(&mut self, v: VadRegion) -> VadId {
        let id = self.vads.len() as VadId;
        self.vads.push(Some(v));
        id
    }

    /// Reserve a VA region + create a VAD for a mapped view (spec §9.2, §10.2). Demand mode:
    /// pages start `CommittedNotResident`. `base = None` finds a free region. Charges commit.
    pub fn reserve_view(
        &mut self,
        base: Option<u64>,
        size: u64,
        protection: u32,
        view_type: ViewType,
        section: Option<SectionId>,
        section_offset: u64,
    ) -> Result<(VadId, u64), u32> {
        if !valid_prot(protection) || size == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let base = match base {
            Some(b) => {
                let aligned = b / ALLOCATION_GRANULARITY * ALLOCATION_GRANULARITY;
                if aligned != b {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if b < self.lower_bound || b + size > self.upper_bound || self.overlaps(b, size) {
                    return Err(STATUS_CONFLICTING_ADDRESSES);
                }
                b
            }
            None => self.find_free(size).ok_or(STATUS_NO_MEMORY)?,
        };
        // Commit accounting (spec §17): charge the whole reserved view.
        if self.commit_charge + size > self.commit_limit {
            return Err(STATUS_COMMITMENT_LIMIT);
        }
        self.commit_charge += size;
        let id = self.push_vad(VadRegion {
            base,
            size,
            protection,
            view_type,
            section,
            section_offset,
        });
        Ok((id, base))
    }

    fn page_valid_len(vad: &VadRegion, page_base: u64) -> usize {
        let off_in_vad = page_base - vad.base;
        (vad.size - off_in_vad).min(PAGE_SIZE) as usize
    }

    /// The page-fault resolver for a **section-backed** page (spec §12.2-§12.3): find the VAD,
    /// check protection, and materialise the page from the Cache Manager if not resident. Marks
    /// the page dirty on a write fault (spec §12.4).
    pub fn fault<B: CachedStreamBacking>(
        &mut self,
        addr: u64,
        access: FaultAccess,
        cache: &mut SharedCacheMap<B>,
    ) -> u32 {
        let page_base = addr / PAGE_SIZE * PAGE_SIZE;
        let (prot, vt, sec_off, valid) = match self.vad_at(addr) {
            None => return STATUS_ACCESS_VIOLATION, // no VAD (spec §12.2)
            Some(v) => (
                v.protection,
                v.view_type,
                v.section_offset + (page_base - v.base),
                Self::page_valid_len(v, page_base),
            ),
        };
        if !protection_allows_fault_access(prot, access) {
            return STATUS_ACCESS_VIOLATION;
        }
        let vpn = page_base / PAGE_SIZE;
        let resident = self
            .pages
            .get(&vpn)
            .map(|p| p.state == PageState::Resident)
            .unwrap_or(false);
        if !resident {
            let mut data = vec![0u8; PAGE_SIZE as usize];
            if vt != ViewType::PrivateAnonymous {
                cache.cc_copy_read(sec_off, valid, &mut data); // materialise from cache
            }
            self.pages.insert(
                vpn,
                VirtualPage {
                    state: PageState::Resident,
                    data,
                    dirty: false,
                    locked_count: self.pages.get(&vpn).map(|p| p.locked_count).unwrap_or(0),
                },
            );
        }
        if access == FaultAccess::Write {
            self.pages.get_mut(&vpn).unwrap().dirty = true;
        }
        STATUS_SUCCESS
    }

    /// The fault resolver for an **anonymous** page (spec §12.2): zero-fill on first touch.
    pub fn fault_anonymous(&mut self, addr: u64, access: FaultAccess) -> u32 {
        let page_base = addr / PAGE_SIZE * PAGE_SIZE;
        let prot = match self.vad_at(addr) {
            None => return STATUS_ACCESS_VIOLATION,
            Some(v) => v.protection,
        };
        if !protection_allows_fault_access(prot, access) {
            return STATUS_ACCESS_VIOLATION;
        }
        let vpn = page_base / PAGE_SIZE;
        self.pages.entry(vpn).or_insert_with(|| VirtualPage {
            state: PageState::Resident,
            data: vec![0u8; PAGE_SIZE as usize],
            dirty: false,
            locked_count: 0,
        });
        if access == FaultAccess::Write {
            self.pages.get_mut(&vpn).unwrap().dirty = true;
        }
        STATUS_SUCCESS
    }

    /// Demand read `len` bytes at `addr`, faulting section pages in as needed (spec §12).
    pub fn read<B: CachedStreamBacking>(
        &mut self,
        addr: u64,
        len: usize,
        cache: &mut SharedCacheMap<B>,
    ) -> Result<Vec<u8>, u32> {
        let mut out = Vec::with_capacity(len);
        let mut pos = addr;
        while out.len() < len {
            let st = self.fault(pos, FaultAccess::Read, cache);
            if st != STATUS_SUCCESS {
                return Err(st);
            }
            let vpn = pos / PAGE_SIZE;
            let off = (pos % PAGE_SIZE) as usize;
            let page = self.pages.get(&vpn).unwrap();
            let n = (PAGE_SIZE as usize - off).min(len - out.len());
            out.extend_from_slice(&page.data[off..off + n]);
            pos += n as u64;
        }
        Ok(out)
    }

    /// Demand write `bytes` at `addr`, faulting pages in for write + marking them dirty (spec §12.4).
    pub fn write<B: CachedStreamBacking>(
        &mut self,
        addr: u64,
        bytes: &[u8],
        cache: &mut SharedCacheMap<B>,
    ) -> Result<(), u32> {
        let mut written = 0;
        let mut pos = addr;
        while written < bytes.len() {
            let st = self.fault(pos, FaultAccess::Write, cache);
            if st != STATUS_SUCCESS {
                return Err(st);
            }
            let vpn = pos / PAGE_SIZE;
            let off = (pos % PAGE_SIZE) as usize;
            let page = self.pages.get_mut(&vpn).unwrap();
            let n = (PAGE_SIZE as usize - off).min(bytes.len() - written);
            page.data[off..off + n].copy_from_slice(&bytes[written..written + n]);
            page.dirty = true;
            written += n;
            pos += n as u64;
        }
        Ok(())
    }

    /// `ZwUnmapViewOfSection` for a file-backed VAD (spec §11.1-§11.2): write dirty resident pages
    /// back through the cache (`CcCopyWrite`), release the pages, and free the VAD (releasing
    /// commit). A `CcFlushCache` after this reaches the file.
    pub fn unmap_view<B: CachedStreamBacking>(
        &mut self,
        vad: VadId,
        cache: &mut SharedCacheMap<B>,
    ) -> Result<(), u32> {
        let region = self
            .vads
            .get_mut(vad as usize)
            .and_then(|v| v.take())
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let first = region.base / PAGE_SIZE;
        let last = (region.end() - 1) / PAGE_SIZE;
        for vpn in first..=last {
            if let Some(page) = self.pages.remove(&vpn) {
                if page.dirty && writable(region.protection) {
                    let page_base = vpn * PAGE_SIZE;
                    let valid = Self::page_valid_len(&region, page_base);
                    let sec_off = region.section_offset + (page_base - region.base);
                    cache.cc_copy_write(sec_off, &page.data[..valid], false);
                }
            }
        }
        self.commit_charge = self.commit_charge.saturating_sub(region.size);
        Ok(())
    }

    /// Free an anonymous VAD (no writeback; releases commit).
    pub fn unmap_anonymous(&mut self, vad: VadId) -> Result<(), u32> {
        let region = self
            .vads
            .get_mut(vad as usize)
            .and_then(|v| v.take())
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let first = region.base / PAGE_SIZE;
        let last = (region.end() - 1) / PAGE_SIZE;
        for vpn in first..=last {
            self.pages.remove(&vpn);
        }
        self.commit_charge = self.commit_charge.saturating_sub(region.size);
        Ok(())
    }

    /// `MmProbeAndLockPages` (spec §15.2): fault in + lock the pages spanning `[base, base+len)`,
    /// verifying the access right. Returns a locked [`Mdl`].
    pub fn mm_probe_and_lock_pages<B: CachedStreamBacking>(
        &mut self,
        base: u64,
        length: u64,
        access: LockAccess,
        cache: &mut SharedCacheMap<B>,
    ) -> Result<Mdl, u32> {
        let fa = match access {
            LockAccess::Read => FaultAccess::Read,
            LockAccess::Write => FaultAccess::Write,
        };
        let mut pos = base / PAGE_SIZE * PAGE_SIZE;
        let end = base + length;
        while pos < end {
            let st = self.fault(pos, fa, cache);
            if st != STATUS_SUCCESS {
                return Err(st);
            }
            self.pages.get_mut(&(pos / PAGE_SIZE)).unwrap().locked_count += 1;
            pos += PAGE_SIZE;
        }
        Ok(Mdl {
            base,
            length,
            locked: true,
        })
    }

    /// `MmUnlockPages` (spec §15.3): decrement the lock count on the MDL's pages.
    pub fn mm_unlock_pages(&mut self, mdl: &mut Mdl) {
        let mut pos = mdl.base / PAGE_SIZE * PAGE_SIZE;
        let end = mdl.base + mdl.length;
        while pos < end {
            if let Some(p) = self.pages.get_mut(&(pos / PAGE_SIZE)) {
                p.locked_count = p.locked_count.saturating_sub(1);
            }
            pos += PAGE_SIZE;
        }
        mdl.locked = false;
    }

    /// The lock count of the page containing `addr` (for MDL tests).
    pub fn page_locked_count(&self, addr: u64) -> u32 {
        self.pages
            .get(&(addr / PAGE_SIZE))
            .map(|p| p.locked_count)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod image_protection_tests;
