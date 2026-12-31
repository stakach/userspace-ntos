use crate::{MemoryLifetime, WORKING_SET_PAGE_SIZE};
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

#[path = "client_frame_transfer.rs"]
mod transfer;
pub use transfer::{ClientFrameTransfer, ClientFrameTransferError};
#[path = "client_frame_reclaim.rs"]
mod reclaim;
pub use reclaim::{ClientFrameReclaimError, ClientFrameReclaimIntent, ClientFrameReclaimIo};

static NEXT_RECORD_ID: AtomicU64 = AtomicU64::new(1);

use crate::page_rows::{PageKeyIndex, PageRow, RecordStorage};

fn allocate_record_id(counter: &AtomicU64) -> Result<u64, ClientFrameInsertError> {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(1)
        })
        .map_err(|_| ClientFrameInsertError::IdentityExhausted)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientFrameRecord {
    // Independent of working-set age and cap values, which may recur after row/cap-slot reuse.
    record_id: u64,
    pub pi: u64,
    pub lifetime: MemoryLifetime,
    pub page: u64,
    pub frame: u64,
    pub alias: u64,
    pub alias_cap: u64,
    pub source_cap: u64,
    /// The page is the process's private memory: charged to it, and written to a paging file
    /// before its frame is reused.
    pub owns_frame: bool,
    /// Exact canonical capability owned by this row, or zero for aliases without backing ownership.
    /// A clean image page may own its frame without being private memory.
    /// It must name one of frame/alias_cap/source_cap; frame itself may be only a copied mapping.
    pub owned_backing_cap: u64,
    pub age: u64,
    cleanup: Option<reclaim::ReclaimState>,
    transfer_id: Option<NonZeroU64>,
}

impl PageRow for ClientFrameRecord {
    fn page_key(&self) -> (u64, u64) {
        (self.pi, self.page)
    }
}

impl ClientFrameRecord {
    /// Reclamation is terminal for access, even while some capabilities remain live.
    pub const fn is_resident(self) -> bool {
        self.frame != 0 && !self.is_reclaiming()
    }

    pub const fn is_reclaiming(self) -> bool {
        self.cleanup.is_some() || self.transfer_id.is_some()
    }

    pub const fn has_pending_transfer(self) -> bool {
        self.transfer_id.is_some()
    }

    pub fn mapped_alias(self) -> Option<u64> {
        (self.is_resident() && self.alias != 0 && self.alias_cap != 0).then_some(self.alias)
    }

    pub fn clone_source_cap(self) -> Option<u64> {
        self.is_resident().then_some(if self.source_cap != 0 {
            self.source_cap
        } else {
            self.frame
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientFrameInsert {
    Inserted { grew: bool },
    Updated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientFrameInsertError {
    InvalidRecord,
    ConflictingFrame,
    ConflictingOwnership,
    ConflictingAlias,
    ConflictingSource,
    ConflictingLifetime,
    Reclaiming,
    IdentityExhausted,
    AllocationFailed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientFrameRegistryStats {
    pub records: usize,
    pub reclaiming_records: usize,
    pub capacity: usize,
    pub high_water: usize,
    pub growths: u64,
    pub allocation_failures: u64,
    pub frame_conflicts: u64,
    pub ownership_conflicts: u64,
    pub alias_conflicts: u64,
    pub source_conflicts: u64,
    pub invalid_records: u64,
    pub reclaim_refusals: u64,
    pub identity_exhaustions: u64,
}

/// Reclaiming rows per process, maintained at the same transitions as the total, so an access
/// check for a process with none skips the record scan. Processes beyond the fixed slots share
/// one conservative count.
#[derive(Clone, Copy)]
struct ReclaimingByProcess {
    slots: [usize; Self::SLOTS],
    other: usize,
}

impl ReclaimingByProcess {
    const SLOTS: usize = 64;
    const fn new() -> Self { Self { slots: [0; Self::SLOTS], other: 0 } }
    fn slot(&mut self, pi: u64) -> &mut usize {
        match usize::try_from(pi).ok().filter(|pi| *pi < Self::SLOTS) {
            Some(pi) => &mut self.slots[pi],
            None => &mut self.other,
        }
    }
    fn add(&mut self, pi: u64) { *self.slot(pi) += 1; }
    fn remove(&mut self, pi: u64) { *self.slot(pi) -= 1; }
    fn any(&self, pi: u64) -> bool {
        match usize::try_from(pi).ok().filter(|pi| *pi < Self::SLOTS) {
            Some(pi) => self.slots[pi] != 0,
            None => self.other != 0,
        }
    }
}

pub struct ClientFrameRegistry {
    records: RecordStorage<ClientFrameRecord>,
    index: PageKeyIndex,
    #[cfg(test)]
    pub(crate) lookup_steps: core::cell::Cell<usize>,
    #[cfg(test)]
    availability_scans: core::cell::Cell<usize>,
    reclaiming: usize,
    reclaiming_by_process: ReclaimingByProcess,
    next_age: u64,
    high_water: usize,
    growths: u64,
    allocation_failures: u64,
    frame_conflicts: u64,
    ownership_conflicts: u64,
    alias_conflicts: u64,
    source_conflicts: u64,
    invalid_records: u64,
    reclaim_refusals: u64,
    identity_exhaustions: u64,
}

impl ClientFrameRegistry {
    pub const fn new() -> Self {
        Self {
            records: RecordStorage::new(),
            index: PageKeyIndex::new(),
            #[cfg(test)]
            lookup_steps: core::cell::Cell::new(0),
            #[cfg(test)]
            availability_scans: core::cell::Cell::new(0),
            reclaiming: 0,
            reclaiming_by_process: ReclaimingByProcess::new(),
            next_age: 1,
            high_water: 0,
            growths: 0,
            allocation_failures: 0,
            frame_conflicts: 0,
            ownership_conflicts: 0,
            alias_conflicts: 0,
            source_conflicts: 0,
            invalid_records: 0,
            reclaim_refusals: 0,
            identity_exhaustions: 0,
        }
    }

    /// Reserve bounded backing chunks. Refusal may retain empty chunks but never changes owners.
    pub fn reserve_initial(&mut self, records: usize) -> bool {
        let reserved = self
            .records
            .len()
            .checked_add(records)
            .ok_or(())
            .and_then(|needed| {
                self.records.try_reserve(records)?;
                self.index.try_reserve(&self.records, needed)
            });
        if reserved.is_err() {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            false
        } else {
            true
        }
    }

    fn index_for(&self, pi: u64, page: u64) -> Option<usize> {
        let (entry, probes) = self.index.find(&self.records, pi, page);
        #[cfg(test)]
        self.lookup_steps.set(self.lookup_steps.get() + probes);
        #[cfg(not(test))]
        let _ = probes;
        entry.map(|(_, index)| index)
    }

    pub fn insert(
        &mut self,
        pi: u64,
        lifetime: MemoryLifetime,
        page: u64,
        frame: u64,
        alias: u64,
        alias_cap: u64,
        source_cap: u64,
        owns_frame: bool,
    ) -> Result<ClientFrameInsert, ClientFrameInsertError> {
        let age = self.next_age;
        self.insert_at_age(
            pi, lifetime, page, frame, alias, alias_cap, source_cap, owns_frame, age,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_backing(
        &mut self,
        pi: u64,
        lifetime: MemoryLifetime,
        page: u64,
        frame: u64,
        alias: u64,
        alias_cap: u64,
        source_cap: u64,
        owns_frame: bool,
        owned_backing_cap: u64,
    ) -> Result<ClientFrameInsert, ClientFrameInsertError> {
        self.insert_at_age_with_backing(
            pi,
            lifetime,
            page,
            frame,
            alias,
            alias_cap,
            source_cap,
            owns_frame,
            self.next_age,
            owned_backing_cap,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_at_age(
        &mut self,
        pi: u64,
        lifetime: MemoryLifetime,
        page: u64,
        frame: u64,
        alias: u64,
        alias_cap: u64,
        source_cap: u64,
        owns_frame: bool,
        age: u64,
    ) -> Result<ClientFrameInsert, ClientFrameInsertError> {
        self.insert_at_age_with_backing(
            pi,
            lifetime,
            page,
            frame,
            alias,
            alias_cap,
            source_cap,
            owns_frame,
            age,
            if owns_frame { frame } else { 0 },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_at_age_with_backing(
        &mut self,
        pi: u64,
        lifetime: MemoryLifetime,
        page: u64,
        frame: u64,
        alias: u64,
        alias_cap: u64,
        source_cap: u64,
        owns_frame: bool,
        age: u64,
        owned_backing_cap: u64,
    ) -> Result<ClientFrameInsert, ClientFrameInsertError> {
        if !lifetime.is_valid()
            || frame == 0
            || (alias != 0 && alias_cap == 0)
            || (owns_frame && owned_backing_cap == 0)
        {
            self.invalid_records = self.invalid_records.saturating_add(1);
            return Err(ClientFrameInsertError::InvalidRecord);
        }
        if let Some(index) = self.index_for(pi, page) {
            let record = &mut self.records[index];
            if record.lifetime != lifetime {
                return Err(ClientFrameInsertError::ConflictingLifetime);
            }
            if record.is_reclaiming() {
                self.reclaim_refusals = self.reclaim_refusals.saturating_add(1);
                return Err(ClientFrameInsertError::Reclaiming);
            }
            if record.frame != frame {
                self.frame_conflicts = self.frame_conflicts.saturating_add(1);
                return Err(ClientFrameInsertError::ConflictingFrame);
            }
            if record.owns_frame != owns_frame || record.owned_backing_cap != owned_backing_cap {
                self.ownership_conflicts = self.ownership_conflicts.saturating_add(1);
                return Err(ClientFrameInsertError::ConflictingOwnership);
            }
            // An omitted pair preserves existing ownership. A dormant copy (0, cap) may acquire
            // a mapped address only when the caller explicitly supplies that same capability.
            if (alias_cap != 0 && record.alias_cap != 0 && alias_cap != record.alias_cap)
                || (alias != 0 && record.alias != 0 && alias != record.alias)
            {
                self.alias_conflicts = self.alias_conflicts.saturating_add(1);
                return Err(ClientFrameInsertError::ConflictingAlias);
            }
            if source_cap != 0 && record.source_cap != 0 && source_cap != record.source_cap {
                self.source_conflicts = self.source_conflicts.saturating_add(1);
                return Err(ClientFrameInsertError::ConflictingSource);
            }
            // Every conflict is checked before any metadata, including working-set age, changes.
            if record.alias_cap == 0 && alias_cap != 0 {
                record.alias_cap = alias_cap;
            }
            if record.alias == 0 && alias != 0 {
                record.alias = alias;
            }
            if record.source_cap == 0 && source_cap != 0 {
                record.source_cap = source_cap;
            }
            record.age = age;
            self.next_age = self.next_age.max(age.saturating_add(1));
            return Ok(ClientFrameInsert::Updated);
        }

        if owned_backing_cap != 0 && ![frame, alias_cap, source_cap].contains(&owned_backing_cap) {
            self.invalid_records = self.invalid_records.saturating_add(1);
            return Err(ClientFrameInsertError::InvalidRecord);
        }
        let old_capacity = self.records.capacity();
        if self.records.try_reserve(1).is_err() {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return Err(ClientFrameInsertError::AllocationFailed);
        }
        if self
            .index
            .try_reserve(&self.records, self.records.len() + 1)
            .is_err()
        {
            self.allocation_failures = self.allocation_failures.saturating_add(1);
            return Err(ClientFrameInsertError::AllocationFailed);
        }
        let record_id = allocate_record_id(&NEXT_RECORD_ID).map_err(|error| {
            self.identity_exhaustions = self.identity_exhaustions.saturating_add(1);
            error
        })?;
        let grew = self.records.capacity() != old_capacity;
        if grew {
            self.growths = self.growths.saturating_add(1);
        }
        let index = self.records.len();
        self.records.push(ClientFrameRecord {
            record_id,
            pi,
            lifetime,
            page,
            frame,
            alias,
            alias_cap,
            source_cap,
            owns_frame,
            owned_backing_cap,
            age,
            cleanup: None,
            transfer_id: None,
        });
        self.index.insert(pi, page, index);
        self.next_age = self.next_age.max(age.saturating_add(1));
        self.high_water = self.high_water.max(self.records.len());
        Ok(ClientFrameInsert::Inserted { grew })
    }

    pub fn get_with_index(&self, pi: u64, page: u64) -> Option<(usize, ClientFrameRecord)> {
        let index = self.index_for(pi, page)?;
        Some((index, self.records[index]))
    }

    pub fn get(&self, pi: u64, page: u64) -> Option<ClientFrameRecord> {
        self.get_with_index(pi, page).map(|(_, record)| record)
    }

    pub fn get_for(
        &self,
        pi: u64,
        lifetime: MemoryLifetime,
        page: u64,
    ) -> Option<ClientFrameRecord> {
        self.get(pi, page)
            .filter(|record| lifetime.is_valid() && record.lifetime == lifetime)
    }

    pub fn touch(&mut self, pi: u64, page: u64) -> bool {
        let Some(index) = self.index_for(pi, page) else {
            return false;
        };
        if self.records[index].is_reclaiming() {
            return false;
        }
        self.records[index].age = self.next_age;
        self.next_age = self.next_age.saturating_add(1);
        true
    }

    pub fn take(&mut self, pi: u64, page: u64) -> Option<ClientFrameRecord> {
        let index = self.index_for(pi, page)?;
        if self.records[index].is_reclaiming() {
            return None;
        }
        Some(self.swap_remove_index(index))
    }

    pub fn take_for(
        &mut self,
        pi: u64,
        lifetime: MemoryLifetime,
        page: u64,
    ) -> Option<ClientFrameRecord> {
        self.get_for(pi, lifetime, page)?;
        self.take(pi, page)
    }

    pub fn take_exact(&mut self, expected: ClientFrameRecord) -> Option<ClientFrameRecord> {
        let index = self.index_for(expected.pi, expected.page)?;
        if self.records[index] != expected || self.records[index].is_reclaiming() {
            return None;
        }
        Some(self.swap_remove_index(index))
    }

    /// The process wrote to a clean page whose only frame it already owns: the same frame becomes
    /// its private memory. A page with a borrowed frame needs a copy and is refused.
    pub fn make_backing_private(
        &mut self,
        expected: ClientFrameRecord,
    ) -> Option<ClientFrameRecord> {
        let record = self.exact_mut(expected)?;
        if record.is_reclaiming() || record.owned_backing_cap == 0 {
            return None;
        }
        record.owns_frame = true;
        Some(*record)
    }

    fn exact_mut(&mut self, expected: ClientFrameRecord) -> Option<&mut ClientFrameRecord> {
        let index = self.index_for(expected.pi, expected.page)?;
        if self.records[index] != expected || self.records[index].transfer_id.is_some() {
            return None;
        }
        Some(&mut self.records[index])
    }

    /// Keep the key index in sync with the dense row moved by swap removal.
    fn swap_remove_index(&mut self, index: usize) -> ClientFrameRecord {
        self.index.swap_remove(&mut self.records, index)
    }

    pub fn first_page_for_process(&self, pi: u64) -> Option<u64> {
        self.records
            .iter()
            .find(|record| record.pi == pi)
            .map(|record| record.page)
    }

    pub fn is_process_empty(&self, pi: u64) -> bool {
        self.first_page_for_process(pi).is_none()
    }

    pub fn next_page_after(&self, pi: u64, page: u64) -> Option<u64> {
        self.records
            .iter()
            .filter(|record| record.pi == pi && record.page > page)
            .map(|record| record.page)
            .min()
    }

    /// The lowest resident page of `pi` in the aligned range `[base, end)`: found page by page
    /// when the range has fewer pages than there are records, else by a walk of the records.
    pub(crate) fn first_page_in_range(&self, pi: u64, base: u64, end: u64) -> Option<u64> {
        if end.saturating_sub(base) / WORKING_SET_PAGE_SIZE <= self.records.len() as u64 {
            return (base..end)
                .step_by(WORKING_SET_PAGE_SIZE as usize)
                .find(|page| self.index_for(pi, *page).is_some());
        }
        #[cfg(test)]
        self.lookup_steps.set(self.lookup_steps.get() + self.records.len());
        self.records
            .iter()
            .filter(|record| record.pi == pi && record.page >= base && record.page < end)
            .map(|record| record.page)
            .min()
    }

    /// The process whose turn it is after `previous`, of those with resident pages; the lowest one
    /// follows the highest.
    pub fn process_after(&self, previous: u64) -> Option<u64> {
        let after = self.records.iter().map(|record| record.pi).filter(|pi| *pi > previous).min();
        after.or_else(|| self.records.iter().map(|record| record.pi).min())
    }

    /// Borrow existing owners without allocating a contiguous snapshot.
    pub fn records(&self) -> impl Iterator<Item = &ClientFrameRecord> {
        self.records.iter()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Copy an observation; indices can change after removal and are not owner identities.
    pub fn record_at(&self, index: usize) -> Option<ClientFrameRecord> {
        (index < self.len()).then(|| self.records[index])
    }

    pub fn reclaiming_count(&self) -> usize {
        self.reclaiming
    }

    /// One more row of `pi` is reclaiming; called with every increment of the total.
    fn note_reclaiming(&mut self, pi: u64) {
        self.reclaiming += 1;
        self.reclaiming_by_process.add(pi);
    }

    /// One reclaiming row of `pi` was retired; called with every decrement of the total.
    fn note_reclaimed(&mut self, pi: u64) {
        self.reclaiming -= 1;
        self.reclaiming_by_process.remove(pi);
    }

    /// Deny-only terminal-row exclusion. The ordinary no-reclamation path is constant time.
    pub fn memory_available(&self, pi: u64, base: u64, size: u64) -> bool {
        if size == 0 {
            return true;
        }
        let Some(end) = base.checked_add(size) else {
            return false;
        };
        if self.reclaiming == 0 || !self.reclaiming_by_process.any(pi) {
            return true;
        }
        #[cfg(test)]
        self.availability_scans.set(self.availability_scans.get() + 1);
        self.records
            .iter()
            .filter(|row| row.pi == pi && row.is_reclaiming())
            .all(|row| {
                row.page
                    .checked_add(4096)
                    .is_some_and(|page_end| base >= page_end || end <= row.page)
            })
    }

    pub fn stats(&self) -> ClientFrameRegistryStats {
        ClientFrameRegistryStats {
            records: self.records.len(),
            reclaiming_records: self.reclaiming,
            capacity: self.records.capacity(),
            high_water: self.high_water,
            growths: self.growths,
            allocation_failures: self.allocation_failures,
            frame_conflicts: self.frame_conflicts,
            ownership_conflicts: self.ownership_conflicts,
            alias_conflicts: self.alias_conflicts,
            source_conflicts: self.source_conflicts,
            invalid_records: self.invalid_records,
            reclaim_refusals: self.reclaim_refusals,
            identity_exhaustions: self.identity_exhaustions,
        }
    }
}

impl Default for ClientFrameRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
struct SuccessfulCleanup;
#[cfg(test)]
impl ClientFrameReclaimIo for SuccessfulCleanup {
    fn unmap(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
    fn delete(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
    fn recycle_empty(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
    fn revoke(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "client_frame_lifetime_tests.rs"]
mod lifetime_tests;

#[cfg(test)]
#[path = "client_frame_storage_tests.rs"]
mod storage_tests;

#[cfg(test)]
mod tests {
    const MEMORY_PROCESS: crate::MemoryLifetime =
        crate::MemoryLifetime::Process(crate::ProcessIdentity {
            pid: 1,
            generation: crate::ProcessGeneration::Hosted(1),
        });

    use super::*;

    fn insert(registry: &mut ClientFrameRegistry, pi: u64, page: u64, frame: u64) {
        registry
            .insert(pi, MEMORY_PROCESS, page, frame, 0, 0, 0, true)
            .unwrap();
    }

    #[test]
    fn processes_with_resident_pages_take_turns() {
        let mut registry = ClientFrameRegistry::new();
        assert_eq!(registry.process_after(0), None);
        for (pi, page) in [(9, 0x1000), (3, 0x1000), (9, 0x2000)] {
            insert(&mut registry, pi, page, pi * 0x10000 + page);
        }
        assert_eq!(registry.process_after(u64::MAX), Some(3));
        assert_eq!(registry.process_after(3), Some(9));
        assert_eq!(registry.process_after(9), Some(3));
    }

    #[test]
    fn grows_beyond_initial_reservation() {
        let mut registry = ClientFrameRegistry::new();
        assert!(registry.reserve_initial(1));
        let initial_capacity = registry.stats().capacity;
        for index in 0..=initial_capacity {
            insert(
                &mut registry,
                2,
                0x1000 + index as u64 * 0x1000,
                0x100 + index as u64,
            );
        }
        let stats = registry.stats();
        assert_eq!(stats.records, initial_capacity + 1);
        assert_eq!(stats.high_water, initial_capacity + 1);
        assert!(stats.capacity > initial_capacity);
        assert_eq!(stats.growths, 1);
        assert_eq!(stats.allocation_failures, 0);
    }

    #[test]
    fn duplicate_registration_enriches_missing_caps() {
        let mut registry = ClientFrameRegistry::new();
        assert_eq!(
            registry.insert(2, MEMORY_PROCESS, 0x1000, 0x40, 0, 0, 0, true),
            Ok(ClientFrameInsert::Inserted { grew: true })
        );
        assert_eq!(
            registry.insert(2, MEMORY_PROCESS, 0x1000, 0x40, 0x2000, 0x44, 0x48, true),
            Ok(ClientFrameInsert::Updated)
        );
        let record = registry.get(2, 0x1000).unwrap();
        assert_eq!(record.alias, 0x2000);
        assert_eq!(record.alias_cap, 0x44);
        assert_eq!(record.source_cap, 0x48);
    }

    #[test]
    fn conflicting_duplicate_does_not_partially_update() {
        let mut registry = ClientFrameRegistry::new();
        insert(&mut registry, 2, 0x1000, 0x40);
        assert_eq!(
            registry.insert(2, MEMORY_PROCESS, 0x1000, 0x44, 0x2000, 0x48, 0x4c, true),
            Err(ClientFrameInsertError::ConflictingFrame)
        );
        assert_eq!(registry.get(2, 0x1000).unwrap().alias, 0);
        assert_eq!(registry.stats().frame_conflicts, 1);
        assert_eq!(
            registry.insert(2, MEMORY_PROCESS, 0x1000, 0x40, 0x2000, 0x48, 0x4c, false),
            Err(ClientFrameInsertError::ConflictingOwnership)
        );
        assert_eq!(registry.get(2, 0x1000).unwrap().alias, 0);
        assert_eq!(registry.stats().ownership_conflicts, 1);
    }

    #[test]
    fn take_compacts_without_losing_other_records() {
        let mut registry = ClientFrameRegistry::new();
        insert(&mut registry, 2, 0x1000, 0x40);
        insert(&mut registry, 3, 0x2000, 0x44);
        insert(&mut registry, 2, 0x3000, 0x48);
        assert_eq!(registry.take(2, 0x1000).unwrap().frame, 0x40);
        assert!(registry.get(2, 0x1000).is_none());
        assert_eq!(registry.get(3, 0x2000).unwrap().frame, 0x44);
        assert_eq!(registry.next_page_after(2, 0x1000), Some(0x3000));
        assert_eq!(registry.first_page_for_process(3), Some(0x2000));
    }

    #[test]
    fn exact_lookup_stays_bounded_after_growth_and_swap_removal() {
        let mut registry = ClientFrameRegistry::new();
        for n in 0..4096u64 {
            insert(&mut registry, 7 + (n % 3), 0x1000 + n * 0x1000, 0x100 + n);
        }
        let last_page = 0x1000 + 4095 * 0x1000;
        let before = registry.lookup_steps.get();
        assert_eq!(registry.get(7, last_page + 0x1000), None);
        assert_eq!(
            registry.get(7, 0x1000 + 4092 * 0x1000).unwrap().frame,
            0x100 + 4092
        );
        assert!(registry.lookup_steps.get() - before <= 32);

        let removed = registry.take(7, 0x1000).unwrap();
        assert_eq!(removed.frame, 0x100);
        assert!(registry.get(7, 0x1000).is_none());
        assert_eq!(registry.get(7, last_page).unwrap().frame, 0x100 + 4095);
        insert(&mut registry, 7, 0x1000, 0x9000);
        assert_eq!(registry.get(7, 0x1000).unwrap().frame, 0x9000);
        assert_eq!(registry.take_exact(removed), None);
    }

    #[test]
    fn exact_lookup_survives_chunk_crossing_churn_and_key_reuse() {
        let mut registry = ClientFrameRegistry::new();
        for n in 0..700u64 {
            insert(&mut registry, 9 + n % 3, 0x1000 + n * 0x1000, 0x1000 + n);
        }
        let stale = registry.get(9, 0x1000).unwrap();

        // Retire rows from the front while swap removal repeatedly moves rows across chunks.
        for n in 0..600u64 {
            let pi = 9 + n % 3;
            let page = 0x1000 + n * 0x1000;
            assert_eq!(registry.take(pi, page).unwrap().frame, 0x1000 + n);
            assert_eq!(registry.get(pi, page), None);
        }
        for n in 700..1700u64 {
            insert(&mut registry, 9 + n % 3, 0x1000 + n * 0x1000, 0x1000 + n);
        }

        // Reuse one key with identical public metadata. Its old record ID is still stale.
        registry
            .insert_at_age(
                9,
                MEMORY_PROCESS,
                0x1000,
                stale.frame,
                0,
                0,
                0,
                true,
                stale.age,
            )
            .unwrap();
        assert_eq!(registry.take_exact(stale), None);
        for n in 1..600u64 {
            insert(&mut registry, 9 + n % 3, 0x1000 + n * 0x1000, 0x9000 + n);
        }

        assert_eq!(registry.len(), 1700);
        for n in 0..1700u64 {
            let pi = 9 + n % 3;
            let page = 0x1000 + n * 0x1000;
            let expected = if n == 0 {
                stale.frame
            } else if n < 600 {
                0x9000 + n
            } else {
                0x1000 + n
            };
            assert_eq!(registry.get(pi, page).unwrap().frame, expected);
        }
    }

    #[test]
    fn process_empty_tracks_insert_and_take() {
        let mut registry = ClientFrameRegistry::new();
        assert!(registry.is_process_empty(7));
        insert(&mut registry, 7, 0x1000, 11);
        insert(&mut registry, 8, 0x1000, 12);
        assert!(!registry.is_process_empty(7));
        assert!(!registry.is_process_empty(8));
        assert!(registry.take(7, 0x1000).is_some());
        assert!(registry.is_process_empty(7));
        assert!(!registry.is_process_empty(8));
    }

    #[test]
    fn exact_reclaim_progress_rejects_stale_snapshots() {
        let mut registry = ClientFrameRegistry::new();
        registry
            .insert(7, MEMORY_PROCESS, 0x1000, 11, 0x2000, 12, 13, false)
            .unwrap();
        let initial = registry.get(7, 0x1000).unwrap();
        let intent = ClientFrameReclaimIntent::Release;
        let started = registry.begin_reclaim_exact(initial, intent).unwrap();
        assert_eq!(
            registry.cleanup_reclaim_exact(initial, intent, &mut SuccessfulCleanup),
            Err(ClientFrameReclaimError::StaleRecord)
        );
        let ready = registry
            .cleanup_reclaim_exact(started, intent, &mut SuccessfulCleanup)
            .unwrap();
        for record in [started, ready] {
            assert!(!record.is_resident());
            assert_eq!(record.mapped_alias(), None);
            assert_eq!(record.clone_source_cap(), None);
        }
        assert_eq!(registry.take_exact(ready), None);
        assert_eq!(
            registry.commit_reclaim_exact(ready, intent, |_| Ok(())),
            Ok(ready)
        );
        assert!(registry.is_process_empty(7));
    }

    #[test]
    fn copy_access_requires_owned_alias_and_live_backing() {
        let mut registry = ClientFrameRegistry::new();
        registry
            .insert(7, MEMORY_PROCESS, 0x1000, 11, 0x2000, 12, 13, false)
            .unwrap();
        let record = registry.get(7, 0x1000).unwrap();
        assert_eq!(record.mapped_alias(), Some(0x2000));
        assert_eq!(record.clone_source_cap(), Some(13));
        let unowned_alias = ClientFrameRecord {
            alias_cap: 0,
            ..record
        };
        assert_eq!(unowned_alias.mapped_alias(), None);
        assert_eq!(unowned_alias.clone_source_cap(), Some(13));
        assert_eq!(
            ClientFrameRecord {
                source_cap: 0,
                ..unowned_alias
            }
            .clone_source_cap(),
            Some(11)
        );
        let retiring = registry
            .begin_reclaim_exact(record, ClientFrameReclaimIntent::Release)
            .unwrap();
        for unavailable in [ClientFrameRecord { frame: 0, ..record }, retiring] {
            assert_eq!(unavailable.mapped_alias(), None);
            assert_eq!(unavailable.clone_source_cap(), None);
        }
    }

    #[test]
    fn copy_access_tracks_replacement_eviction_and_process_identity() {
        let mut registry = ClientFrameRegistry::new();
        registry
            .insert(7, MEMORY_PROCESS, 0x1000, 11, 0x2000, 12, 13, false)
            .unwrap();
        registry
            .insert(8, MEMORY_PROCESS, 0x1000, 21, 0x3000, 22, 23, false)
            .unwrap();
        registry.take(7, 0x1000).unwrap();
        assert!(registry.get(7, 0x1000).is_none());
        assert_eq!(
            registry.get(8, 0x1000).unwrap().mapped_alias(),
            Some(0x3000)
        );
        registry
            .insert(7, MEMORY_PROCESS, 0x1000, 31, 0x4000, 32, 33, true)
            .unwrap();
        let replacement = registry.get(7, 0x1000).unwrap();
        assert_eq!(replacement.mapped_alias(), Some(0x4000));
        assert_eq!(replacement.clone_source_cap(), Some(33));
        registry.take_exact(replacement).unwrap();
        assert!(registry.get(7, 0x1000).is_none());
        registry
            .insert(7, MEMORY_PROCESS, 0x1000, 41, 0, 0, 0, true)
            .unwrap();
        let restored = registry.get(7, 0x1000).unwrap();
        assert_eq!(restored.mapped_alias(), None);
        assert_eq!(restored.clone_source_cap(), Some(41));
    }
}
