use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

mod records;

static NEXT_ALLOCATION_CATALOG_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderArenaIdentity {
    pub id: u64,
    pub generation: u64,
}

impl ProviderArenaIdentity {
    pub const fn is_valid(self) -> bool {
        self.id != 0 && self.generation != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderAllocationIdentity {
    pub arena: ProviderArenaIdentity,
    pub allocation_id: u64,
    pub generation: u64,
}

impl ProviderAllocationIdentity {
    pub const fn is_valid(self) -> bool {
        self.arena.is_valid() && self.allocation_id != 0 && self.generation != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderAllocationSnapshot {
    pub identity: ProviderAllocationIdentity,
    pub base: u64,
    pub capacity: u64,
    /// Diagnostic pool tag or call site; never allocation authority.
    pub tag: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderAllocationPin {
    catalog_id: u64,
    identity: ProviderAllocationIdentity,
    id: u64,
}

impl ProviderAllocationPin {
    pub const fn identity(self) -> ProviderAllocationIdentity {
        self.identity
    }
}

impl ProviderAllocationSnapshot {
    pub fn offset_of(self, address: u64) -> Option<u64> {
        if address < self.base {
            return None;
        }
        let offset = address - self.base;
        (offset < self.capacity).then_some(offset)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderAllocationError {
    InvalidArena,
    InvalidRange,
    AddressInUse,
    AmbiguousOwner,
    IdentityExhausted,
    NoCapacity,
    NotFound,
    StaleIdentity,
    ContainsLiveAllocations,
    Pinned,
    StalePin,
    Retiring,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProviderAllocationPinRecord {
    identity: ProviderAllocationIdentity,
    id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProviderAllocationRecord {
    arena: ProviderArenaIdentity,
    generation: u64,
    live: bool,
    retiring: bool,
    base: u64,
    capacity: u64,
    /// Diagnostic owner tag (pool tag or call site); never authority.
    tag: u32,
    /// Stable record slot of the immediate live enclosing allocation.
    parent: Option<usize>,
}

impl ProviderAllocationRecord {
    const EMPTY: Self = Self {
        arena: ProviderArenaIdentity {
            id: 0,
            generation: 0,
        },
        generation: 0,
        live: false,
        retiring: false,
        base: 0,
        capacity: 0,
        tag: 0,
        parent: None,
    };

    fn snapshot(self, slot: usize) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let allocation_id = u64::try_from(slot)
            .ok()
            .and_then(|slot| slot.checked_add(1))
            .ok_or(ProviderAllocationError::IdentityExhausted)?;
        Ok(ProviderAllocationSnapshot {
            identity: ProviderAllocationIdentity {
                arena: self.arena,
                allocation_id,
                generation: self.generation,
            },
            base: self.base,
            capacity: self.capacity,
            tag: self.tag,
        })
    }

    fn end(self) -> u64 {
        self.base + self.capacity
    }
}

/// Component-private identities for reclaimable provider allocations.
///
/// Arenas may be nested: a desktop heap is backed by an allocation in the session heap and owns
/// allocations of its own. Overlap is therefore rejected within an arena but permitted across
/// arenas. Containment resolves to the smallest live allocation so embedded-object ownership
/// follows the innermost heap allocation.
pub struct ProviderAllocationCatalog {
    catalog_id: u64,
    records: records::Records,
    /// Live record slots sorted by base. Records themselves never relocate. Live records form
    /// a laminar family (nested or disjoint, unique bases), so every allocation overlapping a
    /// range is either inside it (a contiguous run of this index) or one of its containers (the
    /// parent chain of its predecessor).
    live_by_base: Vec<usize>,
    /// Retired slots, ascending, for lowest-slot reuse.
    dead_slots: Vec<usize>,
    /// Retired slots keyed by (arena id, arena generation, base, slot), so re-registering the
    /// same address in the same arena reuses that address's slot.
    dead_by_key: Vec<(u64, u64, u64, usize)>,
    pins: Vec<ProviderAllocationPinRecord>,
    next_pin_id: u64,
    #[cfg(test)]
    containing_inspections: core::cell::Cell<usize>,
}

/// Allocation-free ownership census. Slots are the historical simultaneous-record high-water;
/// retiring allocations remain live until exact native retirement commits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProviderAllocationStatistics {
    pub slots: usize,
    pub live: usize,
    pub retiring: usize,
    pub pins: usize,
}

impl ProviderAllocationCatalog {
    pub const fn new() -> Self {
        Self {
            catalog_id: 0,
            records: records::Records::new(),
            live_by_base: Vec::new(),
            dead_slots: Vec::new(),
            dead_by_key: Vec::new(),
            pins: Vec::new(),
            next_pin_id: 1,
            #[cfg(test)]
            containing_inspections: core::cell::Cell::new(0),
        }
    }

    pub fn statistics(&self) -> ProviderAllocationStatistics {
        let mut statistics = ProviderAllocationStatistics {
            slots: self.records.len(), pins: self.pins.len(), ..Default::default()
        };
        for record in self.records.iter() {
            statistics.live += usize::from(record.live);
            statistics.retiring += usize::from(record.live && record.retiring);
        }
        statistics
    }

    /// Includes retained dead slots, grouped by exact arena identity in first-slot order.
    /// Repeated scans avoid allocating diagnostic storage during capacity exhaustion.
    pub fn arena_statistics(&self)
        -> impl Iterator<Item = (ProviderArenaIdentity, ProviderAllocationStatistics)> + '_
    {
        self.records.iter().enumerate()
            .filter(|(index, record)| !self.records.iter().take(*index)
                .any(|previous| previous.arena == record.arena))
            .map(|(_, record)| {
                let arena = record.arena;
                let mut statistics = ProviderAllocationStatistics {
                    pins: self.pins.iter().filter(|pin| pin.identity.arena == arena).count(),
                    ..Default::default()
                };
                for record in self.records.iter().filter(|record| record.arena == arena) {
                    statistics.slots += 1;
                    statistics.live += usize::from(record.live);
                    statistics.retiring += usize::from(record.live && record.retiring);
                }
                (arena, statistics)
            })
    }

    /// Live allocations per arena, written into `out` in first-seen order; returns how many
    /// arenas were seen (entries beyond `out` are counted in the return value only). One pass
    /// over the live index, allocation-free, for a periodic census.
    pub fn live_by_arena(&self, out: &mut [(ProviderArenaIdentity, usize)]) -> usize {
        let mut seen = 0;
        for &slot in &self.live_by_base {
            let arena = self.records[slot].arena;
            let known = seen.min(out.len());
            match out[..known].iter_mut().find(|(known, _)| *known == arena) {
                Some((_, count)) => *count += 1,
                None => {
                    if seen < out.len() {
                        out[seen] = (arena, 1);
                    }
                    seen += 1;
                }
            }
        }
        seen
    }

    /// Live allocations of one arena grouped by tag, as (tag, count, bytes) in first-seen order;
    /// returns how many tags were seen. Allocation-free, for a periodic census.
    pub fn live_by_tag(&self, arena: ProviderArenaIdentity, out: &mut [(u32, usize, u64)]) -> usize {
        let mut seen = 0;
        for &slot in &self.live_by_base {
            let record = self.records[slot];
            if record.arena != arena {
                continue;
            }
            let known = seen.min(out.len());
            match out[..known].iter_mut().find(|(tag, _, _)| *tag == record.tag) {
                Some((_, count, bytes)) => {
                    *count += 1;
                    *bytes += record.capacity;
                }
                None => {
                    if seen < out.len() {
                        out[seen] = (record.tag, 1, record.capacity);
                    }
                    seen += 1;
                }
            }
        }
        seen
    }

    pub fn register(
        &mut self,
        arena: ProviderArenaIdentity,
        base: u64,
        capacity: u64,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        self.register_tagged(arena, base, capacity, 0)
    }

    pub fn register_tagged(
        &mut self,
        arena: ProviderArenaIdentity,
        base: u64,
        capacity: u64,
        tag: u32,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        if !arena.is_valid() {
            return Err(ProviderAllocationError::InvalidArena);
        }
        let end = base
            .checked_add(capacity)
            .filter(|_| base != 0 && capacity != 0)
            .ok_or(ProviderAllocationError::InvalidRange)?;
        // Allocations starting inside the new range must lie wholly inside it.
        let first_inside = self.live_by_position(base);
        let after_inside = self.live_by_position(end);
        for &slot in &self.live_by_base[first_inside..after_inside] {
            let record = self.records[slot];
            if record.retiring || record.arena == arena || record.base == base || record.end() > end {
                return Err(ProviderAllocationError::AddressInUse);
            }
        }
        // Allocations starting below it overlap only as containers of its predecessor; each
        // must contain the whole range. The first such container is the innermost parent.
        let mut parent: Option<usize> = None;
        let mut container = first_inside.checked_sub(1).map(|position| self.live_by_base[position]);
        while let Some(slot) = container {
            let record = self.records[slot];
            if record.end() > base {
                if record.retiring || record.arena == arena || record.end() < end {
                    return Err(ProviderAllocationError::AddressInUse);
                }
                parent.get_or_insert(slot);
            }
            container = record.parent;
        }

        let same_address = self.dead_by_key.partition_point(|&(id, generation, dead_base, _)|
            (id, generation, dead_base) < (arena.id, arena.generation, base));
        let reusable_slot = self.dead_by_key.get(same_address)
            .filter(|&&(id, generation, dead_base, _)|
                (id, generation, dead_base) == (arena.id, arena.generation, base))
            .map(|&(_, _, _, slot)| slot)
            .or_else(|| self.dead_slots.first().copied());
        let generation = reusable_slot.map_or(Ok(1), |slot| {
            self.records[slot].generation.checked_add(1)
                .ok_or(ProviderAllocationError::IdentityExhausted)
        })?;
        let next_slot = reusable_slot.unwrap_or(self.records.len());
        u64::try_from(next_slot).ok().and_then(|slot| slot.checked_add(1))
            .ok_or(ProviderAllocationError::IdentityExhausted)?;
        // All fallible index growth precedes record and parent-link mutation. Retirement may
        // later free every slot, so the free-slot indexes reserve room for all of them now.
        let slots = self.records.len() + usize::from(reusable_slot.is_none());
        self.live_by_base.try_reserve(1).map_err(|_| ProviderAllocationError::NoCapacity)?;
        self.dead_slots.try_reserve(slots.saturating_sub(self.dead_slots.len()))
            .map_err(|_| ProviderAllocationError::NoCapacity)?;
        self.dead_by_key.try_reserve(slots.saturating_sub(self.dead_by_key.len()))
            .map_err(|_| ProviderAllocationError::NoCapacity)?;
        let slot = match reusable_slot {
            Some(slot) => {
                self.take_dead_slot(slot);
                slot
            }
            None => self.records.try_append().map_err(|_| ProviderAllocationError::NoCapacity)?,
        };
        for position in first_inside..after_inside {
            let child = self.live_by_base[position];
            if self.records[child].parent == parent {
                self.records[child].parent = Some(slot);
            }
        }
        self.records[slot] = ProviderAllocationRecord {
            arena,
            generation,
            live: true,
            retiring: false,
            base,
            capacity,
            tag,
            parent,
        };
        self.live_by_base.insert(first_inside, slot);
        self.records[slot].snapshot(slot)
    }

    /// The first position in `live_by_base` whose allocation starts at or above `address`.
    fn live_by_position(&self, address: u64) -> usize {
        self.live_by_base.partition_point(|&live| self.records[live].base < address)
    }

    fn take_dead_slot(&mut self, slot: usize) {
        let record = self.records[slot];
        let key = (record.arena.id, record.arena.generation, record.base, slot);
        if let Ok(position) = self.dead_by_key.binary_search(&key) {
            self.dead_by_key.remove(position);
        }
        if let Ok(position) = self.dead_slots.binary_search(&slot) {
            self.dead_slots.remove(position);
        }
    }

    /// Capacity for every slot was reserved when the slot was last registered.
    fn record_dead_slot(&mut self, slot: usize) {
        let record = self.records[slot];
        let key = (record.arena.id, record.arena.generation, record.base, slot);
        let position = self.dead_by_key.binary_search(&key).unwrap_err();
        self.dead_by_key.insert(position, key);
        let position = self.dead_slots.binary_search(&slot).unwrap_err();
        self.dead_slots.insert(position, slot);
    }

    pub fn snapshot(
        &self,
        identity: ProviderAllocationIdentity,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let slot = self.slot(identity)?;
        self.records[slot].snapshot(slot)
    }

    /// New objects may only be initialized in allocations that have not
    /// entered native retirement. `snapshot` remains available for teardown.
    pub fn snapshot_active(
        &self,
        identity: ProviderAllocationIdentity,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let slot = self.slot(identity)?;
        if self.records[slot].retiring {
            return Err(ProviderAllocationError::Retiring);
        }
        self.records[slot].snapshot(slot)
    }

    pub fn exact(
        &self,
        arena: ProviderArenaIdentity,
        base: u64,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let position = self.live_by_base.partition_point(|&slot| self.records[slot].base < base);
        let slot = *self.live_by_base.get(position).ok_or(ProviderAllocationError::NotFound)?;
        let record = &self.records[slot];
        if record.base != base || record.arena != arena {
            return Err(ProviderAllocationError::NotFound);
        }
        record.snapshot(slot)
    }

    /// Match a native allocation header to the live, non-retiring catalog generation.
    pub fn active_exact_capacity(
        &self,
        arena: ProviderArenaIdentity,
        base: u64,
        native_capacity: u64,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let snapshot = self.exact(arena, base)?;
        if snapshot.capacity != native_capacity {
            return Err(ProviderAllocationError::StaleIdentity);
        }
        self.snapshot_active(snapshot.identity)
    }

    pub fn containing(
        &self,
        address: u64,
        required: u64,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let end = address
            .checked_add(required)
            .filter(|_| address != 0 && required != 0)
            .ok_or(ProviderAllocationError::InvalidRange)?;
        let position = self.live_by_base.partition_point(|&slot| {
            #[cfg(test)]
            self.containing_inspections.set(self.containing_inspections.get() + 1);
            self.records[slot].base <= address
        });
        let mut candidate = position.checked_sub(1)
            .map(|position| self.live_by_base[position])
            .ok_or(ProviderAllocationError::NotFound)?;
        let (slot, record) = loop {
            #[cfg(test)]
            self.containing_inspections.set(self.containing_inspections.get() + 1);
            let record = self.records[candidate];
            if address < record.end() {
                break (candidate, record);
            }
            candidate = record.parent.ok_or(ProviderAllocationError::NotFound)?;
        };
        if end > record.end() {
            return Err(ProviderAllocationError::InvalidRange);
        }
        if record.retiring {
            return Err(ProviderAllocationError::Retiring);
        }
        record.snapshot(slot)
    }

    pub fn pin_containing(
        &mut self,
        address: u64,
        required: u64,
    ) -> Result<(ProviderAllocationSnapshot, ProviderAllocationPin), ProviderAllocationError> {
        let snapshot = self.containing(address, required)?;
        let id = self.next_pin_id;
        let next = id
            .checked_add(1)
            .ok_or(ProviderAllocationError::IdentityExhausted)?;
        self.pins
            .try_reserve(1)
            .map_err(|_| ProviderAllocationError::NoCapacity)?;
        if self.catalog_id == 0 {
            self.catalog_id = loop {
                let id = NEXT_ALLOCATION_CATALOG_ID.load(Ordering::Relaxed);
                let next = id
                    .checked_add(1)
                    .ok_or(ProviderAllocationError::IdentityExhausted)?;
                if NEXT_ALLOCATION_CATALOG_ID
                    .compare_exchange_weak(id, next, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                {
                    break id;
                }
            };
        }
        self.pins.push(ProviderAllocationPinRecord {
            identity: snapshot.identity,
            id,
        });
        self.next_pin_id = next;
        Ok((
            snapshot,
            ProviderAllocationPin {
                catalog_id: self.catalog_id,
                identity: snapshot.identity,
                id,
            },
        ))
    }

    pub fn release_pin(
        &mut self,
        pin: ProviderAllocationPin,
    ) -> Result<(), ProviderAllocationError> {
        if pin.catalog_id != self.catalog_id || self.catalog_id == 0 {
            return Err(ProviderAllocationError::StalePin);
        }
        let index = self
            .pins
            .iter()
            .position(|record| record.id == pin.id && record.identity == pin.identity)
            .ok_or(ProviderAllocationError::StalePin)?;
        self.pins.swap_remove(index);
        Ok(())
    }

    pub fn retire(
        &mut self,
        identity: ProviderAllocationIdentity,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let snapshot = self.validate_retirement(identity)?;
        let slot = self.slot(identity)?;
        let position = self.live_by_position(snapshot.base);
        debug_assert_eq!(self.live_by_base.get(position), Some(&slot));
        self.live_by_base.remove(position);
        self.records[slot].live = false;
        self.record_dead_slot(slot);
        Ok(snapshot)
    }

    /// Reserve this exact allocation for a native teardown that may cross a
    /// reentrant IPC boundary. A failed or uncertain teardown stays reserved.
    pub fn begin_retirement(
        &mut self,
        identity: ProviderAllocationIdentity,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let slot = self.slot(identity)?;
        if self.records[slot].retiring {
            return Err(ProviderAllocationError::Retiring);
        }
        let snapshot = self.validate_retirement(identity)?;
        self.records[slot].retiring = true;
        Ok(snapshot)
    }

    /// Reserve a disjoint set of exact allocations without partially retiring the set.
    pub fn begin_retirement_batch(
        &mut self,
        allocations: &[ProviderAllocationSnapshot],
    ) -> Result<(), ProviderAllocationError> {
        for (index, allocation) in allocations.iter().enumerate() {
            if allocations[..index]
                .iter()
                .any(|previous| previous.identity == allocation.identity)
            {
                return Err(ProviderAllocationError::AddressInUse);
            }
            if self.snapshot_active(allocation.identity)? != *allocation
                || self.validate_retirement(allocation.identity)? != *allocation
            {
                return Err(ProviderAllocationError::StaleIdentity);
            }
        }
        for allocation in allocations {
            let slot = self
                .slot(allocation.identity)
                .expect("validated retirement batch identity");
            self.records[slot].retiring = true;
        }
        Ok(())
    }

    /// Atomically exchange one exact lifetime pin for a retirement reservation.
    /// On failure the pin remains held, including when another pin prevents retirement.
    pub fn begin_retirement_from_pin(
        &mut self,
        pin: ProviderAllocationPin,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        if pin.catalog_id != self.catalog_id || self.catalog_id == 0 {
            return Err(ProviderAllocationError::StalePin);
        }
        let index = self
            .pins
            .iter()
            .position(|record| record.id == pin.id && record.identity == pin.identity)
            .ok_or(ProviderAllocationError::StalePin)?;
        let record = self.pins.swap_remove(index);
        match self.begin_retirement(pin.identity) {
            Ok(snapshot) => Ok(snapshot),
            Err(error) => {
                self.pins.push(record);
                Err(error)
            }
        }
    }

    pub fn validate_retirement(
        &self,
        identity: ProviderAllocationIdentity,
    ) -> Result<ProviderAllocationSnapshot, ProviderAllocationError> {
        let slot = self.slot(identity)?;
        let retiring = self.records[slot];
        if self.pins.iter().any(|pin| pin.identity == identity) {
            return Err(ProviderAllocationError::Pinned);
        }
        // Bases are unique, so the live allocation after this one in base order is inside it
        // exactly when it starts before this one ends.
        let next = self.live_by_position(retiring.base) + 1;
        if self.live_by_base.get(next).is_some_and(|&inner|
            self.records[inner].base < retiring.end())
        {
            return Err(ProviderAllocationError::ContainsLiveAllocations);
        }
        retiring.snapshot(slot)
    }

    fn slot(&self, identity: ProviderAllocationIdentity) -> Result<usize, ProviderAllocationError> {
        if !identity.is_valid() {
            return Err(ProviderAllocationError::StaleIdentity);
        }
        let slot = usize::try_from(identity.allocation_id - 1)
            .map_err(|_| ProviderAllocationError::StaleIdentity)?;
        self.records
            .get(slot)
            .filter(|record| {
                record.live
                    && record.arena == identity.arena
                    && record.generation == identity.generation
            })
            .map(|_| slot)
            .ok_or(ProviderAllocationError::StaleIdentity)
    }
}

impl Default for ProviderAllocationCatalog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena(id: u64) -> ProviderArenaIdentity {
        ProviderArenaIdentity { id, generation: 1 }
    }

    /// Boot 44246316182: win32k held more than 65,536 live pool allocations, and every
    /// ExAllocatePool/ExFreePool walked the whole record table several times. Registering
    /// and retiring one allocation must cost a lookup, not a pass over every live allocation.
    /// Boot 44463332736: shared-pool (arena 2) live allocations climbed without bound.
    /// Attributing them needs live counts and bytes per allocation tag within one arena.
    #[test]
    fn live_by_tag_attributes_one_arenas_live_allocations() {
        let mut catalog = ProviderAllocationCatalog::new();
        let a = catalog.register_tagged(arena(2), 0x1000, 0x100, 0x6873_7355).unwrap();
        catalog.register_tagged(arena(2), 0x2000, 0x40, 0x6873_7355).unwrap();
        catalog.register_tagged(arena(2), 0x3000, 0x20, 0x6b73_6544).unwrap();
        catalog.register_tagged(arena(3), 0x4000, 0x20, 0x6873_7355).unwrap();
        catalog.register(arena(2), 0x5000, 0x10).unwrap();
        let mut out = [(0u32, 0usize, 0u64); 4];
        assert_eq!(catalog.live_by_tag(arena(2), &mut out), 3);
        assert_eq!(&out[..3], &[(0x6873_7355, 2, 0x140), (0x6b73_6544, 1, 0x20), (0, 1, 0x10)]);
        catalog.retire(a.identity).unwrap();
        assert_eq!(catalog.live_by_tag(arena(2), &mut out), 3);
        assert_eq!(out[0], (0x6873_7355, 1, 0x40));
        let mut short = [(0u32, 0usize, 0u64); 1];
        assert_eq!(catalog.live_by_tag(arena(2), &mut short), 3);
    }

    #[test]
    fn live_by_arena_counts_only_live_allocations() {
        let mut catalog = ProviderAllocationCatalog::new();
        let a = catalog.register(arena(1), 0x1000, 0x100).unwrap();
        catalog.register(arena(1), 0x2000, 0x100).unwrap();
        catalog.register(arena(2), 0x3000, 0x100).unwrap();
        catalog.retire(a.identity).unwrap();
        let mut out = [(ProviderArenaIdentity { id: 0, generation: 0 }, 0usize); 4];
        assert_eq!(catalog.live_by_arena(&mut out), 2);
        assert_eq!(&out[..2], &[(arena(1), 1), (arena(2), 1)]);
        let mut short = [(ProviderArenaIdentity { id: 0, generation: 0 }, 0usize); 1];
        assert_eq!(catalog.live_by_arena(&mut short), 2);
        assert_eq!(short[0], (arena(1), 1));
    }

    #[test]
    fn register_and_retire_do_not_scan_every_live_allocation() {
        let mut catalog = ProviderAllocationCatalog::new();
        catalog.register(arena(1), 0x10_0000, 0x1000_0000).unwrap();
        let mut retired = Vec::new();
        for index in 0..8_192u64 {
            let allocation = catalog.register(arena(2), 0x20_0000 + index * 0x100, 0x80).unwrap();
            if index % 64 == 0 {
                retired.push(allocation);
            }
        }
        for allocation in &retired {
            catalog.retire(allocation.identity).unwrap();
        }
        let budget = 512;
        catalog.records.visits.set(0);
        let added = catalog.register(arena(2), 0x20_0000 + 8_192 * 0x100, 0x80).unwrap();
        let register_visits = catalog.records.visits.get();
        assert!(register_visits < budget, "register visited {register_visits} records");
        catalog.records.visits.set(0);
        assert_eq!(catalog.validate_retirement(added.identity), Ok(added));
        catalog.retire(added.identity).unwrap();
        let retire_visits = catalog.records.visits.get();
        assert!(retire_visits < budget, "retire visited {retire_visits} records");
    }

    /// The indexed register/retire rules agree with the direct definition over random
    /// nested, disjoint and partially overlapping ranges across arenas and slot reuse.
    #[test]
    fn indexed_catalog_matches_the_direct_overlap_and_reuse_rules() {
        #[derive(Clone, Copy)]
        struct Model { arena: u64, base: u64, end: u64, live: bool, slot: u64 }
        let mut catalog = ProviderAllocationCatalog::new();
        let mut model: Vec<Model> = Vec::new();
        let mut identities: Vec<ProviderAllocationSnapshot> = Vec::new();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        for _ in 0..4_000 {
            if next() % 3 == 0 && !identities.is_empty() {
                let pick = (next() as usize) % identities.len();
                let snapshot = identities[pick];
                let slot = snapshot.identity.allocation_id;
                let row = model.iter().position(|row| row.live && row.slot == slot).unwrap();
                let contains = model.iter().any(|other| other.live && other.slot != slot
                    && other.base >= model[row].base && other.end <= model[row].end);
                let result = catalog.retire(snapshot.identity);
                assert_eq!(result.is_ok(), !contains);
                if result.is_ok() {
                    model[row].live = false;
                    identities.swap_remove(pick);
                }
                continue;
            }
            let arena_id = 1 + next() % 3;
            let base = 0x1000 + (next() % 64) * 0x100;
            let end = base + 0x100 * (1 + next() % 8);
            let overlap_ok = model.iter().filter(|row| row.live && base < row.end && row.base < end)
                .all(|row| row.arena != arena_id
                    && ((base < row.base && end >= row.end) || (row.base < base && row.end >= end)));
            let expected_slot = model.iter().filter(|row| !row.live && row.arena == arena_id
                    && row.base == base).map(|row| row.slot).min()
                .or_else(|| model.iter().filter(|row| !row.live).map(|row| row.slot).min());
            let result = catalog.register(arena(arena_id), base, end - base);
            assert_eq!(result.is_ok(), overlap_ok, "register {arena_id}/{base:#x}..{end:#x}");
            if let Ok(snapshot) = result {
                let slot = snapshot.identity.allocation_id;
                if let Some(expected) = expected_slot {
                    assert_eq!(slot, expected);
                    model.retain(|row| row.slot != slot);
                }
                model.push(Model { arena: arena_id, base, end, live: true, slot });
                identities.push(snapshot);
            }
            let probe = 0x1000 + (next() % (72 * 0x100));
            let innermost = model.iter().filter(|row| row.live && row.base <= probe && probe < row.end)
                .min_by_key(|row| row.end - row.base).map(|row| row.slot);
            assert_eq!(catalog.containing(probe, 1).ok().map(|found| found.identity.allocation_id),
                innermost, "containing {probe:#x}");
        }
    }

    #[test]
    fn containment_lookup_bounds_work_across_many_nested_siblings_and_gaps() {
        let mut catalog = ProviderAllocationCatalog::new();
        let outer = catalog.register(arena(1), 0x1000, 0x10_00000).unwrap();
        let mut last = None;
        for index in 0..2_048u64 {
            last = Some(catalog.register(arena(2), 0x2000 + index * 0x1000, 0x100).unwrap());
        }
        let last = last.unwrap();
        catalog.containing_inspections.set(0);
        assert_eq!(catalog.containing(last.base + 8, 8).unwrap(), last);
        assert!(catalog.containing_inspections.get() < 64, "child lookup inspected {} records", catalog.containing_inspections.get());
        catalog.containing_inspections.set(0);
        assert_eq!(catalog.containing(last.base + 0x200, 8).unwrap(), outer);
        assert!(catalog.containing_inspections.get() < 64, "gap lookup inspected {} records", catalog.containing_inspections.get());
    }

    #[test]
    fn later_enclosing_allocations_reparent_live_children_without_reusing_stale_links() {
        let mut catalog = ProviderAllocationCatalog::new();
        let child = catalog.register(arena(3), 0x3000, 0x100).unwrap();
        let parent = catalog.register(arena(2), 0x2800, 0x1000).unwrap();
        let outer = catalog.register(arena(1), 0x1000, 0x4000).unwrap();
        assert_eq!(catalog.containing(0x3008, 8), Ok(child));
        assert_eq!(catalog.containing(0x3200, 8), Ok(parent));
        assert_eq!(catalog.containing(0x3900, 8), Ok(outer));
        catalog.retire(child.identity).unwrap();
        let reused = catalog.register(arena(3), 0x7000, 0x100).unwrap();
        assert_eq!(reused.identity.allocation_id, child.identity.allocation_id);
        assert_eq!(catalog.containing(0x3008, 8), Ok(parent));
        catalog.retire(parent.identity).unwrap();
        assert_eq!(catalog.containing(0x3008, 8), Ok(outer));
        assert_eq!(catalog.containing(0x7008, 8), Ok(reused));
        assert_eq!(catalog.snapshot(child.identity), Err(ProviderAllocationError::StaleIdentity));
    }

    #[test]
    fn allocation_statistics_preserve_exact_lifetimes_and_high_water_slots() {
        let mut catalog = ProviderAllocationCatalog::new();
        assert_eq!(catalog.statistics(), ProviderAllocationStatistics::default());
        let retired = catalog.register(arena(1), 0x1000, 0x100).unwrap();
        let retiring = catalog.register(arena(1), 0x2000, 0x100).unwrap();
        let pinned = catalog.register(arena(2), 0x3000, 0x100).unwrap();
        catalog.retire(retired.identity).unwrap();
        catalog.begin_retirement(retiring.identity).unwrap();
        let (_, pin) = catalog.pin_containing(pinned.base, 1).unwrap();
        let expected = ProviderAllocationStatistics { slots: 3, live: 2, retiring: 1, pins: 1 };
        assert_eq!(catalog.statistics(), expected);
        assert_eq!(catalog.statistics(), expected);
        assert_eq!(catalog.snapshot(retiring.identity), Ok(retiring));
        assert_eq!(catalog.snapshot(pinned.identity), Ok(pinned));
        assert_eq!(catalog.retire(pinned.identity), Err(ProviderAllocationError::Pinned));
        catalog.release_pin(pin).unwrap();
        catalog.retire(pinned.identity).unwrap();
        catalog.retire(retiring.identity).unwrap();
        assert_eq!(catalog.statistics(), ProviderAllocationStatistics {
            slots: 3, live: 0, retiring: 0, pins: 0,
        });
        let reused = catalog.register(arena(2), 0x4000, 0x100).unwrap();
        assert_eq!(catalog.statistics().slots, 3);
        assert_eq!(catalog.statistics().live, 1);
        assert_eq!(catalog.snapshot(retired.identity), Err(ProviderAllocationError::StaleIdentity));
        assert!(reused.identity.generation > retired.identity.generation);
    }

    #[test]
    fn allocation_statistics_by_arena_distinguish_generation_and_retired_records() {
        let mut catalog = ProviderAllocationCatalog::new();
        assert_eq!(catalog.arena_statistics().count(), 0);
        let first = catalog.register(arena(1), 0x1000, 0x100).unwrap();
        let next_arena = ProviderArenaIdentity { id: 1, generation: 2 };
        let second = catalog.register(next_arena, 0x2000, 0x100).unwrap();
        catalog.retire(first.identity).unwrap();
        let (_, pin) = catalog.pin_containing(second.base, 1).unwrap();
        assert_eq!(catalog.arena_statistics().collect::<Vec<_>>(), alloc::vec![
            (arena(1), ProviderAllocationStatistics { slots: 1, live: 0, retiring: 0, pins: 0 }),
            (next_arena, ProviderAllocationStatistics { slots: 1, live: 1, retiring: 0, pins: 1 }),
        ]);
        assert_eq!(catalog.snapshot(second.identity), Ok(second));
        catalog.release_pin(pin).unwrap();
        let third = catalog.register(arena(2), 0x3000, 0x100).unwrap();
        assert_eq!(third.identity.allocation_id, first.identity.allocation_id);
        assert_eq!(catalog.arena_statistics().map(|(arena, _)| arena).collect::<Vec<_>>(),
            alloc::vec![arena(2), next_arena]);
    }

    #[test]
    fn address_reuse_advances_generation_and_rejects_stale_identity() {
        let mut catalog = ProviderAllocationCatalog::new();
        let first = catalog.register(arena(1), 0x1000, 0x100).unwrap();
        catalog.retire(first.identity).unwrap();
        let second = catalog.register(arena(1), 0x1000, 0x80).unwrap();
        assert_eq!(second.identity.allocation_id, first.identity.allocation_id);
        assert!(second.identity.generation > first.identity.generation);
        assert_eq!(
            catalog.snapshot(first.identity),
            Err(ProviderAllocationError::StaleIdentity)
        );
        assert_eq!(
            catalog.retire(first.identity),
            Err(ProviderAllocationError::StaleIdentity)
        );
        let wrong_arena = ProviderAllocationIdentity {
            arena: arena(2),
            ..second.identity
        };
        assert_eq!(
            catalog.retire(wrong_arena),
            Err(ProviderAllocationError::StaleIdentity)
        );
        assert_eq!(catalog.snapshot(second.identity).unwrap(), second);
        assert_eq!(catalog.exact(arena(1), 0x1000).unwrap(), second);
    }

    #[test]
    fn active_exact_capacity_rejects_reuse_retirement_and_header_mismatch() {
        let mut catalog = ProviderAllocationCatalog::new();
        let first = catalog.register(arena(1), 0x2000, 0x80).unwrap();
        assert_eq!(
            catalog.active_exact_capacity(arena(1), 0x2000, 0x80),
            Ok(first)
        );
        assert_eq!(
            catalog.active_exact_capacity(arena(1), 0x2000, 0x90),
            Err(ProviderAllocationError::StaleIdentity)
        );
        catalog.retire(first.identity).unwrap();
        let second = catalog.register(arena(1), 0x2000, 0x90).unwrap();
        assert_ne!(first.identity, second.identity);
        assert_eq!(
            catalog.active_exact_capacity(arena(1), 0x2000, 0x80),
            Err(ProviderAllocationError::StaleIdentity)
        );
        assert_eq!(
            catalog.active_exact_capacity(arena(2), 0x2000, 0x90),
            Err(ProviderAllocationError::NotFound)
        );
        catalog.begin_retirement(second.identity).unwrap();
        assert_eq!(
            catalog.active_exact_capacity(arena(1), 0x2000, 0x90),
            Err(ProviderAllocationError::Retiring)
        );
    }

    #[test]
    fn innermost_nested_arena_owns_contained_storage() {
        let mut catalog = ProviderAllocationCatalog::new();
        let outer = catalog.register(arena(1), 0x1000, 0x2000).unwrap();
        let inner = catalog.register(arena(2), 0x1800, 0x400).unwrap();
        assert_eq!(catalog.containing(0x1900, 0x18).unwrap(), inner);
        assert_eq!(catalog.containing(0x1400, 0x18).unwrap(), outer);
    }

    #[test]
    fn containment_is_end_exclusive_and_overflow_checked() {
        let mut catalog = ProviderAllocationCatalog::new();
        let allocation = catalog.register(arena(1), 0x2000, 0x100).unwrap();
        assert_eq!(catalog.containing(0x20e8, 0x18).unwrap(), allocation);
        assert_eq!(
            catalog.containing(0x20e9, 0x18),
            Err(ProviderAllocationError::InvalidRange)
        );
        assert_eq!(
            catalog.containing(u64::MAX - 7, 8),
            Err(ProviderAllocationError::InvalidRange)
        );
    }

    #[test]
    fn a_range_crossing_the_innermost_boundary_does_not_fall_back_to_its_parent() {
        let mut catalog = ProviderAllocationCatalog::new();
        catalog.register(arena(1), 0x1000, 0x2000).unwrap();
        catalog.register(arena(2), 0x1800, 0x400).unwrap();
        assert_eq!(
            catalog.containing(0x1bf8, 0x10),
            Err(ProviderAllocationError::InvalidRange)
        );
    }

    #[test]
    fn same_arena_overlap_and_non_hierarchical_cross_arena_overlap_fail_closed() {
        let mut catalog = ProviderAllocationCatalog::new();
        catalog.register(arena(1), 0x3000, 0x200).unwrap();
        assert_eq!(
            catalog.register(arena(1), 0x3100, 0x200),
            Err(ProviderAllocationError::AddressInUse)
        );
        assert_eq!(
            catalog.register(arena(2), 0x3000, 0x200),
            Err(ProviderAllocationError::AddressInUse)
        );
        assert_eq!(
            catalog.register(arena(2), 0x2f80, 0x100),
            Err(ProviderAllocationError::AddressInUse)
        );
    }

    #[test]
    fn outer_retirement_waits_for_nested_allocations() {
        let mut catalog = ProviderAllocationCatalog::new();
        let outer = catalog.register(arena(1), 0x4000, 0x1000).unwrap();
        let inner = catalog.register(arena(2), 0x4800, 0x100).unwrap();
        assert_eq!(
            catalog.retire(outer.identity),
            Err(ProviderAllocationError::ContainsLiveAllocations)
        );
        catalog.retire(inner.identity).unwrap();
        catalog.retire(outer.identity).unwrap();
    }

    #[test]
    fn moved_reallocation_has_a_distinct_identity() {
        let mut catalog = ProviderAllocationCatalog::new();
        let old = catalog.register(arena(1), 0x5000, 0x80).unwrap();
        let moved = catalog.register(arena(1), 0x6000, 0x100).unwrap();
        catalog.retire(old.identity).unwrap();
        assert_ne!(old.identity, moved.identity);
        assert_eq!(catalog.exact(arena(1), 0x6000).unwrap(), moved);
    }

    #[test]
    fn pins_hold_exact_allocations_until_each_receipt_is_released() {
        let mut catalog = ProviderAllocationCatalog::new();
        let allocation = catalog.register(arena(1), 0x7000, 0x100).unwrap();
        let (snapshot, first) = catalog.pin_containing(0x7010, 0x10).unwrap();
        let (_, second) = catalog.pin_containing(0x7020, 0x10).unwrap();
        assert_eq!(snapshot, allocation);
        assert_ne!(first, second);
        assert_eq!(
            catalog.validate_retirement(allocation.identity),
            Err(ProviderAllocationError::Pinned)
        );
        catalog.release_pin(first).unwrap();
        assert_eq!(
            catalog.release_pin(first),
            Err(ProviderAllocationError::StalePin)
        );
        assert_eq!(
            catalog.retire(allocation.identity),
            Err(ProviderAllocationError::Pinned)
        );
        catalog.release_pin(second).unwrap();
        catalog.retire(allocation.identity).unwrap();
        let reused = catalog.register(arena(1), 0x7000, 0x100).unwrap();
        assert_ne!(reused.identity, allocation.identity);
        assert_eq!(
            catalog.release_pin(second),
            Err(ProviderAllocationError::StalePin)
        );
        catalog.retire(reused.identity).unwrap();
    }

    #[test]
    fn pinned_reallocation_transfers_exact_ownership_to_retirement() {
        let mut catalog = ProviderAllocationCatalog::new();
        let allocation = catalog.register(arena(1), 0x7000, 0x100).unwrap();
        let (_, copy_pin) = catalog.pin_containing(0x7000, 0x100).unwrap();
        let (_, other_pin) = catalog.pin_containing(0x7010, 0x10).unwrap();
        assert_eq!(
            catalog.begin_retirement_from_pin(copy_pin),
            Err(ProviderAllocationError::Pinned)
        );
        assert_eq!(
            catalog.retire(allocation.identity),
            Err(ProviderAllocationError::Pinned)
        );
        catalog.release_pin(other_pin).unwrap();
        assert_eq!(catalog.begin_retirement_from_pin(copy_pin), Ok(allocation));
        assert_eq!(
            catalog.release_pin(copy_pin),
            Err(ProviderAllocationError::StalePin)
        );
        assert_eq!(
            catalog.pin_containing(0x7000, 1),
            Err(ProviderAllocationError::Retiring)
        );
        catalog.retire(allocation.identity).unwrap();
        let reused = catalog.register(arena(1), 0x7000, 0x100).unwrap();
        assert_ne!(reused.identity, allocation.identity);
        assert_eq!(
            catalog.begin_retirement_from_pin(copy_pin),
            Err(ProviderAllocationError::StalePin)
        );
        assert_eq!(catalog.snapshot_active(reused.identity), Ok(reused));
    }

    #[test]
    fn batch_retirement_is_all_or_nothing_for_context_storage() {
        let mut catalog = ProviderAllocationCatalog::new();
        let thread = catalog.register(arena(1), 0x8000, 0x100).unwrap();
        let teb = catalog.register(arena(1), 0x9000, 0x100).unwrap();
        let (_, pin) = catalog.pin_containing(teb.base, 1).unwrap();
        assert_eq!(
            catalog.begin_retirement_batch(&[thread, teb]),
            Err(ProviderAllocationError::Pinned)
        );
        assert_eq!(catalog.snapshot_active(thread.identity), Ok(thread));
        assert_eq!(catalog.snapshot_active(teb.identity), Ok(teb));
        catalog.release_pin(pin).unwrap();
        assert_eq!(catalog.begin_retirement_batch(&[thread, teb]), Ok(()));
        assert_eq!(
            catalog.snapshot_active(thread.identity),
            Err(ProviderAllocationError::Retiring)
        );
        assert_eq!(
            catalog.snapshot_active(teb.identity),
            Err(ProviderAllocationError::Retiring)
        );
        catalog.retire(thread.identity).unwrap();
        catalog.retire(teb.identity).unwrap();
    }

    #[test]
    fn batch_retirement_rejects_duplicate_and_stale_generations() {
        let mut catalog = ProviderAllocationCatalog::new();
        let first = catalog.register(arena(1), 0xa000, 0x100).unwrap();
        let second = catalog.register(arena(1), 0xb000, 0x100).unwrap();
        assert_eq!(
            catalog.begin_retirement_batch(&[first, first]),
            Err(ProviderAllocationError::AddressInUse)
        );
        assert_eq!(catalog.snapshot_active(first.identity), Ok(first));
        catalog.retire(second.identity).unwrap();
        let reused = catalog
            .register(arena(1), second.base, second.capacity)
            .unwrap();
        assert_ne!(reused.identity, second.identity);
        assert_eq!(
            catalog.begin_retirement_batch(&[first, second]),
            Err(ProviderAllocationError::StaleIdentity)
        );
        assert_eq!(catalog.snapshot_active(first.identity), Ok(first));
        assert_eq!(catalog.snapshot_active(reused.identity), Ok(reused));
    }

    #[test]
    fn pin_range_requires_the_innermost_owner_and_keeps_parent_live() {
        let mut catalog = ProviderAllocationCatalog::new();
        let outer = catalog.register(arena(1), 0x8000, 0x1000).unwrap();
        let inner = catalog.register(arena(2), 0x8800, 0x100).unwrap();
        assert_eq!(
            catalog.pin_containing(0x88f8, 0x10),
            Err(ProviderAllocationError::InvalidRange)
        );
        let (snapshot, pin) = catalog.pin_containing(0x8810, 0x20).unwrap();
        assert_eq!(snapshot, inner);
        assert_eq!(
            catalog.retire(outer.identity),
            Err(ProviderAllocationError::ContainsLiveAllocations)
        );
        assert_eq!(
            catalog.retire(inner.identity),
            Err(ProviderAllocationError::Pinned)
        );
        catalog.release_pin(pin).unwrap();
        catalog.retire(inner.identity).unwrap();
        catalog.retire(outer.identity).unwrap();
    }

    #[test]
    fn colliding_catalogs_cannot_release_each_others_pin() {
        let mut first = ProviderAllocationCatalog::new();
        let mut second = ProviderAllocationCatalog::new();
        let a = first.register(arena(1), 0x9000, 0x100).unwrap();
        let b = second.register(arena(1), 0x9000, 0x100).unwrap();
        assert_eq!(a.identity, b.identity);
        let (_, first_pin) = first.pin_containing(0x9010, 0x10).unwrap();
        let (_, second_pin) = second.pin_containing(0x9010, 0x10).unwrap();
        assert_eq!(
            first.release_pin(second_pin),
            Err(ProviderAllocationError::StalePin)
        );
        assert_eq!(
            second.release_pin(first_pin),
            Err(ProviderAllocationError::StalePin)
        );
        assert_eq!(
            first.retire(a.identity),
            Err(ProviderAllocationError::Pinned)
        );
        assert_eq!(
            second.retire(b.identity),
            Err(ProviderAllocationError::Pinned)
        );
        first.release_pin(first_pin).unwrap();
        second.release_pin(second_pin).unwrap();
    }

    #[test]
    fn retirement_reservation_blocks_new_pins_and_nested_reuse_until_commit() {
        let mut catalog = ProviderAllocationCatalog::new();
        let allocation = catalog.register(arena(1), 0xa000, 0x1000).unwrap();
        let (_, pin) = catalog.pin_containing(0xa100, 0x10).unwrap();
        assert_eq!(
            catalog.begin_retirement(allocation.identity),
            Err(ProviderAllocationError::Pinned)
        );
        catalog.release_pin(pin).unwrap();
        assert_eq!(
            catalog.begin_retirement(allocation.identity),
            Ok(allocation)
        );
        assert_eq!(
            catalog.begin_retirement(allocation.identity),
            Err(ProviderAllocationError::Retiring)
        );
        assert_eq!(
            catalog.pin_containing(0xa100, 0x10),
            Err(ProviderAllocationError::Retiring)
        );
        assert_eq!(
            catalog.containing(0xa100, 0x10),
            Err(ProviderAllocationError::Retiring)
        );
        assert_eq!(
            catalog.snapshot_active(allocation.identity),
            Err(ProviderAllocationError::Retiring)
        );
        assert_eq!(
            catalog.register(arena(2), 0xa200, 0x100),
            Err(ProviderAllocationError::AddressInUse)
        );
        assert_eq!(
            catalog.register(arena(1), 0xa000, 0x1000),
            Err(ProviderAllocationError::AddressInUse)
        );
        assert_eq!(catalog.snapshot(allocation.identity), Ok(allocation));
        catalog.retire(allocation.identity).unwrap();
        let reused = catalog.register(arena(1), 0xa000, 0x1000).unwrap();
        assert_ne!(reused.identity, allocation.identity);
        assert_eq!(catalog.pin_containing(0xa100, 0x10).unwrap().0, reused);
    }

    // Record backing must grow in bounded blocks, independently of the catalog's total size.
    fn maximum_record_block_capacity(catalog: &ProviderAllocationCatalog) -> usize {
        catalog.records.maximum_block_capacity()
    }

    #[test]
    fn allocation_catalog_growth_preserves_record_storage_without_large_relocation() {
        let mut catalog = ProviderAllocationCatalog::new();
        let first = catalog.register(arena(1), 0x1000, 0x100).unwrap();
        let address = catalog.records.get(0).unwrap() as *const ProviderAllocationRecord as usize;
        let (_, pin) = catalog.pin_containing(first.base, 1).unwrap();
        for slot in 1..4097 {
            let allocation = catalog.register(arena(1), 0x1000 + slot * 0x1000, 0x100).unwrap();
            assert_eq!(allocation.identity.allocation_id, slot + 1);
            assert_eq!(catalog.snapshot(first.identity), Ok(first));
        }
        assert!(maximum_record_block_capacity(&catalog) <= 256,
            "catalog growth must not allocate a replacement for its entire live record array");
        assert_eq!(catalog.records.get(0).unwrap() as *const ProviderAllocationRecord as usize,
            address, "growth must preserve existing record backing");
        assert_eq!(catalog.retire(first.identity), Err(ProviderAllocationError::Pinned));
        catalog.release_pin(pin).unwrap();
        catalog.retire(first.identity).unwrap();
        let reused = catalog.register(arena(1), first.base, first.capacity).unwrap();
        assert_eq!(reused.identity.allocation_id, first.identity.allocation_id);
        assert!(reused.identity.generation > first.identity.generation);
        assert_eq!(catalog.snapshot(first.identity), Err(ProviderAllocationError::StaleIdentity));
    }

    #[test]
    fn allocation_catalog_repeated_slot_reuse_never_revives_stale_identity_or_pin() {
        let mut catalog = ProviderAllocationCatalog::new();
        let mut current = catalog.register(arena(1), 0x1000, 0x100).unwrap();
        let mut retired = Vec::new();
        for _ in 0..128 {
            let (_, pin) = catalog.pin_containing(current.base, 1).unwrap();
            catalog.release_pin(pin).unwrap();
            catalog.retire(current.identity).unwrap();
            retired.push(current.identity);
            let next = catalog.register(arena(1), current.base, current.capacity).unwrap();
            assert_eq!(next.identity.allocation_id, current.identity.allocation_id);
            assert!(next.identity.generation > current.identity.generation);
            for identity in &retired {
                assert_eq!(catalog.snapshot(*identity), Err(ProviderAllocationError::StaleIdentity));
            }
            assert_eq!(catalog.release_pin(pin), Err(ProviderAllocationError::StalePin));
            current = next;
        }
    }
}
