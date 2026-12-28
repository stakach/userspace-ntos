//! Generation-fenced ownership for executive Event objects projected into a kernel provider.
//!
//! An NT Event has one canonical executive identity. Process handles, provider object pointers,
//! native waits, GUI waits, transient operations, and queued cross-component signals independently
//! retain that identity. Raw provider pointers are projection data only, never object ids.

use alloc::vec::Vec;

use nt_types::{Generation, IdentityIndex, ObjectId};

/// Canonical identity of one executive Event object.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct EventObjectId(pub ObjectId);

impl EventObjectId {
    pub const NULL: Self = Self(ObjectId::NULL);

    pub const fn is_null(self) -> bool {
        self.0.is_null()
    }

    /// Decode the provider-wait wire form without truncating either packed field.
    pub fn from_wire_parts(one_based_slot: u64, generation: u64) -> Option<Self> {
        let slot = one_based_slot.checked_sub(1)?;
        let generation = u32::try_from(generation).ok()?;
        if generation == 0
            || u64::from(generation) >= (1u64 << nt_types::GEN_BITS)
            || slot >= (1u64 << nt_types::SLOT_BITS)
        {
            return None;
        }
        Some(Self(ObjectId::new(Generation(generation), slot)))
    }
}

/// Unique ownership token for one wait or operation. Stale or already-released tokens fail.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct EventLeaseId(pub ObjectId);

impl EventLeaseId {
    pub const NULL: Self = Self(ObjectId::NULL);

    pub const fn is_null(self) -> bool {
        self.0.is_null()
    }
}

/// Immutable provenance for a canonical Event object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventObjectOwner {
    Process {
        process_id: u64,
        process_generation: u64,
    },
    Provider {
        domain: u64,
        generation: u64,
    },
}

impl EventObjectOwner {
    pub const fn new(process_id: u64, process_generation: u64) -> Self {
        Self::Process {
            process_id,
            process_generation,
        }
    }

    pub const fn provider(domain: u64, generation: u64) -> Self {
        Self::Provider { domain, generation }
    }

    const fn is_valid(self) -> bool {
        match self {
            Self::Process {
                process_id,
                process_generation,
            } => process_id != 0 && process_generation != 0,
            Self::Provider { domain, generation } => domain != 0 && generation != 0,
        }
    }
}

/// Wait and transient operation references use exact tokens so completion, cancellation, and
/// publication rollback release only the reference they acquired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventLeaseKind {
    NativeWait,
    GuiWait,
    ProviderWait,
    /// Pins canonical backing through a local signal transaction, without queuing a signal.
    Operation,
}

/// Why a registry operation was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventObjectError {
    InvalidOwner,
    InvalidNativeIdentity,
    InvalidProviderBody,
    StaleObject,
    StaleLease,
    WrongLeaseKind,
    ProviderBodyInUse,
    ProviderIdentityInUse,
    InvalidProviderIdentity,
    NativeIdentityInUse,
    ReferenceOverflow,
    OutOfMemory,
    SignalNotDelivering,
}

/// Component-side ownership errors for projected provider Event bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderEventProjectionError {
    InvalidBody,
    MissingBody,
    OutOfMemory,
    StaleProjection,
    StaleLease,
    ActiveLeases,
    ReclaimPending,
    SequenceExhausted,
}

/// One exact wait reference to a projected Event. A provider address alone cannot release it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderEventProjectionWaitLease {
    body: u64,
    id: EventObjectId,
    generation: u64,
    serial: u64,
}

/// Permission to remove the same row after reclaim has excluded new wait admissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderEventProjectionReclaim {
    body: u64,
    id: EventObjectId,
    generation: u64,
}

/// Exact membership for Event bodies projected into a hosted kernel provider.
///
/// Embedded provider `KEVENT`s never enter this catalog. Import shims can therefore distinguish
/// local dispatcher storage from an executive-owned projection without interpreting a failed
/// broker call as a type test.
#[derive(Debug)]
pub struct ProviderEventProjectionCatalog {
    projections: Vec<ProviderEventProjection>,
    wait_leases: Vec<ProviderEventProjectionWaitLease>,
    next_generation: u64,
    next_serial: u64,
}

impl Default for ProviderEventProjectionCatalog {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProviderEventProjection {
    body: u64,
    id: EventObjectId,
    generation: u64,
    wait_leases: usize,
    reclaim_pending: bool,
}

impl ProviderEventProjectionCatalog {
    pub const fn new() -> Self {
        Self {
            projections: Vec::new(),
            wait_leases: Vec::new(),
            next_generation: 1,
            next_serial: 1,
        }
    }

    pub fn reserve_one(&mut self) -> Result<(), ProviderEventProjectionError> {
        self.projections
            .try_reserve(1)
            .map_err(|_| ProviderEventProjectionError::OutOfMemory)
    }

    pub fn register_reserved(
        &mut self,
        body: u64,
        id: EventObjectId,
    ) -> Result<bool, ProviderEventProjectionError> {
        if body == 0 || id.is_null() {
            return Err(ProviderEventProjectionError::InvalidBody);
        }
        if let Some(existing) = self
            .projections
            .iter()
            .find(|projection| projection.body == body || projection.id == id)
        {
            return if existing.body == body && existing.id == id && !existing.reclaim_pending {
                Ok(false)
            } else if existing.body == body && existing.id == id {
                Err(ProviderEventProjectionError::ReclaimPending)
            } else {
                Err(ProviderEventProjectionError::InvalidBody)
            };
        }
        if self.projections.len() == self.projections.capacity() {
            return Err(ProviderEventProjectionError::OutOfMemory);
        }
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or(ProviderEventProjectionError::SequenceExhausted)?;
        self.projections.push(ProviderEventProjection {
            body,
            id,
            generation,
            wait_leases: 0,
            reclaim_pending: false,
        });
        Ok(true)
    }

    /// Atomically resolve a live projection and retain its exact row for one provider wait.
    pub fn acquire_wait(
        &mut self,
        body: u64,
    ) -> Result<Option<(EventObjectId, ProviderEventProjectionWaitLease)>, ProviderEventProjectionError>
    {
        let Some(index) = self.projections.iter().position(|row| body != 0 && row.body == body)
        else {
            return Ok(None);
        };
        if self.projections[index].reclaim_pending {
            return Err(ProviderEventProjectionError::ReclaimPending);
        }
        self.wait_leases
            .try_reserve(1)
            .map_err(|_| ProviderEventProjectionError::OutOfMemory)?;
        let serial = self.next_serial;
        let next_serial = serial
            .checked_add(1)
            .ok_or(ProviderEventProjectionError::SequenceExhausted)?;
        let row = &mut self.projections[index];
        row.wait_leases = row
            .wait_leases
            .checked_add(1)
            .ok_or(ProviderEventProjectionError::SequenceExhausted)?;
        self.next_serial = next_serial;
        let lease = ProviderEventProjectionWaitLease {
            body: row.body,
            id: row.id,
            generation: row.generation,
            serial,
        };
        self.wait_leases.push(lease);
        Ok(Some((row.id, lease)))
    }

    pub fn release_wait(
        &mut self,
        lease: ProviderEventProjectionWaitLease,
    ) -> Result<(), ProviderEventProjectionError> {
        let Some(lease_index) = self.wait_leases.iter().position(|held| *held == lease) else {
            return Err(ProviderEventProjectionError::StaleLease);
        };
        let Some(row) = self.projections.iter_mut().find(|row| {
            row.body == lease.body && row.id == lease.id && row.generation == lease.generation
        }) else {
            return Err(ProviderEventProjectionError::StaleLease);
        };
        if row.wait_leases == 0 {
            return Err(ProviderEventProjectionError::StaleLease);
        }
        row.wait_leases -= 1;
        self.wait_leases.swap_remove(lease_index);
        Ok(())
    }

    /// Begin reclaim only for the expected canonical Event and only after all waits drain.
    pub fn begin_reclaim(
        &mut self,
        body: u64,
        id: EventObjectId,
    ) -> Result<ProviderEventProjectionReclaim, ProviderEventProjectionError> {
        let Some(row) = self.projections.iter_mut().find(|row| body != 0 && row.body == body)
        else {
            return Err(ProviderEventProjectionError::MissingBody);
        };
        if row.id != id || id.is_null() {
            return Err(ProviderEventProjectionError::StaleProjection);
        }
        if row.reclaim_pending {
            return Err(ProviderEventProjectionError::ReclaimPending);
        }
        if row.wait_leases != 0 {
            return Err(ProviderEventProjectionError::ActiveLeases);
        }
        row.reclaim_pending = true;
        Ok(ProviderEventProjectionReclaim {
            body,
            id,
            generation: row.generation,
        })
    }

    pub fn remove_reclaimed(
        &mut self,
        reclaim: ProviderEventProjectionReclaim,
    ) -> Result<(), ProviderEventProjectionError> {
        let Some(index) = self.projections.iter().position(|row| row.body == reclaim.body)
        else {
            return Err(ProviderEventProjectionError::MissingBody);
        };
        let row = self.projections[index];
        if row.id != reclaim.id || row.generation != reclaim.generation || !row.reclaim_pending {
            return Err(ProviderEventProjectionError::StaleProjection);
        }
        if row.wait_leases != 0 {
            return Err(ProviderEventProjectionError::ActiveLeases);
        }
        self.projections.swap_remove(index);
        Ok(())
    }

    pub fn contains(&self, body: u64) -> bool {
        self.identity(body).is_some()
    }

    pub fn identity(&self, body: u64) -> Option<EventObjectId> {
        self.projections
            .iter()
            .find(|projection| body != 0 && projection.body == body)
            .map(|projection| projection.id)
    }

    pub fn remove(&mut self, body: u64) -> Result<(), ProviderEventProjectionError> {
        let Some(index) = self
            .projections
            .iter()
            .position(|projection| projection.body == body)
        else {
            return Err(ProviderEventProjectionError::MissingBody);
        };
        if self.projections[index].wait_leases != 0 {
            return Err(ProviderEventProjectionError::ActiveLeases);
        }
        if self.projections[index].reclaim_pending {
            return Err(ProviderEventProjectionError::ReclaimPending);
        }
        self.projections.swap_remove(index);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.projections.len()
    }

    pub fn is_empty(&self) -> bool {
        self.projections.is_empty()
    }
}

/// State useful to the executive's lifetime diagnostics and acceptance gates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventObjectSnapshot {
    pub id: EventObjectId,
    pub owner: EventObjectOwner,
    pub native_identity: u64,
    pub provider_body: Option<u64>,
    pub provider_local_identity: Option<u64>,
    pub delete_pending: bool,
    pub handle_leases: u32,
    pub pointer_leases: u32,
    pub native_wait_leases: u32,
    pub gui_wait_leases: u32,
    pub provider_wait_leases: u32,
    pub operation_leases: u32,
    pub signal_leases: u32,
}

impl EventObjectSnapshot {
    /// Authorize a provider wait without treating a provider virtual address as authority.
    ///
    /// A provider may wait on its own embedded Event, or on a process-owned Event that the
    /// executive has explicitly projected into that provider and still holds by pointer. The
    /// caller supplies generation-exact provider and client owners derived from the live dispatch.
    pub fn authorizes_provider_wait(
        self,
        provider_owner: EventObjectOwner,
        client_owner: EventObjectOwner,
    ) -> bool {
        match self.owner {
            EventObjectOwner::Provider { .. } => {
                self.owner == provider_owner && self.provider_local_identity.is_some()
            }
            EventObjectOwner::Process { .. } => {
                self.owner == client_owner
                    && self.provider_body.is_some()
                    && self.pointer_leases != 0
            }
        }
    }
}

/// Resources returned to the executive only after deletion is requested and every lease drains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetiredEventObject {
    pub id: EventObjectId,
    pub owner: EventObjectOwner,
    pub native_identity: u64,
    pub provider_body: Option<u64>,
    pub provider_local_identity: Option<u64>,
}

/// Result of the non-allocating signal enqueue operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignalQueueResult {
    Queued,
    Coalesced,
}

/// One signal selected for delivery. The signal lease remains held until
/// [`EventObjectRegistry::complete_signal`] succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingEventSignal {
    pub id: EventObjectId,
    pub native_identity: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalState {
    None,
    Queued(u64),
    Delivering { sequence: u64, retriggered: bool },
}

#[derive(Clone, Copy, Debug)]
struct EventRecord {
    generation: Generation,
    live: bool,
    owner: EventObjectOwner,
    native_identity: u64,
    provider_body: Option<u64>,
    provider_local_identity: Option<u64>,
    delete_pending: bool,
    handle_leases: u32,
    pointer_leases: u32,
    native_wait_leases: u32,
    gui_wait_leases: u32,
    provider_wait_leases: u32,
    operation_leases: u32,
    signal: SignalState,
}

impl EventRecord {
    const EMPTY: Self = Self {
        generation: Generation(0),
        live: false,
        owner: EventObjectOwner::new(0, 0),
        native_identity: 0,
        provider_body: None,
        provider_local_identity: None,
        delete_pending: false,
        handle_leases: 0,
        pointer_leases: 0,
        native_wait_leases: 0,
        gui_wait_leases: 0,
        provider_wait_leases: 0,
        operation_leases: 0,
        signal: SignalState::None,
    };

    fn total_leases(self) -> u64 {
        u64::from(self.handle_leases)
            + u64::from(self.pointer_leases)
            + u64::from(self.native_wait_leases)
            + u64::from(self.gui_wait_leases)
            + u64::from(self.provider_wait_leases)
            + u64::from(self.operation_leases)
            + u64::from(!matches!(self.signal, SignalState::None))
    }

    fn snapshot(self, slot: usize) -> EventObjectSnapshot {
        EventObjectSnapshot {
            id: EventObjectId(ObjectId::new(self.generation, slot as u64)),
            owner: self.owner,
            native_identity: self.native_identity,
            provider_body: self.provider_body,
            provider_local_identity: self.provider_local_identity,
            delete_pending: self.delete_pending,
            handle_leases: self.handle_leases,
            pointer_leases: self.pointer_leases,
            native_wait_leases: self.native_wait_leases,
            gui_wait_leases: self.gui_wait_leases,
            provider_wait_leases: self.provider_wait_leases,
            operation_leases: self.operation_leases,
            signal_leases: u32::from(!matches!(self.signal, SignalState::None)),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct LeaseRecord {
    generation: Generation,
    live: bool,
    event: EventObjectId,
    kind: EventLeaseKind,
}

impl LeaseRecord {
    const EMPTY: Self = Self {
        generation: Generation(0),
        live: false,
        event: EventObjectId::NULL,
        kind: EventLeaseKind::NativeWait,
    };
}

/// Growable Event object registry with generation-exact wait leases.
#[derive(Default)]
pub struct EventObjectRegistry {
    events: Vec<EventRecord>,
    /// The record each native identity was given last; `events` decides whether it is live.
    natives: IdentityIndex<u64>,
    leases: Vec<LeaseRecord>,
    /// Every lease slot below this one is live.
    first_free_lease: usize,
    next_signal_sequence: u64,
}

impl EventObjectRegistry {
    pub const fn new() -> Self {
        Self {
            events: Vec::new(),
            natives: IdentityIndex::new(),
            leases: Vec::new(),
            first_free_lease: 0,
            next_signal_sequence: 1,
        }
    }

    pub fn with_capacity(events: usize, leases: usize) -> Self {
        Self {
            events: Vec::with_capacity(events),
            natives: IdentityIndex::new(),
            leases: Vec::with_capacity(leases),
            first_free_lease: 0,
            next_signal_sequence: 1,
        }
    }

    fn event_slot(&self, id: EventObjectId) -> Result<usize, EventObjectError> {
        if id.is_null() {
            return Err(EventObjectError::StaleObject);
        }
        let slot = usize::try_from(id.0.slot()).map_err(|_| EventObjectError::StaleObject)?;
        let record = self.events.get(slot).ok_or(EventObjectError::StaleObject)?;
        if !record.live || record.generation != id.0.generation() {
            return Err(EventObjectError::StaleObject);
        }
        Ok(slot)
    }

    fn lease_slot(&self, id: EventLeaseId) -> Result<usize, EventObjectError> {
        if id.is_null() {
            return Err(EventObjectError::StaleLease);
        }
        let slot = usize::try_from(id.0.slot()).map_err(|_| EventObjectError::StaleLease)?;
        let record = self.leases.get(slot).ok_or(EventObjectError::StaleLease)?;
        if !record.live || record.generation != id.0.generation() {
            return Err(EventObjectError::StaleLease);
        }
        Ok(slot)
    }

    fn allocate_event_slot(&mut self) -> Result<(usize, Generation), EventObjectError> {
        if let Some(slot) = self.events.iter().position(|record| {
            !record.live
                && record.provider_body.is_none()
                && record.provider_local_identity.is_none()
        }) {
            return Ok((slot, self.events[slot].generation.next()));
        }
        self.events
            .try_reserve(1)
            .map_err(|_| EventObjectError::OutOfMemory)?;
        let slot = self.events.len();
        self.events.push(EventRecord::EMPTY);
        Ok((slot, Generation(1)))
    }

    fn allocate_lease_slot(&mut self) -> Result<(usize, Generation), EventObjectError> {
        while let Some(record) = self.leases.get(self.first_free_lease) {
            if !record.live {
                return Ok((self.first_free_lease, record.generation.next()));
            }
            self.first_free_lease += 1;
        }
        self.leases
            .try_reserve(1)
            .map_err(|_| EventObjectError::OutOfMemory)?;
        let slot = self.leases.len();
        self.leases.push(LeaseRecord::EMPTY);
        Ok((slot, Generation(1)))
    }

    /// Register a canonical executive event. No lease is implied; publication acquires the handle
    /// lease explicitly so rollback can retire the unpublished object without guessing.
    pub fn create(
        &mut self,
        owner: EventObjectOwner,
        native_identity: u64,
    ) -> Result<EventObjectId, EventObjectError> {
        self.create_inner(owner, native_identity, None)
    }

    /// Publish a provider-embedded Event without exposing its component virtual address.
    pub fn create_provider_local(
        &mut self,
        owner: EventObjectOwner,
        provider_local_identity: u64,
        native_identity: u64,
    ) -> Result<EventObjectId, EventObjectError> {
        if !matches!(owner, EventObjectOwner::Provider { .. }) || provider_local_identity == 0 {
            return Err(EventObjectError::InvalidOwner);
        }
        self.create_inner(owner, native_identity, Some(provider_local_identity))
    }

    fn create_inner(
        &mut self,
        owner: EventObjectOwner,
        native_identity: u64,
        provider_local_identity: Option<u64>,
    ) -> Result<EventObjectId, EventObjectError> {
        if !owner.is_valid() {
            return Err(EventObjectError::InvalidOwner);
        }
        if native_identity == 0 {
            return Err(EventObjectError::InvalidNativeIdentity);
        }
        if self.id_for_native(native_identity).is_some() {
            return Err(EventObjectError::NativeIdentityInUse);
        }
        if provider_local_identity.is_some_and(|identity| {
            self.events.iter().any(|record| {
                record.live
                    && record.owner == owner
                    && record.provider_local_identity == Some(identity)
            })
        }) {
            return Err(EventObjectError::ProviderIdentityInUse);
        }
        self.natives
            .try_reserve()
            .map_err(|_| EventObjectError::OutOfMemory)?;
        let (slot, generation) = self.allocate_event_slot()?;
        // Zero is never a native identity, so a fresh record names no previous one.
        let previous = self.events[slot].native_identity;
        self.natives
            .assign((previous != 0).then_some(previous), native_identity, slot);
        self.events[slot] = EventRecord {
            generation,
            live: true,
            owner,
            native_identity,
            provider_local_identity,
            ..EventRecord::EMPTY
        };
        Ok(EventObjectId(ObjectId::new(generation, slot as u64)))
    }

    pub fn id_for_native(&self, native_identity: u64) -> Option<EventObjectId> {
        let slot = self.natives.slot(native_identity)?;
        let record = &self.events[slot];
        record
            .live
            .then(|| EventObjectId(ObjectId::new(record.generation, slot as u64)))
    }

    pub fn id_for_provider_body(&self, body: u64) -> Option<EventObjectId> {
        self.events
            .iter()
            .enumerate()
            .find(|(_, record)| record.live && record.provider_body == Some(body))
            .map(|(slot, record)| EventObjectId(ObjectId::new(record.generation, slot as u64)))
    }

    pub fn id_for_provider_local(
        &self,
        owner: EventObjectOwner,
        provider_local_identity: u64,
    ) -> Option<EventObjectId> {
        self.events
            .iter()
            .enumerate()
            .find(|(_, record)| {
                record.live
                    && record.owner == owner
                    && record.provider_local_identity == Some(provider_local_identity)
            })
            .map(|(slot, record)| EventObjectId(ObjectId::new(record.generation, slot as u64)))
    }

    pub fn snapshot(&self, id: EventObjectId) -> Result<EventObjectSnapshot, EventObjectError> {
        let slot = self.event_slot(id)?;
        Ok(self.events[slot].snapshot(slot))
    }

    pub fn install_provider_body(
        &mut self,
        id: EventObjectId,
        body: u64,
    ) -> Result<(), EventObjectError> {
        if body == 0 {
            return Err(EventObjectError::InvalidProviderBody);
        }
        if self.events.iter().enumerate().any(|(slot, record)| {
            record.provider_body == Some(body) && self.event_slot(id) != Ok(slot)
        }) {
            return Err(EventObjectError::ProviderBodyInUse);
        }
        let slot = self.event_slot(id)?;
        if self.events[slot].provider_local_identity.is_some() {
            return Err(EventObjectError::InvalidProviderBody);
        }
        match self.events[slot].provider_body {
            None => {
                self.events[slot].provider_body = Some(body);
                Ok(())
            }
            Some(existing) if existing == body => Ok(()),
            Some(_) => Err(EventObjectError::ProviderBodyInUse),
        }
    }

    pub fn provider_body(&self, id: EventObjectId) -> Result<Option<u64>, EventObjectError> {
        Ok(self.events[self.event_slot(id)?].provider_body)
    }

    /// Read the canonical signal state behind a live projected provider pointer.
    /// The provider body is an alias, never an independent dispatcher object.
    pub fn projected_ready(&self, body: u64, events: &crate::EventStore) -> Option<bool> {
        let id = self.id_for_provider_body(body)?;
        let native = self.snapshot(id).ok()?.native_identity;
        events.query_existing(native).map(|(_, signaled)| signaled)
    }

    /// Consume a live projected synchronization Event through its canonical state.
    pub fn projected_consume(&self, body: u64, events: &mut crate::EventStore) -> Option<bool> {
        let id = self.id_for_provider_body(body)?;
        let native = self.snapshot(id).ok()?.native_identity;
        events.query_existing(native)?;
        Some(events.consume_existing(native))
    }

    /// Make a provider pointer signal visible to every handle and wait owner.
    pub fn projected_set(&self, body: u64, events: &mut crate::EventStore) -> Option<bool> {
        let id = self.id_for_provider_body(body)?;
        let native = self.snapshot(id).ok()?.native_identity;
        events.set_existing(native)
    }

    fn increment(value: &mut u32) -> Result<(), EventObjectError> {
        *value = value
            .checked_add(1)
            .ok_or(EventObjectError::ReferenceOverflow)?;
        Ok(())
    }

    pub fn retain_handle(&mut self, id: EventObjectId) -> Result<(), EventObjectError> {
        let slot = self.event_slot(id)?;
        Self::increment(&mut self.events[slot].handle_leases)
    }

    pub fn release_handle(
        &mut self,
        id: EventObjectId,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let slot = self.event_slot(id)?;
        let count = &mut self.events[slot].handle_leases;
        if *count == 0 {
            return Err(EventObjectError::StaleLease);
        }
        *count -= 1;
        Ok(self.try_retire(slot))
    }

    pub fn retain_pointer(&mut self, id: EventObjectId) -> Result<u64, EventObjectError> {
        let slot = self.event_slot(id)?;
        let body = self.events[slot]
            .provider_body
            .ok_or(EventObjectError::InvalidProviderBody)?;
        Self::increment(&mut self.events[slot].pointer_leases)?;
        Ok(body)
    }

    /// Retain the provider pointer, installing `proposed_body` only when this Event has no
    /// projection yet. The install and pointer lease are one transaction: a failed retain leaves
    /// no newly-published body for the component to mistake as owned.
    pub fn retain_pointer_or_install(
        &mut self,
        id: EventObjectId,
        proposed_body: u64,
    ) -> Result<(u64, bool), EventObjectError> {
        if proposed_body == 0 {
            return Err(EventObjectError::InvalidProviderBody);
        }
        let slot = self.event_slot(id)?;
        if self.events[slot].provider_local_identity.is_some() {
            return Err(EventObjectError::InvalidProviderBody);
        }
        if let Some(body) = self.events[slot].provider_body {
            Self::increment(&mut self.events[slot].pointer_leases)?;
            return Ok((body, false));
        }
        if self
            .events
            .iter()
            .enumerate()
            .any(|(other, record)| other != slot && record.provider_body == Some(proposed_body))
        {
            return Err(EventObjectError::ProviderBodyInUse);
        }
        self.events[slot].provider_body = Some(proposed_body);
        if let Err(error) = Self::increment(&mut self.events[slot].pointer_leases) {
            self.events[slot].provider_body = None;
            return Err(error);
        }
        Ok((proposed_body, true))
    }

    pub fn release_pointer_by_body(
        &mut self,
        body: u64,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let id = self
            .id_for_provider_body(body)
            .ok_or(EventObjectError::InvalidProviderBody)?;
        let slot = self.event_slot(id)?;
        if self.events[slot].pointer_leases == 0 {
            return Err(EventObjectError::StaleLease);
        }
        self.events[slot].pointer_leases -= 1;
        Ok(self.try_retire(slot))
    }

    /// Retain a canonical Event for a native driver's independently owned VSpace body.
    /// The caller's generation-bound projection ledger owns the body mapping.
    pub fn retain_external_pointer(&mut self, id: EventObjectId) -> Result<(), EventObjectError> {
        let slot = self.event_slot(id)?;
        if self.events[slot].provider_local_identity.is_some() {
            return Err(EventObjectError::InvalidProviderBody);
        }
        Self::increment(&mut self.events[slot].pointer_leases)
    }

    /// Release only the canonical lease; the caller retires its exact VSpace body separately.
    pub fn release_external_pointer(
        &mut self, id: EventObjectId,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let slot = self.event_slot(id)?;
        if self.events[slot].pointer_leases == 0 {
            return Err(EventObjectError::StaleLease);
        }
        self.events[slot].pointer_leases -= 1;
        Ok(self.try_retire(slot))
    }

    /// Acquire an exact provider-owned embedded Event reference for a dispatcher wait.
    ///
    /// The owner is metadata, not an authentication capability: the adapter must derive it from
    /// separately authenticated, live provider execution. No process identity is required. Local
    /// retirement closes new admission while existing wait leases continue retaining the Event.
    pub fn acquire_provider_local_wait(
        &mut self,
        id: EventObjectId,
        provider_owner: EventObjectOwner,
    ) -> Result<EventLeaseId, EventObjectError> {
        if !provider_owner.is_valid()
            || !matches!(provider_owner, EventObjectOwner::Provider { .. })
        {
            return Err(EventObjectError::InvalidOwner);
        }
        let slot = self.event_slot(id)?;
        let record = &self.events[slot];
        if record.owner != provider_owner {
            return Err(EventObjectError::InvalidOwner);
        }
        if record.provider_local_identity.is_none() {
            return Err(EventObjectError::InvalidProviderIdentity);
        }
        if record.delete_pending {
            return Err(EventObjectError::StaleObject);
        }
        self.acquire_wait(id, EventLeaseKind::ProviderWait)
    }

    pub fn acquire_wait(
        &mut self,
        id: EventObjectId,
        kind: EventLeaseKind,
    ) -> Result<EventLeaseId, EventObjectError> {
        let event_slot = self.event_slot(id)?;
        let (lease_slot, generation) = self.allocate_lease_slot()?;
        match kind {
            EventLeaseKind::NativeWait => {
                if let Err(error) = Self::increment(&mut self.events[event_slot].native_wait_leases)
                {
                    self.leases[lease_slot].generation = generation;
                    return Err(error);
                }
            }
            EventLeaseKind::GuiWait => {
                if let Err(error) = Self::increment(&mut self.events[event_slot].gui_wait_leases) {
                    self.leases[lease_slot].generation = generation;
                    return Err(error);
                }
            }
            EventLeaseKind::ProviderWait => {
                if let Err(error) =
                    Self::increment(&mut self.events[event_slot].provider_wait_leases)
                {
                    self.leases[lease_slot].generation = generation;
                    return Err(error);
                }
            }
            EventLeaseKind::Operation => {
                if let Err(error) = Self::increment(&mut self.events[event_slot].operation_leases) {
                    self.leases[lease_slot].generation = generation;
                    return Err(error);
                }
            }
        }
        self.leases[lease_slot] = LeaseRecord {
            generation,
            live: true,
            event: id,
            kind,
        };
        Ok(EventLeaseId(ObjectId::new(generation, lease_slot as u64)))
    }

    pub fn event_for_lease(
        &self,
        lease: EventLeaseId,
        expected: EventLeaseKind,
    ) -> Result<EventObjectId, EventObjectError> {
        let slot = self.lease_slot(lease)?;
        let record = self.leases[slot];
        if record.kind != expected {
            return Err(EventObjectError::WrongLeaseKind);
        }
        self.event_slot(record.event)?;
        Ok(record.event)
    }

    pub fn release_wait(
        &mut self,
        lease: EventLeaseId,
        expected: EventLeaseKind,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let lease_slot = self.lease_slot(lease)?;
        let lease_record = self.leases[lease_slot];
        if lease_record.kind != expected {
            return Err(EventObjectError::WrongLeaseKind);
        }
        let event_slot = self.event_slot(lease_record.event)?;
        let count = match expected {
            EventLeaseKind::NativeWait => &mut self.events[event_slot].native_wait_leases,
            EventLeaseKind::GuiWait => &mut self.events[event_slot].gui_wait_leases,
            EventLeaseKind::ProviderWait => &mut self.events[event_slot].provider_wait_leases,
            EventLeaseKind::Operation => &mut self.events[event_slot].operation_leases,
        };
        if *count == 0 {
            return Err(EventObjectError::StaleLease);
        }
        *count -= 1;
        self.leases[lease_slot].live = false;
        self.first_free_lease = self.first_free_lease.min(lease_slot);
        Ok(self.try_retire(event_slot))
    }

    /// Non-allocating, coalescing signal enqueue. The embedded signal lease prevents object reuse
    /// until delivery completes or teardown explicitly cancels it.
    pub fn queue_signal(
        &mut self,
        id: EventObjectId,
    ) -> Result<SignalQueueResult, EventObjectError> {
        let slot = self.event_slot(id)?;
        match self.events[slot].signal {
            SignalState::None => {}
            SignalState::Queued(_) => return Ok(SignalQueueResult::Coalesced),
            SignalState::Delivering { sequence, .. } => {
                self.events[slot].signal = SignalState::Delivering {
                    sequence,
                    retriggered: true,
                };
                return Ok(SignalQueueResult::Coalesced);
            }
        }
        let sequence = self.next_signal_sequence.max(1);
        self.next_signal_sequence = sequence.wrapping_add(1).max(1);
        self.events[slot].signal = SignalState::Queued(sequence);
        Ok(SignalQueueResult::Queued)
    }

    /// Select the oldest queued signal without releasing its lease.
    pub fn take_next_signal(&mut self) -> Option<PendingEventSignal> {
        let (slot, sequence) = self
            .events
            .iter()
            .enumerate()
            .filter_map(|(slot, record)| match record.signal {
                SignalState::Queued(sequence) if record.live => Some((slot, sequence)),
                _ => None,
            })
            .min_by_key(|(_, sequence)| *sequence)?;
        self.events[slot].signal = SignalState::Delivering {
            sequence,
            retriggered: false,
        };
        Some(PendingEventSignal {
            id: EventObjectId(ObjectId::new(self.events[slot].generation, slot as u64)),
            native_identity: self.events[slot].native_identity,
        })
    }

    pub fn queued_signal_count(&self) -> usize {
        self.events
            .iter()
            .filter(|record| matches!(record.signal, SignalState::Queued(_)))
            .count()
    }

    /// Return an incomplete delivery to the queue without releasing its signal lease.
    pub fn retry_signal(&mut self, id: EventObjectId) -> Result<(), EventObjectError> {
        let slot = self.event_slot(id)?;
        if !matches!(self.events[slot].signal, SignalState::Delivering { .. }) {
            return Err(EventObjectError::SignalNotDelivering);
        }
        let sequence = self.next_signal_sequence.max(1);
        self.next_signal_sequence = sequence.wrapping_add(1).max(1);
        self.events[slot].signal = SignalState::Queued(sequence);
        Ok(())
    }

    /// Finish one selected delivery and release its signal lease.
    pub fn complete_signal(
        &mut self,
        id: EventObjectId,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let slot = self.event_slot(id)?;
        let SignalState::Delivering { retriggered, .. } = self.events[slot].signal else {
            return Err(EventObjectError::SignalNotDelivering);
        };
        if retriggered {
            let sequence = self.next_signal_sequence.max(1);
            self.next_signal_sequence = sequence.wrapping_add(1).max(1);
            self.events[slot].signal = SignalState::Queued(sequence);
            return Ok(None);
        }
        self.events[slot].signal = SignalState::None;
        Ok(self.try_retire(slot))
    }

    /// Cancel a queued or selected delivery during owner teardown.
    pub fn cancel_signal(
        &mut self,
        id: EventObjectId,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let slot = self.event_slot(id)?;
        self.events[slot].signal = SignalState::None;
        Ok(self.try_retire(slot))
    }

    pub fn request_delete(
        &mut self,
        id: EventObjectId,
    ) -> Result<Option<RetiredEventObject>, EventObjectError> {
        let slot = self.event_slot(id)?;
        self.events[slot].delete_pending = true;
        Ok(self.try_retire(slot))
    }

    /// Return the oldest retired provider projection awaiting component-side pool reclamation.
    /// The tombstone keeps its generation and prevents slot reuse until exact acknowledgement.
    pub fn pending_provider_reclaim(&self) -> Option<(EventObjectId, u64)> {
        self.events.iter().enumerate().find_map(|(slot, record)| {
            (!record.live)
                .then_some(record.provider_body)
                .flatten()
                .map(|body| {
                    (
                        EventObjectId(ObjectId::new(record.generation, slot as u64)),
                        body,
                    )
                })
        })
    }

    /// Find the retired body owned by an authenticated projection without
    /// allowing a tombstone in another provider domain to block its reclaim.
    pub fn pending_provider_reclaim_for_body(&self, body: u64) -> Option<EventObjectId> {
        if body == 0 {
            return None;
        }
        self.events.iter().enumerate().find_map(|(slot, record)| {
            (!record.live && record.provider_body == Some(body))
                .then(|| EventObjectId(ObjectId::new(record.generation, slot as u64)))
        })
    }

    /// Resolve an exact retired provider-local identity awaiting component storage acknowledgement.
    pub fn pending_provider_local_reclaim(
        &self,
        owner: EventObjectOwner,
        provider_local_identity: u64,
    ) -> Option<EventObjectId> {
        self.events.iter().enumerate().find_map(|(slot, record)| {
            (!record.live
                && record.owner == owner
                && record.provider_local_identity == Some(provider_local_identity))
            .then(|| EventObjectId(ObjectId::new(record.generation, slot as u64)))
        })
    }

    /// Acknowledge that win32k freed one exact retired provider body. Stale ids, live objects, and
    /// mismatched bodies fail closed so a delayed acknowledgement cannot unlock a reused slot.
    pub fn complete_provider_reclaim(
        &mut self,
        id: EventObjectId,
        body: u64,
    ) -> Result<(), EventObjectError> {
        if id.is_null() || body == 0 {
            return Err(EventObjectError::InvalidProviderBody);
        }
        let slot = usize::try_from(id.0.slot()).map_err(|_| EventObjectError::StaleObject)?;
        let record = self
            .events
            .get_mut(slot)
            .ok_or(EventObjectError::StaleObject)?;
        if record.live || record.generation != id.0.generation() {
            return Err(EventObjectError::StaleObject);
        }
        if record.provider_body != Some(body) {
            return Err(EventObjectError::InvalidProviderBody);
        }
        record.provider_body = None;
        Ok(())
    }

    /// Acknowledge retirement of one exact provider-embedded Event. Until this arrives, the
    /// canonical slot remains a tombstone and cannot be recycled for an unrelated object.
    pub fn complete_provider_local_reclaim(
        &mut self,
        id: EventObjectId,
        owner: EventObjectOwner,
        provider_local_identity: u64,
    ) -> Result<(), EventObjectError> {
        if id.is_null()
            || !owner.is_valid()
            || !matches!(owner, EventObjectOwner::Provider { .. })
            || provider_local_identity == 0
        {
            return Err(EventObjectError::InvalidProviderIdentity);
        }
        let slot = usize::try_from(id.0.slot()).map_err(|_| EventObjectError::StaleObject)?;
        let record = self
            .events
            .get_mut(slot)
            .ok_or(EventObjectError::StaleObject)?;
        if record.live || record.generation != id.0.generation() {
            return Err(EventObjectError::StaleObject);
        }
        if record.owner != owner || record.provider_local_identity != Some(provider_local_identity)
        {
            return Err(EventObjectError::InvalidProviderIdentity);
        }
        record.provider_local_identity = None;
        Ok(())
    }

    fn try_retire(&mut self, slot: usize) -> Option<RetiredEventObject> {
        let record = self.events[slot];
        if !record.live || !record.delete_pending || record.total_leases() != 0 {
            return None;
        }
        let id = EventObjectId(ObjectId::new(record.generation, slot as u64));
        self.events[slot].live = false;
        Some(RetiredEventObject {
            id,
            owner: record.owner,
            native_identity: record.native_identity,
            provider_body: record.provider_body,
            provider_local_identity: record.provider_local_identity,
        })
    }

    pub fn live_count(&self) -> usize {
        self.events.iter().filter(|record| record.live).count()
    }

    pub fn live_lease_count(&self) -> usize {
        self.leases.iter().filter(|record| record.live).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(generation: u64) -> EventObjectOwner {
        EventObjectOwner::new(42, generation)
    }

    fn create(registry: &mut EventObjectRegistry, native: u64) -> EventObjectId {
        registry.create(owner(7), native).unwrap()
    }

    #[test]
    fn distinct_process_handles_share_named_notification_event_state() {
        use crate::{EventKind, EventStore, IrqlState, WaitResult};

        // The executive resolves a named path once and mints a handle in each process table.
        // Both handles retain the same generation-protected event body.
        let native_identity = 0xC0DE;
        let mut objects = EventObjectRegistry::new();
        let creator_handle = objects.create(EventObjectOwner::new(41, 3), native_identity).unwrap();
        objects.retain_handle(creator_handle).unwrap();
        let opener_handle = objects.id_for_native(native_identity).unwrap();
        objects.retain_handle(opener_handle).unwrap();
        assert_eq!(creator_handle, opener_handle);
        assert_eq!(objects.snapshot(opener_handle).unwrap().handle_leases, 2);

        let mut state = EventStore::new();
        let irql = IrqlState::new();
        state.initialize(native_identity, EventKind::Notification, false);
        assert_eq!(state.poll(native_identity, &irql), WaitResult::TimedOut);
        assert!(!state.set(native_identity));
        assert_eq!(state.poll(native_identity, &irql), WaitResult::Signaled);
        assert_eq!(state.poll(native_identity, &irql), WaitResult::Signaled,
            "notification state remains visible to both process handles");
    }

    #[test]
    fn grows_beyond_old_event_and_gui_wait_limits() {
        let mut registry = EventObjectRegistry::with_capacity(1, 1);
        let mut ids = Vec::new();
        for native in 1..=64 {
            let id = create(&mut registry, native);
            registry.retain_handle(id).unwrap();
            ids.push(id);
        }
        let mut leases = Vec::new();
        for id in ids.iter().copied().take(32) {
            leases.push(registry.acquire_wait(id, EventLeaseKind::GuiWait).unwrap());
        }
        assert_eq!(registry.live_count(), 64);
        assert_eq!(registry.live_lease_count(), 32);
        for (id, lease) in ids.iter().copied().zip(leases) {
            assert_eq!(
                registry
                    .event_for_lease(lease, EventLeaseKind::GuiWait)
                    .unwrap(),
                id
            );
        }
    }

    #[test]
    fn stale_object_and_lease_ids_fail_after_slot_reuse() {
        let mut registry = EventObjectRegistry::new();
        let old = create(&mut registry, 1);
        let old_lease = registry
            .acquire_wait(old, EventLeaseKind::NativeWait)
            .unwrap();
        registry.request_delete(old).unwrap();
        assert!(registry
            .release_wait(old_lease, EventLeaseKind::NativeWait)
            .unwrap()
            .is_some());

        let new = create(&mut registry, 2);
        assert_ne!(old, new);
        assert_eq!(registry.snapshot(old), Err(EventObjectError::StaleObject));
        assert_eq!(
            registry.event_for_lease(old_lease, EventLeaseKind::NativeWait),
            Err(EventObjectError::StaleLease)
        );
    }

    #[test]
    fn operation_pins_local_and_projected_event_after_final_wait_release() {
        for local in [true, false] {
            let mut registry = EventObjectRegistry::new();
            let owner = if local {
                EventObjectOwner::provider(7, 3)
            } else {
                EventObjectOwner::new(42, 9)
            };
            let id = if local {
                registry.create_provider_local(owner, 11, 101).unwrap()
            } else {
                let id = registry.create(owner, 101).unwrap();
                registry.retain_pointer_or_install(id, 0xD000).unwrap();
                id
            };
            let wait = registry.acquire_wait(id, EventLeaseKind::ProviderWait).unwrap();
            let operation = registry.acquire_wait(id, EventLeaseKind::Operation).unwrap();
            assert_eq!(registry.request_delete(id), Ok(None));
            if !local {
                assert_eq!(registry.release_pointer_by_body(0xD000), Ok(None));
            }
            assert_eq!(
                registry.release_wait(wait, EventLeaseKind::ProviderWait),
                Ok(None)
            );
            let snapshot = registry.snapshot(id).unwrap();
            assert!(snapshot.delete_pending);
            assert_eq!(snapshot.operation_leases, 1);
            assert_eq!(snapshot.provider_wait_leases, 0);
            assert_eq!(snapshot.pointer_leases, 0);
            assert_eq!(snapshot.handle_leases, 0);
            assert_eq!(snapshot.signal_leases, 0);
            assert_eq!(registry.queued_signal_count(), 0);
            assert_eq!(registry.take_next_signal(), None);
            assert_eq!(registry.event_for_lease(operation, EventLeaseKind::Operation), Ok(id));

            let retired = registry.release_wait(operation, EventLeaseKind::Operation)
                .unwrap().unwrap();
            assert_eq!(retired.id, id);
            assert_eq!(retired.owner, owner);
            assert_eq!(retired.native_identity, 101);
            assert_eq!(registry.snapshot(id), Err(EventObjectError::StaleObject));
            assert_eq!(registry.live_lease_count(), 0);
            if local {
                assert_eq!(retired.provider_local_identity, Some(11));
                assert_eq!(registry.pending_provider_local_reclaim(owner, 11), Some(id));
            } else {
                assert_eq!(retired.provider_body, Some(0xD000));
                assert_eq!(registry.pending_provider_reclaim(), Some((id, 0xD000)));
            }
            assert_eq!(
                registry.release_wait(operation, EventLeaseKind::Operation),
                Err(EventObjectError::StaleLease)
            );
        }
    }

    #[test]
    fn operation_lease_rejects_wrong_kind_and_stale_generation_without_mutation() {
        let mut registry = EventObjectRegistry::new();
        let id = registry.create(EventObjectOwner::new(42, 9), 101).unwrap();
        let wait = registry.acquire_wait(id, EventLeaseKind::NativeWait).unwrap();
        let old = registry.acquire_wait(id, EventLeaseKind::Operation).unwrap();
        let snapshot = registry.snapshot(id).unwrap();
        for (lease, wrong_kind) in [
            (wait, EventLeaseKind::Operation),
            (old, EventLeaseKind::NativeWait),
            (old, EventLeaseKind::GuiWait),
            (old, EventLeaseKind::ProviderWait),
        ] {
            assert_eq!(
                registry.event_for_lease(lease, wrong_kind),
                Err(EventObjectError::WrongLeaseKind)
            );
            assert_eq!(registry.release_wait(lease, wrong_kind), Err(EventObjectError::WrongLeaseKind));
            assert_eq!(registry.snapshot(id), Ok(snapshot));
        }
        assert_eq!(registry.release_wait(old, EventLeaseKind::Operation), Ok(None));
        let current = registry.acquire_wait(id, EventLeaseKind::Operation).unwrap();
        assert_eq!(old.0.slot(), current.0.slot());
        assert_ne!(old.0.generation(), current.0.generation());
        let snapshot = registry.snapshot(id).unwrap();
        assert_eq!(
            registry.release_wait(old, EventLeaseKind::Operation),
            Err(EventObjectError::StaleLease)
        );
        assert_eq!(registry.snapshot(id), Ok(snapshot));
        assert_eq!(registry.release_wait(wait, EventLeaseKind::NativeWait), Ok(None));
        assert_eq!(registry.release_wait(current, EventLeaseKind::Operation), Ok(None));
        assert_eq!(registry.snapshot(id).unwrap().operation_leases, 0);
    }

    #[test]
    fn operation_leases_do_not_queue_coalesce_or_complete_pending_signals() {
        let mut registry = EventObjectRegistry::new();
        let id = registry.create(EventObjectOwner::new(42, 9), 101).unwrap();
        registry.queue_signal(id).unwrap();
        let slot = registry.event_slot(id).unwrap();
        let queued = registry.events[slot].signal;
        let sequence = registry.next_signal_sequence;
        let first = registry.acquire_wait(id, EventLeaseKind::Operation).unwrap();
        assert_eq!(registry.events[slot].signal, queued);
        assert_eq!(registry.next_signal_sequence, sequence);
        assert_eq!(registry.queued_signal_count(), 1);
        assert_eq!(registry.release_wait(first, EventLeaseKind::Operation), Ok(None));
        assert_eq!(registry.events[slot].signal, queued);
        assert_eq!(registry.next_signal_sequence, sequence);

        let signal = registry.take_next_signal().unwrap();
        assert_eq!(signal.id, id);
        let delivering = registry.events[slot].signal;
        let second = registry.acquire_wait(id, EventLeaseKind::Operation).unwrap();
        assert_eq!(registry.events[slot].signal, delivering);
        assert_eq!(registry.release_wait(second, EventLeaseKind::Operation), Ok(None));
        assert_eq!(registry.events[slot].signal, delivering);
        assert_eq!(registry.next_signal_sequence, sequence);
        assert_eq!(registry.complete_signal(id), Ok(None));
        assert_eq!(registry.snapshot(id).unwrap().signal_leases, 0);
    }

    #[test]
    fn every_lease_class_independently_defers_reclamation() {
        let mut registry = EventObjectRegistry::new();
        let id = create(&mut registry, 9);
        registry.install_provider_body(id, 0x9000).unwrap();
        registry.retain_handle(id).unwrap();
        registry.retain_pointer(id).unwrap();
        let native = registry
            .acquire_wait(id, EventLeaseKind::NativeWait)
            .unwrap();
        let gui = registry.acquire_wait(id, EventLeaseKind::GuiWait).unwrap();
        let provider = registry
            .acquire_wait(id, EventLeaseKind::ProviderWait)
            .unwrap();
        let operation = registry.acquire_wait(id, EventLeaseKind::Operation).unwrap();
        registry.queue_signal(id).unwrap();
        registry.request_delete(id).unwrap();

        assert!(registry.release_handle(id).unwrap().is_none());
        assert!(registry.release_pointer_by_body(0x9000).unwrap().is_none());
        assert!(registry
            .release_wait(native, EventLeaseKind::NativeWait)
            .unwrap()
            .is_none());
        assert!(registry
            .release_wait(gui, EventLeaseKind::GuiWait)
            .unwrap()
            .is_none());
        assert!(registry
            .release_wait(provider, EventLeaseKind::ProviderWait)
            .unwrap()
            .is_none());
        let pending = registry.take_next_signal().unwrap();
        assert_eq!(pending.id, id);
        assert!(registry.complete_signal(id).unwrap().is_none());
        let retired = registry
            .release_wait(operation, EventLeaseKind::Operation)
            .unwrap()
            .unwrap();
        assert_eq!(retired.provider_body, Some(0x9000));
        assert_eq!(retired.native_identity, 9);
    }

    #[test]
    fn duplicate_release_and_wrong_kind_are_rejected() {
        let mut registry = EventObjectRegistry::new();
        let id = create(&mut registry, 10);
        let lease = registry.acquire_wait(id, EventLeaseKind::GuiWait).unwrap();
        assert_eq!(
            registry.release_wait(lease, EventLeaseKind::NativeWait),
            Err(EventObjectError::WrongLeaseKind)
        );
        registry
            .release_wait(lease, EventLeaseKind::GuiWait)
            .unwrap();
        assert_eq!(
            registry.release_wait(lease, EventLeaseKind::GuiWait),
            Err(EventObjectError::StaleLease)
        );
        assert_eq!(
            registry.release_handle(id),
            Err(EventObjectError::StaleLease)
        );
    }

    #[test]
    fn provider_body_is_unique_and_reverse_resolves() {
        let mut registry = EventObjectRegistry::new();
        let a = create(&mut registry, 11);
        let b = create(&mut registry, 12);
        registry.install_provider_body(a, 0xA000).unwrap();
        assert_eq!(registry.id_for_provider_body(0xA000), Some(a));
        assert_eq!(
            registry.install_provider_body(b, 0xA000),
            Err(EventObjectError::ProviderBodyInUse)
        );
        assert_eq!(registry.provider_body(a), Ok(Some(0xA000)));
    }

    #[test]
    fn embedded_event_cannot_install_or_retain_a_projected_provider_body() {
        let mut registry = EventObjectRegistry::new();
        let provider = EventObjectOwner::provider(7, 3);
        let embedded = registry.create_provider_local(provider, 41, 11).unwrap();
        let before = registry.snapshot(embedded).unwrap();
        assert_eq!(
            registry.install_provider_body(embedded, 0x9000),
            Err(EventObjectError::InvalidProviderBody)
        );
        assert_eq!(
            registry.retain_pointer_or_install(embedded, 0x9000),
            Err(EventObjectError::InvalidProviderBody)
        );
        assert_eq!(registry.snapshot(embedded), Ok(before));
        assert_eq!(registry.provider_body(embedded), Ok(None));
        assert_eq!(registry.id_for_provider_body(0x9000), None);
        assert_eq!(registry.id_for_provider_local(provider, 41), Some(embedded));
        assert_eq!(registry.id_for_native(11), Some(embedded));
        assert_eq!(registry.live_lease_count(), 0);
        let process = create(&mut registry, 12);
        assert_eq!(
            registry.retain_pointer_or_install(process, 0x9000),
            Ok((0x9000, true))
        );
        assert_eq!(registry.id_for_provider_body(0x9000), Some(process));
    }

    #[test]
    fn embedded_projection_refusal_preserves_leases_signals_and_pending_retirement() {
        for delete_pending in [false, true] {
            let mut registry = EventObjectRegistry::new();
            let provider = EventObjectOwner::provider(7, 3);
            let embedded = registry.create_provider_local(provider, 41, 11).unwrap();
            registry.retain_handle(embedded).unwrap();
            let lease = registry.acquire_provider_local_wait(embedded, provider).unwrap();
            registry.queue_signal(embedded).unwrap();
            if delete_pending {
                assert_eq!(registry.request_delete(embedded), Ok(None));
            }
            let before = registry.snapshot(embedded).unwrap();
            assert_eq!(before.delete_pending, delete_pending);
            assert_eq!(before.handle_leases, 1);
            assert_eq!(before.provider_wait_leases, 1);
            assert_eq!(before.signal_leases, 1);
            for body in [0, 0x9000, u64::MAX] {
                assert_eq!(
                    registry.install_provider_body(embedded, body),
                    Err(EventObjectError::InvalidProviderBody)
                );
                assert_eq!(
                    registry.retain_pointer_or_install(embedded, body),
                    Err(EventObjectError::InvalidProviderBody)
                );
                assert_eq!(registry.snapshot(embedded), Ok(before));
            }
            assert_eq!(registry.live_lease_count(), 1);
            assert_eq!(registry.queued_signal_count(), 1);
            assert_eq!(
                registry.event_for_lease(lease, EventLeaseKind::ProviderWait),
                Ok(embedded)
            );
            assert_eq!(registry.pending_provider_local_reclaim(provider, 41), None);
            assert_eq!(registry.release_handle(embedded), Ok(None));
            assert_eq!(
                registry.release_wait(lease, EventLeaseKind::ProviderWait),
                Ok(None)
            );
            assert_eq!(registry.take_next_signal().unwrap().id, embedded);
            let retired = registry.complete_signal(embedded).unwrap();
            assert_eq!(retired.is_some(), delete_pending);
            if let Some(retired) = retired {
                assert_eq!(retired.provider_body, None);
                assert_eq!(retired.provider_local_identity, Some(41));
                assert_eq!(
                    registry.pending_provider_local_reclaim(provider, 41),
                    Some(embedded)
                );
            }
        }
    }

    #[test]
    fn process_projection_installation_and_existing_pointer_retention_still_work() {
        let mut registry = EventObjectRegistry::new();
        let process = create(&mut registry, 11);
        registry.retain_handle(process).unwrap();
        assert_eq!(registry.install_provider_body(process, 0x9000), Ok(()));
        assert_eq!(registry.install_provider_body(process, 0x9000), Ok(()));
        assert_eq!(
            registry.retain_pointer_or_install(process, 0xa000),
            Ok((0x9000, false))
        );
        assert_eq!(registry.retain_pointer(process), Ok(0x9000));
        let before = registry.snapshot(process).unwrap();
        assert_eq!(before.provider_local_identity, None);
        assert_eq!(before.provider_body, Some(0x9000));
        assert_eq!(before.pointer_leases, 2);
        assert_eq!(
            registry.install_provider_body(process, 0xa000),
            Err(EventObjectError::ProviderBodyInUse)
        );
        assert_eq!(registry.snapshot(process), Ok(before));
        assert_eq!(registry.id_for_provider_body(0xa000), None);
    }

    #[test]
    fn provider_local_identity_is_scoped_and_generation_fenced() {
        let mut registry = EventObjectRegistry::new();
        let first_owner = EventObjectOwner::provider(7, 1);
        let second_owner = EventObjectOwner::provider(8, 1);
        let first = registry
            .create_provider_local(first_owner, 11, 101)
            .unwrap();
        let second = registry
            .create_provider_local(second_owner, 11, 102)
            .unwrap();
        assert_eq!(registry.id_for_provider_local(first_owner, 11), Some(first));
        assert_eq!(
            registry.id_for_provider_local(second_owner, 11),
            Some(second)
        );
        assert_eq!(
            registry.create_provider_local(first_owner, 11, 103),
            Err(EventObjectError::ProviderIdentityInUse)
        );
        assert_eq!(
            registry.create_provider_local(EventObjectOwner::new(42, 1), 12, 104),
            Err(EventObjectError::InvalidOwner)
        );

        let lease = registry
            .acquire_wait(first, EventLeaseKind::ProviderWait)
            .unwrap();
        registry.request_delete(first).unwrap();
        assert!(registry.snapshot(first).unwrap().delete_pending);
        let retired = registry
            .release_wait(lease, EventLeaseKind::ProviderWait)
            .unwrap()
            .unwrap();
        assert_eq!(retired.provider_local_identity, Some(11));
        assert_eq!(registry.id_for_provider_local(first_owner, 11), None);
    }

    #[test]
    fn provider_local_wait_admission_retains_exact_event_until_release_and_reclaim() {
        let provider = EventObjectOwner::provider(7, 3);
        let mut registry = EventObjectRegistry::new();
        let id = registry.create_provider_local(provider, 11, 101).unwrap();
        let lease = registry.acquire_provider_local_wait(id, provider).unwrap();
        assert_eq!(registry.snapshot(id).unwrap().provider_wait_leases, 1);
        assert_eq!(registry.snapshot(id).unwrap().native_wait_leases, 0);
        assert_eq!(registry.snapshot(id).unwrap().gui_wait_leases, 0);
        assert_eq!(
            registry.event_for_lease(lease, EventLeaseKind::ProviderWait),
            Ok(id)
        );

        assert_eq!(registry.request_delete(id), Ok(None));
        let retained = registry.snapshot(id).unwrap();
        assert!(retained.delete_pending);
        assert_eq!(
            registry.acquire_provider_local_wait(id, provider),
            Err(EventObjectError::StaleObject)
        );
        assert_eq!(registry.snapshot(id), Ok(retained));
        assert_eq!(registry.live_lease_count(), 1);
        assert_eq!(
            registry.event_for_lease(lease, EventLeaseKind::ProviderWait),
            Ok(id)
        );

        let retired = registry
            .release_wait(lease, EventLeaseKind::ProviderWait)
            .unwrap()
            .unwrap();
        assert_eq!(retired.id, id);
        assert_eq!(retired.owner, provider);
        assert_eq!(retired.native_identity, 101);
        assert_eq!(retired.provider_local_identity, Some(11));
        assert_eq!(registry.live_lease_count(), 0);
        assert_eq!(registry.pending_provider_local_reclaim(provider, 11), Some(id));
        assert_eq!(
            registry.release_wait(lease, EventLeaseKind::ProviderWait),
            Err(EventObjectError::StaleLease)
        );
        assert_eq!(
            registry.acquire_provider_local_wait(id, provider),
            Err(EventObjectError::StaleObject)
        );

        let other = registry.create_provider_local(provider, 12, 102).unwrap();
        assert_ne!(id.0.slot(), other.0.slot());
        assert_eq!(
            registry.complete_provider_local_reclaim(id, provider, 12),
            Err(EventObjectError::InvalidProviderIdentity)
        );
        registry.complete_provider_local_reclaim(id, provider, 11).unwrap();
        let reused = registry.create_provider_local(provider, 13, 103).unwrap();
        assert_eq!(id.0.slot(), reused.0.slot());
        assert_ne!(id.0.generation(), reused.0.generation());
        let before = registry.snapshot(reused).unwrap();
        assert_eq!(
            registry.acquire_provider_local_wait(id, provider),
            Err(EventObjectError::StaleObject)
        );
        assert_eq!(registry.snapshot(reused), Ok(before));
        let new_lease = registry.acquire_provider_local_wait(reused, provider).unwrap();
        assert_ne!(new_lease, lease);
        assert_eq!(
            registry.release_wait(new_lease, EventLeaseKind::ProviderWait),
            Ok(None)
        );
    }

    #[test]
    fn provider_local_wait_refusals_preserve_objects_and_existing_leases() {
        let provider = EventObjectOwner::provider(7, 3);
        let process = EventObjectOwner::new(42, 9);
        let mut registry = EventObjectRegistry::new();
        let local = registry.create_provider_local(provider, 11, 101).unwrap();
        let nonlocal = registry.create(provider, 102).unwrap();
        let projected = registry.create(process, 103).unwrap();
        registry.retain_pointer_or_install(projected, 0xD000).unwrap();
        let held = registry.acquire_provider_local_wait(local, provider).unwrap();
        let snapshots = [local, nonlocal, projected].map(|id| registry.snapshot(id).unwrap());
        let lease_slots = registry.leases.len();

        for (id, owner, error) in [
            (local, process, EventObjectError::InvalidOwner),
            (local, EventObjectOwner::provider(0, 3), EventObjectError::InvalidOwner),
            (local, EventObjectOwner::provider(7, 0), EventObjectError::InvalidOwner),
            (local, EventObjectOwner::provider(8, 3), EventObjectError::InvalidOwner),
            (local, EventObjectOwner::provider(7, 4), EventObjectError::InvalidOwner),
            (nonlocal, provider, EventObjectError::InvalidProviderIdentity),
            (projected, provider, EventObjectError::InvalidOwner),
            (EventObjectId::NULL, provider, EventObjectError::StaleObject),
        ] {
            assert_eq!(registry.acquire_provider_local_wait(id, owner), Err(error));
            assert_eq!(registry.leases.len(), lease_slots);
            assert_eq!(registry.live_lease_count(), 1);
            for snapshot in snapshots {
                assert_eq!(registry.snapshot(snapshot.id), Ok(snapshot));
            }
            assert_eq!(
                registry.event_for_lease(held, EventLeaseKind::ProviderWait),
                Ok(local)
            );
        }
        assert_eq!(
            registry.release_wait(held, EventLeaseKind::ProviderWait),
            Ok(None)
        );
    }

    #[test]
    fn projected_process_wait_still_uses_retained_pointer_after_handle_deletion() {
        let provider = EventObjectOwner::provider(7, 3);
        let process = EventObjectOwner::new(42, 9);
        let mut registry = EventObjectRegistry::new();
        let id = registry.create(process, 101).unwrap();
        registry.retain_handle(id).unwrap();
        registry.retain_pointer_or_install(id, 0xD000).unwrap();
        assert_eq!(registry.request_delete(id), Ok(None));
        assert_eq!(registry.release_handle(id), Ok(None));
        assert!(registry.snapshot(id).unwrap().delete_pending);
        assert!(registry.snapshot(id).unwrap().authorizes_provider_wait(provider, process));
        assert_eq!(
            registry.acquire_provider_local_wait(id, provider),
            Err(EventObjectError::InvalidOwner)
        );
        let lease = registry.acquire_wait(id, EventLeaseKind::ProviderWait).unwrap();
        assert_eq!(registry.release_pointer_by_body(0xD000), Ok(None));
        let retired = registry
            .release_wait(lease, EventLeaseKind::ProviderWait)
            .unwrap()
            .unwrap();
        assert_eq!(retired.id, id);
        assert_eq!(retired.provider_body, Some(0xD000));
    }

    #[test]
    fn provider_wait_authority_accepts_exact_local_and_projected_events() {
        let provider = EventObjectOwner::provider(7, 3);
        let client = EventObjectOwner::new(42, 9);
        let mut registry = EventObjectRegistry::new();

        let local = registry.create_provider_local(provider, 11, 101).unwrap();
        assert!(registry
            .snapshot(local)
            .unwrap()
            .authorizes_provider_wait(provider, client));

        let projected = registry.create(client, 102).unwrap();
        registry
            .retain_pointer_or_install(projected, 0xD000)
            .unwrap();
        assert!(registry
            .snapshot(projected)
            .unwrap()
            .authorizes_provider_wait(provider, client));
    }

    #[test]
    fn provider_wait_authority_rejects_stale_cross_owner_and_unprojected_events() {
        let provider = EventObjectOwner::provider(7, 3);
        let client = EventObjectOwner::new(42, 9);
        let mut registry = EventObjectRegistry::new();

        let local = registry.create_provider_local(provider, 11, 101).unwrap();
        assert!(!registry.snapshot(local).unwrap().authorizes_provider_wait(
            EventObjectOwner::provider(7, 4),
            client,
        ));

        let projected = registry.create(client, 102).unwrap();
        assert!(!registry
            .snapshot(projected)
            .unwrap()
            .authorizes_provider_wait(provider, client));
        registry
            .retain_pointer_or_install(projected, 0xD000)
            .unwrap();
        assert!(!registry.snapshot(projected).unwrap().authorizes_provider_wait(
            provider,
            EventObjectOwner::new(42, 10),
        ));
        assert!(!registry.snapshot(projected).unwrap().authorizes_provider_wait(
            provider,
            EventObjectOwner::new(43, 9),
        ));
    }

    #[test]
    fn retired_provider_local_identity_fences_slot_reuse_until_exact_ack() {
        let mut registry = EventObjectRegistry::new();
        let owner = EventObjectOwner::provider(7, 2);
        let first = registry.create_provider_local(owner, 41, 101).unwrap();
        let retired = registry.request_delete(first).unwrap().unwrap();
        assert_eq!(
            registry.pending_provider_local_reclaim(owner, 41),
            Some(first)
        );

        let second = registry.create_provider_local(owner, 42, 102).unwrap();
        assert_ne!(first.0.slot(), second.0.slot());
        assert_eq!(
            registry.complete_provider_local_reclaim(first, owner, 99),
            Err(EventObjectError::InvalidProviderIdentity)
        );
        registry
            .complete_provider_local_reclaim(first, owner, 41)
            .unwrap();
        assert_eq!(registry.pending_provider_local_reclaim(owner, 41), None);

        let third = registry.create_provider_local(owner, 43, 103).unwrap();
        assert_eq!(third.0.slot(), first.0.slot());
        assert_ne!(third.0.generation(), retired.id.0.generation());
    }

    #[test]
    fn provider_body_install_and_pointer_retain_are_transactional() {
        let mut registry = EventObjectRegistry::new();
        let id = create(&mut registry, 13);
        assert_eq!(
            registry.retain_pointer_or_install(id, 0xD000),
            Ok((0xD000, true))
        );
        assert_eq!(
            registry.retain_pointer_or_install(id, 0xE000),
            Ok((0xD000, false))
        );
        assert_eq!(registry.snapshot(id).unwrap().pointer_leases, 2);
        assert_eq!(registry.provider_body(id), Ok(Some(0xD000)));
    }

    #[test]
    fn signals_coalesce_preserve_fifo_and_hold_lifetime_through_delivery() {
        let mut registry = EventObjectRegistry::new();
        let first = create(&mut registry, 20);
        let second = create(&mut registry, 21);
        assert_eq!(registry.queue_signal(first), Ok(SignalQueueResult::Queued));
        assert_eq!(
            registry.queue_signal(first),
            Ok(SignalQueueResult::Coalesced)
        );
        registry.queue_signal(second).unwrap();
        registry.request_delete(first).unwrap();

        assert_eq!(registry.take_next_signal().unwrap().id, first);
        assert_eq!(registry.snapshot(first).unwrap().signal_leases, 1);
        assert!(registry.complete_signal(first).unwrap().is_some());
        assert_eq!(registry.take_next_signal().unwrap().id, second);
        registry.complete_signal(second).unwrap();
    }

    #[test]
    fn signal_during_delivery_requeues_without_dropping_the_lease() {
        let mut registry = EventObjectRegistry::new();
        let id = create(&mut registry, 22);
        registry.queue_signal(id).unwrap();
        assert_eq!(registry.take_next_signal().unwrap().id, id);
        assert_eq!(registry.queue_signal(id), Ok(SignalQueueResult::Coalesced));
        assert_eq!(registry.complete_signal(id), Ok(None));
        assert_eq!(registry.snapshot(id).unwrap().signal_leases, 1);
        assert_eq!(registry.take_next_signal().unwrap().id, id);
        assert_eq!(registry.complete_signal(id), Ok(None));
        assert_eq!(registry.snapshot(id).unwrap().signal_leases, 0);
    }

    #[test]
    fn incomplete_delivery_requeues_without_releasing_the_signal_lease() {
        let mut registry = EventObjectRegistry::new();
        let id = create(&mut registry, 23);
        registry.queue_signal(id).unwrap();
        assert_eq!(registry.queued_signal_count(), 1);
        assert_eq!(registry.take_next_signal().unwrap().id, id);
        assert_eq!(registry.queued_signal_count(), 0);
        registry.retry_signal(id).unwrap();
        assert_eq!(registry.queued_signal_count(), 1);
        assert_eq!(registry.snapshot(id).unwrap().signal_leases, 1);
        assert_eq!(registry.take_next_signal().unwrap().id, id);
        registry.complete_signal(id).unwrap();
        assert_eq!(registry.snapshot(id).unwrap().signal_leases, 0);
    }

    #[test]
    fn provider_projection_catalog_distinguishes_local_and_projected_bodies() {
        let mut catalog = ProviderEventProjectionCatalog::new();
        let first = EventObjectId(ObjectId::new(Generation(1), 1));
        let second = EventObjectId(ObjectId::new(Generation(1), 2));
        catalog.reserve_one().unwrap();
        assert_eq!(catalog.register_reserved(0x1000, first), Ok(true));
        assert_eq!(catalog.register_reserved(0x1000, first), Ok(false));
        assert!(catalog.contains(0x1000));
        assert_eq!(catalog.identity(0x1000), Some(first));
        assert!(!catalog.contains(0x2000));
        assert_eq!(
            catalog.register_reserved(0x1000, second),
            Err(ProviderEventProjectionError::InvalidBody)
        );
        assert_eq!(
            catalog.register_reserved(0x2000, first),
            Err(ProviderEventProjectionError::InvalidBody)
        );
        assert_eq!(catalog.len(), 1);
        catalog.remove(0x1000).unwrap();
        assert!(catalog.is_empty());
        assert_eq!(
            catalog.remove(0x1000),
            Err(ProviderEventProjectionError::MissingBody)
        );
    }

    #[test]
    fn provider_projection_wait_lease_is_exact_and_single_use() {
        let mut catalog = ProviderEventProjectionCatalog::new();
        let id = EventObjectId(ObjectId::new(Generation(1), 1));
        catalog.reserve_one().unwrap();
        catalog.register_reserved(0x1000, id).unwrap();
        let (resolved, first) = catalog.acquire_wait(0x1000).unwrap().unwrap();
        let (_, second) = catalog.acquire_wait(0x1000).unwrap().unwrap();
        assert_eq!(resolved, id);
        assert_ne!(first, second);
        assert_eq!(catalog.acquire_wait(0x2000), Ok(None));
        assert_eq!(
            catalog.begin_reclaim(0x1000, id),
            Err(ProviderEventProjectionError::ActiveLeases)
        );
        assert_eq!(
            catalog.remove(0x1000),
            Err(ProviderEventProjectionError::ActiveLeases)
        );
        let mut mismatch = first;
        mismatch.id = EventObjectId(ObjectId::new(Generation(1), 2));
        assert_eq!(
            catalog.release_wait(mismatch),
            Err(ProviderEventProjectionError::StaleLease)
        );
        catalog.release_wait(first).unwrap();
        assert_eq!(
            catalog.release_wait(first),
            Err(ProviderEventProjectionError::StaleLease)
        );
        assert_eq!(
            catalog.begin_reclaim(0x1000, id),
            Err(ProviderEventProjectionError::ActiveLeases)
        );
        catalog.release_wait(second).unwrap();
        let reclaim = catalog.begin_reclaim(0x1000, id).unwrap();
        assert_eq!(
            catalog.acquire_wait(0x1000),
            Err(ProviderEventProjectionError::ReclaimPending)
        );
        assert_eq!(
            catalog.register_reserved(0x1000, id),
            Err(ProviderEventProjectionError::ReclaimPending)
        );
        catalog.remove_reclaimed(reclaim).unwrap();
        assert_eq!(catalog.len(), 0);
    }

    #[test]
    fn provider_projection_reclaim_rejects_mismatch_and_aba() {
        let mut catalog = ProviderEventProjectionCatalog::new();
        let first = EventObjectId(ObjectId::new(Generation(1), 1));
        let second = EventObjectId(ObjectId::new(Generation(2), 1));
        catalog.reserve_one().unwrap();
        catalog.register_reserved(0x1000, first).unwrap();
        assert_eq!(
            catalog.begin_reclaim(0x1000, second),
            Err(ProviderEventProjectionError::StaleProjection)
        );
        let old = catalog.begin_reclaim(0x1000, first).unwrap();
        assert_eq!(
            catalog.begin_reclaim(0x1000, first),
            Err(ProviderEventProjectionError::ReclaimPending)
        );
        catalog.remove_reclaimed(old).unwrap();
        catalog.register_reserved(0x1000, second).unwrap();
        assert_eq!(
            catalog.remove_reclaimed(old),
            Err(ProviderEventProjectionError::StaleProjection)
        );
        assert_eq!(catalog.identity(0x1000), Some(second));
        let new = catalog.begin_reclaim(0x1000, second).unwrap();
        catalog.remove_reclaimed(new).unwrap();
        catalog.register_reserved(0x1000, first).unwrap();
        assert_eq!(
            catalog.remove_reclaimed(old),
            Err(ProviderEventProjectionError::StaleProjection)
        );
        assert_eq!(catalog.identity(0x1000), Some(first));
    }

    #[test]
    fn owner_generation_and_native_identity_are_immutable() {
        let mut registry = EventObjectRegistry::new();
        let id = registry.create(owner(99), 0x55).unwrap();
        let snapshot = registry.snapshot(id).unwrap();
        assert_eq!(snapshot.owner, owner(99));
        assert_eq!(snapshot.native_identity, 0x55);
        assert_eq!(registry.id_for_native(0x55), Some(id));
        assert_eq!(
            registry.create(owner(100), 0x55),
            Err(EventObjectError::NativeIdentityInUse)
        );
    }

    #[test]
    fn invalid_creation_and_signal_completion_fail_closed() {
        let mut registry = EventObjectRegistry::new();
        assert_eq!(
            registry.create(EventObjectOwner::new(0, 1), 1),
            Err(EventObjectError::InvalidOwner)
        );
        assert_eq!(
            registry.create(owner(1), 0),
            Err(EventObjectError::InvalidNativeIdentity)
        );
        let id = create(&mut registry, 30);
        assert_eq!(
            registry.complete_signal(id),
            Err(EventObjectError::SignalNotDelivering)
        );
    }

    #[test]
    fn retired_provider_body_blocks_slot_reuse_until_exact_reclaim_ack() {
        let mut registry = EventObjectRegistry::new();
        let old = create(&mut registry, 70);
        registry.install_provider_body(old, 0x7000).unwrap();
        registry.retain_pointer(old).unwrap();
        registry.request_delete(old).unwrap();
        let retired = registry.release_pointer_by_body(0x7000).unwrap().unwrap();
        assert_eq!(registry.pending_provider_reclaim(), Some((old, 0x7000)));

        let next = create(&mut registry, 71);
        assert_ne!(old.0.slot(), next.0.slot());
        assert_eq!(
            registry.complete_provider_reclaim(old, 0x7100),
            Err(EventObjectError::InvalidProviderBody)
        );
        registry.complete_provider_reclaim(old, 0x7000).unwrap();
        assert_eq!(registry.pending_provider_reclaim(), None);
        let reused = create(&mut registry, 72);
        assert_eq!(old.0.slot(), reused.0.slot());
        assert_ne!(old.0.generation(), reused.0.generation());
        assert_eq!(retired.provider_body, Some(0x7000));
    }

    #[test]
    fn pending_reclaim_finds_exact_body_behind_another_domain_tombstone() {
        let mut registry = EventObjectRegistry::new();
        let foreign = create(&mut registry, 73);
        registry.install_provider_body(foreign, 0x7300).unwrap();
        registry.retain_pointer(foreign).unwrap();
        registry.request_delete(foreign).unwrap();
        registry.release_pointer_by_body(0x7300).unwrap();

        let local = create(&mut registry, 74);
        registry.install_provider_body(local, 0x7400).unwrap();
        registry.retain_pointer(local).unwrap();
        registry.request_delete(local).unwrap();
        registry.release_pointer_by_body(0x7400).unwrap();

        assert_eq!(registry.pending_provider_reclaim(), Some((foreign, 0x7300)));
        assert_eq!(registry.pending_provider_reclaim_for_body(0x7400), Some(local));
        assert_eq!(registry.pending_provider_reclaim_for_body(0x7301), None);
        registry.complete_provider_reclaim(local, 0x7400).unwrap();
        assert_eq!(registry.pending_provider_reclaim(), Some((foreign, 0x7300)));
    }

    #[test]
    fn projected_pointer_and_native_handle_share_one_event_state() {
        let mut registry = EventObjectRegistry::new();
        let mut events = crate::EventStore::new();
        events.initialize(0x7600, crate::EventKind::Synchronization, false);
        let id = create(&mut registry, 0x7600);
        registry.install_provider_body(id, 0x7700).unwrap();
        assert_eq!(registry.projected_ready(0x7700, &events), Some(false));

        // A native handle set must make the projected pointer wait-ready.
        assert_eq!(events.set_existing(0x7600), Some(false));
        assert_eq!(registry.projected_ready(0x7700, &events), Some(true));
        assert_eq!(registry.projected_consume(0x7700, &mut events), Some(true));
        assert_eq!(events.query_existing(0x7600),
            Some((crate::EventKind::Synchronization, false)));

        // A projected pointer set must be visible through the native handle.
        assert_eq!(registry.projected_set(0x7700, &mut events), Some(false));
        assert_eq!(events.query_existing(0x7600),
            Some((crate::EventKind::Synchronization, true)));
        assert_eq!(registry.projected_ready(0x7701, &events), None);
    }

    #[test]
    fn one_system_event_retains_independent_native_driver_projection_leases() {
        let mut registry = EventObjectRegistry::new();
        let id = create(&mut registry, 0x7800);
        registry.retain_handle(id).unwrap();
        registry.retain_external_pointer(id).unwrap(); // driver domain A
        registry.retain_external_pointer(id).unwrap(); // driver domain B
        registry.request_delete(id).unwrap();
        registry.release_handle(id).unwrap();
        assert_eq!(registry.snapshot(id).unwrap().pointer_leases, 2);
        assert_eq!(registry.release_external_pointer(id).unwrap(), None);
        assert_eq!(registry.snapshot(id).unwrap().pointer_leases, 1);
        assert!(registry.release_external_pointer(id).unwrap().is_some());
        assert!(registry.snapshot(id).is_err());
    }

    #[test]
    fn process_local_handles_hold_independent_registry_leases() {
        let mut processes = nt_process::ProcessManager::new();
        let owner_pid = processes.create_process("owner.exe", None, None);
        let duplicate_pid = processes.create_process("duplicate.exe", Some(owner_pid), None);
        let mut registry = EventObjectRegistry::new();
        let id = registry
            .create(EventObjectOwner::new(owner_pid as u64, 1), 81)
            .unwrap();

        registry.retain_handle(id).unwrap();
        let owner_handle = processes
            .insert_handle(owner_pid, nt_process::HandleObject::Event(id.0), 0x1f0003)
            .unwrap();
        let object = processes.lookup_handle(owner_pid, owner_handle).unwrap();
        registry.retain_handle(id).unwrap();
        let duplicate_handle = processes
            .insert_handle(duplicate_pid, object, 0x100000)
            .unwrap();
        assert_eq!(registry.snapshot(id).unwrap().handle_leases, 2);

        let closed = processes
            .take_handle_for_close(owner_pid, owner_handle)
            .unwrap();
        assert_eq!(closed, nt_process::HandleObject::Event(id.0));
        assert!(registry.release_handle(id).unwrap().is_none());
        assert_eq!(registry.snapshot(id).unwrap().handle_leases, 1);

        let closed = processes
            .take_handle_for_close(duplicate_pid, duplicate_handle)
            .unwrap();
        assert_eq!(closed, nt_process::HandleObject::Event(id.0));
        assert!(registry.release_handle(id).unwrap().is_none());
        assert_eq!(registry.snapshot(id).unwrap().handle_leases, 0);
        assert_eq!(
            registry
                .request_delete(id)
                .unwrap()
                .unwrap()
                .native_identity,
            81
        );
    }

    #[test]
    fn provider_wait_wire_identity_conversion_is_checked() {
        let id = EventObjectId::from_wire_parts(7, 3).unwrap();
        assert_eq!(id.0.slot(), 6);
        assert_eq!(id.0.generation(), Generation(3));
        assert_eq!(EventObjectId::from_wire_parts(0, 3), None);
        assert_eq!(EventObjectId::from_wire_parts(7, 0), None);
        assert_eq!(
            EventObjectId::from_wire_parts(7, u64::from(u32::MAX) + 1),
            None
        );
        assert_eq!(EventObjectId::from_wire_parts((1u64 << 40) + 1, 3), None);
    }
}
