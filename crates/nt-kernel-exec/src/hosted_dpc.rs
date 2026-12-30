//! Generation-fenced ownership for hosted `KDPC` projections.
//!
//! Driver memory contains the Windows-visible `KDPC`, but root owns inserted state and dispatch
//! order. A projection may be reinitialized only while idle, and every reuse receives a fresh
//! generation so an old queue or completion token cannot target the replacement object.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDpcOwner {
    pub domain_id: u64,
    pub domain_cookie: u64,
    pub lane_generation: u64,
}

impl HostedDpcOwner {
    pub const fn new(domain_id: u64, domain_cookie: u64, lane_generation: u64) -> Option<Self> {
        if domain_id == 0 || domain_cookie == 0 || lane_generation == 0 {
            None
        } else {
            Some(Self {
                domain_id,
                domain_cookie,
                lane_generation,
            })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDpcIdentity {
    pub owner: HostedDpcOwner,
    pub dpc_token: u64,
    pub generation: u64,
}

impl HostedDpcIdentity {
    pub const fn new(owner: HostedDpcOwner, dpc_token: u64, generation: u64) -> Option<Self> {
        if dpc_token == 0 || generation == 0 {
            None
        } else {
            Some(Self {
                owner,
                dpc_token,
                generation,
            })
        }
    }
}

/// Exact device projection that authorized a DPC insertion. The generation comes from the
/// root-owned device pointer registration, not from provider memory or a numeric capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDpcResourceIdentity {
    pub device_id: u64,
    pub domain_id: u64,
    pub domain_cookie: u64,
    pub binding_generation: u64,
}

impl HostedDpcResourceIdentity {
    pub const fn new(
        device_id: u64,
        domain_id: u64,
        domain_cookie: u64,
        binding_generation: u64,
    ) -> Option<Self> {
        if device_id == 0 || domain_id == 0 || domain_cookie == 0 || binding_generation == 0 {
            None
        } else {
            Some(Self {
                device_id,
                domain_id,
                domain_cookie,
                binding_generation,
            })
        }
    }

    pub const fn belongs_to(self, owner: HostedDpcOwner) -> bool {
        self.domain_id == owner.domain_id && self.domain_cookie == owner.domain_cookie
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDpcActivation {
    pub identity: HostedDpcIdentity,
    pub resource: Option<HostedDpcResourceIdentity>,
    pub sequence: u64,
    pub routine: u64,
    pub deferred_context: u64,
    pub system_argument1: u64,
    pub system_argument2: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedDpcQueueResult {
    Queued(HostedDpcIdentity),
    AlreadyQueued(HostedDpcIdentity),
}

/// WDK `KDPC_IMPORTANCE`. ReactOS places High at the head of the normal DPC list;
/// the other three values join its tail in insertion order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum HostedDpcImportance {
    Low = 0,
    Medium = 1,
    High = 2,
    MediumHigh = 3,
}

impl HostedDpcImportance {
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Low),
            1 => Some(Self::Medium),
            2 => Some(Self::High),
            3 => Some(Self::MediumHigh),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostedDpcSnapshot {
    pub identity: HostedDpcIdentity,
    pub routine: u64,
    pub deferred_context: u64,
    pub queued: bool,
    pub in_flight: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedDpcError {
    InvalidIdentity,
    NotRegistered,
    Busy,
    StaleActivation,
    GenerationExhausted,
    SequenceExhausted,
    OutOfMemory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDpcQueued {
    sequence: u64,
    resource: Option<HostedDpcResourceIdentity>,
    importance: HostedDpcImportance,
    argument1: u64,
    argument2: u64,
}

struct HostedDpcRecord {
    identity: HostedDpcIdentity,
    live: bool,
    routine: u64,
    deferred_context: u64,
    queued: Option<HostedDpcQueued>,
    in_flight: Option<HostedDpcQueued>,
}

pub struct HostedDpcTable {
    records: Vec<HostedDpcRecord>,
    next_generation: u64,
    next_sequence: u64,
}

impl Default for HostedDpcTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HostedDpcTable {
    pub const fn new() -> Self {
        Self {
            records: Vec::new(),
            next_generation: 1,
            next_sequence: 1,
        }
    }

    fn identity_valid(identity: HostedDpcIdentity) -> bool {
        HostedDpcOwner::new(
            identity.owner.domain_id,
            identity.owner.domain_cookie,
            identity.owner.lane_generation,
        ) == Some(identity.owner)
            && HostedDpcIdentity::new(identity.owner, identity.dpc_token, identity.generation)
                == Some(identity)
    }

    fn record_index(&self, identity: HostedDpcIdentity) -> Result<usize, HostedDpcError> {
        if !Self::identity_valid(identity) {
            return Err(HostedDpcError::InvalidIdentity);
        }
        self.records
            .iter()
            .position(|record| record.live && record.identity == identity)
            .ok_or(HostedDpcError::NotRegistered)
    }

    fn allocate_generation(&mut self) -> Result<u64, HostedDpcError> {
        let generation = self.next_generation;
        self.next_generation = generation
            .checked_add(1)
            .ok_or(HostedDpcError::GenerationExhausted)?;
        Ok(generation)
    }

    pub fn register(
        &mut self,
        owner: HostedDpcOwner,
        dpc_token: u64,
        routine: u64,
        deferred_context: u64,
    ) -> Result<HostedDpcIdentity, HostedDpcError> {
        if HostedDpcOwner::new(owner.domain_id, owner.domain_cookie, owner.lane_generation)
            != Some(owner)
            || dpc_token == 0
            || routine == 0
        {
            return Err(HostedDpcError::InvalidIdentity);
        }
        if let Some(index) = self.records.iter().position(|record| {
            record.live && record.identity.owner == owner && record.identity.dpc_token == dpc_token
        }) {
            let record = &self.records[index];
            if record.routine == routine && record.deferred_context == deferred_context {
                return Ok(record.identity);
            }
            if record.queued.is_some() || record.in_flight.is_some() {
                return Err(HostedDpcError::Busy);
            }
            let generation = self.allocate_generation()?;
            let identity = HostedDpcIdentity::new(owner, dpc_token, generation)
                .ok_or(HostedDpcError::InvalidIdentity)?;
            let record = &mut self.records[index];
            record.identity = identity;
            record.routine = routine;
            record.deferred_context = deferred_context;
            return Ok(identity);
        }

        let generation = self.allocate_generation()?;
        let identity = HostedDpcIdentity::new(owner, dpc_token, generation)
            .ok_or(HostedDpcError::InvalidIdentity)?;
        let replacement = HostedDpcRecord {
            identity,
            live: true,
            routine,
            deferred_context,
            queued: None,
            in_flight: None,
        };
        if let Some(record) = self.records.iter_mut().find(|record| !record.live) {
            *record = replacement;
        } else {
            self.records
                .try_reserve(1)
                .map_err(|_| HostedDpcError::OutOfMemory)?;
            self.records.push(replacement);
        }
        Ok(identity)
    }

    pub fn queue(
        &mut self,
        identity: HostedDpcIdentity,
        argument1: u64,
        argument2: u64,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        self.queue_with_importance(identity, argument1, argument2, HostedDpcImportance::Medium)
    }

    pub fn queue_with_importance(
        &mut self,
        identity: HostedDpcIdentity,
        argument1: u64,
        argument2: u64,
        importance: HostedDpcImportance,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        self.queue_with_resource_and_importance(identity, argument1, argument2, None, importance)
    }

    pub fn queue_with_resource(
        &mut self,
        identity: HostedDpcIdentity,
        argument1: u64,
        argument2: u64,
        resource: HostedDpcResourceIdentity,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        self.queue_with_resource_and_importance(
            identity,
            argument1,
            argument2,
            Some(resource),
            HostedDpcImportance::Medium,
        )
    }

    pub fn queue_with_resource_and_importance(
        &mut self,
        identity: HostedDpcIdentity,
        argument1: u64,
        argument2: u64,
        resource: Option<HostedDpcResourceIdentity>,
        importance: HostedDpcImportance,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        let index = self.record_index(identity)?;
        if resource.is_some_and(|resource| {
            HostedDpcResourceIdentity::new(
                resource.device_id,
                resource.domain_id,
                resource.domain_cookie,
                resource.binding_generation,
            ) != Some(resource)
                || !resource.belongs_to(identity.owner)
        }) {
            return Err(HostedDpcError::InvalidIdentity);
        }
        if self.records[index].queued.is_some() {
            return Ok(HostedDpcQueueResult::AlreadyQueued(identity));
        }
        let sequence = self.next_sequence;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or(HostedDpcError::SequenceExhausted)?;
        self.records[index].queued = Some(HostedDpcQueued {
            sequence,
            resource,
            importance,
            argument1,
            argument2,
        });
        self.next_sequence = next_sequence;
        Ok(HostedDpcQueueResult::Queued(identity))
    }

    pub fn register_and_queue(
        &mut self,
        owner: HostedDpcOwner,
        dpc_token: u64,
        routine: u64,
        deferred_context: u64,
        argument1: u64,
        argument2: u64,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        self.register_and_queue_with_importance(
            owner, dpc_token, routine, deferred_context, argument1, argument2,
            HostedDpcImportance::Medium,
        )
    }

    pub fn register_and_queue_with_importance(
        &mut self,
        owner: HostedDpcOwner,
        dpc_token: u64,
        routine: u64,
        deferred_context: u64,
        argument1: u64,
        argument2: u64,
        importance: HostedDpcImportance,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        self.register_and_queue_with_resource_and_importance(
            owner,
            dpc_token,
            routine,
            deferred_context,
            argument1,
            argument2,
            None,
            importance,
        )
    }

    pub fn register_and_queue_with_resource_and_importance(
        &mut self,
        owner: HostedDpcOwner,
        dpc_token: u64,
        routine: u64,
        deferred_context: u64,
        argument1: u64,
        argument2: u64,
        resource: Option<HostedDpcResourceIdentity>,
        importance: HostedDpcImportance,
    ) -> Result<HostedDpcQueueResult, HostedDpcError> {
        let identity = self.register(owner, dpc_token, routine, deferred_context)?;
        self.queue_with_resource_and_importance(
            identity, argument1, argument2, resource, importance,
        )
    }

    pub fn remove(&mut self, identity: HostedDpcIdentity) -> Result<bool, HostedDpcError> {
        let index = self.record_index(identity)?;
        if self.records[index].queued.take().is_some() {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Remove the currently registered queue entry for this exact owner and provider KDPC.
    /// The generation is discovered in the root-owned table, never trusted from provider memory.
    pub fn remove_registered(
        &mut self,
        owner: HostedDpcOwner,
        dpc_token: u64,
    ) -> Result<bool, HostedDpcError> {
        if HostedDpcOwner::new(owner.domain_id, owner.domain_cookie, owner.lane_generation)
            != Some(owner)
            || dpc_token == 0
        {
            return Err(HostedDpcError::InvalidIdentity);
        }
        let identity = self.records.iter()
            .find(|record| record.live && record.identity.owner == owner && record.identity.dpc_token == dpc_token)
            .map(|record| record.identity)
            .ok_or(HostedDpcError::NotRegistered)?;
        self.remove(identity)
    }

    /// Inspect a provider KDPC without trusting a projected generation or touching queue state.
    pub fn snapshot_registered(
        &self,
        owner: HostedDpcOwner,
        dpc_token: u64,
    ) -> Result<Option<HostedDpcSnapshot>, HostedDpcError> {
        if HostedDpcOwner::new(owner.domain_id, owner.domain_cookie, owner.lane_generation)
            != Some(owner)
            || dpc_token == 0
        {
            return Err(HostedDpcError::InvalidIdentity);
        }
        let Some(identity) = self.records.iter()
            .find(|record| record.live && record.identity.owner == owner && record.identity.dpc_token == dpc_token)
            .map(|record| record.identity)
        else {
            return Ok(None);
        };
        self.snapshot(identity).map(Some)
    }

    fn next_index(&self, owner: HostedDpcOwner) -> Option<usize> {
        self.records
            .iter()
            .enumerate()
            .filter_map(|(index, record)| {
                record
                    .queued
                    .filter(|_| {
                        record.live && record.identity.owner == owner && record.in_flight.is_none()
                    })
                    .map(|queued| {
                        let order = if queued.importance == HostedDpcImportance::High {
                            (0, u64::MAX - queued.sequence)
                        } else {
                            (1, queued.sequence)
                        };
                        (index, order)
                    })
            })
            .min_by_key(|(_, order)| *order)
            .map(|(index, _)| index)
    }

    /// The DPC that `begin_next` would start.
    pub fn next(&self, owner: HostedDpcOwner) -> Option<HostedDpcIdentity> {
        self.next_index(owner).map(|index| self.records[index].identity)
    }

    pub fn begin_next(
        &mut self,
        owner: HostedDpcOwner,
    ) -> Result<Option<HostedDpcActivation>, HostedDpcError> {
        if HostedDpcOwner::new(owner.domain_id, owner.domain_cookie, owner.lane_generation)
            != Some(owner)
        {
            return Err(HostedDpcError::InvalidIdentity);
        }
        let Some(index) = self.next_index(owner) else {
            return Ok(None);
        };
        let record = &mut self.records[index];
        if record.in_flight.is_some() {
            return Err(HostedDpcError::Busy);
        }
        let queued = record
            .queued
            .take()
            .ok_or(HostedDpcError::StaleActivation)?;
        record.in_flight = Some(queued);
        Ok(Some(HostedDpcActivation {
            identity: record.identity,
            resource: queued.resource,
            sequence: queued.sequence,
            routine: record.routine,
            deferred_context: record.deferred_context,
            system_argument1: queued.argument1,
            system_argument2: queued.argument2,
        }))
    }

    /// Authenticate the exact entered DPC before a retained root service resumes.
    pub fn owns_activation(&self, activation: HostedDpcActivation) -> bool {
        self.record_index(activation.identity).ok().is_some_and(|index| {
            let record = &self.records[index];
            record.live
                && record.routine == activation.routine
                && record.deferred_context == activation.deferred_context
                && record.in_flight.is_some_and(|queued| {
                    queued.sequence == activation.sequence
                        && queued.resource == activation.resource
                        && queued.argument1 == activation.system_argument1
                        && queued.argument2 == activation.system_argument2
                })
        })
    }

    pub fn complete(&mut self, activation: HostedDpcActivation) -> Result<(), HostedDpcError> {
        let index = self.record_index(activation.identity)?;
        let record = &mut self.records[index];
        if record.in_flight.map(|queued| (queued.sequence, queued.resource))
            != Some((activation.sequence, activation.resource))
        {
            return Err(HostedDpcError::StaleActivation);
        }
        record.in_flight = None;
        Ok(())
    }

    pub fn abort(&mut self, activation: HostedDpcActivation) -> Result<(), HostedDpcError> {
        let index = self.record_index(activation.identity)?;
        let record = &mut self.records[index];
        if record.in_flight.map(|queued| (queued.sequence, queued.resource))
            != Some((activation.sequence, activation.resource))
            || record.queued.is_some()
        {
            return Err(HostedDpcError::StaleActivation);
        }
        record.queued = record.in_flight.take();
        Ok(())
    }

    pub fn retire(&mut self, identity: HostedDpcIdentity) -> Result<(), HostedDpcError> {
        let index = self.record_index(identity)?;
        if self.records[index].queued.is_some() || self.records[index].in_flight.is_some() {
            return Err(HostedDpcError::Busy);
        }
        self.records[index].live = false;
        Ok(())
    }

    pub fn has_owner(&self, owner: HostedDpcOwner) -> bool {
        self.records
            .iter()
            .any(|record| record.live && record.identity.owner == owner)
    }

    pub fn queued_count(&self, owner: HostedDpcOwner) -> usize {
        self.records
            .iter()
            .filter(|record| {
                record.live && record.identity.owner == owner && record.queued.is_some()
            })
            .count()
    }

    pub fn has_queued(&self) -> bool {
        self.records
            .iter()
            .any(|record| record.live && record.queued.is_some())
    }

    pub fn owner_pending(&self, owner: HostedDpcOwner) -> bool {
        self.records.iter().any(|record| {
            record.live
                && record.identity.owner == owner
                && (record.queued.is_some() || record.in_flight.is_some())
        })
    }

    pub fn retire_owner(&mut self, owner: HostedDpcOwner) -> Result<usize, HostedDpcError> {
        if HostedDpcOwner::new(owner.domain_id, owner.domain_cookie, owner.lane_generation)
            != Some(owner)
        {
            return Err(HostedDpcError::InvalidIdentity);
        }
        if self.records.iter().any(|record| {
            record.live
                && record.identity.owner == owner
                && (record.queued.is_some() || record.in_flight.is_some())
        }) {
            return Err(HostedDpcError::Busy);
        }
        let mut retired = 0usize;
        for record in &mut self.records {
            if record.live && record.identity.owner == owner {
                record.live = false;
                retired += 1;
            }
        }
        Ok(retired)
    }

    pub fn snapshot(
        &self,
        identity: HostedDpcIdentity,
    ) -> Result<HostedDpcSnapshot, HostedDpcError> {
        let record = &self.records[self.record_index(identity)?];
        Ok(HostedDpcSnapshot {
            identity,
            routine: record.routine,
            deferred_context: record.deferred_context,
            queued: record.queued.is_some(),
            in_flight: record.in_flight.is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(id: u64) -> HostedDpcOwner {
        HostedDpcOwner::new(id, id + 1, id + 2).unwrap()
    }

    fn resource(owner: HostedDpcOwner, device_id: u64, generation: u64) -> HostedDpcResourceIdentity {
        HostedDpcResourceIdentity::new(
            device_id,
            owner.domain_id,
            owner.domain_cookie,
            generation,
        )
        .unwrap()
    }

    #[test]
    fn queued_dpcs_retain_distinct_device_bindings_through_activation() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let first = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let second = table.register(lane, 0x1001, 0x2001, 0).unwrap();
        let first_resource = resource(lane, 41, 3);
        let second_resource = resource(lane, 42, 4);
        table.queue_with_resource(first, 1, 2, first_resource).unwrap();
        table.queue_with_resource(second, 3, 4, second_resource).unwrap();

        let first_activation = table.begin_next(lane).unwrap().unwrap();
        assert_eq!(first_activation.identity, first);
        assert_eq!(first_activation.resource, Some(first_resource));
        assert_eq!(
            table.complete(HostedDpcActivation {
                resource: Some(second_resource),
                ..first_activation
            }),
            Err(HostedDpcError::StaleActivation)
        );
        table.complete(first_activation).unwrap();
        let second_activation = table.begin_next(lane).unwrap().unwrap();
        assert_eq!(second_activation.identity, second);
        assert_eq!(second_activation.resource, Some(second_resource));
    }

    #[test]
    fn duplicate_queue_preserves_first_resource_and_abort_restores_it() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let identity = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let original = resource(lane, 41, 3);
        table.queue_with_resource(identity, 11, 13, original).unwrap();
        assert_eq!(
            table.queue_with_resource(identity, 17, 19, resource(lane, 42, 4)),
            Ok(HostedDpcQueueResult::AlreadyQueued(identity))
        );
        let activation = table.begin_next(lane).unwrap().unwrap();
        assert_eq!(activation.resource, Some(original));
        assert_eq!(activation.system_argument1, 11);
        table.abort(activation).unwrap();
        assert_eq!(table.begin_next(lane), Ok(Some(activation)));
    }

    #[test]
    fn resource_domain_and_reused_binding_generation_are_exact() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let identity = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let stale_binding = resource(lane, 41, 3);
        let other_domain_binding = resource(owner(9), 41, 3);
        assert_eq!(
            table.queue_with_resource(identity, 0, 0, other_domain_binding),
            Err(HostedDpcError::InvalidIdentity)
        );
        assert_eq!(table.queued_count(lane), 0);
        table.queue_with_resource(identity, 0, 0, stale_binding).unwrap();
        let old_activation = table.begin_next(lane).unwrap().unwrap();
        table.complete(old_activation).unwrap();
        table.retire(identity).unwrap();

        let replacement = table.register(lane, 0x1000, 0x2001, 0).unwrap();
        let current_binding = resource(lane, 41, 4);
        assert_ne!(replacement.generation, identity.generation);
        assert_ne!(current_binding, stale_binding);
        assert_eq!(
            table.queue_with_resource(identity, 0, 0, stale_binding),
            Err(HostedDpcError::NotRegistered)
        );
        table.queue_with_resource(replacement, 0, 0, current_binding).unwrap();
        let new_activation = table.begin_next(lane).unwrap().unwrap();
        assert_eq!(new_activation.resource, Some(current_binding));
    }

    #[test]
    fn queue_is_exact_and_duplicate_insert_is_false_semantics() {
        let mut table = HostedDpcTable::new();
        let identity = table.register(owner(7), 0x1000, 0x2000, 0x3000).unwrap();
        assert_eq!(
            table.queue(identity, 11, 13),
            Ok(HostedDpcQueueResult::Queued(identity))
        );
        assert_eq!(
            table.queue(identity, 17, 19),
            Ok(HostedDpcQueueResult::AlreadyQueued(identity))
        );
        let activation = table.begin_next(owner(7)).unwrap().unwrap();
        assert_eq!(activation.system_argument1, 11);
        assert_eq!(activation.system_argument2, 13);
        assert!(table.snapshot(identity).unwrap().in_flight);
        table.complete(activation).unwrap();
        assert!(!table.snapshot(identity).unwrap().queued);
    }

    #[test]
    fn clear_inserted_before_callback_allows_requeue_during_dispatch() {
        let mut table = HostedDpcTable::new();
        let identity = table.register(owner(7), 0x1000, 0x2000, 0).unwrap();
        table.queue(identity, 0, 0).unwrap();
        let activation = table.begin_next(owner(7)).unwrap().unwrap();
        assert_eq!(
            table.queue(identity, 1, 2),
            Ok(HostedDpcQueueResult::Queued(identity))
        );
        table.complete(activation).unwrap();
        assert_eq!(
            table.queue(identity, 3, 4),
            Ok(HostedDpcQueueResult::AlreadyQueued(identity))
        );
    }

    #[test]
    fn abort_restores_the_exact_activation_for_retry() {
        let mut table = HostedDpcTable::new();
        let owner = owner(73);
        let identity = table.register(owner, 0x1000, 0x2000, 0x3000).unwrap();
        table.queue(identity, 0x44, 0x55).unwrap();
        let activation = table.begin_next(owner).unwrap().unwrap();

        table.abort(activation).unwrap();

        assert_eq!(table.begin_next(owner), Ok(Some(activation)));
    }

    #[test]
    fn retained_activation_requires_its_exact_in_flight_owner() {
        let mut table = HostedDpcTable::new();
        let active_owner = owner(73);
        let identity = table.register(active_owner, 0x1000, 0x2000, 0x3000).unwrap();
        table.queue(identity, 0x44, 0x55).unwrap();
        let activation = table.begin_next(active_owner).unwrap().unwrap();
        assert!(table.owns_activation(activation));
        assert!(!table.owns_activation(HostedDpcActivation {
            sequence: activation.sequence + 1, ..activation
        }));
        assert!(!table.owns_activation(HostedDpcActivation {
            identity: HostedDpcIdentity { owner: owner(74), ..identity }, ..activation
        }));
        table.complete(activation).unwrap();
        assert!(!table.owns_activation(activation));
    }

    #[test]
    fn reinitialization_and_slot_reuse_change_generation() {
        let mut table = HostedDpcTable::new();
        let first = table.register(owner(7), 0x1000, 0x2000, 0).unwrap();
        assert_eq!(table.register(owner(7), 0x1000, 0x2000, 0), Ok(first));
        let replacement = table.register(owner(7), 0x1000, 0x2001, 1).unwrap();
        assert_ne!(replacement.generation, first.generation);
        assert_eq!(table.queue(first, 0, 0), Err(HostedDpcError::NotRegistered));
        table.retire(replacement).unwrap();
        let reused = table.register(owner(9), 0x1000, 0x3000, 0).unwrap();
        assert_ne!(reused.generation, replacement.generation);
        assert_eq!(table.records.len(), 1);
    }

    #[test]
    fn queued_projection_cannot_be_reinitialized_or_retired() {
        let mut table = HostedDpcTable::new();
        let identity = table.register(owner(7), 0x1000, 0x2000, 0).unwrap();
        table.queue(identity, 0, 0).unwrap();
        assert_eq!(
            table.register(owner(7), 0x1000, 0x2001, 0),
            Err(HostedDpcError::Busy)
        );
        assert_eq!(table.retire(identity), Err(HostedDpcError::Busy));
        assert!(table.remove(identity).unwrap());
        table.retire(identity).unwrap();
    }

    #[test]
    fn fifo_is_per_owner_and_completion_is_generation_fenced() {
        let mut table = HostedDpcTable::new();
        let a = table.register(owner(7), 0x1000, 0x2000, 0).unwrap();
        let b = table.register(owner(7), 0x1001, 0x2001, 0).unwrap();
        let other = table.register(owner(9), 0x1000, 0x3000, 0).unwrap();
        table.queue(a, 1, 0).unwrap();
        table.queue(other, 2, 0).unwrap();
        table.queue(b, 3, 0).unwrap();
        assert_eq!(table.begin_next(owner(7)).unwrap().unwrap().identity, a);
        assert_eq!(table.begin_next(owner(9)).unwrap().unwrap().identity, other);
        let activation = table.begin_next(owner(7)).unwrap().unwrap();
        assert_eq!(activation.identity, b);
        assert_eq!(
            table.complete(HostedDpcActivation {
                sequence: activation.sequence + 1,
                ..activation
            }),
            Err(HostedDpcError::StaleActivation)
        );
        table.complete(activation).unwrap();
    }

    #[test]
    fn owner_retirement_requires_an_idle_exact_lane_generation() {
        let mut table = HostedDpcTable::new();
        let first_owner = owner(7);
        let next_owner = HostedDpcOwner::new(
            first_owner.domain_id,
            first_owner.domain_cookie,
            first_owner.lane_generation + 1,
        )
        .unwrap();
        let identity = table.register(first_owner, 0x1000, 0x2000, 0).unwrap();
        assert!(table.has_owner(first_owner));
        assert!(!table.has_owner(next_owner));
        table.queue(identity, 0, 0).unwrap();
        assert_eq!(table.queued_count(first_owner), 1);
        assert_eq!(table.retire_owner(first_owner), Err(HostedDpcError::Busy));
        assert!(table.remove(identity).unwrap());
        assert_eq!(table.queued_count(first_owner), 0);
        assert_eq!(table.retire_owner(first_owner), Ok(1));
        assert!(!table.has_owner(first_owner));
    }

    #[test]
    fn remove_registered_dpc_checks_owner_and_current_generation() {
        let mut table = HostedDpcTable::new();
        let first_owner = owner(7);
        let other_owner = owner(9);
        let identity = table.register(first_owner, 0x1000, 0x2000, 0x3000).unwrap();
        table.queue(identity, 0, 0).unwrap();
        assert_eq!(table.remove_registered(other_owner, 0x1000), Err(HostedDpcError::NotRegistered));
        assert!(table.snapshot(identity).unwrap().queued);
        assert_eq!(table.remove_registered(first_owner, 0x1000), Ok(true));
        assert_eq!(table.remove_registered(first_owner, 0x1000), Ok(false));
        let replacement = table.register(first_owner, 0x1000, 0x2001, 0x3000).unwrap();
        assert_ne!(replacement.generation, identity.generation);
        table.queue(replacement, 1, 2).unwrap();
        assert_eq!(table.remove(identity), Err(HostedDpcError::NotRegistered));
        assert_eq!(table.remove_registered(first_owner, 0x1000), Ok(true));
    }

    #[test]
    fn high_importance_preempts_at_head_without_crossing_owner_or_generation() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let normal = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let high_older = table.register(lane, 0x1001, 0x2001, 0).unwrap();
        let high_newer = table.register(lane, 0x1002, 0x2002, 0).unwrap();
        let other = table.register(owner(9), 0x1000, 0x3000, 0).unwrap();
        table.queue(normal, 0, 0).unwrap();
        table.queue(other, 0, 0).unwrap();
        table
            .queue_with_importance(high_older, 0, 0, HostedDpcImportance::High)
            .unwrap();
        table
            .queue_with_importance(high_newer, 0, 0, HostedDpcImportance::High)
            .unwrap();
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, high_newer);
        assert_eq!(table.begin_next(owner(9)).unwrap().unwrap().identity, other);
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, high_older);
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, normal);
        assert_eq!(
            table.queue(high_older, 0, 0),
            Ok(HostedDpcQueueResult::Queued(high_older))
        );
        assert_eq!(table.retire(high_older), Err(HostedDpcError::Busy));
    }

    #[test]
    fn importance_is_captured_at_insertion_and_reuse_is_generation_fenced() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let first = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let second = table.register(lane, 0x1001, 0x2001, 0).unwrap();
        table.queue(first, 0, 0).unwrap();
        table
            .queue_with_importance(second, 0, 0, HostedDpcImportance::High)
            .unwrap();
        assert_eq!(
            table.queue_with_importance(second, 1, 2, HostedDpcImportance::Medium),
            Ok(HostedDpcQueueResult::AlreadyQueued(second))
        );
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, second);
        assert!(table.remove(first).unwrap());
        let replacement = table.register(lane, 0x1000, 0x2002, 0).unwrap();
        assert_ne!(first.generation, replacement.generation);
        assert_eq!(
            table.queue_with_importance(first, 0, 0, HostedDpcImportance::High),
            Err(HostedDpcError::NotRegistered)
        );
        table.queue(replacement, 0, 0).unwrap();
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, replacement);
    }

    #[test]
    fn aborted_high_importance_activation_keeps_its_original_order() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let high = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let normal = table.register(lane, 0x1001, 0x2001, 0).unwrap();
        table
            .queue_with_importance(high, 4, 5, HostedDpcImportance::High)
            .unwrap();
        let activation = table.begin_next(lane).unwrap().unwrap();
        table.queue(normal, 6, 7).unwrap();
        table.abort(activation).unwrap();
        assert_eq!(table.begin_next(lane), Ok(Some(activation)));
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, normal);
    }

    #[test]
    fn medium_high_remains_in_tail_order_and_invalid_raw_importance_is_rejected() {
        let mut table = HostedDpcTable::new();
        let lane = owner(7);
        let low = table.register(lane, 0x1000, 0x2000, 0).unwrap();
        let medium_high = table.register(lane, 0x1001, 0x2001, 0).unwrap();
        table
            .queue_with_importance(low, 0, 0, HostedDpcImportance::Low)
            .unwrap();
        table
            .queue_with_importance(medium_high, 0, 0, HostedDpcImportance::MediumHigh)
            .unwrap();
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, low);
        assert_eq!(table.begin_next(lane).unwrap().unwrap().identity, medium_high);
        assert_eq!(HostedDpcImportance::from_raw(4), None);
    }
}
