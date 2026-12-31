#![no_std]

extern crate alloc;

use alloc::vec::Vec;

mod add_device_child_wait;
mod add_device_root_policy;
mod add_device_selection;
mod add_device_start_prerequisite;
pub mod image_closure;
mod parked_turn_call;
mod parked_turn_wake;
pub mod preload_catalog;
mod start_device_admission;
pub use add_device_child_wait::{AddDeviceChildAction, AddDeviceChildWait};
pub use add_device_root_policy::{
    parked_add_device_disposition, parked_add_device_turn_action, root_add_device_stop_action,
    FailedAddDevice, ParkedAddDeviceDisposition, ParkedAddDeviceReadiness,
    ParkedAddDeviceTurnAction, RootAddDeviceStop, RootAddDeviceStopAction, CM_PROB_FAILED_ADD,
    DN_HAS_PROBLEM, STATUS_UNSUCCESSFUL, UNCERTAIN_ADD_DEVICE,
};
pub use add_device_selection::{
    select_add_device_row, AddDeviceReadiness, AddDeviceSelection, AddDeviceSelectionEvidence,
    AwaitingBusPdo,
};
pub use add_device_start_prerequisite::{
    select_add_device_start_prerequisite, select_exact_running_start_parent,
    select_running_lane_start_parent, select_running_start_after_cross_lane_defer,
    AddDeviceStartPrerequisite, RefusalOffer, RefusedFileChild, RetainedRefusal,
    RetainedStartPrerequisite, StartChildCandidate,
};
pub use parked_turn_call::{parked_turn_call, ParkedTurn, ParkedTurnCall};
pub use parked_turn_wake::{
    local_child_identity, parked_turn_wake, turn_wake_honoured, wake_record_consulted,
    DueOwnerGuard, LocalChildInputs, ParkedReceive, ParkedTurnState, ParkedTurnWake, ParkedWait,
    ReadyNow, RootHold, TurnWake, WakeEpochs, WakeSource,
};
pub use start_device_admission::{start_device_admission, StartDeviceAdmission};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchToken {
    driver_id: u64,
    devnode_index: usize,
}

impl DispatchToken {
    pub const fn driver_id(self) -> u64 {
        self.driver_id
    }

    pub const fn devnode_index(self) -> usize {
        self.devnode_index
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchPhase {
    Ready,
    Dispatching { devnode_index: usize },
    Awaiting { devnode_index: usize, irp_id: u64 },
    Complete,
    OwnershipLost { status: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchError {
    Complete,
    OwnershipLost,
    WrongPhase,
    WrongDriver,
    WrongDevnode,
    WrongIrp,
    InvalidIrp,
}

/// Pure coordinator for a serialized multi-devnode driver START batch.
///
/// The caller owns dispatch, completion observation, reports, and transport. This type only
/// enforces that a devnode is dispatched once, an exact pending IRP is observed once, and later
/// devnodes cannot pass an unfinished or indeterminate predecessor. A devnode that was never
/// entered is no predecessor: the caller may bring a later one forward past it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverStartBatch {
    driver_id: u64,
    devnode_count: usize,
    /// Devnode indices in dispatch order; those before `cursor` are finished.
    order: Vec<usize>,
    cursor: usize,
    phase: BatchPhase,
}

impl DriverStartBatch {
    pub fn new(driver_id: u64, devnode_count: usize) -> Self {
        Self::new_without(driver_id, devnode_count, |_| false)
    }

    /// A batch that leaves out the devnodes that run already. The others keep their indices.
    pub fn new_without(
        driver_id: u64,
        devnode_count: usize,
        running: impl Fn(usize) -> bool,
    ) -> Self {
        let order: Vec<usize> = (0..devnode_count)
            .filter(|&index| !running(index))
            .collect();
        Self {
            driver_id,
            devnode_count,
            cursor: 0,
            phase: if order.is_empty() {
                BatchPhase::Complete
            } else {
                BatchPhase::Ready
            },
            order,
        }
    }

    pub const fn driver_id(&self) -> u64 {
        self.driver_id
    }

    pub fn devnode_count(&self) -> usize {
        self.devnode_count
    }

    /// The devnode at the cursor, or `devnode_count()` once every devnode is finished.
    pub fn next_devnode(&self) -> usize {
        self.order
            .get(self.cursor)
            .copied()
            .unwrap_or(self.devnode_count)
    }

    /// The first unentered devnode that may enter AddDevice now, or the one at the cursor with
    /// what it waits for. `None` unless the batch stands at an unentered devnode.
    pub fn next_admissible(
        &self,
        readiness: impl Fn(usize) -> AddDeviceReadiness,
    ) -> Option<(usize, AddDeviceReadiness)> {
        if self.phase != BatchPhase::Ready {
            return None;
        }
        let unentered = &self.order[self.cursor..];
        unentered
            .iter()
            .map(|&devnode| (devnode, readiness(devnode)))
            .find(|&(_, readiness)| readiness == AddDeviceReadiness::Ready)
            .or_else(|| {
                unentered
                    .first()
                    .map(|&devnode| (devnode, readiness(devnode)))
            })
    }

    /// Place one unentered devnode at the cursor. The others keep their order behind it.
    pub fn bring_forward(&mut self, devnode_index: usize) -> Result<(), BatchError> {
        match self.phase {
            BatchPhase::Ready => {}
            BatchPhase::Complete => return Err(BatchError::Complete),
            BatchPhase::OwnershipLost { .. } => return Err(BatchError::OwnershipLost),
            _ => return Err(BatchError::WrongPhase),
        }
        let unentered = &mut self.order[self.cursor..];
        let position = unentered
            .iter()
            .position(|&devnode| devnode == devnode_index)
            .ok_or(BatchError::WrongDevnode)?;
        unentered[..=position].rotate_right(1);
        Ok(())
    }

    pub const fn phase(&self) -> BatchPhase {
        self.phase
    }

    pub fn begin_next(&mut self) -> Result<DispatchToken, BatchError> {
        match self.phase {
            BatchPhase::Ready if self.cursor < self.order.len() => {
                let devnode_index = self.next_devnode();
                let token = DispatchToken {
                    driver_id: self.driver_id,
                    devnode_index,
                };
                self.phase = BatchPhase::Dispatching { devnode_index };
                Ok(token)
            }
            BatchPhase::Complete => Err(BatchError::Complete),
            BatchPhase::OwnershipLost { .. } => Err(BatchError::OwnershipLost),
            _ => Err(BatchError::WrongPhase),
        }
    }

    pub fn dispatch_terminal(&mut self, token: DispatchToken) -> Result<(), BatchError> {
        self.validate_dispatch(token)?;
        self.advance_terminal();
        Ok(())
    }

    pub fn dispatch_pending(
        &mut self,
        token: DispatchToken,
        irp_id: u64,
    ) -> Result<(), BatchError> {
        if irp_id == 0 {
            return Err(BatchError::InvalidIrp);
        }
        self.validate_dispatch(token)?;
        self.phase = BatchPhase::Awaiting {
            devnode_index: token.devnode_index,
            irp_id,
        };
        Ok(())
    }

    pub fn observe_terminal(&mut self, irp_id: u64) -> Result<(), BatchError> {
        self.validate_observation(irp_id)?;
        self.advance_terminal();
        Ok(())
    }

    pub fn observe_indeterminate(&mut self, irp_id: u64) -> Result<(), BatchError> {
        self.validate_observation(irp_id)?;
        self.phase = BatchPhase::Complete;
        Ok(())
    }

    pub fn stop(&mut self) -> Result<(), BatchError> {
        match self.phase {
            BatchPhase::Ready | BatchPhase::Complete => {
                self.phase = BatchPhase::Complete;
                Ok(())
            }
            BatchPhase::OwnershipLost { .. } => Err(BatchError::OwnershipLost),
            _ => Err(BatchError::WrongPhase),
        }
    }

    /// The devnode at the cursor entered AddDevice, and that effect is now uncertain. The
    /// batch keeps its cursor and never dispatches, completes or replays it again.
    pub fn fail_entered_add_device(&mut self, status: u32) -> Result<(), BatchError> {
        match self.phase {
            BatchPhase::Ready if self.cursor < self.order.len() => {
                self.phase = BatchPhase::OwnershipLost { status };
                Ok(())
            }
            BatchPhase::Complete => Err(BatchError::Complete),
            BatchPhase::OwnershipLost { .. } => Err(BatchError::OwnershipLost),
            _ => Err(BatchError::WrongPhase),
        }
    }

    pub fn lose_ownership(&mut self, irp_id: u64, status: u32) -> Result<(), BatchError> {
        self.validate_observation(irp_id)?;
        self.phase = BatchPhase::OwnershipLost { status };
        Ok(())
    }

    fn validate_dispatch(&self, token: DispatchToken) -> Result<(), BatchError> {
        if token.driver_id != self.driver_id {
            return Err(BatchError::WrongDriver);
        }
        if token.devnode_index != self.next_devnode() {
            return Err(BatchError::WrongDevnode);
        }
        match self.phase {
            BatchPhase::Dispatching { devnode_index } if devnode_index == token.devnode_index => {
                Ok(())
            }
            _ => Err(BatchError::WrongPhase),
        }
    }

    fn validate_observation(&self, irp_id: u64) -> Result<(), BatchError> {
        match self.phase {
            BatchPhase::Awaiting {
                devnode_index,
                irp_id: expected,
            } if devnode_index == self.next_devnode() && expected == irp_id => Ok(()),
            BatchPhase::Awaiting { .. } => Err(BatchError::WrongIrp),
            BatchPhase::Complete => Err(BatchError::Complete),
            BatchPhase::OwnershipLost { .. } => Err(BatchError::OwnershipLost),
            _ => Err(BatchError::WrongPhase),
        }
    }

    fn advance_terminal(&mut self) {
        self.cursor += 1;
        self.phase = if self.cursor == self.order.len() {
            BatchPhase::Complete
        } else {
            BatchPhase::Ready
        };
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingStartIdentity {
    pub irp_id: u64,
    pub devnode_id: u64,
    pub devnode_generation: u64,
    pub dispatch_generation: u64,
    pub pdo_device_id: u64,
    pub fdo_device_id: u64,
    pub origin_driver_id: u64,
    pub completion_driver_id: u64,
    pub completion_device_id: u64,
}

impl PendingStartIdentity {
    const fn is_valid(self) -> bool {
        self.irp_id != 0
            && self.devnode_id != 0
            && self.devnode_generation != 0
            && self.dispatch_generation != 0
            && self.pdo_device_id != 0
            && self.fdo_device_id != 0
            && self.origin_driver_id != 0
            && self.completion_driver_id != 0
            && self.completion_device_id != 0
    }
}

const PROOF_RETURNED_PENDING: u8 = 1 << 0;
const PROOF_COMPLETION_IDENTITY: u8 = 1 << 1;
const PROOF_LIFECYCLE_COMMITTED: u8 = 1 << 2;
const PROOF_IRP_ACKNOWLEDGED: u8 = 1 << 3;
const PROOF_IRP_RETIRED: u8 = 1 << 4;
const PROOF_PUBLICATION_COMMITTED: u8 = 1 << 5;
const PROOF_OBSERVED: u8 = 1 << 6;
pub const PENDING_START_PROOF_COMPLETE_MASK: u8 = PROOF_RETURNED_PENDING
    | PROOF_COMPLETION_IDENTITY
    | PROOF_LIFECYCLE_COMMITTED
    | PROOF_IRP_ACKNOWLEDGED
    | PROOF_IRP_RETIRED
    | PROOF_PUBLICATION_COMMITTED
    | PROOF_OBSERVED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingStartProofError {
    InvalidIdentity,
    WrongStage,
    Duplicate,
    AllocationFailed,
}

/// Ordered proof state for one START IRP that genuinely returned `STATUS_PENDING`.
///
/// Runtime owners advance this tracker only after the corresponding external operation succeeds.
/// The tracker deliberately knows nothing about services or image names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingStartProofTracker {
    identity: PendingStartIdentity,
    terminal_status: Option<i32>,
    stages: u8,
}

impl PendingStartProofTracker {
    pub fn returned_pending(
        identity: PendingStartIdentity,
    ) -> Result<Self, PendingStartProofError> {
        if !identity.is_valid() {
            return Err(PendingStartProofError::InvalidIdentity);
        }
        Ok(Self {
            identity,
            terminal_status: None,
            stages: PROOF_RETURNED_PENDING,
        })
    }

    pub const fn identity(&self) -> PendingStartIdentity {
        self.identity
    }

    pub const fn stage_mask(&self) -> u8 {
        self.stages
    }

    pub fn completion_identity_validated(&mut self) -> Result<(), PendingStartProofError> {
        self.advance(PROOF_RETURNED_PENDING, PROOF_COMPLETION_IDENTITY)
    }

    pub fn lifecycle_committed(
        &mut self,
        terminal_status: i32,
    ) -> Result<(), PendingStartProofError> {
        if self.terminal_status.is_some() {
            return Err(PendingStartProofError::WrongStage);
        }
        self.advance(
            PROOF_RETURNED_PENDING | PROOF_COMPLETION_IDENTITY,
            PROOF_LIFECYCLE_COMMITTED,
        )?;
        self.terminal_status = Some(terminal_status);
        Ok(())
    }

    pub fn irp_acknowledged(&mut self) -> Result<(), PendingStartProofError> {
        self.advance(
            PROOF_RETURNED_PENDING | PROOF_COMPLETION_IDENTITY | PROOF_LIFECYCLE_COMMITTED,
            PROOF_IRP_ACKNOWLEDGED,
        )
    }

    pub fn irp_retired(&mut self) -> Result<(), PendingStartProofError> {
        self.advance(
            PROOF_RETURNED_PENDING
                | PROOF_COMPLETION_IDENTITY
                | PROOF_LIFECYCLE_COMMITTED
                | PROOF_IRP_ACKNOWLEDGED,
            PROOF_IRP_RETIRED,
        )
    }

    pub fn publication_committed(&mut self) -> Result<(), PendingStartProofError> {
        self.advance(
            PROOF_RETURNED_PENDING
                | PROOF_COMPLETION_IDENTITY
                | PROOF_LIFECYCLE_COMMITTED
                | PROOF_IRP_ACKNOWLEDGED
                | PROOF_IRP_RETIRED,
            PROOF_PUBLICATION_COMMITTED,
        )
    }

    pub fn terminal_proof(&self) -> Result<PendingStartTerminalProof, PendingStartProofError> {
        let required = PENDING_START_PROOF_COMPLETE_MASK & !PROOF_OBSERVED;
        if self.stages != required {
            return Err(PendingStartProofError::WrongStage);
        }
        Ok(PendingStartTerminalProof {
            identity: self.identity,
            terminal_status: self
                .terminal_status
                .ok_or(PendingStartProofError::WrongStage)?,
            stages: self.stages | PROOF_OBSERVED,
        })
    }

    fn advance(&mut self, required: u8, stage: u8) -> Result<(), PendingStartProofError> {
        if self.stages != required || self.stages & stage != 0 {
            return Err(PendingStartProofError::WrongStage);
        }
        self.stages |= stage;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingStartTerminalProof {
    identity: PendingStartIdentity,
    terminal_status: i32,
    stages: u8,
}

impl PendingStartTerminalProof {
    pub const fn identity(self) -> PendingStartIdentity {
        self.identity
    }

    pub const fn terminal_status(self) -> i32 {
        self.terminal_status
    }

    pub const fn stage_mask(self) -> u8 {
        self.stages
    }

    pub const fn is_complete(self) -> bool {
        self.stages == PENDING_START_PROOF_COMPLETE_MASK
    }
}

/// Immutable terminal rows for pending STARTs that reached exact observation.
#[derive(Default)]
pub struct PendingStartProofLedger {
    rows: Vec<PendingStartTerminalProof>,
}

impl PendingStartProofLedger {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    pub fn publish(
        &mut self,
        proof: PendingStartTerminalProof,
    ) -> Result<(), PendingStartProofError> {
        if !proof.is_complete() {
            return Err(PendingStartProofError::WrongStage);
        }
        let identity = proof.identity();
        if self.rows.iter().any(|row| {
            let current = row.identity();
            current.irp_id == identity.irp_id
                || (current.devnode_id == identity.devnode_id
                    && current.devnode_generation == identity.devnode_generation
                    && current.dispatch_generation == identity.dispatch_generation)
        }) {
            return Err(PendingStartProofError::Duplicate);
        }
        self.rows
            .try_reserve(1)
            .map_err(|_| PendingStartProofError::AllocationFailed)?;
        self.rows.push(proof);
        Ok(())
    }

    pub fn rows(&self) -> &[PendingStartTerminalProof] {
        self.rows.as_slice()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingOperationReservation {
    slot: usize,
    generation: u64,
}

impl PendingOperationReservation {
    /// Stable table slot reserved for the continuation. Neither diagnostic accessor can forge a
    /// reservation; table access still requires the opaque value with its private fields.
    pub const fn slot(self) -> usize {
        self.slot
    }

    /// Read-only generation for correlating native diagnostics. The opaque reservation is
    /// still required to access or settle the row; this number grants no authority.
    pub const fn diagnostic_generation(self) -> u64 {
        self.generation
    }
}

/// A boot controller's exact reserved START may advance through its initial relations while
/// sibling STARTs wait for the native disk route those relations must prove and publish.
pub fn boot_start_admitted(
    candidate: PendingOperationReservation,
    storage_owner: Option<PendingOperationReservation>,
    native_route_published: bool,
) -> bool {
    native_route_published || storage_owner.is_none_or(|owner| owner == candidate)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingOperationTableError {
    Full,
    StaleReservation,
    MissingOwner,
}

enum Slot<T> {
    Empty { generation: u64 },
    Reserved { generation: u64 },
    Occupied { generation: u64, value: T },
}

/// Generation-exact publication table for pending continuations.
///
/// Growth occurs only in `reserve`, so callers can establish storage before driver side effects.
pub struct PendingOperationTable<T> {
    slots: Vec<Slot<T>>,
}

impl<T> PendingOperationTable<T> {
    pub fn with_capacity(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots.push(Slot::Empty { generation: 0 });
        }
        Self { slots }
    }

    pub fn is_empty(&self) -> bool {
        self.slots
            .iter()
            .all(|slot| matches!(slot, Slot::Empty { .. }))
    }

    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn allocation_capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub fn reserve(&mut self) -> Result<PendingOperationReservation, PendingOperationTableError> {
        let available = self.slots.iter().enumerate().find_map(|(slot, entry)| {
            if let Slot::Empty { generation } = entry {
                Some((slot, generation.wrapping_add(1).max(1)))
            } else {
                None
            }
        });
        let (slot, generation) = if let Some(available) = available {
            available
        } else {
            self.slots
                .try_reserve(1)
                .map_err(|_| PendingOperationTableError::Full)?;
            let slot = self.slots.len();
            self.slots.push(Slot::Empty { generation: 0 });
            (slot, 1)
        };
        self.slots[slot] = Slot::Reserved { generation };
        Ok(PendingOperationReservation { slot, generation })
    }

    pub fn cancel(
        &mut self,
        reservation: PendingOperationReservation,
    ) -> Result<(), PendingOperationTableError> {
        match self.slots.get(reservation.slot) {
            Some(Slot::Reserved { generation }) if *generation == reservation.generation => {
                self.slots[reservation.slot] = Slot::Empty {
                    generation: reservation.generation,
                };
                Ok(())
            }
            _ => Err(PendingOperationTableError::StaleReservation),
        }
    }

    /// Publish a value that is safe to drop on refusal. Entered native owners must use
    /// [`Self::publish_retained`] so a stale reservation returns their move-only state.
    pub fn publish(
        &mut self,
        reservation: PendingOperationReservation,
        value: T,
    ) -> Result<usize, PendingOperationTableError> {
        self.publish_retained(reservation, value)
            .map_err(|(error, _value)| error)
    }

    /// Publish an exact pre-entry reservation without dropping an entered native owner if
    /// its slot was unexpectedly refused. The caller must keep the returned value fenced.
    pub fn publish_retained(
        &mut self,
        reservation: PendingOperationReservation,
        value: T,
    ) -> Result<usize, (PendingOperationTableError, T)> {
        match self.slots.get(reservation.slot) {
            Some(Slot::Reserved { generation }) if *generation == reservation.generation => {
                self.slots[reservation.slot] = Slot::Occupied {
                    generation: reservation.generation,
                    value,
                };
                Ok(reservation.slot)
            }
            _ => Err((PendingOperationTableError::StaleReservation, value)),
        }
    }

    /// Move an owner out of caller-held storage only after the exact reservation is proven.
    /// Refusal leaves `owner` in place, avoiding a large by-value error path for native rows.
    pub fn publish_from(
        &mut self,
        reservation: PendingOperationReservation,
        owner: &mut Option<T>,
    ) -> Result<usize, PendingOperationTableError> {
        match self.slots.get(reservation.slot) {
            Some(Slot::Reserved { generation }) if *generation == reservation.generation => {}
            _ => return Err(PendingOperationTableError::StaleReservation),
        }
        let value = owner
            .take()
            .ok_or(PendingOperationTableError::MissingOwner)?;
        self.slots[reservation.slot] = Slot::Occupied {
            generation: reservation.generation,
            value,
        };
        Ok(reservation.slot)
    }

    pub fn get(&self, slot: usize) -> Option<&T> {
        match self.slots.get(slot) {
            Some(Slot::Occupied { value, .. }) => Some(value),
            _ => None,
        }
    }

    /// Read only the owner published under this exact slot generation.
    pub fn get_exact(&self, reservation: PendingOperationReservation) -> Option<&T> {
        match self.slots.get(reservation.slot) {
            Some(Slot::Occupied { generation, value }) if *generation == reservation.generation => {
                Some(value)
            }
            _ => None,
        }
    }

    pub fn get_mut(&mut self, slot: usize) -> Option<&mut T> {
        match self.slots.get_mut(slot) {
            Some(Slot::Occupied { value, .. }) => Some(value),
            _ => None,
        }
    }

    pub fn occupied_slots(&self) -> impl Iterator<Item = usize> + '_ {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(slot, entry)| matches!(entry, Slot::Occupied { .. }).then_some(slot))
    }

    pub fn take(&mut self, slot: usize) -> Option<T> {
        let entry = self.slots.get_mut(slot)?;
        let generation = match entry {
            Slot::Occupied { generation, .. } => *generation,
            _ => return None,
        };
        let old = core::mem::replace(entry, Slot::Empty { generation });
        match old {
            Slot::Occupied { value, .. } => Some(value),
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn boot_storage_relation_precedes_unrelated_start() {
        let mut pending = super::PendingOperationTable::<()>::with_capacity(2);
        let storage = pending.reserve().unwrap();
        let graphics = pending.reserve().unwrap();
        assert!(super::boot_start_admitted(storage, Some(storage), false));
        assert!(!super::boot_start_admitted(graphics, Some(storage), false));
        assert!(super::boot_start_admitted(graphics, Some(storage), true));
    }
    use super::*;

    #[test]
    fn reservation_exposes_only_its_stable_owner_slot() {
        let mut table = PendingOperationTable::<u32>::with_capacity(2);
        let first = table.reserve().unwrap();
        let second = table.reserve().unwrap();
        assert_eq!(first.slot(), 0);
        assert_eq!(second.slot(), 1);
        table.cancel(first).unwrap();
        let replacement = table.reserve().unwrap();
        assert_eq!(replacement.slot(), 0);
        assert_ne!(replacement, first);
    }

    #[test]
    fn exact_occupied_reservation_survives_slot_reuse_without_confusing_owners() {
        let mut table = PendingOperationTable::<u32>::with_capacity(2);
        let retired = table.reserve().unwrap();
        let predecessor = table.reserve().unwrap();
        table.publish(predecessor, 29).unwrap();
        table.cancel(retired).unwrap();
        let child = table.reserve().unwrap();
        assert!(child.slot() < predecessor.slot());
        assert_eq!(table.get_exact(predecessor), Some(&29));
        assert_eq!(table.get_exact(child), None);
        table.publish(child, 30).unwrap();
        assert_eq!(table.get_exact(retired), None);
        assert_eq!(table.get_exact(child), Some(&30));
        assert_eq!(table.get_exact(predecessor), Some(&29));
    }

    #[test]
    fn serializes_multiple_pending_devnodes() {
        let mut batch = DriverStartBatch::new(7, 3);
        let first = batch.begin_next().unwrap();
        batch.dispatch_pending(first, 101).unwrap();
        assert_eq!(batch.begin_next(), Err(BatchError::WrongPhase));
        assert_eq!(batch.observe_terminal(999), Err(BatchError::WrongIrp));
        batch.observe_terminal(101).unwrap();

        let second = batch.begin_next().unwrap();
        assert_eq!(second.devnode_index(), 1);
        batch.dispatch_terminal(second).unwrap();

        let third = batch.begin_next().unwrap();
        batch.dispatch_pending(third, 303).unwrap();
        assert_eq!(batch.observe_terminal(101), Err(BatchError::WrongIrp));
        batch.observe_terminal(303).unwrap();
        assert_eq!(batch.phase(), BatchPhase::Complete);
        assert_eq!(batch.next_devnode(), 3);
    }

    #[test]
    fn ownership_loss_is_a_permanent_barrier() {
        let mut batch = DriverStartBatch::new(9, 2);
        let token = batch.begin_next().unwrap();
        batch.dispatch_pending(token, 44).unwrap();
        batch.lose_ownership(44, 0xc000_0001).unwrap();
        assert_eq!(
            batch.phase(),
            BatchPhase::OwnershipLost {
                status: 0xc000_0001
            }
        );
        assert_eq!(batch.begin_next(), Err(BatchError::OwnershipLost));
        assert_eq!(batch.observe_terminal(44), Err(BatchError::OwnershipLost));
    }

    #[test]
    fn terminal_failure_can_stop_before_later_devnodes() {
        let mut batch = DriverStartBatch::new(3, 3);
        let first = batch.begin_next().unwrap();
        batch.dispatch_terminal(first).unwrap();
        batch.stop().unwrap();
        assert_eq!(batch.phase(), BatchPhase::Complete);
        assert_eq!(batch.next_devnode(), 1);
        assert_eq!(batch.begin_next(), Err(BatchError::Complete));
    }

    #[test]
    fn reservation_generation_rejects_stale_publication() {
        let mut table = PendingOperationTable::with_capacity(1);
        let first = table.reserve().unwrap();
        table.cancel(first).unwrap();
        let second = table.reserve().unwrap();
        assert_ne!(first, second);
        assert_eq!(
            table.publish(first, 1),
            Err(PendingOperationTableError::StaleReservation)
        );
        let slot = table.publish(second, 2).unwrap();
        assert_eq!(table.get(slot), Some(&2));
        assert_eq!(table.take(slot), Some(2));
        assert!(table.is_empty());
    }

    #[test]
    fn table_grows_only_during_reservation() {
        let mut table = PendingOperationTable::<u64>::with_capacity(1);
        let first = table.reserve().unwrap();
        table.publish(first, 5).unwrap();
        let second = table.reserve().unwrap();
        table.publish(second, 6).unwrap();
        assert_eq!(table.slot_count(), 2);
        assert_eq!(table.get(0), Some(&5));
        assert_eq!(table.get(1), Some(&6));
    }

    fn pending_identity(irp_id: u64, dispatch_generation: u64) -> PendingStartIdentity {
        PendingStartIdentity {
            irp_id,
            devnode_id: 7,
            devnode_generation: 3,
            dispatch_generation,
            pdo_device_id: 70,
            fdo_device_id: 71,
            origin_driver_id: 8,
            completion_driver_id: 9,
            completion_device_id: 71,
        }
    }

    #[test]
    fn pending_start_proof_requires_every_external_stage_in_order() {
        let mut tracker =
            PendingStartProofTracker::returned_pending(pending_identity(101, 4)).unwrap();
        assert_eq!(
            tracker.lifecycle_committed(0),
            Err(PendingStartProofError::WrongStage)
        );
        tracker.completion_identity_validated().unwrap();
        tracker.lifecycle_committed(0).unwrap();
        tracker.irp_acknowledged().unwrap();
        tracker.irp_retired().unwrap();
        assert_eq!(
            tracker.terminal_proof(),
            Err(PendingStartProofError::WrongStage)
        );
        tracker.publication_committed().unwrap();
        let proof = tracker.terminal_proof().unwrap();
        assert!(proof.is_complete());
        assert_eq!(proof.terminal_status(), 0);
    }

    #[test]
    fn pending_start_ledger_rejects_duplicate_irp_and_dispatch_identity() {
        fn terminal(identity: PendingStartIdentity) -> PendingStartTerminalProof {
            let mut tracker = PendingStartProofTracker::returned_pending(identity).unwrap();
            tracker.completion_identity_validated().unwrap();
            tracker.lifecycle_committed(-1).unwrap();
            tracker.irp_acknowledged().unwrap();
            tracker.irp_retired().unwrap();
            tracker.publication_committed().unwrap();
            tracker.terminal_proof().unwrap()
        }

        let mut ledger = PendingStartProofLedger::new();
        ledger.publish(terminal(pending_identity(101, 4))).unwrap();
        assert_eq!(
            ledger.publish(terminal(pending_identity(101, 5))),
            Err(PendingStartProofError::Duplicate)
        );
        assert_eq!(
            ledger.publish(terminal(pending_identity(102, 4))),
            Err(PendingStartProofError::Duplicate)
        );
        ledger.publish(terminal(pending_identity(102, 5))).unwrap();
        assert_eq!(ledger.len(), 2);
    }
}
