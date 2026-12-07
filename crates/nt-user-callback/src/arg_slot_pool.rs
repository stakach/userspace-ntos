//! Exact ownership of the shared win32k argument capture slots.
//!
//! A slot is reserved before the provider has a lane, bound to that lane only when the
//! dispatch enters, and reusable only after an authenticated handler return and output
//! settlement. The native adapter authenticates the physical completion transport before
//! passing its typed `DispatchReturn` here.

use crate::{DispatchReturn, SharedPageLeaseIdentity, SharedPageProvisionalIdentity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArgSlotError {
    InvalidIdentity,
    Capacity,
    GenerationExhausted,
    Missing,
    WrongOwner,
    WrongState,
    UnmatchedReturn,
    OutputUnsettled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArgSlotLease {
    slot: usize,
    generation: u64,
}

impl ArgSlotLease {
    pub const fn slot(self) -> usize {
        self.slot
    }

    pub const fn generation(self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Slot {
    Free,
    Reserved {
        generation: u64,
        owner: SharedPageProvisionalIdentity,
    },
    Entered {
        generation: u64,
        owner: SharedPageProvisionalIdentity,
        exact: SharedPageLeaseIdentity,
    },
}

/// Pure slot ledger; the native adapter serializes mutations and maps `lease.slot()` to
/// the corresponding provider-visible address. It never writes provider memory itself.
pub struct ArgSlotPool<const N: usize> {
    slots: [Slot; N],
    next_generation: u64,
}

impl<const N: usize> ArgSlotPool<N> {
    pub const fn new() -> Self {
        Self {
            slots: [Slot::Free; N],
            next_generation: 0,
        }
    }

    pub fn reserve(
        &mut self,
        owner: SharedPageProvisionalIdentity,
    ) -> Result<ArgSlotLease, ArgSlotError> {
        if !owner.is_valid() {
            return Err(ArgSlotError::InvalidIdentity);
        }
        for slot in &self.slots {
            match slot {
                Slot::Reserved {
                    owner: existing, ..
                } if existing.dispatch_id == owner.dispatch_id => {
                    if *existing != owner {
                        return Err(ArgSlotError::WrongOwner);
                    }
                }
                Slot::Entered {
                    owner: existing, ..
                } if existing.dispatch_id == owner.dispatch_id => {
                    return Err(if *existing == owner {
                        ArgSlotError::WrongState
                    } else {
                        ArgSlotError::WrongOwner
                    });
                }
                _ => {}
            }
        }
        let slot = self
            .slots
            .iter()
            .position(|slot| matches!(slot, Slot::Free))
            .ok_or(ArgSlotError::Capacity)?;
        let generation = self
            .next_generation
            .checked_add(1)
            .ok_or(ArgSlotError::GenerationExhausted)?;
        self.next_generation = generation;
        self.slots[slot] = Slot::Reserved { generation, owner };
        Ok(ArgSlotLease { slot, generation })
    }

    pub fn owns(&self, lease: ArgSlotLease, owner: SharedPageProvisionalIdentity) -> bool {
        match self.slots.get(lease.slot) {
            Some(Slot::Reserved {
                generation,
                owner: stored,
            })
            | Some(Slot::Entered {
                generation,
                owner: stored,
                ..
            }) => *generation == lease.generation && *stored == owner,
            _ => false,
        }
    }

    /// Recover the generation-bearing lease only for this exact entered provider lane.
    /// Native output capture uses this under its pool lock, so a reused slot or a
    /// different client cannot authorize bytes from a matching numeric address.
    pub fn entered_lease(
        &self,
        owner: SharedPageProvisionalIdentity,
        exact: SharedPageLeaseIdentity,
        index: usize,
    ) -> Option<ArgSlotLease> {
        match self.slots.get(index)? {
            Slot::Entered {
                generation,
                owner: stored_owner,
                exact: stored_exact,
            } if *stored_owner == owner && *stored_exact == exact => Some(ArgSlotLease {
                slot: index,
                generation: *generation,
            }),
            _ => None,
        }
    }

    /// Whether a dispatch still owns any reserved or entered slot. The native
    /// terminal uses this to distinguish a no-slot call from a lost physical
    /// handler-return receipt without inventing a completion token.
    pub fn has_dispatch(&self, dispatch_id: u64) -> bool {
        dispatch_id != 0
            && self.slots.iter().any(|slot| match slot {
                Slot::Reserved { owner, .. } | Slot::Entered { owner, .. } => {
                    owner.dispatch_id == dispatch_id
                }
                Slot::Free => false,
            })
    }

    /// Cancel only a reservation that has not entered the provider.
    pub fn cancel(
        &mut self,
        lease: ArgSlotLease,
        owner: SharedPageProvisionalIdentity,
    ) -> Result<(), ArgSlotError> {
        match self.slots.get_mut(lease.slot) {
            Some(slot @ Slot::Reserved { .. }) => {
                if *slot
                    != (Slot::Reserved {
                        generation: lease.generation,
                        owner,
                    })
                {
                    return Err(ArgSlotError::WrongOwner);
                }
                *slot = Slot::Free;
                Ok(())
            }
            Some(Slot::Entered { .. }) => Err(ArgSlotError::WrongState),
            _ => Err(ArgSlotError::Missing),
        }
    }

    /// Bind every pre-entry slot for this dispatch to its exact admitted lane.
    pub fn enter(
        &mut self,
        owner: SharedPageProvisionalIdentity,
        exact: SharedPageLeaseIdentity,
    ) -> Result<(), ArgSlotError> {
        if !owner.is_valid()
            || !exact.is_valid()
            || exact.dispatch.dispatch_id != owner.dispatch_id
            || exact.dispatch.ssn != owner.request_ssn
            || exact.client != owner.client
        {
            return Err(ArgSlotError::InvalidIdentity);
        }
        let mut count = 0;
        for slot in &self.slots {
            match slot {
                Slot::Reserved { owner: stored, .. } if *stored == owner => count += 1,
                Slot::Entered { owner: stored, .. } if *stored == owner => {
                    return Err(ArgSlotError::WrongState);
                }
                _ => {}
            }
        }
        if count == 0 {
            return Err(ArgSlotError::Missing);
        }
        for slot in &mut self.slots {
            if let Slot::Reserved {
                generation,
                owner: stored,
            } = *slot
            {
                if stored == owner {
                    *slot = Slot::Entered {
                        generation,
                        owner,
                        exact,
                    };
                }
            }
        }
        Ok(())
    }

    /// Retire all slots only after the original handler's exact return (or the provider's
    /// refusal before entering it) was authenticated by the native adapter and every output
    /// was copied back, captured for copyback, or proven never written.
    /// The adapter must pass only a `DispatchReturn` from the physical completion receipt;
    /// constructing `HandlerReturned` from an ordinary result would forfeit authority.
    /// Incomplete, refused, mismatched, or unsettled results retain every entered slot.
    pub fn complete(
        &mut self,
        exact: SharedPageLeaseIdentity,
        returned: DispatchReturn,
        result: u64,
        outputs_settled: bool,
    ) -> Result<(), ArgSlotError> {
        self.can_complete(exact, returned, result, outputs_settled)?;
        for slot in &mut self.slots {
            if matches!(slot, Slot::Entered { exact: stored, .. } if *stored == exact) {
                *slot = Slot::Free;
            }
        }
        Ok(())
    }

    /// Validate the exact terminal without consuming a slot. This lets native output
    /// ownership check every stage before it discards any of them.
    pub fn can_complete(
        &self,
        exact: SharedPageLeaseIdentity,
        returned: DispatchReturn,
        result: u64,
        outputs_settled: bool,
    ) -> Result<(), ArgSlotError> {
        if !exact.is_valid() {
            return Err(ArgSlotError::InvalidIdentity);
        }
        if !returned.completes(result) {
            return Err(ArgSlotError::UnmatchedReturn);
        }
        if !outputs_settled {
            return Err(ArgSlotError::OutputUnsettled);
        }
        let mut count = 0;
        for slot in &self.slots {
            match slot {
                Slot::Reserved { owner, .. } | Slot::Entered { owner, .. }
                    if owner.dispatch_id == exact.dispatch.dispatch_id =>
                {
                    match slot {
                        Slot::Entered {
                            exact: stored,
                            owner,
                            ..
                        } if *stored == exact && owner.client == exact.client => count += 1,
                        _ => return Err(ArgSlotError::WrongOwner),
                    }
                }
                _ => {}
            }
        }
        if count == 0 {
            return Err(ArgSlotError::Missing);
        }
        Ok(())
    }
}

impl<const N: usize> Default for ArgSlotPool<N> {
    fn default() -> Self {
        Self::new()
    }
}
