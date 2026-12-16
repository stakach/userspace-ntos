//! Retained ownership while a void PutScatterGatherList callback waits for the DMA record gate.
//!
//! The gate waiter is a wake hint, not authority to retire an SG graph. The caller must keep
//! this move-only owner under its authenticated IRQ service route, Reply and token, and may
//! retry only its local, pre-effect record reservation after that same service is observed.

use crate::allocation_gate::{
    AllocationGateError, AllocationGuard, AllocationOwnerStamp, AllocationWaiter,
};

/// An unentered PutSG operation and its registered gate waiter.
#[must_use = "retain the SG graph and IRQ service until gate admission is resolved"]
pub struct RetainedPutSgGateWait<'a, Sg, Service> {
    sg_owner: Sg,
    service_key: Service,
    waiter: AllocationWaiter<'a>,
}

/// A local reservation is the only effect this gate retry may perform.
#[must_use = "retain the pending owner or its exact local reservation"]
pub enum PutSgGateProgress<'a, Sg, Service, Claim> {
    Waiting(RetainedPutSgGateWait<'a, Sg, Service>),
    Reserved(ReservedPutSgRetirement<Sg, Service, Claim>),
    /// Gate admission succeeded, but the local record could not be reserved. This is
    /// not another gate wait; the caller retains the operation for its own recovery.
    NoLocalRecord(RetainedPutSgGateWait<'a, Sg, Service>),
    /// The contender supplied an invalid internal gate stamp. The SG graph and service
    /// remain owned so the caller can diagnose this without losing a void callback.
    InvalidOwner(RetainedPutSgGateWait<'a, Sg, Service>),
}

/// A local record claim, with its SG graph still owned, before root retirement starts.
#[derive(Debug)]
#[must_use = "retain the exact SG owner until root retirement is known"]
pub struct ReservedPutSgRetirement<Sg, Service, Claim> {
    sg_owner: Sg,
    service_key: Service,
    local_claim: Claim,
}

/// An entered root retirement. An uncertain effect keeps every owner in this value.
#[derive(Debug)]
#[must_use = "an uncertain root effect must remain retained and cannot be replayed"]
pub struct RetainedPutSgRootRetirement<Sg, Service, Claim> {
    reserved: ReservedPutSgRetirement<Sg, Service, Claim>,
    state: RootRetirementState,
}

/// The root effect is verified; only its local SG record clear waits on the gate.
#[must_use = "retain the verified SG owner until its local record is cleared"]
pub struct RetainedPutSgClearWait<'a, Sg, Service, Claim> {
    reserved: ReservedPutSgRetirement<Sg, Service, Claim>,
    waiter: AllocationWaiter<'a>,
}

/// The local clear never carries a callable root effect. Only this phase may release
/// the verified SG graph after the record transition completes.
#[must_use = "retain the verified SG owner until the local clear is known"]
pub enum PutSgClearProgress<'a, Sg, Service, Claim> {
    Waiting(RetainedPutSgClearWait<'a, Sg, Service, Claim>),
    Cleared(ClearedPutSgRetirement<Sg, Service, Claim>),
    /// The gate was acquired, but the local clear did not commit. This is not a gate
    /// wait, and the root effect must still never be entered again.
    NotCleared(RetainedPutSgClearWait<'a, Sg, Service, Claim>),
    InvalidOwner(RetainedPutSgClearWait<'a, Sg, Service, Claim>),
}

/// Both the root effect and local record clear are verified. This type exposes no
/// operation that could replay the root effect.
#[derive(Debug)]
#[must_use = "release the exact SG graph only after both effects are verified"]
pub struct ClearedPutSgRetirement<Sg, Service, Claim> {
    reserved: ReservedPutSgRetirement<Sg, Service, Claim>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootRetirementState {
    Entered,
    Verified,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PutSgRetirementOutcome {
    Verified,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PutSgWaitError {
    WrongService,
    AlreadyEntered,
    UncertainEffect,
    NotVerified,
}

enum LocalGateAttempt<T> {
    Applied(T),
    Waiting,
    NotApplied,
    InvalidOwner,
}

/// One short local record transition under the allocation gate. Both PutSG admission
/// and post-retirement clear use this ordering, including the release/register race.
fn attempt_local<T>(
    waiter: &AllocationWaiter<'_>,
    stamp: AllocationOwnerStamp,
    operation: impl FnOnce(&AllocationGuard<'_>) -> Option<T>,
) -> LocalGateAttempt<T> {
    if !waiter.release_observed() {
        return LocalGateAttempt::Waiting;
    }
    match waiter.try_acquire(stamp) {
        Ok(guard) => {
            let result = operation(&guard);
            drop(guard);
            match result {
                Some(value) => LocalGateAttempt::Applied(value),
                None => LocalGateAttempt::NotApplied,
            }
        }
        Err(AllocationGateError::Busy { .. }) => LocalGateAttempt::Waiting,
        Err(AllocationGateError::InvalidOwner) => LocalGateAttempt::InvalidOwner,
    }
}

impl<'a, Sg, Service: Eq> RetainedPutSgGateWait<'a, Sg, Service> {
    pub fn new(sg_owner: Sg, service_key: Service, waiter: AllocationWaiter<'a>) -> Self {
        Self {
            sg_owner,
            service_key,
            waiter,
        }
    }

    pub fn release_observed(&self) -> bool {
        self.waiter.release_observed()
    }

    pub fn service_key(&self) -> &Service {
        &self.service_key
    }

    pub fn sg_owner(&self) -> &Sg {
        &self.sg_owner
    }

    /// Retry only after the exact service is revalidated by its native owner. `reserve`
    /// receives the acquired gate guard and must reserve a local record without provider,
    /// pointer or IPC effects. The guard is released before this method returns; a Busy
    /// recheck retains the waiter.
    pub fn retry_local_reservation<Claim>(
        self,
        observed_service: &Service,
        stamp: AllocationOwnerStamp,
        reserve: impl FnOnce(&AllocationGuard<'_>, &Sg) -> Option<Claim>,
    ) -> PutSgGateProgress<'a, Sg, Service, Claim> {
        if observed_service != &self.service_key {
            return PutSgGateProgress::Waiting(self);
        }
        let attempt = attempt_local(&self.waiter, stamp, |guard| reserve(guard, &self.sg_owner));
        match attempt {
            LocalGateAttempt::Applied(local_claim) => {
                PutSgGateProgress::Reserved(ReservedPutSgRetirement {
                    sg_owner: self.sg_owner,
                    service_key: self.service_key,
                    local_claim,
                })
            }
            LocalGateAttempt::Waiting => PutSgGateProgress::Waiting(self),
            LocalGateAttempt::NotApplied => PutSgGateProgress::NoLocalRecord(self),
            LocalGateAttempt::InvalidOwner => PutSgGateProgress::InvalidOwner(self),
        }
    }
}

impl<Sg, Service: Eq, Claim> ReservedPutSgRetirement<Sg, Service, Claim> {
    pub fn service_key(&self) -> &Service {
        &self.service_key
    }

    pub fn sg_owner(&self) -> &Sg {
        &self.sg_owner
    }

    pub fn local_claim(&self) -> &Claim {
        &self.local_claim
    }

    /// Record entry before any native root effect. A wrong service receives the whole
    /// owner back, rather than dropping the void callback's SG graph on error.
    pub fn begin_root_retirement(
        self,
        observed_service: &Service,
    ) -> Result<RetainedPutSgRootRetirement<Sg, Service, Claim>, (PutSgWaitError, Self)> {
        if observed_service != &self.service_key {
            return Err((PutSgWaitError::WrongService, self));
        }
        Ok(RetainedPutSgRootRetirement {
            reserved: self,
            state: RootRetirementState::Entered,
        })
    }
}

impl<Sg, Service: Eq, Claim> RetainedPutSgRootRetirement<Sg, Service, Claim> {
    pub fn service_key(&self) -> &Service {
        self.reserved.service_key()
    }

    pub fn sg_owner(&self) -> &Sg {
        self.reserved.sg_owner()
    }

    pub fn local_claim(&self) -> &Claim {
        self.reserved.local_claim()
    }

    /// An entered root call is never started again, even if its outcome was uncertain.
    pub fn begin_root_retirement(
        &mut self,
        observed_service: &Service,
    ) -> Result<(), PutSgWaitError> {
        if observed_service != self.service_key() {
            return Err(PutSgWaitError::WrongService);
        }
        match self.state {
            RootRetirementState::Entered | RootRetirementState::Verified => {
                Err(PutSgWaitError::AlreadyEntered)
            }
            RootRetirementState::Uncertain => Err(PutSgWaitError::UncertainEffect),
        }
    }

    /// Record the observed outcome; only a verified terminal may later release the SG graph.
    /// A mismatch or repeated settlement leaves the original owner intact.
    pub fn complete_root_retirement(
        &mut self,
        observed_service: &Service,
        outcome: PutSgRetirementOutcome,
    ) -> Result<(), PutSgWaitError> {
        if observed_service != self.service_key() {
            return Err(PutSgWaitError::WrongService);
        }
        match self.state {
            RootRetirementState::Entered => {
                self.state = match outcome {
                    PutSgRetirementOutcome::Verified => RootRetirementState::Verified,
                    PutSgRetirementOutcome::Uncertain => RootRetirementState::Uncertain,
                };
                Ok(())
            }
            RootRetirementState::Verified => Err(PutSgWaitError::AlreadyEntered),
            RootRetirementState::Uncertain => Err(PutSgWaitError::UncertainEffect),
        }
    }

    /// Transfer a verified root owner to a new gate waiter for its local record clear.
    /// An unverified or uncertain root keeps both the SG owner and waiter in the error.
    pub fn wait_for_local_clear<'a>(
        self,
        observed_service: &Service,
        waiter: AllocationWaiter<'a>,
    ) -> Result<
        RetainedPutSgClearWait<'a, Sg, Service, Claim>,
        (PutSgWaitError, Self, AllocationWaiter<'a>),
    > {
        if observed_service != self.service_key() {
            return Err((PutSgWaitError::WrongService, self, waiter));
        }
        match self.state {
            RootRetirementState::Verified => Ok(RetainedPutSgClearWait {
                reserved: self.reserved,
                waiter,
            }),
            RootRetirementState::Entered => Err((PutSgWaitError::NotVerified, self, waiter)),
            RootRetirementState::Uncertain => Err((PutSgWaitError::UncertainEffect, self, waiter)),
        }
    }
}

impl<'a, Sg, Service: Eq, Claim> RetainedPutSgClearWait<'a, Sg, Service, Claim> {
    pub fn service_key(&self) -> &Service {
        self.reserved.service_key()
    }

    pub fn sg_owner(&self) -> &Sg {
        self.reserved.sg_owner()
    }

    pub fn local_claim(&self) -> &Claim {
        self.reserved.local_claim()
    }

    pub fn release_observed(&self) -> bool {
        self.waiter.release_observed()
    }

    /// Retry only the local clear. This type has no root-retirement entry point, and
    /// `clear` receives the acquired gate guard and must have no provider, pointer or IPC
    /// effect beyond the owned record.
    pub fn retry_local_clear(
        self,
        observed_service: &Service,
        stamp: AllocationOwnerStamp,
        clear: impl FnOnce(&AllocationGuard<'_>, &Sg, &Claim) -> bool,
    ) -> PutSgClearProgress<'a, Sg, Service, Claim> {
        if observed_service != self.service_key() {
            return PutSgClearProgress::Waiting(self);
        }
        let attempt = attempt_local(&self.waiter, stamp, |guard| {
            clear(guard, self.sg_owner(), self.local_claim()).then_some(())
        });
        match attempt {
            LocalGateAttempt::Applied(()) => PutSgClearProgress::Cleared(ClearedPutSgRetirement {
                reserved: self.reserved,
            }),
            LocalGateAttempt::Waiting => PutSgClearProgress::Waiting(self),
            LocalGateAttempt::NotApplied => PutSgClearProgress::NotCleared(self),
            LocalGateAttempt::InvalidOwner => PutSgClearProgress::InvalidOwner(self),
        }
    }
}

impl<Sg, Service: Eq, Claim> ClearedPutSgRetirement<Sg, Service, Claim> {
    pub fn service_key(&self) -> &Service {
        self.reserved.service_key()
    }

    pub fn sg_owner(&self) -> &Sg {
        self.reserved.sg_owner()
    }

    pub fn local_claim(&self) -> &Claim {
        self.reserved.local_claim()
    }
}
