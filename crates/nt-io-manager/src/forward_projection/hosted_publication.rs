//! Exact source-IRP ownership around a target publication.
//!
//! Acquisition and reconciliation are separate so the native root drops its source lock before
//! publishing a target dispatch, then reacquires it only to roll back a proved no-effect refusal.

use crate::source_irp_ledger::{
    SourceIrpAllocation, SourceIrpForwardIdentity, SourceIrpLedger, SourceIrpLedgerError,
};

#[must_use = "a forwarded source pin must reach terminal acknowledgement or exact rollback"]
#[derive(Debug)]
pub struct HostedForwardSourcePin {
    identity: SourceIrpForwardIdentity,
}

impl HostedForwardSourcePin {
    pub fn acquire_admitted(
        ledger: &mut SourceIrpLedger,
        instance: usize,
        allocation: SourceIrpAllocation,
    ) -> Result<Self, SourceIrpLedgerError> {
        let (ticket, observed) = ledger.hosted_forward_allocation(
            instance, allocation.domain, allocation.component_address,
        )?;
        if observed != allocation {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let exact = SourceIrpForwardIdentity::new(ticket, observed)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        Self::acquire(ledger, instance, exact)
    }

    pub fn acquire(
        ledger: &mut SourceIrpLedger,
        instance: usize,
        expected: SourceIrpForwardIdentity,
    ) -> Result<Self, SourceIrpLedgerError> {
        let source = expected.allocation();
        let observed = ledger.hosted_forward_allocation(
            instance, source.domain, source.component_address,
        )?;
        if SourceIrpForwardIdentity::new(observed.0, observed.1) != Some(expected) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        // The observed row and the pin are selected under this same exclusive ledger borrow.
        // No target publication runs until the borrow has ended.
        ledger.pin_hosted_forward(instance, source.domain, source.component_address)?;
        Ok(Self { identity: expected })
    }

    pub fn identity(&self) -> SourceIrpForwardIdentity { self.identity }

    pub fn publish<T, E>(
        self,
        callback: impl FnOnce(SourceIrpForwardIdentity) -> HostedForwardPublicationEffect<T, E>,
    ) -> PendingHostedForwardPublication<T, E> {
        let effect = callback(self.identity);
        PendingHostedForwardPublication { source: self, effect }
    }

    // Only a proved no-effect publication may undo this pin here. Accepted and uncertain
    // ownership must pass to the canonical completion/ACK owner instead.
    fn release(self, ledger: &mut SourceIrpLedger)
        -> Result<(), (Self, SourceIrpLedgerError)>
    {
        match ledger.unpin(self.identity.ticket()) {
            Ok(()) => Ok(()),
            Err(error) => Err((self, error)),
        }
    }
}

pub enum HostedForwardPublicationEffect<T, E> {
    Accepted(T),
    NoEffect(E),
    Uncertain(E),
}

#[must_use = "reconcile publication after the source lock has been reacquired"]
pub struct PendingHostedForwardPublication<T, E> {
    source: HostedForwardSourcePin,
    effect: HostedForwardPublicationEffect<T, E>,
}

pub enum HostedForwardPublicationOutcome<T, E> {
    Accepted(T, HostedForwardSourcePin),
    Refused(E),
    Uncertain(E, HostedForwardSourcePin),
    RollbackFailed(E, HostedForwardSourcePin, SourceIrpLedgerError),
}

impl<T, E> PendingHostedForwardPublication<T, E> {
    pub fn reconcile(self, ledger: &mut SourceIrpLedger)
        -> HostedForwardPublicationOutcome<T, E>
    {
        match self.effect {
            HostedForwardPublicationEffect::Accepted(value) =>
                HostedForwardPublicationOutcome::Accepted(value, self.source),
            HostedForwardPublicationEffect::NoEffect(error) =>
                match self.source.release(ledger) {
                    Ok(()) => HostedForwardPublicationOutcome::Refused(error),
                    Err((source, release_error)) =>
                        HostedForwardPublicationOutcome::RollbackFailed(error, source, release_error),
                },
            HostedForwardPublicationEffect::Uncertain(error) =>
                HostedForwardPublicationOutcome::Uncertain(error, self.source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_irp_ledger::{SourceIrpAllocation, SourceIrpOwner};
    use crate::{HostedDomainId, HostedDomainIdentity};

    const INSTANCE: usize = 3;
    const ADDRESS: u64 = 0x9000;

    fn source() -> (SourceIrpLedger, SourceIrpForwardIdentity) {
        let mut ledger = SourceIrpLedger::new();
        let allocation = SourceIrpAllocation {
            owner: SourceIrpOwner::HostedDriver(INSTANCE),
            domain: HostedDomainIdentity { domain_id: HostedDomainId(7), cookie: 11 },
            component_address: ADDRESS, bytes: 0x118, stack_count: 2, pool_generation: 17,
        };
        let ticket = ledger.register(allocation).unwrap();
        (ledger, SourceIrpForwardIdentity::new(ticket, allocation).unwrap())
    }

    #[test]
    fn source_is_pinned_before_target_publication_callback() {
        let (mut ledger, expected) = source();
        let pin = HostedForwardSourcePin::acquire(&mut ledger, INSTANCE, expected).unwrap();
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()),
            Err(SourceIrpLedgerError::Pinned));
        let pending = pin.publish(|identity| {
            assert_eq!(identity, expected);
            assert_eq!(ledger.retirement_ready(identity.ticket(), identity.allocation()),
                Err(SourceIrpLedgerError::Pinned));
            HostedForwardPublicationEffect::<u64, u32>::Accepted(0x44)
        });
        let HostedForwardPublicationOutcome::Accepted(0x44, pin) =
            pending.reconcile(&mut ledger) else { panic!("accepted source owner must survive"); };
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()),
            Err(SourceIrpLedgerError::Pinned));
        pin.release(&mut ledger).unwrap();
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()), Ok(()));
    }

    #[test]
    fn no_effect_refusal_unpins_once_and_uncertain_publication_retains() {
        let (mut ledger, expected) = source();
        let pin = HostedForwardSourcePin::acquire(&mut ledger, INSTANCE, expected).unwrap();
        let pending = pin.publish(|identity| {
            assert_eq!(identity, expected);
            HostedForwardPublicationEffect::<u64, u32>::NoEffect(37)
        });
        assert!(matches!(pending.reconcile(&mut ledger),
            HostedForwardPublicationOutcome::Refused(37)));
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()), Ok(()));
        assert_eq!(ledger.unpin(expected.ticket()), Err(SourceIrpLedgerError::WrongIdentity),
            "no-effect rollback must consume exactly one pin");

        let pin = HostedForwardSourcePin::acquire(&mut ledger, INSTANCE, expected).unwrap();
        let pending = pin.publish(|_| HostedForwardPublicationEffect::<u64, u32>::Uncertain(38));
        let HostedForwardPublicationOutcome::Uncertain(38, pin) =
            pending.reconcile(&mut ledger) else { panic!("uncertain target owns source pin"); };
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()),
            Err(SourceIrpLedgerError::Pinned));
        pin.release(&mut ledger).unwrap();
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()), Ok(()));
    }

    #[test]
    fn accepted_page_then_certified_no_entry_consumes_the_same_source_pin_once() {
        let (mut ledger, expected) = source();
        let pin = HostedForwardSourcePin::acquire(&mut ledger, INSTANCE, expected).unwrap();
        let published = pin.publish(|identity| {
            assert_eq!(identity, expected);
            HostedForwardPublicationEffect::<u64, u32>::Accepted(43)
        });
        let HostedForwardPublicationOutcome::Accepted(43, held) =
            published.reconcile(&mut ledger) else { panic!("target publication lost source"); };
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()),
            Err(SourceIrpLedgerError::Pinned));
        // The root may reach this path only after the exact published target page has completed
        // and acknowledged a typed NoEntry result. The target policy checks that token first.
        let no_entry = held.publish(|identity| {
            assert_eq!(identity, expected);
            HostedForwardPublicationEffect::<(), ()>::NoEffect(())
        });
        assert!(matches!(no_entry.reconcile(&mut ledger),
            HostedForwardPublicationOutcome::Refused(())));
        assert_eq!(ledger.retirement_ready(expected.ticket(), expected.allocation()), Ok(()));
        assert_eq!(ledger.unpin(expected.ticket()), Err(SourceIrpLedgerError::WrongIdentity),
            "postpublication NoEntry consumes exactly the accepted source pin");
    }

    #[test]
    fn stale_or_foreign_source_refuses_before_target_callback() {
        let (mut ledger, expected) = source();
        assert!(matches!(HostedForwardSourcePin::acquire(&mut ledger, INSTANCE + 1, expected),
            Err(SourceIrpLedgerError::NotFound | SourceIrpLedgerError::WrongIdentity)));
        ledger.retire(expected.ticket(), expected.allocation()).unwrap();
        let replacement = ledger.register(expected.allocation()).unwrap();
        assert_ne!(replacement, expected.ticket());
        assert!(matches!(HostedForwardSourcePin::acquire(&mut ledger, INSTANCE, expected),
            Err(SourceIrpLedgerError::WrongIdentity)));
        assert_eq!(ledger.retirement_ready(replacement, expected.allocation()), Ok(()));
    }

    #[test]
    fn admitted_allocation_relooks_up_exact_ticket_before_pin_or_effect() {
        let (mut ledger, expected) = source();
        let allocation = expected.allocation();
        assert!(matches!(HostedForwardSourcePin::acquire_admitted(
            &mut ledger, INSTANCE + 1, allocation),
            Err(SourceIrpLedgerError::NotFound | SourceIrpLedgerError::WrongIdentity)));
        let stale = SourceIrpAllocation { pool_generation: allocation.pool_generation + 1,
            ..allocation };
        assert!(matches!(HostedForwardSourcePin::acquire_admitted(&mut ledger, INSTANCE, stale),
            Err(SourceIrpLedgerError::WrongIdentity)));
        assert_eq!(ledger.retirement_ready(expected.ticket(), allocation), Ok(()),
            "stale and foreign claims must not acquire a pin");
        let pin = HostedForwardSourcePin::acquire_admitted(&mut ledger, INSTANCE, allocation)
            .expect("exact admitted allocation must retain its live ticket");
        assert_eq!(pin.identity(), expected);
        assert_eq!(ledger.retirement_ready(expected.ticket(), allocation),
            Err(SourceIrpLedgerError::Pinned));
        pin.release(&mut ledger).unwrap();

        let caller_allocation = SourceIrpAllocation {
            owner: SourceIrpOwner::HostedCaller(INSTANCE),
            component_address: ADDRESS + 0x1000,
            ..allocation
        };
        let caller_ticket = ledger.register(caller_allocation).unwrap();
        let caller_pin = HostedForwardSourcePin::acquire_admitted(
            &mut ledger, INSTANCE, caller_allocation).unwrap();
        assert_eq!(caller_pin.identity().ticket(), caller_ticket,
            "a caller-projected IRP retains its own exact registration");
        caller_pin.release(&mut ledger).unwrap();
    }
}
