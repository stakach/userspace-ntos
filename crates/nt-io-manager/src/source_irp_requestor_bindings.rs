//! Move-only current-header requestor ownership for hosted source IRPs.

use alloc::vec::Vec;
use core::num::NonZeroU64;
use nt_types::AccessMode;
use crate::source_irp_ledger::{
    SourceIrpForwardIdentity, SourceIrpLedger, SourceIrpLedgerError,
    SourceIrpRequestorWitnessId,
};

/// Header values for a caller-projected packet. A nonzero caller body comes only from a
/// retained, validated requestor reference; threadless kernel requests are explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectedRequestorHeader {
    thread_body: u64,
    requestor_mode: u8,
    apc_environment: u8,
}

impl ProjectedRequestorHeader {
    pub fn caller(
        thread_body: u64, mode: AccessMode, apc_environment: u8,
    ) -> Result<Self, SourceIrpLedgerError> {
        if thread_body == 0 || apc_environment > 1 {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        Ok(Self {
            thread_body,
            requestor_mode: u8::from(mode == AccessMode::UserMode),
            apc_environment,
        })
    }

    pub const fn threadless_kernel() -> Self {
        Self { thread_body: 0, requestor_mode: 0, apc_environment: 0 }
    }

    pub const fn thread_body(self) -> u64 { self.thread_body }
    pub const fn requestor_mode(self) -> u8 { self.requestor_mode }
    pub const fn apc_environment(self) -> u8 { self.apc_environment }
}

/// The current header's move-only requestor owner. Forwarded uses capture their own
/// reference separately and can outlive a later IoReuseIrp on this registration.
struct CurrentRequestorBinding<R> {
    serial: NonZeroU64,
    source: SourceIrpForwardIdentity,
    header: ProjectedRequestorHeader,
    witness: SourceIrpRequestorWitnessId,
    reference: R,
}

enum RequestorBindingSlot<R> {
    Reserved(NonZeroU64),
    Active(CurrentRequestorBinding<R>),
    Releasing(NonZeroU64),
    Quarantined { _reference: R },
}

/// A move-only capacity claim. It is not a source or PM authority.
#[must_use = "commit the binding or cancel this exact reserved slot"]
pub struct SourceIrpRequestorReservation {
    serial: Option<NonZeroU64>,
}

/// Keeps the table slot reserved while its PM owner is released outside native locks.
#[must_use = "finish the exact release or quarantine the still-held reference"]
#[derive(Debug)]
pub struct SourceIrpRequestorRelease {
    serial: Option<NonZeroU64>,
}

#[must_use = "release every returned requestor reference through its process manager"]
pub struct SourceIrpRequestorBindings<R> {
    rows: Vec<RequestorBindingSlot<R>>,
    next_serial: u64,
}

impl<R> Default for SourceIrpRequestorBindings<R> {
    fn default() -> Self { Self::new() }
}

impl<R> SourceIrpRequestorBindings<R> {
    pub const fn new() -> Self { Self { rows: Vec::new(), next_serial: 1 } }

    /// Reserve capacity before the native caller acquires a PM reference or enters
    /// source/pool locks. The later bind performs no allocation.
    pub fn reserve_slot(&mut self) -> Result<SourceIrpRequestorReservation, SourceIrpLedgerError> {
        let serial = NonZeroU64::new(self.next_serial).ok_or(SourceIrpLedgerError::Exhausted)?;
        let next = self.next_serial.checked_add(1).ok_or(SourceIrpLedgerError::Exhausted)?;
        self.rows.try_reserve(1).map_err(|_| SourceIrpLedgerError::Exhausted)?;
        self.next_serial = next;
        self.rows.push(RequestorBindingSlot::Reserved(serial));
        Ok(SourceIrpRequestorReservation { serial: Some(serial) })
    }

    pub fn cancel_reservation(&mut self, reservation: &mut SourceIrpRequestorReservation) -> bool {
        let Some(serial) = reservation.serial else { return false; };
        let Some(index) = self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Reserved(current) if *current == serial)
        }) else { return false; };
        self.rows.swap_remove(index);
        reservation.serial = None;
        true
    }

    /// An unexpected PM refusal retains the reference in the already reserved slot.
    pub fn quarantine_reservation(
        &mut self, reservation: &mut SourceIrpRequestorReservation, reference: R,
    ) -> Result<(), R> {
        let Some(serial) = reservation.serial else { return Err(reference); };
        let Some(index) = self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Reserved(current) if *current == serial)
        }) else { return Err(reference); };
        self.rows[index] = RequestorBindingSlot::Quarantined { _reference: reference };
        reservation.serial = None;
        Ok(())
    }

    /// Publish the witness into an already reserved slot. A refusal returns the
    /// unmodified PM reference; the reservation remains cancellable.
    pub fn bind_reserved(
        &mut self,
        ledger: &mut SourceIrpLedger,
        reservation: &mut SourceIrpRequestorReservation,
        source: SourceIrpForwardIdentity,
        header: ProjectedRequestorHeader,
        witness: SourceIrpRequestorWitnessId,
        reference: R,
    ) -> Result<(), (SourceIrpLedgerError, R)> {
        let Some(index) = reservation.serial.and_then(|serial| self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Reserved(current) if *current == serial)
        })) else { return Err((SourceIrpLedgerError::WrongIdentity, reference)); };
        if self.rows.iter().any(|row| {
            matches!(row, RequestorBindingSlot::Active(current) if current.source == source)
        }) {
            return Err((SourceIrpLedgerError::WrongIdentity, reference));
        }
        if header.thread_body() == 0 { return Err((SourceIrpLedgerError::WrongIdentity, reference)); }
        if let Err(error) = ledger.bind_requestor_witness(
            source.ticket(), source.allocation(), header.thread_body(), witness,
        ) {
            return Err((error, reference));
        }
        let serial = reservation.serial.unwrap();
        self.rows[index] = RequestorBindingSlot::Active(CurrentRequestorBinding {
            serial,
            source, header, witness, reference,
        });
        reservation.serial = None;
        Ok(())
    }

    /// Verify the exact current header binding before an irreversible reuse commit.
    pub fn preflight_current(
        &self,
        ledger: &SourceIrpLedger,
        source: SourceIrpForwardIdentity,
    ) -> Result<(), SourceIrpLedgerError> {
        let allocation = source.allocation();
        if ledger.registered(
            allocation.owner, allocation.domain, allocation.component_address,
        ) != Some((source.ticket(), allocation)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let Some(index) = self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Active(current) if current.source == source)
        }) else {
            if self.rows.iter().any(|row| {
                matches!(row, RequestorBindingSlot::Active(current)
                    if current.source.ticket() == source.ticket())
            }) {
                return Err(SourceIrpLedgerError::WrongIdentity);
            }
            return Ok(());
        };
        let RequestorBindingSlot::Active(row) = &self.rows[index] else { unreachable!() };
        ledger.requestor_witness(
            source.ticket(), source.allocation(), row.header.thread_body(), Some(row.witness),
        )?;
        Ok(())
    }

    /// Observe the current header's retained PM owner without moving or releasing it.
    /// A zero Thread is authentic only when this exact live registration has no current
    /// binding. An older quarantined owner or a reused address never supplies authority.
    pub fn checked_current(
        &self,
        ledger: &SourceIrpLedger,
        source: SourceIrpForwardIdentity,
        header_thread_body: u64,
    ) -> Result<Option<&R>, SourceIrpLedgerError> {
        self.preflight_current(ledger, source)?;
        if !ledger.admits_forward(source.ticket(), source.allocation()) {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        let current = self.rows.iter().find_map(|row| match row {
            RequestorBindingSlot::Active(current) if current.source == source => Some(current),
            _ => None,
        });
        match current {
            Some(row) if header_thread_body != 0
                && header_thread_body == row.header.thread_body()
                && ledger.requestor_witness(
                    source.ticket(), source.allocation(), header_thread_body, Some(row.witness),
                ) == Ok(Some(row.witness)) => Ok(Some(&row.reference)),
            Some(_) => Err(SourceIrpLedgerError::WrongIdentity),
            None if header_thread_body == 0
                && ledger.requestor_witness(
                    source.ticket(), source.allocation(), 0, None,
                ) == Ok(None) => Ok(None),
            None => Err(SourceIrpLedgerError::WrongIdentity),
        }
    }

    /// Authenticate the full packet header against the current retained requestor row.
    /// The source and physical pool are checked by the native caller before it uses this
    /// reference; no mutable packet byte is itself a process identity.
    pub fn checked_current_header(
        &self,
        ledger: &SourceIrpLedger,
        source: SourceIrpForwardIdentity,
        header: ProjectedRequestorHeader,
    ) -> Result<Option<&R>, SourceIrpLedgerError> {
        let reference = self.checked_current(ledger, source, header.thread_body())?;
        match reference {
            Some(_) if self.rows.iter().any(|row| {
                matches!(row, RequestorBindingSlot::Active(current)
                    if current.source == source && current.header == header)
            }) => Ok(reference),
            None if header == ProjectedRequestorHeader::threadless_kernel() => Ok(None),
            _ => Err(SourceIrpLedgerError::WrongIdentity),
        }
    }

    /// Called only after the packet mutation committed its bytes. A refused clear keeps
    /// both the ledger witness and reference owned by the current row.
    pub fn clear_current(
        &mut self,
        ledger: &mut SourceIrpLedger,
        source: SourceIrpForwardIdentity,
    ) -> Result<Option<(R, SourceIrpRequestorRelease)>, SourceIrpLedgerError> {
        self.preflight_current(ledger, source)?;
        let Some(index) = self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Active(current) if current.source == source)
        }) else { return Ok(None); };
        ledger.clear_requestor_witness(source.ticket(), source.allocation())?;
        let RequestorBindingSlot::Active(row) = &self.rows[index] else { unreachable!() };
        let serial = row.serial;
        let RequestorBindingSlot::Active(row) = core::mem::replace(
            &mut self.rows[index], RequestorBindingSlot::Releasing(serial),
        ) else { unreachable!() };
        Ok(Some((row.reference, SourceIrpRequestorRelease { serial: Some(serial) })))
    }

    /// A native caller may take this owner only after retiring the same physical source.
    /// The table itself never infers retirement from an address or ticket number.
    ///
    /// # Safety
    /// The caller must have completed canonical native teardown and exact ledger retirement
    /// for `source` under its source/pool locks. An absent row alone is not teardown proof.
    pub unsafe fn take_after_verified_retirement(
        &mut self,
        ledger: &SourceIrpLedger,
        source: SourceIrpForwardIdentity,
    ) -> Result<Option<(R, SourceIrpRequestorRelease)>, SourceIrpLedgerError> {
        let allocation = source.allocation();
        if ledger.registered(allocation.owner, allocation.domain, allocation.component_address)
            .is_some_and(|(ticket, current)| ticket == source.ticket() || current == allocation)
        {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        Ok(self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Active(current) if current.source == source)
        }).map(|index| {
            let RequestorBindingSlot::Active(row) = &self.rows[index] else { unreachable!() };
            let serial = row.serial;
            let RequestorBindingSlot::Active(row) = core::mem::replace(
                &mut self.rows[index], RequestorBindingSlot::Releasing(serial),
            ) else { unreachable!() };
            (row.reference, SourceIrpRequestorRelease { serial: Some(serial) })
        }))
    }

    pub fn finish_release(&mut self, release: &mut SourceIrpRequestorRelease) -> bool {
        let Some(serial) = release.serial else { return false; };
        let Some(index) = self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Releasing(current) if *current == serial)
        }) else { return false; };
        self.rows.swap_remove(index);
        release.serial = None;
        true
    }

    pub fn quarantine_release(
        &mut self, release: &mut SourceIrpRequestorRelease, reference: R,
    ) -> Result<(), R> {
        let Some(serial) = release.serial else { return Err(reference); };
        let Some(index) = self.rows.iter().position(|row| {
            matches!(row, RequestorBindingSlot::Releasing(current) if *current == serial)
        }) else { return Err(reference); };
        self.rows[index] = RequestorBindingSlot::Quarantined { _reference: reference };
        release.serial = None;
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostedDomainId, HostedDomainIdentity};
    use crate::source_irp_ledger::{SourceIrpAllocation, SourceIrpOwner};
    use nt_types::AccessMode;

    #[test]
    fn projected_user_irp_header_names_its_caller_not_the_provider_thread() {
        let header = ProjectedRequestorHeader::caller(0x5000, AccessMode::UserMode, 0).unwrap();
        assert_eq!(header.thread_body(), 0x5000);
        assert_eq!(header.requestor_mode(), 1);
        let kernel = ProjectedRequestorHeader::caller(0x6000, AccessMode::KernelMode, 1).unwrap();
        assert_eq!(kernel.thread_body(), 0x6000);
        assert_eq!(kernel.requestor_mode(), 0);
        assert!(ProjectedRequestorHeader::caller(0, AccessMode::UserMode, 0).is_err());
        assert!(ProjectedRequestorHeader::caller(0x5000, AccessMode::UserMode, 2).is_err());
        let threadless = ProjectedRequestorHeader::threadless_kernel();
        assert_eq!(threadless.thread_body(), 0);
        assert_eq!(threadless.requestor_mode(), 0);
    }

    fn allocation(address: u64, cookie: u64) -> SourceIrpAllocation {
        SourceIrpAllocation {
            owner: SourceIrpOwner::HostedDriver(3),
            domain: HostedDomainIdentity { domain_id: HostedDomainId(7), cookie },
            component_address: address, bytes: 0x128, stack_count: 2, pool_generation: 1,
        }
    }

    fn requestor_witness(id: u64) -> SourceIrpRequestorWitnessId {
        SourceIrpRequestorWitnessId::new(id).unwrap()
    }

    fn kernel_header(thread: u64) -> ProjectedRequestorHeader {
        ProjectedRequestorHeader::caller(thread, AccessMode::KernelMode, 0).unwrap()
    }

    #[test]
    fn native_requestor_binding_rejects_stale_clear_and_returns_exact_owner() {
        #[derive(Debug)]
        struct Owner(u64);
        let mut ledger = SourceIrpLedger::new();
        let source = allocation(0x2000, 11);
        let ticket = ledger.register(source).unwrap();
        let identity = SourceIrpForwardIdentity::new(ticket, source).unwrap();
        let witness = requestor_witness(7);
        let mut bindings = SourceIrpRequestorBindings::new();
        let mut reserved = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut reserved, identity, kernel_header(0x5000), witness, Owner(41)).unwrap();
        assert!(!bindings.cancel_reservation(&mut reserved));
        assert_eq!(ledger.requestor_witness(ticket, source, 0x5000, Some(witness)), Ok(Some(witness)));
        let recycled = SourceIrpForwardIdentity::new(ticket, SourceIrpAllocation {
            pool_generation: source.pool_generation + 1, ..source
        }).unwrap();
        assert_eq!(bindings.preflight_current(&ledger, recycled),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(bindings.clear_current(&mut ledger, recycled).unwrap_err(),
            SourceIrpLedgerError::WrongIdentity);
        let mut duplicate_slot = bindings.reserve_slot().unwrap();
        let duplicate = bindings.bind_reserved(
            &mut ledger, &mut duplicate_slot, identity, kernel_header(0x5000), witness, Owner(42),
        );
        assert_eq!(duplicate.err().unwrap().1.0, 42);
        assert!(bindings.cancel_reservation(&mut duplicate_slot));
        assert_eq!(ledger.requestor_witness(ticket, source, 0x5000, Some(witness)), Ok(Some(witness)));
        let (owner, mut release) = bindings.clear_current(&mut ledger, identity).unwrap().unwrap();
        assert_eq!(owner.0, 41);
        assert!(bindings.finish_release(&mut release));
        assert!(!bindings.finish_release(&mut release));
        assert_eq!(ledger.requestor_witness(ticket, source, 0, None), Ok(None));
        assert_eq!(ledger.requestor_witness(ticket, source, 0x5000, Some(witness)),
            Err(SourceIrpLedgerError::WrongIdentity));
    }

    #[test]
    fn refused_pm_release_keeps_the_move_only_owner_in_its_reserved_slot() {
        use alloc::rc::Rc;
        use core::cell::Cell;
        struct Owner(Rc<Cell<u32>>);
        impl Drop for Owner {
            fn drop(&mut self) { self.0.set(self.0.get() + 1); }
        }
        let dropped = Rc::new(Cell::new(0));
        let mut ledger = SourceIrpLedger::new();
        let source = allocation(0x2000, 11);
        let ticket = ledger.register(source).unwrap();
        let identity = SourceIrpForwardIdentity::new(ticket, source).unwrap();
        let mut bindings = SourceIrpRequestorBindings::new();
        let mut reservation = bindings.reserve_slot().unwrap();
        assert!(bindings.bind_reserved(&mut ledger, &mut reservation, identity, kernel_header(0x5000),
            requestor_witness(7), Owner(dropped.clone())).is_ok());
        let (owner, mut release) = bindings.clear_current(&mut ledger, identity).unwrap().unwrap();
        assert_eq!(dropped.get(), 0);
        assert!(bindings.quarantine_release(&mut release, owner).is_ok());
        assert_eq!(dropped.get(), 0);
        assert!(matches!(&bindings.rows[0], RequestorBindingSlot::Quarantined { .. }));
        assert!(!bindings.finish_release(&mut release));
        // The committed reuse cleared only the current header. A later use can take a
        // fresh witness while the refused older PM owner remains retained.
        let mut next = bindings.reserve_slot().unwrap();
        assert!(bindings.bind_reserved(&mut ledger, &mut next, identity, kernel_header(0x6000),
            requestor_witness(8), Owner(dropped.clone())).is_ok());
        assert_eq!(ledger.requestor_witness(ticket, source, 0x6000,
            Some(requestor_witness(8))), Ok(Some(requestor_witness(8))));
        let (newer, mut newer_release) = bindings.clear_current(&mut ledger, identity)
            .unwrap().unwrap();
        assert!(bindings.finish_release(&mut newer_release));
        drop(newer);
        assert_eq!(dropped.get(), 1, "the quarantined prior owner is still held");
    }

    #[test]
    fn retired_generation_releases_only_its_own_requestor_after_address_reuse() {
        #[derive(Debug)]
        struct Owner(u64);
        let mut ledger = SourceIrpLedger::new();
        let old = allocation(0x2000, 11);
        let old_ticket = ledger.register(old).unwrap();
        let old_identity = SourceIrpForwardIdentity::new(old_ticket, old).unwrap();
        let mut bindings = SourceIrpRequestorBindings::new();
        let mut reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut reservation, old_identity, kernel_header(0x5000),
            requestor_witness(7), Owner(41)).unwrap();
        assert!(matches!(unsafe {
            bindings.take_after_verified_retirement(&ledger, old_identity)
        }, Err(SourceIrpLedgerError::WrongIdentity)));
        ledger.retire(old_ticket, old).unwrap();
        let fresh = SourceIrpAllocation { pool_generation: 2, ..old };
        let fresh_ticket = ledger.register(fresh).unwrap();
        let fresh_identity = SourceIrpForwardIdentity::new(fresh_ticket, fresh).unwrap();
        let mut fresh_reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut fresh_reservation, fresh_identity, kernel_header(0x6000),
            requestor_witness(8), Owner(42)).unwrap();
        let (old_owner, mut old_release) = unsafe {
            bindings.take_after_verified_retirement(&ledger, old_identity)
        }.unwrap().unwrap();
        assert_eq!(old_owner.0, 41);
        assert!(bindings.finish_release(&mut old_release));
        assert_eq!(ledger.requestor_witness(fresh_ticket, fresh, 0x6000,
            Some(requestor_witness(8))), Ok(Some(requestor_witness(8))));
        let (fresh_owner, mut fresh_release) = bindings.clear_current(&mut ledger, fresh_identity)
            .unwrap().unwrap();
        assert_eq!(fresh_owner.0, 42);
        assert!(bindings.finish_release(&mut fresh_release));
    }

    #[test]
    fn checked_current_requires_the_live_registration_and_header_thread() {
        #[derive(Debug)]
        struct Owner(u64);
        let mut ledger = SourceIrpLedger::new();
        let allocation = allocation(0x2000, 11);
        let ticket = ledger.register(allocation).unwrap();
        let source = SourceIrpForwardIdentity::new(ticket, allocation).unwrap();
        let mut bindings = SourceIrpRequestorBindings::new();
        assert!(matches!(bindings.checked_current(&ledger, source, 0), Ok(None)));
        assert!(matches!(bindings.checked_current(&ledger, source, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));

        let mut reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut reservation, source, kernel_header(0x5000),
            requestor_witness(7), Owner(41)).unwrap();
        assert_eq!(bindings.checked_current(&ledger, source, 0x5000)
            .unwrap().map(|owner| owner.0), Some(41));
        assert!(matches!(bindings.checked_current(&ledger, source, 0),
            Err(SourceIrpLedgerError::WrongIdentity)));
        assert!(matches!(bindings.checked_current(&ledger, source, 0x6000),
            Err(SourceIrpLedgerError::WrongIdentity)));
        let stale_pool = SourceIrpForwardIdentity::new(ticket, SourceIrpAllocation {
            pool_generation: allocation.pool_generation + 1, ..allocation
        }).unwrap();
        assert!(matches!(bindings.checked_current(&ledger, stale_pool, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));
        let stale_ticket = SourceIrpForwardIdentity::new(
            crate::retained_query_path_forward::SourceIrpTicket::new(
                allocation.domain, ticket.id.get(), ticket.generation.get() + 1,
            ).unwrap(), allocation,
        ).unwrap();
        assert!(matches!(bindings.checked_current(&ledger, stale_ticket, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));

        let (owner, mut release) = bindings.clear_current(&mut ledger, source)
            .unwrap().unwrap();
        assert_eq!(owner.0, 41);
        bindings.quarantine_release(&mut release, owner).unwrap();
        assert!(matches!(bindings.checked_current(&ledger, source, 0), Ok(None)),
            "a quarantined prior owner cannot impersonate a current header");
        assert!(matches!(bindings.checked_current(&ledger, source, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));
    }

    #[test]
    fn checked_current_header_refuses_mutated_mode_and_apc_environment() {
        #[derive(Debug)]
        struct Owner(u64);
        let mut ledger = SourceIrpLedger::new();
        let allocation = allocation(0x3000, 11);
        let ticket = ledger.register(allocation).unwrap();
        let source = SourceIrpForwardIdentity::new(ticket, allocation).unwrap();
        let mut bindings = SourceIrpRequestorBindings::new();
        let kernel = ProjectedRequestorHeader::caller(0x5000, AccessMode::KernelMode, 0).unwrap();
        assert!(matches!(bindings.checked_current_header(
            &ledger, source, ProjectedRequestorHeader::threadless_kernel()), Ok(None)));
        let mut reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut reservation, source,
            kernel, requestor_witness(17), Owner(41)).unwrap();
        assert_eq!(bindings.checked_current_header(&ledger, source, kernel)
            .unwrap().map(|owner| owner.0), Some(41));
        for tampered in [
            ProjectedRequestorHeader::caller(0x5000, AccessMode::UserMode, 0).unwrap(),
            ProjectedRequestorHeader::caller(0x5000, AccessMode::KernelMode, 1).unwrap(),
        ] {
            assert!(matches!(bindings.checked_current_header(&ledger, source, tampered),
                Err(SourceIrpLedgerError::WrongIdentity)),
                "packet mode and APC environment must agree with the authenticated bind");
        }
    }

    #[test]
    fn checked_current_header_keeps_user_and_attached_kernel_provenance_distinct() {
        let mut ledger = SourceIrpLedger::new();
        let mut bindings = SourceIrpRequestorBindings::new();
        for (address, header) in [
            (0x3000, ProjectedRequestorHeader::caller(
                0x5000, AccessMode::UserMode, 0).unwrap()),
            (0x4000, ProjectedRequestorHeader::caller(
                0x6000, AccessMode::KernelMode, 1).unwrap()),
        ] {
            let allocation = allocation(address, 11);
            let ticket = ledger.register(allocation).unwrap();
            let source = SourceIrpForwardIdentity::new(ticket, allocation).unwrap();
            let mut reservation = bindings.reserve_slot().unwrap();
            bindings.bind_reserved(&mut ledger, &mut reservation, source, header,
                requestor_witness(address), address).unwrap();
            assert_eq!(bindings.checked_current_header(&ledger, source, header)
                .unwrap().copied(), Some(address));
            let wrong_mode = ProjectedRequestorHeader::caller(header.thread_body(),
                if header.requestor_mode() == 0 { AccessMode::UserMode }
                else { AccessMode::KernelMode }, header.apc_environment()).unwrap();
            let wrong_apc = ProjectedRequestorHeader::caller(header.thread_body(),
                if header.requestor_mode() == 0 { AccessMode::KernelMode }
                else { AccessMode::UserMode }, 1 - header.apc_environment()).unwrap();
            for tampered in [wrong_mode, wrong_apc] {
                assert!(matches!(bindings.checked_current_header(&ledger, source, tampered),
                    Err(SourceIrpLedgerError::WrongIdentity)));
            }
        }
    }

    #[test]
    fn checked_current_cannot_use_a_retired_generation_after_address_reuse() {
        #[derive(Debug)]
        struct Owner(u64);
        let mut ledger = SourceIrpLedger::new();
        let old = allocation(0x2000, 11);
        let old_ticket = ledger.register(old).unwrap();
        let old_source = SourceIrpForwardIdentity::new(old_ticket, old).unwrap();
        let mut bindings = SourceIrpRequestorBindings::new();
        let mut reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut reservation, old_source, kernel_header(0x5000),
            requestor_witness(7), Owner(41)).unwrap();
        ledger.retire(old_ticket, old).unwrap();
        assert!(matches!(bindings.checked_current(&ledger, old_source, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));

        let fresh = SourceIrpAllocation { pool_generation: 2, ..old };
        let fresh_ticket = ledger.register(fresh).unwrap();
        let fresh_source = SourceIrpForwardIdentity::new(fresh_ticket, fresh).unwrap();
        assert!(matches!(bindings.checked_current(&ledger, fresh_source, 0), Ok(None)));
        assert!(matches!(bindings.checked_current(&ledger, fresh_source, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));
        let mut fresh_reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut fresh_reservation, fresh_source, kernel_header(0x5000),
            requestor_witness(8), Owner(42)).unwrap();
        assert_eq!(bindings.checked_current(&ledger, fresh_source, 0x5000)
            .unwrap().map(|owner| owner.0), Some(42));
        assert!(matches!(bindings.checked_current(&ledger, old_source, 0x5000),
            Err(SourceIrpLedgerError::WrongIdentity)));
    }

    #[test]
    fn checked_current_refuses_a_closed_caller_projection_without_moving_its_owner() {
        #[derive(Debug)]
        struct Owner(u64);
        let mut ledger = SourceIrpLedger::new();
        let allocation = SourceIrpAllocation {
            owner: SourceIrpOwner::HostedCaller(3), ..allocation(0x2000, 11)
        };
        let ticket = ledger.register(allocation).unwrap();
        let source = SourceIrpForwardIdentity::new(ticket, allocation).unwrap();
        let mut bindings = SourceIrpRequestorBindings::new();
        let mut reservation = bindings.reserve_slot().unwrap();
        bindings.bind_reserved(&mut ledger, &mut reservation, source, kernel_header(0x5000),
            requestor_witness(7), Owner(41)).unwrap();
        assert_eq!(bindings.checked_current(&ledger, source, 0x5000)
            .unwrap().map(|owner| owner.0), Some(41));
        ledger.begin_hosted_caller_retirement(ticket, allocation).unwrap();
        assert!(matches!(bindings.checked_current(&ledger, source, 0x5000),
            Err(SourceIrpLedgerError::RetirementStarted)));
        assert_eq!(bindings.rows.len(), 1);
        assert!(matches!(&bindings.rows[0], RequestorBindingSlot::Active(current)
            if current.reference.0 == 41));
    }

}
