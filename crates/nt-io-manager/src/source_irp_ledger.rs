//! Generation-bearing ownership for native IRPs allocated inside hosted components.
//!
//! The component address is a lookup key within one physical hosted domain, never a transport
//! identity. A forwarded IRP stays pinned until its source-domain completion has finished.

use alloc::vec::Vec;
use core::num::NonZeroU64;

use crate::retained_query_path_forward::SourceIrpTicket;
use crate::{HostedDomainId, HostedDomainIdentity};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceIrpOwner {
    /// Storage allocated by `IoAllocateIrp` in the hosted driver. The driver may request free.
    HostedDriver(usize),
    /// Caller-owned storage projected into a hosted driver for one canonical dispatch.
    /// The driver may forward this IRP, but only the projection owner may retire it.
    HostedCaller(usize),
    Win32k,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceIrpAllocation {
    pub owner: SourceIrpOwner,
    pub domain: HostedDomainIdentity,
    pub component_address: u64,
    pub bytes: u64,
    pub stack_count: u8,
    pub pool_generation: u64,
}

impl SourceIrpAllocation {
    pub(crate) fn valid(self) -> bool {
        self.domain.domain_id != HostedDomainId::NULL
            && self.domain.cookie != 0
            && self.component_address != 0
            && self.bytes != 0
            && self.stack_count != 0
            && self.pool_generation != 0
    }
}

/// Observational correlation only; neither this value nor a retained Reply owns a source pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceIrpForwardIdentity {
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
}

impl SourceIrpForwardIdentity {
    pub fn new(ticket: SourceIrpTicket, allocation: SourceIrpAllocation) -> Option<Self> {
        (allocation.valid() && ticket.domain == allocation.domain)
            .then_some(Self { ticket, allocation })
    }

    pub fn ticket(self) -> SourceIrpTicket { self.ticket }

    pub fn allocation(self) -> SourceIrpAllocation { self.allocation }

    /// A transport-only tail must not reject a newly allocated source at the same address.
    pub fn duplicates_owned(self, incoming: Self, source_pin_owned: bool) -> bool {
        source_pin_owned && self == incoming
    }
}

/// One use of a physically registered IRP. A terminal use may remain owned
/// through provider ACK while the same pool allocation starts a newer use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceIrpUseTicket {
    registration: SourceIrpTicket,
    epoch: NonZeroU64,
}

/// Root-owned lifetime observation for an ETHREAD attached to one current IRP header use.
/// The number alone is never authority; admission also checks the exact registration and body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceIrpRequestorWitnessId(NonZeroU64);

impl SourceIrpRequestorWitnessId {
    pub fn new(id: u64) -> Option<Self> { NonZeroU64::new(id).map(Self) }
    pub fn get(self) -> u64 { self.0.get() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RequestorWitness {
    thread_body: u64,
    id: SourceIrpRequestorWitnessId,
}

/// A move-only requestor reference for one forwarded use. The current IRP header may be
/// initialized or reused while this owner and its exact terminal acknowledgement remain live.
#[must_use = "retain the requestor reference through the exact forward acknowledgement"]
pub struct SourceIrpRequestorUse<R> {
    source: SourceIrpForwardIdentity,
    witness: SourceIrpRequestorWitnessId,
    ack_token: NonZeroU64,
    reference: R,
}

/// Proof supplied only after the native owner has authenticated and completed the physical
/// acknowledgement. A copied token or pointer cannot construct this proof safely.
pub struct SourceIrpRequestorAck {
    source: SourceIrpForwardIdentity,
    witness: SourceIrpRequestorWitnessId,
    token: NonZeroU64,
}

impl SourceIrpRequestorAck {
    /// The caller must have checked the exact source, witness, token, and native ACK effect.
    /// An uncertain ACK is never sufficient to release the retained reference.
    pub unsafe fn after_checked_native_ack(
        source: SourceIrpForwardIdentity,
        witness: SourceIrpRequestorWitnessId,
        token: u64,
    ) -> Option<Self> {
        Some(Self { source, witness, token: NonZeroU64::new(token)? })
    }
}

impl<R> SourceIrpRequestorUse<R> {
    /// Move a separately acquired reference into the exact current header's forward owner.
    /// A refusal returns the reference to its caller; the ledger never drops PM authority.
    pub fn capture(
        ledger: &SourceIrpLedger,
        source: SourceIrpForwardIdentity,
        thread_body: u64,
        witness: SourceIrpRequestorWitnessId,
        ack_token: u64,
        reference: R,
    ) -> Result<Self, (SourceIrpLedgerError, R)> {
        let Some(ack_token) = NonZeroU64::new(ack_token) else {
            return Err((SourceIrpLedgerError::WrongIdentity, reference));
        };
        if !ledger.admits_forward(source.ticket(), source.allocation()) {
            return Err((SourceIrpLedgerError::WrongIdentity, reference));
        }
        match ledger.requestor_witness(
            source.ticket(), source.allocation(), thread_body, Some(witness),
        ) {
            Ok(Some(id)) if id == witness => Ok(Self {
                source, witness, ack_token, reference,
            }),
            _ => Err((SourceIrpLedgerError::WrongIdentity, reference)),
        }
    }

    /// Release authority only against the checked ACK for this exact use. On mismatch, the
    /// owner is returned intact so the native caller can quarantine or retry reconciliation.
    pub fn into_reference_after_ack(self, ack: SourceIrpRequestorAck) -> Result<R, Self> {
        if ack.source != self.source || ack.witness != self.witness
            || ack.token != self.ack_token
        { return Err(self); }
        Ok(self.reference)
    }
}

impl SourceIrpUseTicket {
    pub fn new(registration: SourceIrpTicket, epoch: NonZeroU64) -> Option<Self> {
        (registration.domain.domain_id != HostedDomainId::NULL
            && registration.domain.cookie != 0)
            .then_some(Self { registration, epoch })
    }

    pub fn registration(self) -> SourceIrpTicket { self.registration }
    pub fn epoch(self) -> NonZeroU64 { self.epoch }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceIrpLedgerError {
    InvalidAllocation,
    AlreadyLive,
    NotFound,
    WrongIdentity,
    Pinned,
    RetirementStarted,
    AlreadyDeferred,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceIrpRetirement {
    Retired(SourceIrpTicket),
    Deferred(SourceIrpTicket),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceIrpForwardTerminalRelease {
    KeepAllocation,
    RetireAllocation,
}

/// Pool-free routing only; driver-owned storage still requires exact retirement admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourcePoolFreeAdmission {
    Unregistered,
    DriverOwned(SourceIrpAllocation),
    Protected(SourceIrpAllocation),
}

#[derive(Clone, Copy, Debug)]
struct Row {
    allocation: SourceIrpAllocation,
    ticket: SourceIrpTicket,
    pins: u32,
    retirement_started: bool,
    /// The packet's memory is freed: its address belongs to whoever the pool gives it to next.
    memory_released: bool,
    defer_free_armed: bool,
    free_requested: bool,
    driver_local_terminal: bool,
    current_scsi_epoch: NonZeroU64,
    scsi_epoch_used: bool,
    requestor_witness: Option<RequestorWitness>,
}

impl Row {
    /// Whether this registration still owns the packet at an address. A lookup by ticket keeps
    /// finding the row until its terminal finishes.
    fn holds(&self, domain: HostedDomainIdentity, component_address: u64) -> bool {
        self.allocation.domain == domain
            && self.allocation.component_address == component_address
            && !self.memory_released
    }
}

#[derive(Clone, Copy, Debug)]
struct ScsiUseRow {
    ticket: SourceIrpUseTicket,
    allocation: SourceIrpAllocation,
    free_armed: bool,
}

pub struct SourceIrpLedger {
    rows: Vec<Row>,
    scsi_uses: Vec<ScsiUseRow>,
    next_serial: u64,
    /// StartIo owns device/source lifetimes here; the WDM device queue alone selects packets.
    pub(crate) start_io_owners: Vec<crate::start_io_native_owner::StartIoAdmission>,
}

impl Default for SourceIrpLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SourceIrpLedger {
    pub const fn new() -> Self {
        Self {
            rows: Vec::new(),
            scsi_uses: Vec::new(),
            next_serial: 1,
            start_io_owners: Vec::new(),
        }
    }

    pub fn register(
        &mut self,
        allocation: SourceIrpAllocation,
    ) -> Result<SourceIrpTicket, SourceIrpLedgerError> {
        if !allocation.valid() {
            return Err(SourceIrpLedgerError::InvalidAllocation);
        }
        if let Some(row) = self.rows.iter().find(|row| {
            row.allocation.owner == allocation.owner
                && row.holds(allocation.domain, allocation.component_address)
        }) {
            return if row.allocation == allocation && !row.free_requested && !row.retirement_started
            {
                Ok(row.ticket)
            } else {
                Err(SourceIrpLedgerError::AlreadyLive)
            };
        }
        self.rows
            .try_reserve(1)
            .map_err(|_| SourceIrpLedgerError::Exhausted)?;
        let serial = self.next_serial;
        self.next_serial = serial
            .checked_add(1)
            .ok_or(SourceIrpLedgerError::Exhausted)?;
        let ticket = SourceIrpTicket::new(allocation.domain, serial, serial)
            .ok_or(SourceIrpLedgerError::Exhausted)?;
        self.rows.push(Row {
            allocation,
            ticket,
            pins: 0,
            retirement_started: false,
            memory_released: false,
            defer_free_armed: false,
            free_requested: false,
            driver_local_terminal: false,
            current_scsi_epoch: NonZeroU64::new(1).unwrap(),
            scsi_epoch_used: false,
            requestor_witness: None,
        });
        Ok(ticket)
    }

    /// Bind only a root-validated thread lifetime to the current exact source registration.
    /// Repeating the same binding is harmless; a different body or witness requires header reuse.
    pub fn bind_requestor_witness(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
        thread_body: u64,
        id: SourceIrpRequestorWitnessId,
    ) -> Result<(), SourceIrpLedgerError> {
        if thread_body == 0 { return Err(SourceIrpLedgerError::WrongIdentity); }
        let row = self.rows.iter_mut().find(|row| {
            row.ticket == ticket && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started || row.free_requested {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        let witness = RequestorWitness { thread_body, id };
        match row.requestor_witness {
            Some(existing) if existing != witness => Err(SourceIrpLedgerError::WrongIdentity),
            _ => { row.requestor_witness = Some(witness); Ok(()) }
        }
    }

    /// A zero Tail.Overlay.Thread is always threadless. A nonzero body must match the
    /// previously bound root witness; the caller cannot mint authority from the body alone.
    pub fn requestor_witness(
        &self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
        thread_body: u64,
        observed: Option<SourceIrpRequestorWitnessId>,
    ) -> Result<Option<SourceIrpRequestorWitnessId>, SourceIrpLedgerError> {
        let row = self.rows.iter().find(|row| {
            row.ticket == ticket && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if thread_body == 0 { return Ok(None); }
        let witness = row.requestor_witness.ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if witness.thread_body != thread_body || observed != Some(witness.id) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        Ok(Some(witness.id))
    }

    /// Called only after exact native IoInitializeIrp/IoReuseIrp admission succeeds.
    /// Older in-flight uses retain their own thread/process reference through terminal ACK.
    pub fn clear_requestor_witness(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self.rows.iter_mut().find(|row| {
            row.ticket == ticket && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started || row.free_requested {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        row.requestor_witness = None;
        Ok(())
    }

    /// Claim the current IRP header use without conflating it with another
    /// submission retained against the same physical registration.
    pub fn pin_scsi_use(
        &mut self,
        registration: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<SourceIrpUseTicket, SourceIrpLedgerError> {
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let index = self.rows.iter().position(|row| {
            row.ticket == registration && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        let row = &self.rows[index];
        if row.retirement_started || row.free_requested || row.defer_free_armed {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if row.scsi_epoch_used {
            return Err(SourceIrpLedgerError::AlreadyLive);
        }
        let owned = self.scsi_uses.iter().filter(|use_row| {
            use_row.ticket.registration == registration && use_row.allocation == allocation
        }).count();
        if Some(row.pins) != u32::try_from(owned).ok() {
            return Err(SourceIrpLedgerError::Pinned);
        }
        let pins = row.pins.checked_add(1).ok_or(SourceIrpLedgerError::Exhausted)?;
        let ticket = SourceIrpUseTicket { registration, epoch: row.current_scsi_epoch };
        self.scsi_uses.try_reserve(1).map_err(|_| SourceIrpLedgerError::Exhausted)?;
        self.rows[index].pins = pins;
        self.rows[index].scsi_epoch_used = true;
        self.scsi_uses.push(ScsiUseRow { ticket, allocation, free_armed: false });
        Ok(ticket)
    }

    /// A completed use still consumes its epoch. The next IoReuseIrp must
    /// advance it even when no prior provider acknowledgement remains pinned.
    /// So must one that finds an older use still waiting for that acknowledgement.
    pub fn scsi_reuse_needed(
        &self, registration: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> bool {
        self.rows.iter().any(|row| row.ticket == registration
            && row.allocation == allocation && row.scsi_epoch_used)
            || self.scsi_uses.iter().any(|use_row| use_row.ticket.registration == registration
                && use_row.allocation == allocation)
    }

    /// The source callback may request a deferred physical free only for its
    /// exact use. This arm does not authorize an unrelated generic forward.
    pub fn arm_scsi_deferred_free(
        &mut self,
        ticket: SourceIrpUseTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self.rows.iter().find(|row| {
            row.ticket == ticket.registration && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started || row.free_requested {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        let use_row = self.scsi_uses.iter_mut().find(|use_row| {
            use_row.ticket == ticket && use_row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if use_row.free_armed {
            return Ok(());
        }
        use_row.free_armed = true;
        Ok(())
    }

    /// Admit `IoReuseIrp` only after every older exact SCSI use has committed
    /// copyback and published its terminal result. The callback is an
    /// observation of retained use authority, never an address-only token.
    pub fn plan_scsi_reuse(
        &mut self,
        registration: SourceIrpTicket,
        allocation: SourceIrpAllocation,
        mut copyback_committed: impl FnMut(SourceIrpUseTicket) -> bool,
    ) -> Result<SourceIrpUseTicket, SourceIrpLedgerError> {
        let index = self.rows.iter().position(|row| {
            row.ticket == registration && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        let row = &self.rows[index];
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        if row.retirement_started || row.free_requested || row.defer_free_armed {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        let owned = self.scsi_uses.iter().filter(|use_row| {
            use_row.ticket.registration == registration && use_row.allocation == allocation
        }).count();
        if Some(row.pins) != u32::try_from(owned).ok() {
            return Err(SourceIrpLedgerError::Pinned);
        }
        if self.scsi_uses.iter().filter(|use_row| {
            use_row.ticket.registration == registration && use_row.allocation == allocation
        }).any(|use_row| !use_row.free_armed
            || !copyback_committed(use_row.ticket)) {
            return Err(SourceIrpLedgerError::Pinned);
        }
        let epoch = row.current_scsi_epoch.get().checked_add(1)
            .and_then(NonZeroU64::new).ok_or(SourceIrpLedgerError::Exhausted)?;
        let ticket = SourceIrpUseTicket { registration, epoch };
        self.rows[index].current_scsi_epoch = epoch;
        self.rows[index].scsi_epoch_used = false;
        Ok(ticket)
    }

    /// A proved-not-entered capture may drop only its own use, with no
    /// provider effect to acknowledge or free arm to discharge.
    pub fn abandon_scsi_use(
        &mut self,
        ticket: SourceIrpUseTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let index = self.rows.iter().position(|row| {
            row.ticket == ticket.registration && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        let use_index = self.scsi_uses.iter().position(|use_row| {
            use_row.ticket == ticket && use_row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if self.scsi_uses[use_index].free_armed || self.rows[index].free_requested
            || self.rows[index].retirement_started || self.rows[index].pins == 0 {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        self.scsi_uses.swap_remove(use_index);
        self.rows[index].pins -= 1;
        Ok(())
    }

    /// A completed no-free callback releases one exact old use; another use
    /// of the same allocation remains pinned and cannot be retired by its ACK.
    pub fn complete_scsi_use(
        &mut self,
        ticket: SourceIrpUseTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let index = self.rows.iter().position(|row| {
            row.ticket == ticket.registration && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        let use_index = self.scsi_uses.iter().position(|use_row| {
            use_row.ticket == ticket && use_row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if self.rows[index].retirement_started || self.rows[index].free_requested
            || !self.scsi_uses[use_index].free_armed || self.rows[index].pins == 0 {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        self.scsi_uses.swap_remove(use_index);
        self.rows[index].pins -= 1;
        Ok(())
    }

    /// Resolve a requested physical free only after this exact use and all
    /// other owners have completed. A surviving use is never consumed by an
    /// older ACK or physical-free acknowledgement.
    pub fn begin_deferred_scsi_retirement(
        &mut self,
        ticket: SourceIrpUseTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<SourceIrpRetirement, SourceIrpLedgerError> {
        let index = self.rows.iter().position(|row| {
            row.ticket == ticket.registration && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        let use_index = self.scsi_uses.iter().position(|use_row| {
            use_row.ticket == ticket && use_row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if self.rows[index].retirement_started || !self.rows[index].free_requested
            || !self.scsi_uses[use_index].free_armed || self.rows[index].pins == 0 {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        self.scsi_uses.swap_remove(use_index);
        self.rows[index].pins -= 1;
        if self.rows[index].pins == 0 {
            self.rows[index].retirement_started = true;
            Ok(SourceIrpRetirement::Retired(ticket.registration))
        } else {
            Ok(SourceIrpRetirement::Deferred(ticket.registration))
        }
    }

    pub fn pin(
        &mut self,
        owner: SourceIrpOwner,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<(SourceIrpTicket, SourceIrpAllocation), SourceIrpLedgerError> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| {
                row.allocation.owner == owner
                    && row.holds(domain, component_address)
            })
            .ok_or(SourceIrpLedgerError::NotFound)?;
        if row.retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        row.pins = row
            .pins
            .checked_add(1)
            .ok_or(SourceIrpLedgerError::Exhausted)?;
        Ok((row.ticket, row.allocation))
    }

    pub fn matches(
        &self,
        owner: SourceIrpOwner,
        allocation: SourceIrpAllocation,
        ticket: SourceIrpTicket,
    ) -> bool {
        self.rows.iter().any(|row| {
            row.allocation.owner == owner && row.allocation == allocation && row.ticket == ticket
        })
    }

    pub fn allocation_for(
        &self,
        owner: SourceIrpOwner,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Option<SourceIrpAllocation> {
        self.rows
            .iter()
            .find(|row| {
                row.allocation.owner == owner
                    && row.holds(domain, component_address)
            })
            .map(|row| row.allocation)
    }

    /// Classify all registered owners at an exact physical domain/address without changing them.
    ///
    /// Caller projections remain protected after retirement begins and until their explicit
    /// physical-free acknowledgement removes the row. The caller must hold the ledger and pool
    /// locks across this observation and any admitted effect; absence is not a transferable token.
    pub fn pool_free_admission(
        &self,
        instance: usize,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<SourcePoolFreeAdmission, SourceIrpLedgerError> {
        if domain.domain_id == HostedDomainId::NULL || domain.cookie == 0 || component_address == 0 {
            return Err(SourceIrpLedgerError::InvalidAllocation);
        }
        let mut matches = self.rows.iter().filter(|row| {
            row.holds(domain, component_address)
        });
        let Some(row) = matches.next() else {
            return Ok(SourcePoolFreeAdmission::Unregistered);
        };
        if matches.next().is_some() {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        Ok(if row.allocation.owner == SourceIrpOwner::HostedDriver(instance) {
            SourcePoolFreeAdmission::DriverOwned(row.allocation)
        } else {
            SourcePoolFreeAdmission::Protected(row.allocation)
        })
    }

    pub fn registered(
        &self,
        owner: SourceIrpOwner,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Option<(SourceIrpTicket, SourceIrpAllocation)> {
        self.rows
            .iter()
            .find(|row| {
                row.allocation.owner == owner
                    && row.holds(domain, component_address)
            })
            .map(|row| (row.ticket, row.allocation))
    }

    /// Check an exact allocation before its owner performs an irreversible native free.
    /// The owner must serialize this check and the subsequent `retire` call.
    pub fn retirement_ready(
        &self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self
            .rows
            .iter()
            .find(|row| row.ticket == ticket)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.allocation != allocation {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        if row.retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if row.pins != 0 {
            return Err(SourceIrpLedgerError::Pinned);
        }
        Ok(())
    }

    /// Admit an in-place IRP header mutation while the caller holds both the source
    /// ownership and physical pool locks. A pending free is distinct from an idle IRP.
    pub fn mutation_ready(
        &self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self.rows.iter().find(|row| row.ticket == ticket)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.allocation != allocation {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        if row.retirement_started || row.defer_free_armed || row.free_requested {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if row.pins != 0 {
            return Err(SourceIrpLedgerError::Pinned);
        }
        Ok(())
    }

    pub fn unpin(&mut self, ticket: SourceIrpTicket) -> Result<(), SourceIrpLedgerError> {
        let scsi_pins = self.scsi_uses.iter()
            .filter(|use_row| use_row.ticket.registration == ticket).count();
        let row = self.rows.iter_mut().find(|row| row.ticket == ticket)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if usize::try_from(row.pins).ok().is_none_or(|pins| pins <= scsi_pins) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.pins -= 1;
        Ok(())
    }

    /// Release a completed driver forward whose callback did not request IRP free.
    /// The terminal adapter calls this only after both source completion and
    /// provider acknowledgement. An unused callback-free arm survives other
    /// active pins and is cleared only when the last owner is released.
    pub fn complete_driver_forward_without_free(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let scsi_pins = self.scsi_uses.iter().filter(|use_row| {
            use_row.ticket.registration == ticket && use_row.allocation == allocation
        }).count();
        let row = self.rows.iter_mut()
            .find(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started || row.free_requested {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if !row.defer_free_armed
            || usize::try_from(row.pins).ok().is_none_or(|pins| pins <= scsi_pins) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.pins -= 1;
        if usize::try_from(row.pins).ok() == Some(scsi_pins) {
            row.defer_free_armed = false;
        }
        Ok(())
    }

    /// Identity observation remains valid during retirement, but fresh forwarding does not.
    pub fn admits_forward(&self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation) -> bool {
        self.rows.iter().any(|row| row.ticket == ticket && row.allocation == allocation
            && !row.retirement_started)
    }

    /// Release one completed forwarding owner. The last owner fences storage before native free.
    /// The native adapter must hold its pool lock before this ownership transition.
    pub fn begin_deferred_driver_retirement(
        &mut self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> Result<SourceIrpRetirement, SourceIrpLedgerError> {
        let scsi_pins = self.scsi_uses.iter().filter(|use_row| {
            use_row.ticket.registration == ticket && use_row.allocation == allocation
        }).count();
        let row = self.rows.iter_mut().find(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started { return Err(SourceIrpLedgerError::RetirementStarted); }
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_))
            || !row.free_requested
            || usize::try_from(row.pins).ok().is_none_or(|pins| pins <= scsi_pins) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.pins -= 1;
        if row.pins != 0 { return Ok(SourceIrpRetirement::Deferred(ticket)); }
        row.retirement_started = true;
        Ok(SourceIrpRetirement::Retired(ticket))
    }

    pub fn finish_driver_forward_after_terminal(
        &mut self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> Result<SourceIrpForwardTerminalRelease, SourceIrpLedgerError> {
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_))
            || !self.driver_local_terminal_completed(ticket, allocation)
        {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let requested_free = self.rows.iter().find(|row| {
            row.ticket == ticket && row.allocation == allocation
        }).is_some_and(|row| row.free_requested);
        if requested_free {
            match self.begin_deferred_driver_retirement(ticket, allocation)? {
                SourceIrpRetirement::Retired(_) =>
                    Ok(SourceIrpForwardTerminalRelease::RetireAllocation),
                SourceIrpRetirement::Deferred(_) =>
                    Ok(SourceIrpForwardTerminalRelease::KeepAllocation),
            }
        } else {
            self.complete_driver_forward_without_free(ticket, allocation)?;
            if let Some(row) = self.rows.iter_mut().find(|row| {
                row.ticket == ticket && row.allocation == allocation && !row.defer_free_armed
            }) {
                row.driver_local_terminal = false;
            }
            Ok(SourceIrpForwardTerminalRelease::KeepAllocation)
        }
    }

    /// Called only after the native adapter validates the exact canonical terminal node.
    /// This releases forwarding ownership, never the original caller's allocation ownership.
    pub fn release_hosted_caller_terminal_pin(
        &mut self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self.rows.iter_mut().find(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started { return Err(SourceIrpLedgerError::RetirementStarted); }
        if !matches!(allocation.owner, SourceIrpOwner::HostedCaller(_)) || row.pins == 0 {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.pins -= 1;
        Ok(())
    }

    /// Only a retained cross-domain forward may authorize the source callback to defer free.
    /// Merely holding a pin does not change the ordinary `IoFreeIrp` contract.
    pub fn arm_deferred_free(
        &mut self,
        ticket: SourceIrpTicket,
    ) -> Result<(), SourceIrpLedgerError> {
        let scsi_pins = self.scsi_uses.iter()
            .filter(|use_row| use_row.ticket.registration == ticket).count();
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.ticket == ticket)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if usize::try_from(row.pins).ok().is_none_or(|pins| pins <= scsi_pins)
            || row.retirement_started || row.defer_free_armed || row.free_requested {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.defer_free_armed = true;
        Ok(())
    }

    pub fn deferred_free_requested(&self, ticket: SourceIrpTicket) -> bool {
        self.rows
            .iter()
            .any(|row| row.ticket == ticket && row.free_requested)
    }

    /// The native completion stack's true terminal is a separate receipt from
    /// an early callback request to free the pinned source IRP.
    pub fn mark_driver_local_terminal(
        &mut self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self.rows.iter_mut().find(|row| {
            row.ticket == ticket && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_))
            || row.retirement_started || !row.defer_free_armed
            || row.pins == 0 || row.driver_local_terminal
        {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.driver_local_terminal = true;
        Ok(())
    }

    /// A driver whose completion routine kept the IRP uses it again (`IoReuseIrp`) without ever
    /// freeing it. Its use proves that the completed forward has nothing left to wait for. True
    /// until that forward has let go of the IRP.
    pub fn reclaim_completed_forward(
        &mut self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> bool {
        let Some(row) = self.rows.iter_mut().find(|row| {
            row.ticket == ticket && row.allocation == allocation
        }) else { return false; };
        if !matches!(allocation.owner, SourceIrpOwner::HostedDriver(_))
            || row.retirement_started || row.free_requested
            || !row.defer_free_armed || row.pins == 0
        {
            return false;
        }
        row.driver_local_terminal = true;
        true
    }

    /// The forward of this IRP is over and its driver did not free it.
    pub fn driver_kept_irp(&self, ticket: SourceIrpTicket) -> bool {
        self.rows.iter().any(|row| row.ticket == ticket && row.driver_local_terminal
            && !row.retirement_started && !row.free_requested)
    }

    pub fn driver_local_terminal_completed(
        &self, ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    ) -> bool {
        self.rows.iter().any(|row| row.ticket == ticket && row.allocation == allocation
            && row.driver_local_terminal && !row.retirement_started)
    }

    /// Resolve and pin one IRP that the exact hosted instance is allowed to forward.
    pub fn pin_hosted_forward(
        &mut self,
        instance: usize,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<(SourceIrpTicket, SourceIrpAllocation), SourceIrpLedgerError> {
        let index = self.hosted_forward_row(instance, domain, component_address)?;
        let row = &mut self.rows[index];
        if row.retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        row.pins = row
            .pins
            .checked_add(1)
            .ok_or(SourceIrpLedgerError::Exhausted)?;
        Ok((row.ticket, row.allocation))
    }

    /// The IRP the exact hosted instance may forward, observed without pinning it: the same
    /// owner rule as `pin_hosted_forward`, and a packet whose retirement began is refused.
    pub fn hosted_forward_allocation(
        &self,
        instance: usize,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<(SourceIrpTicket, SourceIrpAllocation), SourceIrpLedgerError> {
        let row = &self.rows[self.hosted_forward_row(instance, domain, component_address)?];
        if row.retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        Ok((row.ticket, row.allocation))
    }

    /// Driver-allocated and caller-owned projections share the forwarding contract but retain
    /// distinct teardown authority. More than one matching owner is an invalid ambiguity.
    fn hosted_forward_row(
        &self,
        instance: usize,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<usize, SourceIrpLedgerError> {
        let mut found = None;
        for (index, row) in self.rows.iter().enumerate() {
            let owned_by_instance = matches!(
                row.allocation.owner,
                SourceIrpOwner::HostedDriver(owner) | SourceIrpOwner::HostedCaller(owner)
                    if owner == instance
            );
            if owned_by_instance
                && row.holds(domain, component_address)
            {
                if found.replace(index).is_some() {
                    return Err(SourceIrpLedgerError::WrongIdentity);
                }
            }
        }
        found.ok_or(SourceIrpLedgerError::NotFound)
    }

    /// `IoFreeIrp` authority is limited to storage allocated by the exact hosted driver.
    /// A free inside an explicitly armed completion is deferred; an unpinned free remains live
    /// until the caller completes physical teardown and calls `retire` under the same lock.
    pub fn prepare_driver_free(
        &mut self,
        instance: usize,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<SourceIrpRetirement, SourceIrpLedgerError> {
        self.prepare_free(
            SourceIrpOwner::HostedDriver(instance),
            domain,
            component_address,
        )
    }

    fn prepare_free(
        &mut self,
        owner: SourceIrpOwner,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> Result<SourceIrpRetirement, SourceIrpLedgerError> {
        let index = self
            .rows
            .iter()
            .position(|row| {
                row.allocation.owner == owner
                    && row.holds(domain, component_address)
            })
            .ok_or(SourceIrpLedgerError::NotFound)?;
        if self.rows[index].retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if self.rows[index].pins != 0 {
            let exact_scsi_uses = self.scsi_uses.iter().filter(|use_row| {
                use_row.ticket.registration == self.rows[index].ticket
                    && use_row.allocation == self.rows[index].allocation
            }).count();
            let armed_scsi_uses = self.scsi_uses.iter().filter(|use_row| {
                use_row.ticket.registration == self.rows[index].ticket
                    && use_row.allocation == self.rows[index].allocation
                    && use_row.free_armed
            }).count();
            let Some(generic_pins) = usize::try_from(self.rows[index].pins).ok()
                .and_then(|pins| pins.checked_sub(exact_scsi_uses)) else {
                return Err(SourceIrpLedgerError::WrongIdentity);
            };
            if armed_scsi_uses != exact_scsi_uses
                || (generic_pins != 0 && !self.rows[index].defer_free_armed) {
                return Err(SourceIrpLedgerError::Pinned);
            }
            if self.rows[index].free_requested {
                return Err(SourceIrpLedgerError::AlreadyDeferred);
            }
            self.rows[index].free_requested = true;
            return Ok(SourceIrpRetirement::Deferred(self.rows[index].ticket));
        }
        Ok(SourceIrpRetirement::Retired(self.rows[index].ticket))
    }

    /// Cancel a registration that never entered a MajorFunction or published a requestor
    /// witness. This is for the op6 pre-entry transaction only; completed or pinned rows use
    /// the normal terminal and acknowledgement lifecycle.
    pub fn cancel_unentered_hosted_caller_registration(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        if !matches!(allocation.owner, SourceIrpOwner::HostedCaller(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let index = self.rows.iter().position(|row| {
            row.ticket == ticket && row.allocation == allocation
        }).ok_or(SourceIrpLedgerError::WrongIdentity)?;
        let row = &self.rows[index];
        if row.pins != 0 || row.requestor_witness.is_some() || row.retirement_started
            || row.free_requested || row.defer_free_armed
            || self.scsi_uses.iter().any(|use_row| {
                use_row.ticket.registration == ticket && use_row.allocation == allocation
            })
        {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        self.rows.swap_remove(index);
        Ok(())
    }

    /// Atomically close a caller-owned projection to new pins before native teardown.
    ///
    /// Once this succeeds, an uncertain native free must leave the row closed and retained. The
    /// caller may finish retirement only after receiving an unambiguous native-free acknowledgement.
    pub fn begin_hosted_caller_retirement(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        if !matches!(allocation.owner, SourceIrpOwner::HostedCaller(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if row.retirement_started {
            return Err(SourceIrpLedgerError::RetirementStarted);
        }
        if row.pins != 0 {
            return Err(SourceIrpLedgerError::Pinned);
        }
        row.retirement_started = true;
        Ok(())
    }

    /// Give up the packet's address, under the same lock as its physical free. The pool may hand
    /// the address to another lane before the terminal finishes; the row itself stays.
    pub fn release_hosted_caller_memory(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        let row = self.rows.iter_mut()
            .find(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if !matches!(allocation.owner, SourceIrpOwner::HostedCaller(_))
            || !row.retirement_started || row.pins != 0 || row.memory_released
        {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        row.memory_released = true;
        Ok(())
    }

    /// Remove a closed caller-owned projection after exact native-free acknowledgement.
    pub fn finish_hosted_caller_retirement(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        if !matches!(allocation.owner, SourceIrpOwner::HostedCaller(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let index = self
            .rows
            .iter()
            .position(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if !self.rows[index].retirement_started || self.rows[index].pins != 0 {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        self.rows.swap_remove(index);
        Ok(())
    }

    /// Remove the exact allocation after its owner has completed native teardown.
    /// The caller must serialize `retirement_ready`, teardown, and this operation.
    pub fn retire(
        &mut self,
        ticket: SourceIrpTicket,
        allocation: SourceIrpAllocation,
    ) -> Result<(), SourceIrpLedgerError> {
        if matches!(allocation.owner, SourceIrpOwner::HostedCaller(_)) {
            return Err(SourceIrpLedgerError::WrongIdentity);
        }
        let index = self
            .rows
            .iter()
            .position(|row| row.ticket == ticket && row.allocation == allocation)
            .ok_or(SourceIrpLedgerError::WrongIdentity)?;
        if self.rows[index].pins != 0 {
            return Err(SourceIrpLedgerError::Pinned);
        }
        if self.scsi_uses.iter().any(|use_row| {
            use_row.ticket.registration == ticket && use_row.allocation == allocation
        }) {
            return Err(SourceIrpLedgerError::Pinned);
        }
        self.rows.swap_remove(index);
        Ok(())
    }

    pub fn live_for_owner(&self, owner: SourceIrpOwner, domain: HostedDomainIdentity) -> usize {
        self.rows
            .iter()
            .filter(|row| row.allocation.owner == owner && row.allocation.domain == domain)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allocation(address: u64, cookie: u64) -> SourceIrpAllocation {
        SourceIrpAllocation {
            owner: SourceIrpOwner::HostedDriver(3),
            domain: HostedDomainIdentity {
                domain_id: HostedDomainId(7),
                cookie,
            },
            component_address: address,
            bytes: 0x128,
            stack_count: 2,
            pool_generation: 1,
        }
    }

    fn caller_allocation(address: u64, cookie: u64) -> SourceIrpAllocation {
        SourceIrpAllocation {
            owner: SourceIrpOwner::HostedCaller(3),
            ..allocation(address, cookie)
        }
    }

    fn requestor_witness(id: u64) -> SourceIrpRequestorWitnessId {
        SourceIrpRequestorWitnessId::new(id).unwrap()
    }

    #[test]
    fn unentered_caller_registration_can_roll_back_only_without_witness_or_pin() {
        let mut ledger = SourceIrpLedger::new();
        let source = caller_allocation(0x2000, 11);
        let ticket = ledger.register(source).unwrap();
        assert_eq!(ledger.cancel_unentered_hosted_caller_registration(ticket, source), Ok(()));
        assert_eq!(ledger.registered(source.owner, source.domain, source.component_address), None);

        let ticket = ledger.register(source).unwrap();
        ledger.bind_requestor_witness(ticket, source, 0x5000, requestor_witness(7)).unwrap();
        assert_eq!(ledger.cancel_unentered_hosted_caller_registration(ticket, source),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.requestor_witness(ticket, source, 0x5000, Some(requestor_witness(7))),
            Ok(Some(requestor_witness(7))));

        let pinned = caller_allocation(0x3000, 11);
        let pinned_ticket = ledger.register(pinned).unwrap();
        ledger.pin_hosted_forward(3, pinned.domain, pinned.component_address).unwrap();
        assert_eq!(ledger.cancel_unentered_hosted_caller_registration(pinned_ticket, pinned),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.registered(pinned.owner, pinned.domain, pinned.component_address),
            Some((pinned_ticket, pinned)));

        let stale = caller_allocation(0x4000, 11);
        let stale_ticket = ledger.register(stale).unwrap();
        ledger.cancel_unentered_hosted_caller_registration(stale_ticket, stale).unwrap();
        let fresh = SourceIrpAllocation { pool_generation: stale.pool_generation + 1, ..stale };
        let fresh_ticket = ledger.register(fresh).unwrap();
        assert_eq!(ledger.cancel_unentered_hosted_caller_registration(stale_ticket, stale),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.registered(fresh.owner, fresh.domain, fresh.component_address),
            Some((fresh_ticket, fresh)));
    }

    #[test]
    fn source_irp_zero_requestor_stays_threadless() {
        let mut ledger = SourceIrpLedger::new();
        let source = allocation(0x2000, 11);
        let ticket = ledger.register(source).unwrap();
        assert!(SourceIrpRequestorWitnessId::new(0).is_none());
        assert_eq!(ledger.requestor_witness(ticket, source, 0, None), Ok(None));

        let witness = requestor_witness(7);
        ledger.bind_requestor_witness(ticket, source, 0x5000, witness).unwrap();
        assert_eq!(ledger.requestor_witness(ticket, source, 0, None), Ok(None));
        assert_eq!(
            ledger.bind_requestor_witness(ticket, source, 0, witness),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
    }

    #[test]
    fn source_irp_requestor_requires_exact_ticket_pool_body_and_witness() {
        let mut ledger = SourceIrpLedger::new();
        let source = allocation(0x2000, 11);
        let ticket = ledger.register(source).unwrap();
        let witness = requestor_witness(7);
        let recycled_witness = requestor_witness(8);
        let body = 0x5000;

        assert_eq!(
            ledger.requestor_witness(ticket, source, body, Some(witness)),
            Err(SourceIrpLedgerError::WrongIdentity),
            "a raw IRP thread pointer cannot create its own witness",
        );
        ledger.bind_requestor_witness(ticket, source, body, witness).unwrap();
        assert_eq!(ledger.requestor_witness(ticket, source, body, Some(witness)), Ok(Some(witness)));

        let wrong_ticket = SourceIrpTicket::new(
            source.domain, ticket.id.get(), ticket.generation.get() + 1,
        ).unwrap();
        let wrong_pool = SourceIrpAllocation { pool_generation: 2, ..source };
        for (observed_ticket, observed_allocation) in [
            (wrong_ticket, source),
            (ticket, wrong_pool),
        ] {
            assert_eq!(
                ledger.requestor_witness(observed_ticket, observed_allocation, body, Some(witness)),
                Err(SourceIrpLedgerError::WrongIdentity),
            );
            assert_eq!(
                ledger.bind_requestor_witness(observed_ticket, observed_allocation, body, witness),
                Err(SourceIrpLedgerError::WrongIdentity),
            );
        }
        assert_eq!(
            ledger.requestor_witness(ticket, source, body + 0x1000, Some(witness)),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
        assert_eq!(
            ledger.requestor_witness(ticket, source, body, None),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
        assert_eq!(
            ledger.requestor_witness(ticket, source, body, Some(recycled_witness)),
            Err(SourceIrpLedgerError::WrongIdentity),
            "a recycled ETHREAD body has a different root-owned lifetime witness",
        );
    }

    #[test]
    fn source_irp_reuse_clears_requestor_witness_before_rebinding() {
        let mut ledger = SourceIrpLedger::new();
        let source = allocation(0x2000, 11);
        let ticket = ledger.register(source).unwrap();
        let witness = requestor_witness(7);
        let reused_witness = requestor_witness(8);
        let body = 0x5000;
        ledger.bind_requestor_witness(ticket, source, body, witness).unwrap();

        let stale_pool = SourceIrpAllocation { pool_generation: source.pool_generation + 1, ..source };
        assert_eq!(
            ledger.clear_requestor_witness(ticket, stale_pool),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
        assert_eq!(ledger.requestor_witness(ticket, source, body, Some(witness)), Ok(Some(witness)));

        // Called after exact IoInitializeIrp/IoReuseIrp admission, before the new use is visible.
        ledger.clear_requestor_witness(ticket, source).unwrap();
        assert_eq!(ledger.requestor_witness(ticket, source, 0, None), Ok(None));
        assert_eq!(
            ledger.requestor_witness(ticket, source, body, Some(witness)),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
        ledger.bind_requestor_witness(ticket, source, body, reused_witness).unwrap();
        assert_eq!(
            ledger.requestor_witness(ticket, source, body, Some(reused_witness)),
            Ok(Some(reused_witness)),
        );
        assert_eq!(
            ledger.requestor_witness(ticket, source, body, Some(witness)),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
    }

    #[test]
    fn in_flight_requestor_survives_header_reuse_until_exact_forward_ack() {
        use alloc::rc::Rc;
        use core::cell::Cell;

        // This mock is deliberately move-only, like NativeThreadProcessReference. The
        // production owner must keep it after the current IRP header is reused.
        #[derive(Debug)]
        struct MockRequestorReference(Rc<Cell<u32>>);
        impl Drop for MockRequestorReference {
            fn drop(&mut self) { self.0.set(self.0.get() + 1); }
        }

        let mut ledger = SourceIrpLedger::new();
        let allocation = allocation(0x2000, 11);
        let ticket = ledger.register(allocation).unwrap();
        let source = SourceIrpForwardIdentity::new(ticket, allocation).unwrap();
        let old_witness = requestor_witness(7);
        let new_witness = requestor_witness(8);
        let thread_body = 0x5000;
        let releases = Rc::new(Cell::new(0));
        ledger.bind_requestor_witness(ticket, allocation, thread_body, old_witness).unwrap();

        // capture must check the current ticket, pool generation, ETHREAD body, and
        // witness before accepting the pair and the forward's nonzero ACK token.
        let old = SourceIrpRequestorUse::capture(
            &ledger, source, thread_body, old_witness, 41,
            MockRequestorReference(Rc::clone(&releases)),
        ).expect("exact old requestor is admitted");

        // IoReuseIrp clears only the new header's current witness. The old use
        // still owns its pair; a recycled ETHREAD address gets a new witness.
        ledger.clear_requestor_witness(ticket, allocation).unwrap();
        ledger.bind_requestor_witness(ticket, allocation, thread_body, new_witness).unwrap();
        let new = SourceIrpRequestorUse::capture(
            &ledger, source, thread_body, new_witness, 42,
            MockRequestorReference(Rc::clone(&releases)),
        ).expect("reused header gets an independent requestor owner");
        assert_eq!(releases.get(), 0);
        assert_eq!(ledger.requestor_witness(ticket, allocation, thread_body, Some(old_witness)),
            Err(SourceIrpLedgerError::WrongIdentity));
        let stale = SourceIrpRequestorUse::capture(
            &ledger, source, thread_body, old_witness, 43,
            MockRequestorReference(Rc::clone(&releases)),
        ).err().expect("reused header cannot recapture its old witness");
        assert_eq!(stale.0, SourceIrpLedgerError::WrongIdentity);
        assert_eq!(releases.get(), 0, "failed capture must return the held reference");
        drop(stale.1);
        assert_eq!(releases.get(), 1);

        // These receipts stand for root observations *after* a physical terminal
        // ACK. A copied token or a different source/witness cannot retire old.
        let wrong_token = unsafe {
            SourceIrpRequestorAck::after_checked_native_ack(source, old_witness, 42).unwrap()
        };
        let old = match old.into_reference_after_ack(wrong_token) {
            Ok(_) => panic!("new use's ACK retired the old requestor"),
            Err(old) => old,
        };
        let wrong_witness = unsafe {
            SourceIrpRequestorAck::after_checked_native_ack(source, new_witness, 41).unwrap()
        };
        let old = match old.into_reference_after_ack(wrong_witness) {
            Ok(_) => panic!("recycled ETHREAD witness retired the old requestor"),
            Err(old) => old,
        };
        let foreign_allocation = SourceIrpAllocation { pool_generation: 2, ..allocation };
        let foreign_source = SourceIrpForwardIdentity::new(ticket, foreign_allocation).unwrap();
        let foreign_ack = unsafe {
            SourceIrpRequestorAck::after_checked_native_ack(foreign_source, old_witness, 41).unwrap()
        };
        let old = match old.into_reference_after_ack(foreign_ack) {
            Ok(_) => panic!("foreign pool generation retired the old requestor"),
            Err(old) => old,
        };
        assert_eq!(releases.get(), 1);

        let exact_old_ack = unsafe {
            SourceIrpRequestorAck::after_checked_native_ack(source, old_witness, 41).unwrap()
        };
        drop(old.into_reference_after_ack(exact_old_ack).ok()
            .expect("exact old ACK releases its move-only pair"));
        assert_eq!(releases.get(), 2);
        let exact_new_ack = unsafe {
            SourceIrpRequestorAck::after_checked_native_ack(source, new_witness, 42).unwrap()
        };
        drop(new.into_reference_after_ack(exact_new_ack).ok()
            .expect("new requestor remains owned until its own ACK"));
        assert_eq!(releases.get(), 3);
    }

    #[test]
    fn forward_identity_allows_reused_address_while_old_transport_receipt_remains() {
        let mut ledger = SourceIrpLedger::new();
        let first = allocation(0x2000, 11);
        let ticket = ledger.register(first).unwrap();
        let (pinned_ticket, pinned_allocation) = ledger
            .pin(first.owner, first.domain, first.component_address).unwrap();
        let old = SourceIrpForwardIdentity::new(pinned_ticket, pinned_allocation).unwrap();
        assert!(old.duplicates_owned(old, true));
        ledger.arm_deferred_free(ticket).unwrap();
        assert_eq!(ledger.prepare_driver_free(3, first.domain, first.component_address),
            Ok(SourceIrpRetirement::Deferred(ticket)));
        ledger.unpin(ticket).unwrap();
        assert_eq!(ledger.prepare_driver_free(3, first.domain, first.component_address),
            Ok(SourceIrpRetirement::Retired(ticket)));
        ledger.retire(ticket, first).unwrap();
        let reused = SourceIrpAllocation { pool_generation: first.pool_generation + 1, ..first };
        let new_ticket = ledger.register(reused).unwrap();
        let (current_ticket, current_allocation) = ledger
            .pin(reused.owner, reused.domain, reused.component_address).unwrap();
        assert_eq!(current_ticket, new_ticket);
        let incoming = SourceIrpForwardIdentity::new(current_ticket, current_allocation).unwrap();
        assert_ne!(incoming.ticket(), old.ticket());
        assert_eq!(incoming.allocation().component_address, old.allocation().component_address);
        assert!(!old.duplicates_owned(incoming, false));
        assert!(!old.duplicates_owned(incoming, true));
        assert!(!old.duplicates_owned(old, false));
        // The same predicate covers temporarily moved-out EXECUTING owners, not just Work rows.
        let executing = [(old, false), (incoming, true)];
        assert_eq!(executing.iter().filter(|(identity, owned)|
            identity.duplicates_owned(incoming, *owned)).count(), 1);
        ledger.unpin(new_ticket).unwrap();
        ledger.retire(new_ticket, reused).unwrap();
        assert_eq!(ledger.live_for_owner(first.owner, first.domain), 0);
    }

    #[test]
    fn forward_identity_compares_every_allocation_and_ticket_component() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x2000, 11);
        let ticket = ledger.register(owner).unwrap();
        let identity = SourceIrpForwardIdentity::new(ticket, owner).unwrap();
        for foreign in [
            SourceIrpAllocation { owner: SourceIrpOwner::HostedCaller(3), ..owner },
            SourceIrpAllocation { owner: SourceIrpOwner::HostedDriver(4), ..owner },
            SourceIrpAllocation { component_address: 0x3000, ..owner },
            SourceIrpAllocation { bytes: owner.bytes + 1, ..owner },
            SourceIrpAllocation { stack_count: owner.stack_count + 1, ..owner },
            SourceIrpAllocation { pool_generation: owner.pool_generation + 1, ..owner },
        ] {
            let observed = SourceIrpForwardIdentity::new(ticket, foreign).unwrap();
            assert!(!identity.duplicates_owned(observed, true));
        }
        for foreign_ticket in [
            SourceIrpTicket::new(owner.domain, ticket.id.get() + 1, ticket.generation.get()).unwrap(),
            SourceIrpTicket::new(owner.domain, ticket.id.get(), ticket.generation.get() + 1).unwrap(),
        ] {
            assert!(!identity.duplicates_owned(
                SourceIrpForwardIdentity::new(foreign_ticket, owner).unwrap(), true));
        }
        let foreign = allocation(owner.component_address, owner.domain.cookie + 1);
        let foreign_ticket = ledger.register(foreign).unwrap();
        assert!(!identity.duplicates_owned(
            SourceIrpForwardIdentity::new(foreign_ticket, foreign).unwrap(), true));
        assert_eq!(SourceIrpForwardIdentity::new(ticket, foreign), None);
        let foreign_domain = SourceIrpAllocation {
            domain: HostedDomainIdentity {
                domain_id: HostedDomainId(owner.domain.domain_id.0 + 1),
                cookie: owner.domain.cookie,
            },
            ..owner
        };
        let foreign_ticket = ledger.register(foreign_domain).unwrap();
        assert!(!identity.duplicates_owned(
            SourceIrpForwardIdentity::new(foreign_ticket, foreign_domain).unwrap(), true));
        assert_eq!(SourceIrpForwardIdentity::new(ticket, foreign_domain), None);
    }

    #[test]
    fn forward_identity_rejects_invalid_allocation_metadata() {
        let owner = allocation(0x2000, 11);
        let ticket = SourceIrpTicket::new(owner.domain, 1, 1).unwrap();
        for invalid in [
            SourceIrpAllocation { component_address: 0, ..owner },
            SourceIrpAllocation { bytes: 0, ..owner },
            SourceIrpAllocation { stack_count: 0, ..owner },
            SourceIrpAllocation { pool_generation: 0, ..owner },
            SourceIrpAllocation { domain: HostedDomainIdentity {
                domain_id: HostedDomainId::NULL, cookie: 11 }, ..owner },
            SourceIrpAllocation { domain: HostedDomainIdentity {
                domain_id: owner.domain.domain_id, cookie: 0 }, ..owner },
        ] {
            assert_eq!(SourceIrpForwardIdentity::new(ticket, invalid), None);
        }
    }

    #[test]
    fn address_reuse_never_recovers_a_stale_ticket() {
        let mut ledger = SourceIrpLedger::new();
        let first = allocation(0x2000, 11);
        let first_ticket = ledger.register(first).unwrap();
        assert_eq!(ledger.retire(first_ticket, first), Ok(()));
        let second_ticket = ledger.register(first).unwrap();
        assert_ne!(first_ticket, second_ticket);
        assert_eq!(
            ledger.retire(first_ticket, first),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        assert!(!ledger.matches(first.owner, first, first_ticket));
        assert!(ledger.matches(first.owner, first, second_ticket));
        assert_eq!(ledger.live_for_owner(first.owner, first.domain), 1);
        assert_eq!(
            ledger.unpin(first_ticket),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
    }

    #[test]
    fn pinned_irp_cannot_be_freed_and_exact_retry_recovers_its_ticket() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x2000, 11);
        let ticket = ledger.register(owner).unwrap();
        assert_eq!(ledger.register(owner), Ok(ticket));
        assert_eq!(
            ledger.pin(owner.owner, owner.domain, owner.component_address),
            Ok((ticket, owner))
        );
        assert_eq!(
            ledger.retire(ticket, owner),
            Err(SourceIrpLedgerError::Pinned)
        );
        ledger.unpin(ticket).unwrap();
        assert_eq!(ledger.retire(ticket, owner), Ok(()));
    }

    #[test]
    fn reused_pool_generation_cannot_impersonate_a_live_source_irp() {
        let mut ledger = SourceIrpLedger::new();
        let first = allocation(0x2000, 11);
        let ticket = ledger.register(first).unwrap();
        let reused = SourceIrpAllocation {
            pool_generation: first.pool_generation + 1,
            ..first
        };
        assert_eq!(
            ledger.register(reused),
            Err(SourceIrpLedgerError::AlreadyLive)
        );
        assert!(!ledger.matches(reused.owner, reused, ticket));
        assert_eq!(
            ledger.retirement_ready(ticket, reused),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        ledger.retire(ticket, first).unwrap();
        let next = ledger.register(reused).unwrap();
        assert_ne!(next, ticket);
        assert_eq!(ledger.register(reused), Ok(next));
        assert_eq!(
            ledger.retire(ticket, reused),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
    }

    #[test]
    fn zero_native_pool_generation_is_not_an_allocation_identity() {
        let mut ledger = SourceIrpLedger::new();
        let invalid = SourceIrpAllocation {
            pool_generation: 0,
            ..allocation(0x2000, 11)
        };
        assert_eq!(
            ledger.register(invalid),
            Err(SourceIrpLedgerError::InvalidAllocation)
        );
    }

    #[test]
    fn pointer_and_cookie_are_both_scoped_to_exact_domain() {
        let mut ledger = SourceIrpLedger::new();
        let first = allocation(0x2000, 11);
        let stale_domain = allocation(0x2000, 12);
        let ticket = ledger.register(first).unwrap();
        assert_eq!(
            ledger.pin(first.owner, stale_domain.domain, first.component_address),
            Err(SourceIrpLedgerError::NotFound)
        );
        assert_eq!(
            ledger.pin(
                SourceIrpOwner::HostedDriver(4),
                first.domain,
                first.component_address
            ),
            Err(SourceIrpLedgerError::NotFound)
        );
        assert!(!ledger.matches(first.owner, stale_domain, ticket));
        assert_eq!(
            ledger.retire(ticket, stale_domain),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
    }

    #[test]
    fn owners_are_isolated_even_at_the_same_domain_and_address() {
        let mut ledger = SourceIrpLedger::new();
        let driver = allocation(0x2000, 11);
        let win32k = SourceIrpAllocation {
            owner: SourceIrpOwner::Win32k,
            ..driver
        };
        let driver_ticket = ledger.register(driver).unwrap();
        let win32k_ticket = ledger.register(win32k).unwrap();
        assert_eq!(
            ledger.retire(driver_ticket, win32k),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        assert_ne!(driver_ticket, win32k_ticket);
        assert_eq!(ledger.live_for_owner(driver.owner, driver.domain), 1);
        assert_eq!(ledger.live_for_owner(win32k.owner, win32k.domain), 1);
        assert_eq!(
            ledger.pin(driver.owner, driver.domain, driver.component_address),
            Ok((driver_ticket, driver)),
        );
        assert_eq!(
            ledger.pin(win32k.owner, win32k.domain, win32k.component_address),
            Ok((win32k_ticket, win32k)),
        );
        assert!(!ledger.matches(driver.owner, win32k, win32k_ticket));
        assert!(!ledger.matches(win32k.owner, driver, driver_ticket));
        ledger.unpin(driver_ticket).unwrap();
        assert_eq!(ledger.retire(driver_ticket, driver), Ok(()),);
        assert!(ledger.matches(win32k.owner, win32k, win32k_ticket));
        ledger.unpin(win32k_ticket).unwrap();
        assert_eq!(ledger.retire(win32k_ticket, win32k), Ok(()),);
        let reused = ledger.register(win32k).unwrap();
        assert_ne!(reused, win32k_ticket);
        assert!(!ledger.matches(win32k.owner, win32k, win32k_ticket));
    }

    #[test]
    fn native_free_preflight_requires_exact_live_unpinned_allocation() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x2000, 11);
        let ticket = ledger.register(owner).unwrap();
        assert_eq!(ledger.retirement_ready(ticket, owner), Ok(()));
        assert_eq!(
            ledger.retirement_ready(
                ticket,
                SourceIrpAllocation {
                    bytes: owner.bytes + 1,
                    ..owner
                }
            ),
            Err(SourceIrpLedgerError::WrongIdentity),
        );
        ledger
            .pin(owner.owner, owner.domain, owner.component_address)
            .unwrap();
        assert_eq!(
            ledger.retirement_ready(ticket, owner),
            Err(SourceIrpLedgerError::Pinned)
        );
        ledger.unpin(ticket).unwrap();
        ledger.retire(ticket, owner).unwrap();
        assert_eq!(
            ledger.retirement_ready(ticket, owner),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
    }

    #[test]
    fn prepared_free_retains_identity_until_physical_teardown_completes() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x2000, 11);
        let ticket = ledger.register(owner).unwrap();
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Ok(SourceIrpRetirement::Retired(ticket))
        );
        assert!(ledger.matches(owner.owner, owner, ticket));
        assert_eq!(ledger.register(owner), Ok(ticket));
        ledger.retire(ticket, owner).unwrap();
        assert!(!ledger.matches(owner.owner, owner, ticket));
    }

    #[test]
    fn only_explicitly_armed_forward_can_defer_source_callback_free() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x2000, 11);
        let ticket = ledger.register(owner).unwrap();
        ledger
            .pin(owner.owner, owner.domain, owner.component_address)
            .unwrap();
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Err(SourceIrpLedgerError::Pinned),
        );
        ledger.arm_deferred_free(ticket).unwrap();
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Ok(SourceIrpRetirement::Deferred(ticket)),
        );
        assert!(ledger.deferred_free_requested(ticket));
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Err(SourceIrpLedgerError::AlreadyDeferred),
        );
        assert_eq!(
            ledger.register(owner),
            Err(SourceIrpLedgerError::AlreadyLive)
        );
        ledger.unpin(ticket).unwrap();
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Ok(SourceIrpRetirement::Retired(ticket)),
        );
        assert!(ledger.matches(owner.owner, owner, ticket));
        ledger.retire(ticket, owner).unwrap();
        assert!(!ledger.deferred_free_requested(ticket));
    }

    #[test]
    fn mpr_early_free_is_not_a_later_native_terminal_receipt() {
        let mut ledger = SourceIrpLedger::new();
        let source = allocation(0x2400, 19);
        let ticket = ledger.register(source).unwrap();
        ledger.pin(source.owner, source.domain, source.component_address).unwrap();
        ledger.arm_deferred_free(ticket).unwrap();
        assert!(!ledger.driver_local_terminal_completed(ticket, source));
        assert_eq!(ledger.prepare_driver_free(3, source.domain, source.component_address),
            Ok(SourceIrpRetirement::Deferred(ticket)));
        assert!(ledger.deferred_free_requested(ticket));
        assert!(!ledger.driver_local_terminal_completed(ticket, source),
            "a callback can request IoFreeIrp before returning MPR");
        let stale = SourceIrpTicket::new(source.domain, ticket.id.get(),
            ticket.generation.get() + 1).unwrap();
        assert_eq!(ledger.mark_driver_local_terminal(stale, source),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.mark_driver_local_terminal(ticket,
            SourceIrpAllocation { pool_generation: source.pool_generation + 1, ..source }),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert!(!ledger.driver_local_terminal_completed(ticket, source));
        assert_eq!(ledger.mark_driver_local_terminal(ticket, source), Ok(()),
            "only the post-unwind native service may mint the exact terminal receipt");
        assert!(ledger.driver_local_terminal_completed(ticket, source));
        assert_eq!(ledger.mark_driver_local_terminal(ticket, source),
            Err(SourceIrpLedgerError::WrongIdentity), "terminal receipt is one-shot");
    }

    #[test]
    fn a_driver_that_uses_its_kept_irp_again_ends_the_completed_forward() {
        let mut ledger = SourceIrpLedger::new();
        let kept = allocation(0x2400, 21);
        let ticket = ledger.register(kept).unwrap();
        assert!(!ledger.reclaim_completed_forward(ticket, kept), "nothing was forwarded");
        ledger.pin_hosted_forward(3, kept.domain, kept.component_address).unwrap();
        assert!(!ledger.reclaim_completed_forward(ticket, kept), "the lower driver has it");
        ledger.arm_deferred_free(ticket).unwrap();
        // The completion routine kept the IRP and never frees it.
        assert_eq!(ledger.mutation_ready(ticket, kept),
            Err(SourceIrpLedgerError::RetirementStarted));
        assert!(!ledger.driver_kept_irp(ticket));
        assert!(ledger.reclaim_completed_forward(ticket, kept));
        assert!(ledger.reclaim_completed_forward(ticket, kept), "asked again while it retires");
        assert!(ledger.driver_kept_irp(ticket));
        assert_eq!(ledger.finish_driver_forward_after_terminal(ticket, kept),
            Ok(SourceIrpForwardTerminalRelease::KeepAllocation));
        assert!(!ledger.reclaim_completed_forward(ticket, kept));
        assert_eq!(ledger.mutation_ready(ticket, kept), Ok(()));
        // It can go down again.
        ledger.pin_hosted_forward(3, kept.domain, kept.component_address).unwrap();
        ledger.arm_deferred_free(ticket).unwrap();
        assert!(!ledger.driver_kept_irp(ticket));
        // A freed IRP is not kept.
        ledger.prepare_driver_free(3, kept.domain, kept.component_address).unwrap();
        assert!(!ledger.reclaim_completed_forward(ticket, kept));
    }

    #[test]
    fn phase_two_forward_release_distinguishes_free_reuse_and_caller_pin() {
        let mut ledger = SourceIrpLedger::new();
        let freed = allocation(0x2500, 21);
        let free_ticket = ledger.register(freed).unwrap();
        ledger.pin_hosted_forward(3, freed.domain, freed.component_address).unwrap();
        ledger.arm_deferred_free(free_ticket).unwrap();
        assert_eq!(ledger.prepare_driver_free(3, freed.domain, freed.component_address),
            Ok(SourceIrpRetirement::Deferred(free_ticket)));
        assert_eq!(ledger.mark_driver_local_terminal(free_ticket, freed), Ok(()));
        assert_eq!(ledger.finish_driver_forward_after_terminal(free_ticket, freed),
            Ok(SourceIrpForwardTerminalRelease::RetireAllocation));
        ledger.retire(free_ticket, freed).unwrap();
        assert!(!ledger.matches(freed.owner, freed, free_ticket),
            "the deferred source ticket must retire with its physical allocation");

        let reused = allocation(0x2600, 21);
        let reuse_ticket = ledger.register(reused).unwrap();
        ledger.pin_hosted_forward(3, reused.domain, reused.component_address).unwrap();
        ledger.arm_deferred_free(reuse_ticket).unwrap();
        assert_eq!(ledger.mark_driver_local_terminal(reuse_ticket, reused), Ok(()));
        assert_eq!(ledger.finish_driver_forward_after_terminal(reuse_ticket, reused),
            Ok(SourceIrpForwardTerminalRelease::KeepAllocation));
        assert_eq!(ledger.mutation_ready(reuse_ticket, reused), Ok(()),
            "terminal without free must clear the forward arm before reuse");
        assert!(!ledger.driver_local_terminal_completed(reuse_ticket, reused),
            "a reused packet cannot inherit the prior completion marker");

        let caller = caller_allocation(0x2700, 21);
        let caller_ticket = ledger.register(caller).unwrap();
        ledger.pin(caller.owner, caller.domain, caller.component_address).unwrap();
        assert_eq!(ledger.finish_driver_forward_after_terminal(caller_ticket, caller),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.release_hosted_caller_terminal_pin(caller_ticket, caller), Ok(()));
        assert!(ledger.matches(caller.owner, caller, caller_ticket),
            "caller storage remains with its original owner after the forward pin is released");
    }

    #[test]
    fn completed_pooled_driver_irp_without_free_can_be_reused_after_exact_release() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x5000, 44);
        let ticket = ledger.register(owner).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        ledger.arm_deferred_free(ticket).unwrap();
        assert_eq!(ledger.mutation_ready(ticket, owner),
            Err(SourceIrpLedgerError::RetirementStarted));

        // The completion did not call IoFreeIrp. Only the exact ticket and
        // physical allocation may release its arm after provider ACK and
        // source completion; ClassPnP then reuses this transfer-packet IRP.
        let stale = SourceIrpAllocation { pool_generation: 45, ..owner };
        assert!(ledger.complete_driver_forward_without_free(ticket, stale).is_err());
        ledger.complete_driver_forward_without_free(ticket, owner).unwrap();
        assert_eq!(ledger.mutation_ready(ticket, owner), Ok(()));
        assert!(ledger.complete_driver_forward_without_free(ticket, owner).is_err());

        let freed = allocation(0x6000, 44);
        let free_ticket = ledger.register(freed).unwrap();
        ledger.pin_hosted_forward(3, freed.domain, freed.component_address).unwrap();
        ledger.arm_deferred_free(free_ticket).unwrap();
        assert_eq!(ledger.prepare_driver_free(3, freed.domain, freed.component_address),
            Ok(SourceIrpRetirement::Deferred(free_ticket)));
        assert!(ledger.complete_driver_forward_without_free(free_ticket, freed).is_err());
        assert_eq!(ledger.mutation_ready(free_ticket, freed),
            Err(SourceIrpLedgerError::RetirementStarted));
        assert_eq!(ledger.begin_deferred_driver_retirement(free_ticket, freed),
            Ok(SourceIrpRetirement::Retired(free_ticket)));
        ledger.retire(free_ticket, freed).unwrap();

        let shared = allocation(0x7000, 44);
        let shared_ticket = ledger.register(shared).unwrap();
        ledger.pin_hosted_forward(3, shared.domain, shared.component_address).unwrap();
        ledger.pin_hosted_forward(3, shared.domain, shared.component_address).unwrap();
        ledger.arm_deferred_free(shared_ticket).unwrap();
        ledger.complete_driver_forward_without_free(shared_ticket, shared).unwrap();
        assert!(ledger.mutation_ready(shared_ticket, shared).is_err(),
            "one remaining forward still owns the reusable packet");
        ledger.complete_driver_forward_without_free(shared_ticket, shared).unwrap();
        assert_eq!(ledger.mutation_ready(shared_ticket, shared), Ok(()));
    }

    #[test]
    fn stale_ticket_cannot_arm_reused_irp_address() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x2000, 11);
        let stale = ledger.register(owner).unwrap();
        ledger.retire(stale, owner).unwrap();
        let live = ledger.register(owner).unwrap();
        ledger
            .pin(owner.owner, owner.domain, owner.component_address)
            .unwrap();
        assert_eq!(
            ledger.arm_deferred_free(stale),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Err(SourceIrpLedgerError::Pinned)
        );
        ledger.arm_deferred_free(live).unwrap();
        assert_eq!(
            ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Ok(SourceIrpRetirement::Deferred(live))
        );
    }

    #[test]
    fn hosted_caller_forward_pin_preserves_exact_native_generation() {
        let mut ledger = SourceIrpLedger::new();
        let caller = caller_allocation(0x3000, 11);
        let ticket = ledger.register(caller).unwrap();

        assert_eq!(
            ledger.pin_hosted_forward(3, caller.domain, caller.component_address),
            Ok((ticket, caller))
        );
        let reused = SourceIrpAllocation {
            pool_generation: caller.pool_generation + 1,
            ..caller
        };
        assert!(!ledger.matches(caller.owner, reused, ticket));
        assert_eq!(
            ledger.begin_hosted_caller_retirement(ticket, reused),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        ledger.unpin(ticket).unwrap();
        ledger
            .begin_hosted_caller_retirement(ticket, caller)
            .unwrap();
        ledger
            .finish_hosted_caller_retirement(ticket, caller)
            .unwrap();
    }

    #[test]
    fn hosted_forward_rejects_foreign_instance_and_domain() {
        let mut ledger = SourceIrpLedger::new();
        let caller = caller_allocation(0x3000, 11);
        ledger.register(caller).unwrap();

        assert_eq!(
            ledger.pin_hosted_forward(4, caller.domain, caller.component_address),
            Err(SourceIrpLedgerError::NotFound)
        );
        assert_eq!(
            ledger.pin_hosted_forward(
                3,
                HostedDomainIdentity {
                    domain_id: caller.domain.domain_id,
                    cookie: caller.domain.cookie + 1,
                },
                caller.component_address,
            ),
            Err(SourceIrpLedgerError::NotFound)
        );
    }

    #[test]
    fn pinned_hosted_caller_projection_cannot_be_torn_down() {
        let mut ledger = SourceIrpLedger::new();
        let caller = caller_allocation(0x3000, 11);
        let ticket = ledger.register(caller).unwrap();
        ledger
            .pin_hosted_forward(3, caller.domain, caller.component_address)
            .unwrap();

        assert_eq!(
            ledger.begin_hosted_caller_retirement(ticket, caller),
            Err(SourceIrpLedgerError::Pinned)
        );
        assert_eq!(
            ledger.finish_hosted_caller_retirement(ticket, caller),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        ledger.unpin(ticket).unwrap();
        assert_eq!(
            ledger.begin_hosted_caller_retirement(ticket, caller),
            Ok(())
        );
        assert_eq!(
            ledger.pin_hosted_forward(3, caller.domain, caller.component_address),
            Err(SourceIrpLedgerError::RetirementStarted)
        );
        assert_eq!(
            ledger.retire(ticket, caller),
            Err(SourceIrpLedgerError::WrongIdentity)
        );
        assert_eq!(
            ledger.finish_hosted_caller_retirement(ticket, caller),
            Ok(())
        );
    }

    #[test]
    fn uncertain_hosted_caller_free_stays_closed_and_retained() {
        let mut ledger = SourceIrpLedger::new();
        let caller = caller_allocation(0x3000, 11);
        let ticket = ledger.register(caller).unwrap();

        assert_eq!(
            ledger.begin_hosted_caller_retirement(ticket, caller),
            Ok(())
        );
        assert!(ledger.matches(caller.owner, caller, ticket));
        assert_eq!(
            ledger.pin_hosted_forward(3, caller.domain, caller.component_address),
            Err(SourceIrpLedgerError::RetirementStarted)
        );
        assert_eq!(
            ledger.pin(caller.owner, caller.domain, caller.component_address),
            Err(SourceIrpLedgerError::RetirementStarted)
        );
        assert_eq!(
            ledger.register(caller),
            Err(SourceIrpLedgerError::AlreadyLive)
        );
        assert_eq!(
            ledger.begin_hosted_caller_retirement(ticket, caller),
            Err(SourceIrpLedgerError::RetirementStarted)
        );

        assert!(ledger.matches(caller.owner, caller, ticket));
        assert_eq!(ledger.live_for_owner(caller.owner, caller.domain), 1);
    }

    #[test]
    fn io_free_irp_authority_excludes_hosted_caller_projection() {
        let mut ledger = SourceIrpLedger::new();
        let caller = caller_allocation(0x3000, 11);
        let caller_ticket = ledger.register(caller).unwrap();

        assert_eq!(
            ledger.prepare_driver_free(3, caller.domain, caller.component_address),
            Err(SourceIrpLedgerError::NotFound)
        );
        assert!(ledger.matches(caller.owner, caller, caller_ticket));

        let driver = allocation(0x4000, 11);
        let driver_ticket = ledger.register(driver).unwrap();
        assert_eq!(
            ledger.prepare_driver_free(3, driver.domain, driver.component_address),
            Ok(SourceIrpRetirement::Retired(driver_ticket))
        );
        ledger.retire(driver_ticket, driver).unwrap();
        ledger
            .begin_hosted_caller_retirement(caller_ticket, caller)
            .unwrap();
        ledger
            .finish_hosted_caller_retirement(caller_ticket, caller)
            .unwrap();
    }

    #[test]
    fn pending_driver_final_pin_claim_retains_exact_identity_until_free_ack() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x5000, 21);
        let ticket = ledger.register(owner).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        ledger.arm_deferred_free(ticket).unwrap();
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, owner),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.retirement_ready(ticket, owner), Err(SourceIrpLedgerError::Pinned));
        assert_eq!(ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Ok(SourceIrpRetirement::Deferred(ticket)));
        let foreign = SourceIrpAllocation { pool_generation: owner.pool_generation + 1, ..owner };
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, foreign),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.retirement_ready(ticket, owner), Err(SourceIrpLedgerError::Pinned));
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, owner),
            Ok(SourceIrpRetirement::Retired(ticket)));
        assert!(ledger.matches(owner.owner, owner, ticket));
        assert_eq!(ledger.pin_hosted_forward(3, owner.domain, owner.component_address),
            Err(SourceIrpLedgerError::RetirementStarted));
        assert!(!ledger.admits_forward(ticket, owner));
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, owner),
            Err(SourceIrpLedgerError::RetirementStarted));
        assert_eq!(ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Err(SourceIrpLedgerError::RetirementStarted));
        assert_eq!(ledger.retirement_ready(ticket, owner),
            Err(SourceIrpLedgerError::RetirementStarted));
        assert_eq!(ledger.unpin(ticket), Err(SourceIrpLedgerError::RetirementStarted));
        ledger.retire(ticket, owner).unwrap();
        assert!(!ledger.matches(owner.owner, owner, ticket));
        let reused = ledger.register(owner).unwrap();
        assert_ne!(reused, ticket);
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, owner),
            Err(SourceIrpLedgerError::WrongIdentity));
    }

    #[test]
    fn pending_driver_retirement_releases_each_owned_pin_and_claims_only_last() {
        let mut ledger = SourceIrpLedger::new();
        let owner = allocation(0x6000, 22);
        let ticket = ledger.register(owner).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        ledger.arm_deferred_free(ticket).unwrap();
        ledger.prepare_driver_free(3, owner.domain, owner.component_address).unwrap();
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, owner),
            Ok(SourceIrpRetirement::Deferred(ticket)));
        assert_eq!(ledger.retirement_ready(ticket, owner), Err(SourceIrpLedgerError::Pinned));
        assert_eq!(ledger.begin_deferred_driver_retirement(ticket, owner),
            Ok(SourceIrpRetirement::Retired(ticket)));
        ledger.retire(ticket, owner).unwrap();
    }

    #[test]
    fn pending_caller_terminal_pin_release_preserves_original_graph_owner() {
        let mut ledger = SourceIrpLedger::new();
        let owner = caller_allocation(0x7000, 23);
        let ticket = ledger.register(owner).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        assert!(!ledger.deferred_free_requested(ticket));
        let foreign = SourceIrpAllocation { pool_generation: owner.pool_generation + 1, ..owner };
        assert_eq!(ledger.release_hosted_caller_terminal_pin(ticket, foreign),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.begin_hosted_caller_retirement(ticket, owner),
            Err(SourceIrpLedgerError::Pinned));
        ledger.release_hosted_caller_terminal_pin(ticket, owner).unwrap();
        assert!(ledger.matches(owner.owner, owner, ticket));
        assert_eq!(ledger.release_hosted_caller_terminal_pin(ticket, owner),
            Err(SourceIrpLedgerError::WrongIdentity));
        assert_eq!(ledger.prepare_driver_free(3, owner.domain, owner.component_address),
            Err(SourceIrpLedgerError::NotFound));
        assert_eq!(ledger.retire(ticket, owner), Err(SourceIrpLedgerError::WrongIdentity));
        ledger.begin_hosted_caller_retirement(ticket, owner).unwrap();
        assert!(ledger.matches(owner.owner, owner, ticket));
        ledger.finish_hosted_caller_retirement(ticket, owner).unwrap();
        let reused = ledger.register(owner).unwrap();
        assert_ne!(reused, ticket);
        assert_eq!(ledger.release_hosted_caller_terminal_pin(ticket, owner),
            Err(SourceIrpLedgerError::WrongIdentity));
    }

    #[test]
    fn pending_caller_each_terminal_owner_releases_one_pin_before_graph_admission() {
        let mut ledger = SourceIrpLedger::new();
        let owner = caller_allocation(0x8000, 24);
        let ticket = ledger.register(owner).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        ledger.pin_hosted_forward(3, owner.domain, owner.component_address).unwrap();
        ledger.release_hosted_caller_terminal_pin(ticket, owner).unwrap();
        assert_eq!(ledger.retirement_ready(ticket, owner), Err(SourceIrpLedgerError::Pinned));
        assert_eq!(ledger.begin_hosted_caller_retirement(ticket, owner), Err(SourceIrpLedgerError::Pinned));
        ledger.release_hosted_caller_terminal_pin(ticket, owner).unwrap();
        assert_eq!(ledger.retirement_ready(ticket, owner), Ok(()));
        ledger.begin_hosted_caller_retirement(ticket, owner).unwrap();
        assert!(!ledger.admits_forward(ticket, owner));
        assert!(ledger.matches(owner.owner, owner, ticket));
        assert_eq!(ledger.release_hosted_caller_terminal_pin(ticket, owner), Err(SourceIrpLedgerError::RetirementStarted));
        ledger.finish_hosted_caller_retirement(ticket, owner).unwrap();
    }
}
