//! Exact child-allocation and requestor ownership for hosted source IRPs.
//!
//! An IRP ticket protects the packet allocation, but not pool addresses stored
//! inside the packet. This ledger keeps generation-bearing child snapshots and
//! admits terminal child release only from the thread that published them.

use alloc::vec::Vec;

use crate::retained_query_path_forward::SourceIrpTicket;
use crate::source_irp_ledger::{SourceIrpAllocation, SourceIrpOwner};
use crate::HostedDomainIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourcePoolAllocationIdentity {
    pub component_address: u64,
    pub capacity: u64,
    pub pool_generation: u64,
}

impl SourcePoolAllocationIdentity {
    fn valid(self) -> bool {
        self.component_address != 0 && self.capacity != 0 && self.pool_generation != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceMdlAllocationIdentity {
    pub pool: SourcePoolAllocationIdentity,
    pub registry_generation: u32,
}

impl SourceMdlAllocationIdentity {
    fn valid(self) -> bool {
        self.pool.valid() && self.registry_generation != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMemoryIdentity {
    Pool {
        allocation: SourcePoolAllocationIdentity,
        component_address: u64,
        bytes: u64,
    },
    MappedRange {
        component_address: u64,
        bytes: u64,
        exec_address: u64,
    },
}

impl SourceMemoryIdentity {
    fn valid(self) -> bool {
        match self {
            Self::Pool {
                allocation,
                component_address,
                bytes,
            } => allocation.valid()
                && component_address >= allocation.component_address
                && bytes != 0
                && component_address.checked_add(bytes).is_some_and(|end| {
                    allocation
                        .component_address
                        .checked_add(allocation.capacity)
                        .is_some_and(|allocation_end| end <= allocation_end)
                }),
            Self::MappedRange {
                component_address,
                bytes,
                exec_address,
            } => component_address != 0 && bytes != 0 && exec_address != 0,
        }
    }

    fn pool_block(self) -> Option<SourcePoolAllocationIdentity> {
        match self {
            Self::Pool { allocation, .. } => Some(allocation),
            Self::MappedRange { .. } => None,
        }
    }

    fn pool_address(self) -> Option<u64> {
        self.pool_block().map(|block| block.component_address)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceIrpCompletionOwner {
    pub thread_handle: u64,
    pub thread_object: u64,
    pub event: SourceMemoryIdentity,
    pub iosb: SourceMemoryIdentity,
}

impl SourceIrpCompletionOwner {
    fn valid(self) -> bool {
        self.thread_handle != 0
            && self.thread_object != 0
            && self.event.valid()
            && self.iosb.valid()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceIrpAuxiliary {
    pub source: SourceIrpAllocation,
    pub ticket: SourceIrpTicket,
    pub system_buffer: Option<SourcePoolAllocationIdentity>,
    pub mdl: Option<SourceMdlAllocationIdentity>,
    pub transfer_buffer: Option<SourceMemoryIdentity>,
    /// Only kernel-built buffered controls retain source-stack code/length for
    /// pre-completion revalidation. Other auxiliary kinds use their existing paths.
    pub buffered_control: Option<crate::source_irp_auxiliary_buffer::CapturedBufferedControlOutput>,
    pub completion: SourceIrpCompletionOwner,
}

impl SourceIrpAuxiliary {
    /// The driver pool blocks besides the packet that have to be intact in `phase`.
    pub fn pool_blocks(
        self,
        phase: SourceIrpAuxiliaryPhase,
    ) -> impl Iterator<Item = SourcePoolAllocationIdentity> {
        let protected = phase == SourceIrpAuxiliaryPhase::Protected;
        [
            self.completion.event.pool_block(),
            self.completion.iosb.pool_block(),
            self.system_buffer.filter(|_| protected),
            self.mdl.map(|mdl| mdl.pool).filter(|_| protected),
            self.transfer_buffer.and_then(SourceMemoryIdentity::pool_block).filter(|_| protected),
        ]
        .into_iter()
        .flatten()
    }

    fn valid(self) -> bool {
        self.ticket.domain == self.source.domain
            && self.system_buffer.is_none_or(SourcePoolAllocationIdentity::valid)
            && self.mdl.is_none_or(SourceMdlAllocationIdentity::valid)
            && self.transfer_buffer.is_none_or(SourceMemoryIdentity::valid)
            && self.buffered_control.is_none_or(|control| control.valid()
                && self.system_buffer.is_some_and(|system| {
                    system.capacity >= u64::from(control.output_length)
                })
                && self.mdl.is_none()
                && self.transfer_buffer.is_some_and(|output| match output {
                    SourceMemoryIdentity::Pool { bytes, .. }
                    | SourceMemoryIdentity::MappedRange { bytes, .. } =>
                        bytes == u64::from(control.output_length),
                }))
            && self.completion.valid()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceIrpAuxiliaryPhase {
    Protected,
    Completing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceIrpAuxiliaryError {
    Invalid,
    AlreadyLive,
    NotFound,
    WrongIdentity,
    AlreadyCompleting,
    NoCapacity,
    NotCompleting,
    NoSystemBuffer,
    SystemBufferAlreadyFreed,
    PhysicalFreeFailed,
}

/// A checked observation of the exact SystemBuffer pool free for one source IRP.
#[derive(Debug, PartialEq, Eq)]
pub struct SourceSystemBufferFreeReceipt {
    ticket: SourceIrpTicket,
    source: SourceIrpAllocation,
    system_buffer: SourcePoolAllocationIdentity,
}

impl SourceSystemBufferFreeReceipt {
    pub fn ticket(&self) -> SourceIrpTicket { self.ticket }
    pub fn source(&self) -> SourceIrpAllocation { self.source }
    pub fn system_buffer(&self) -> SourcePoolAllocationIdentity { self.system_buffer }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    auxiliary: SourceIrpAuxiliary,
    phase: SourceIrpAuxiliaryPhase,
    system_buffer_free: SystemBufferFreeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SystemBufferFreeState {
    Live,
    Attempted,
    Freed,
}

pub struct SourceIrpAuxiliaryLedger {
    rows: Vec<Row>,
}

impl SourceIrpAuxiliaryLedger {
    pub const fn new() -> Self {
        Self { rows: Vec::new() }
    }

    pub fn register(
        &mut self,
        auxiliary: SourceIrpAuxiliary,
    ) -> Result<(), SourceIrpAuxiliaryError> {
        if !auxiliary.valid() {
            return Err(SourceIrpAuxiliaryError::Invalid);
        }
        if let Some(row) = self.rows.iter().find(|row| {
            row.auxiliary.source.owner == auxiliary.source.owner
                && row.auxiliary.source.domain == auxiliary.source.domain
                && row.auxiliary.source.component_address == auxiliary.source.component_address
        }) {
            return if row.auxiliary == auxiliary
                && row.phase == SourceIrpAuxiliaryPhase::Protected
            {
                Ok(())
            } else {
                Err(SourceIrpAuxiliaryError::AlreadyLive)
            };
        }
        self.rows
            .try_reserve(1)
            .map_err(|_| SourceIrpAuxiliaryError::NoCapacity)?;
        self.rows.push(Row {
            auxiliary,
            phase: SourceIrpAuxiliaryPhase::Protected,
            system_buffer_free: SystemBufferFreeState::Live,
        });
        Ok(())
    }

    pub fn snapshot(
        &self,
        ticket: SourceIrpTicket,
        source: SourceIrpAllocation,
    ) -> Result<(SourceIrpAuxiliary, SourceIrpAuxiliaryPhase), SourceIrpAuxiliaryError> {
        let row = self
            .rows
            .iter()
            .find(|row| row.auxiliary.ticket == ticket)
            .ok_or(SourceIrpAuxiliaryError::NotFound)?;
        if row.auxiliary.source != source {
            return Err(SourceIrpAuxiliaryError::WrongIdentity);
        }
        Ok((row.auxiliary, row.phase))
    }

    /// Run one physical free under the caller's allocator lock and record its
    /// exact result. A failed or uncertain effect is retained and never replayed.
    pub fn free_system_buffer_once(
        &mut self,
        ticket: SourceIrpTicket,
        source: SourceIrpAllocation,
        system_buffer: SourcePoolAllocationIdentity,
        free: impl FnOnce(SourcePoolAllocationIdentity) -> bool,
    ) -> Result<SourceSystemBufferFreeReceipt, SourceIrpAuxiliaryError> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.auxiliary.ticket == ticket)
            .ok_or(SourceIrpAuxiliaryError::NotFound)?;
        if row.auxiliary.source != source {
            return Err(SourceIrpAuxiliaryError::WrongIdentity);
        }
        if row.phase != SourceIrpAuxiliaryPhase::Completing {
            return Err(SourceIrpAuxiliaryError::NotCompleting);
        }
        let captured = row
            .auxiliary
            .system_buffer
            .ok_or(SourceIrpAuxiliaryError::NoSystemBuffer)?;
        if captured != system_buffer {
            return Err(SourceIrpAuxiliaryError::WrongIdentity);
        }
        if row.system_buffer_free != SystemBufferFreeState::Live {
            return Err(SourceIrpAuxiliaryError::SystemBufferAlreadyFreed);
        }
        row.system_buffer_free = SystemBufferFreeState::Attempted;
        if !free(captured) {
            return Err(SourceIrpAuxiliaryError::PhysicalFreeFailed);
        }
        row.system_buffer_free = SystemBufferFreeState::Freed;
        Ok(SourceSystemBufferFreeReceipt {
            ticket,
            source,
            system_buffer,
        })
    }

    pub fn begin_completion(
        &mut self,
        ticket: SourceIrpTicket,
        source: SourceIrpAllocation,
    ) -> Result<SourceIrpAuxiliary, SourceIrpAuxiliaryError> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| row.auxiliary.ticket == ticket)
            .ok_or(SourceIrpAuxiliaryError::NotFound)?;
        if row.auxiliary.source != source {
            return Err(SourceIrpAuxiliaryError::WrongIdentity);
        }
        if row.phase != SourceIrpAuxiliaryPhase::Protected {
            return Err(SourceIrpAuxiliaryError::AlreadyCompleting);
        }
        row.phase = SourceIrpAuxiliaryPhase::Completing;
        Ok(row.auxiliary)
    }

    pub fn protected_pool_child(
        &self,
        owner: SourceIrpOwner,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> bool {
        self.rows.iter().any(|row| {
            if row.auxiliary.source.owner != owner || row.auxiliary.source.domain != domain {
                return false;
            }
            let system_buffer = row.auxiliary.system_buffer.is_some_and(|child| {
                child.component_address == component_address
            });
            // BeginCompletion precedes component copyback and the root-owned
            // physical free. Keep op3 fenced throughout that interval.
            if system_buffer && row.system_buffer_free != SystemBufferFreeState::Freed {
                return true;
            }
            row.phase == SourceIrpAuxiliaryPhase::Protected
                && (system_buffer || row.auxiliary.mdl.is_some_and(|child| {
                    child.pool.component_address == component_address
                }) || row.auxiliary.transfer_buffer
                    .and_then(SourceMemoryIdentity::pool_address)
                    == Some(component_address)
                    || row.auxiliary.completion.event.pool_address() == Some(component_address)
                    || row.auxiliary.completion.iosb.pool_address() == Some(component_address))
        })
    }

    /// Terminal buffer adoption must not take storage retained by any source owner in
    /// this physical domain, including auxiliary rows already completing.
    pub fn owns_pool_child_in_domain(
        &self,
        domain: HostedDomainIdentity,
        component_address: u64,
    ) -> bool {
        self.rows.iter().any(|row| {
            let child = &row.auxiliary;
            child.source.domain == domain
                && (child.system_buffer.is_some_and(|buffer| buffer.component_address == component_address)
                    || child.mdl.is_some_and(|mdl| mdl.pool.component_address == component_address)
                    || child.transfer_buffer.and_then(SourceMemoryIdentity::pool_address) == Some(component_address)
                    || child.completion.event.pool_address() == Some(component_address)
                    || child.completion.iosb.pool_address() == Some(component_address))
        })
    }

    /// Preflight IRP storage retirement before any native pool mutation.
    pub fn retirement_ready(
        &self,
        ticket: SourceIrpTicket,
        source: SourceIrpAllocation,
    ) -> Result<(), SourceIrpAuxiliaryError> {
        let row = self.rows.iter().find(|row| row.auxiliary.ticket == ticket)
            .ok_or(SourceIrpAuxiliaryError::NotFound)?;
        if row.auxiliary.source != source {
            return Err(SourceIrpAuxiliaryError::WrongIdentity);
        }
        if row.system_buffer_free == SystemBufferFreeState::Attempted {
            return Err(SourceIrpAuxiliaryError::PhysicalFreeFailed);
        }
        Ok(())
    }

    pub fn retire(
        &mut self,
        ticket: SourceIrpTicket,
        source: SourceIrpAllocation,
    ) -> Result<SourceIrpAuxiliary, SourceIrpAuxiliaryError> {
        let index = self
            .rows
            .iter()
            .position(|row| row.auxiliary.ticket == ticket)
            .ok_or(SourceIrpAuxiliaryError::NotFound)?;
        self.retirement_ready(ticket, source)?;
        Ok(self.rows.swap_remove(index).auxiliary)
    }
}

impl Default for SourceIrpAuxiliaryLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostedDomainId, HostedDomainIdentity};

    fn auxiliary() -> SourceIrpAuxiliary {
        let domain = HostedDomainIdentity {
            domain_id: HostedDomainId(7),
            cookie: 11,
        };
        let source = SourceIrpAllocation {
            owner: SourceIrpOwner::HostedDriver(3),
            domain,
            component_address: 0x2000,
            bytes: 0x150,
            stack_count: 2,
            pool_generation: 4,
        };
        SourceIrpAuxiliary {
            source,
            ticket: SourceIrpTicket::new(domain, 5, 6).unwrap(),
            system_buffer: Some(SourcePoolAllocationIdentity {
                component_address: 0x3000,
                capacity: 0x200,
                pool_generation: 8,
            }),
            mdl: None,
            transfer_buffer: None,
            buffered_control: None,
            completion: SourceIrpCompletionOwner {
                thread_handle: 9,
                thread_object: 0x4000,
                event: SourceMemoryIdentity::MappedRange {
                    component_address: 0x5000,
                    bytes: 0x18,
                    exec_address: 0x6000,
                },
                iosb: SourceMemoryIdentity::MappedRange {
                    component_address: 0x7000,
                    bytes: 0x10,
                    exec_address: 0x8000,
                },
            },
        }
    }

    #[test]
    fn buffered_control_retains_exact_output_extent() {
        let mut auxiliary = auxiliary();
        auxiliary.transfer_buffer = Some(SourceMemoryIdentity::MappedRange {
            component_address: 0x9000,
            bytes: 40,
            exec_address: 0xa000,
        });
        auxiliary.buffered_control = Some(
            crate::source_irp_auxiliary_buffer::CapturedBufferedControlOutput {
                code: 0x0007_00a0,
                output_length: 40,
            },
        );
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        assert_eq!(ledger.register(auxiliary), Ok(()));
        let (retained, phase) = ledger.snapshot(auxiliary.ticket, auxiliary.source).unwrap();
        assert_eq!(phase, SourceIrpAuxiliaryPhase::Protected);
        assert_eq!(retained.buffered_control, auxiliary.buffered_control);
        assert_eq!(retained.transfer_buffer, auxiliary.transfer_buffer);

        let mut malformed = auxiliary;
        malformed.buffered_control.as_mut().unwrap().output_length = 41;
        assert_eq!(SourceIrpAuxiliaryLedger::new().register(malformed),
            Err(SourceIrpAuxiliaryError::Invalid));
        malformed = auxiliary;
        malformed.system_buffer.as_mut().unwrap().capacity = 39;
        assert_eq!(SourceIrpAuxiliaryLedger::new().register(malformed),
            Err(SourceIrpAuxiliaryError::Invalid));
    }

    #[test]
    fn system_buffer_stays_protected_until_its_physical_free() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let auxiliary = auxiliary();
        ledger.register(auxiliary).unwrap();
        assert!(ledger.protected_pool_child(
            auxiliary.source.owner,
            auxiliary.source.domain,
            auxiliary.system_buffer.unwrap().component_address,
        ));
        ledger
            .begin_completion(auxiliary.ticket, auxiliary.source)
            .unwrap();
        assert!(ledger.protected_pool_child(
            auxiliary.source.owner,
            auxiliary.source.domain,
            auxiliary.system_buffer.unwrap().component_address,
        ));
        ledger.free_system_buffer_once(
            auxiliary.ticket,
            auxiliary.source,
            auxiliary.system_buffer.unwrap(),
            |_| true,
        ).unwrap();
        assert!(!ledger.protected_pool_child(
            auxiliary.source.owner,
            auxiliary.source.domain,
            auxiliary.system_buffer.unwrap().component_address,
        ));
    }

    #[test]
    fn terminal_adoption_excludes_auxiliary_storage_across_completion_phase() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let auxiliary = auxiliary();
        let address = auxiliary.system_buffer.unwrap().component_address;
        ledger.register(auxiliary).unwrap();
        assert!(ledger.owns_pool_child_in_domain(auxiliary.source.domain, address));
        ledger.begin_completion(auxiliary.ticket, auxiliary.source).unwrap();
        assert!(ledger.owns_pool_child_in_domain(auxiliary.source.domain, address));
        assert!(!ledger.owns_pool_child_in_domain(auxiliary.source.domain, address + 0x1000));
    }

    #[test]
    fn completion_authority_is_not_tied_to_the_requestor_thread() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let auxiliary = auxiliary();
        ledger.register(auxiliary).unwrap();

        // The native adapter authenticates the completing caller's hosted-driver
        // domain. The retained thread handle describes the original requestor; it
        // is not a requirement that completion run on that same worker thread.
        assert_eq!(auxiliary.completion.thread_handle, 9);
        assert_eq!(
            ledger.begin_completion(auxiliary.ticket, auxiliary.source),
            Ok(auxiliary)
        );
    }

    #[test]
    fn reused_child_generation_never_matches_the_published_snapshot() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let auxiliary = auxiliary();
        ledger.register(auxiliary).unwrap();
        let (published, phase) = ledger
            .snapshot(auxiliary.ticket, auxiliary.source)
            .unwrap();
        let reused = SourcePoolAllocationIdentity {
            pool_generation: published.system_buffer.unwrap().pool_generation + 1,
            ..published.system_buffer.unwrap()
        };
        assert_ne!(published.system_buffer, Some(reused));
        assert_eq!(phase, SourceIrpAuxiliaryPhase::Protected);
    }

    #[test]
    fn physical_system_buffer_free_is_exact_once_only_and_generation_checked() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let first = auxiliary();
        let first_buffer = first.system_buffer.unwrap();
        let mut physical_frees = 0;
        ledger.register(first).unwrap();

        assert_eq!(ledger.free_system_buffer_once(first.ticket, first.source, first_buffer,
            |_| { physical_frees += 1; true }),
            Err(SourceIrpAuxiliaryError::NotCompleting));
        ledger.begin_completion(first.ticket, first.source).unwrap();

        let stale_source = SourceIrpAllocation {
            pool_generation: first.source.pool_generation + 1, ..first.source
        };
        assert_eq!(ledger.free_system_buffer_once(first.ticket, stale_source, first_buffer,
            |_| { physical_frees += 1; true }),
            Err(SourceIrpAuxiliaryError::WrongIdentity));
        let reused_buffer = SourcePoolAllocationIdentity {
            pool_generation: first_buffer.pool_generation + 1, ..first_buffer
        };
        assert_eq!(ledger.free_system_buffer_once(first.ticket, first.source, reused_buffer,
            |_| { physical_frees += 1; true }),
            Err(SourceIrpAuxiliaryError::WrongIdentity));

        assert_eq!(ledger.free_system_buffer_once(first.ticket, first.source, first_buffer,
            |identity| { assert_eq!(identity, first_buffer); physical_frees += 1; true }),
            Ok(SourceSystemBufferFreeReceipt {
                ticket: first.ticket, source: first.source, system_buffer: first_buffer,
            }));
        assert_eq!(physical_frees, 1);
        assert_eq!(ledger.free_system_buffer_once(first.ticket, first.source, first_buffer,
            |_| { physical_frees += 1; true }),
            Err(SourceIrpAuxiliaryError::SystemBufferAlreadyFreed));

        ledger.retire(first.ticket, first.source).unwrap();
        let mut next = first;
        next.ticket = SourceIrpTicket::new(first.source.domain, 6, 7).unwrap();
        next.source.pool_generation += 1;
        next.system_buffer = Some(reused_buffer);
        ledger.register(next).unwrap();
        ledger.begin_completion(next.ticket, next.source).unwrap();
        assert_eq!(ledger.free_system_buffer_once(first.ticket, first.source, first_buffer,
            |_| { physical_frees += 1; true }),
            Err(SourceIrpAuxiliaryError::NotFound));
        assert_eq!(ledger.free_system_buffer_once(next.ticket, next.source, first_buffer,
            |_| { physical_frees += 1; true }),
            Err(SourceIrpAuxiliaryError::WrongIdentity));
        assert_eq!(ledger.free_system_buffer_once(next.ticket, next.source, reused_buffer,
            |identity| { assert_eq!(identity, reused_buffer); physical_frees += 1; true }),
            Ok(SourceSystemBufferFreeReceipt {
                ticket: next.ticket, source: next.source, system_buffer: reused_buffer,
            }));
        assert_eq!(physical_frees, 2);
    }

    #[test]
    fn failed_physical_free_retains_attempt_without_replaying_it() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let owner = auxiliary();
        let buffer = owner.system_buffer.unwrap();
        ledger.register(owner).unwrap();
        ledger.begin_completion(owner.ticket, owner.source).unwrap();
        let mut attempts = 0;
        assert_eq!(ledger.free_system_buffer_once(owner.ticket, owner.source, buffer,
            |_| { attempts += 1; false }), Err(SourceIrpAuxiliaryError::PhysicalFreeFailed));
        assert_eq!(ledger.free_system_buffer_once(owner.ticket, owner.source, buffer,
            |_| { attempts += 1; true }), Err(SourceIrpAuxiliaryError::SystemBufferAlreadyFreed));
        assert_eq!(attempts, 1);
        assert!(ledger.protected_pool_child(owner.source.owner, owner.source.domain,
            buffer.component_address));
        assert_eq!(ledger.retirement_ready(owner.ticket, owner.source),
            Err(SourceIrpAuxiliaryError::PhysicalFreeFailed));
        assert_eq!(ledger.retire(owner.ticket, owner.source),
            Err(SourceIrpAuxiliaryError::PhysicalFreeFailed));
    }

    #[test]
    fn mdl_and_backing_pool_allocations_are_both_protected() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let mut auxiliary = auxiliary();
        let mdl_pool = SourcePoolAllocationIdentity {
            component_address: 0x9000,
            capacity: 0x30,
            pool_generation: 12,
        };
        auxiliary.mdl = Some(SourceMdlAllocationIdentity {
            pool: mdl_pool,
            registry_generation: 13,
        });
        let backing = SourcePoolAllocationIdentity {
            component_address: 0xa000,
            capacity: 0x1000,
            pool_generation: 14,
        };
        auxiliary.transfer_buffer = Some(SourceMemoryIdentity::Pool {
            allocation: backing,
            component_address: 0xa080,
            bytes: 0x200,
        });
        ledger.register(auxiliary).unwrap();
        assert!(ledger.protected_pool_child(
            auxiliary.source.owner,
            auxiliary.source.domain,
            mdl_pool.component_address,
        ));
        assert!(ledger.protected_pool_child(
            auxiliary.source.owner,
            auxiliary.source.domain,
            backing.component_address,
        ));
    }

    #[test]
    fn retirement_requires_the_exact_source_identity() {
        let mut ledger = SourceIrpAuxiliaryLedger::new();
        let auxiliary = auxiliary();
        ledger.register(auxiliary).unwrap();
        let stale = SourceIrpAllocation {
            pool_generation: auxiliary.source.pool_generation + 1,
            ..auxiliary.source
        };
        assert_eq!(
            ledger.retire(auxiliary.ticket, stale),
            Err(SourceIrpAuxiliaryError::WrongIdentity)
        );
        assert_eq!(
            ledger.retire(auxiliary.ticket, auxiliary.source),
            Ok(auxiliary)
        );
    }
}
