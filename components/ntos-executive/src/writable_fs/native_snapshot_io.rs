//! Move-only commands handed from retained snapshot owners to the outer native block executor.

use super::*;
use alloc::vec::Vec;
use nt_memory_manager::SectionMountId;

enum SnapshotOwnerToken {
    Mutation { work_id: u64, request: nt_fs::AsyncWalIoRequest },
    SystemBatch {
        epoch: u64,
        mount: SectionMountId,
        request: nt_fs::AsyncWalIoRequest,
    },
    RelationWal {
        claim: nt_pnp_context::native_route_publication::RelationWalClaim<
            nt_pnp_manager::DeviceRelationInvalidation, nt_fs::AsyncWalIoRequest,
        >,
    },
    Hive(super::hive_wal::HiveTicket),
    Storage(snapshot_storage::SnapshotStorageTicket),
    Checkpoint(super::native_checkpoint::CheckpointTicket),
    Fold(super::system_wal_fold::native::FoldTicket),
}

/// The exact provider terminal was consumed by the retained owner. A failed terminal leaves
/// that owner blocked; only the outer `Err` means the claimed identity disappeared.
pub(crate) enum SnapshotCompletion {
    Settled,
    Failed(u32),
}

#[must_use = "retain the native snapshot claim through exact provider terminal and ACK"]
pub(crate) struct SnapshotClaim {
    pub mount: SectionMountId,
    pub operation: nt_fs::BlockOperation,
    pub input: Vec<u8>,
    owner: SnapshotOwnerToken,
}

/// Labels of the snapshot owner kinds, indexed by [`SnapshotClaim::owner_index`].
pub(crate) const OWNER_KINDS: [&[u8]; 7] =
    [b"mutation", b"relation-wal", b"hive", b"storage", b"checkpoint", b"fold", b"system-batch"];

impl SnapshotClaim {
    pub(crate) fn owner_index(&self) -> usize {
        match &self.owner {
            SnapshotOwnerToken::Mutation { .. } => 0,
            SnapshotOwnerToken::RelationWal { .. } => 1,
            SnapshotOwnerToken::Hive(_) => 2,
            SnapshotOwnerToken::Storage(_) => 3,
            SnapshotOwnerToken::Checkpoint(_) => 4,
            SnapshotOwnerToken::Fold(_) => 5,
            SnapshotOwnerToken::SystemBatch { .. } => 6,
        }
    }
    pub(crate) fn owner_kind(&self) -> &'static [u8] {
        OWNER_KINDS[self.owner_index()]
    }
    /// The command belongs to a background snapshot owner (lazy checkpoint, SYSTEM fold or batch),
    /// including the header recheck read that owner is waiting on.
    pub(crate) unsafe fn is_background(&self) -> bool {
        match &self.owner {
            SnapshotOwnerToken::Checkpoint(_)
            | SnapshotOwnerToken::Fold(_)
            | SnapshotOwnerToken::SystemBatch { .. } => true,
            SnapshotOwnerToken::Storage(ticket) => {
                let id = Some(ticket.owner_id());
                id == super::native_checkpoint::recheck_id()
                    || id == super::system_wal_fold::native::recheck_id()
            }
            _ => false,
        }
    }
    pub(crate) fn from_hive(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        ticket: super::hive_wal::HiveTicket,
    ) -> Self {
        Self { mount, operation, input, owner: SnapshotOwnerToken::Hive(ticket) }
    }
    pub(crate) fn from_checkpoint(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        ticket: super::native_checkpoint::CheckpointTicket,
    ) -> Self {
        Self { mount, operation, input, owner: SnapshotOwnerToken::Checkpoint(ticket) }
    }
    pub(crate) fn from_fold(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        ticket: super::system_wal_fold::native::FoldTicket,
    ) -> Self {
        Self { mount, operation, input, owner: SnapshotOwnerToken::Fold(ticket) }
    }
    pub(crate) fn from_storage(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        ticket: snapshot_storage::SnapshotStorageTicket,
    ) -> Self {
        Self { mount, operation, input, owner: SnapshotOwnerToken::Storage(ticket) }
    }

    pub(crate) fn from_mutation(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        work_id: u64, request: nt_fs::AsyncWalIoRequest,
    ) -> Self {
        Self { mount, operation, input,
            owner: SnapshotOwnerToken::Mutation { work_id, request } }
    }

    /// A SYSTEM batch outlives its publishing row. Its physical command therefore carries
    /// the exact retained batch epoch and mount instead of a mutation work ID.
    pub(crate) fn from_system_batch(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        epoch: u64, request: nt_fs::AsyncWalIoRequest,
    ) -> Self {
        Self { mount, operation, input,
            owner: SnapshotOwnerToken::SystemBatch { epoch, mount, request } }
    }

    pub(crate) fn from_relation_wal(
        mount: SectionMountId, operation: nt_fs::BlockOperation, input: Vec<u8>,
        owner: nt_pnp_manager::DeviceRelationInvalidation, request: nt_fs::AsyncWalIoRequest,
    ) -> Self {
        Self { mount, operation, input,
            owner: SnapshotOwnerToken::RelationWal {
                claim: nt_pnp_context::native_route_publication::RelationWalClaim { owner, request },
            },
        }
    }
}

pub(crate) fn admission_busy(status: u32) -> bool {
    status == snapshot_storage::BUSY
}

static mut RELATION_WAL_FIRST: bool = false;

/// A background snapshot owner (lazy checkpoint, SYSTEM fold or batch) holds the reserve and has
/// I/O that only the outer owner claims. Foreground registry owners claim their own commands.
pub(crate) unsafe fn background_outer_io_queued() -> bool {
    background_non_batch_io_queued()
        || super::system_wal_batch_native::outer_io_queued()
}

/// Other reserve holders still share the mounted retry wake. The SYSTEM batch owns its
/// publication independently so its finite deadline cannot replace a sector deadline.
pub(crate) unsafe fn background_non_batch_io_queued() -> bool {
    super::native_checkpoint::outer_io_queued()
        || super::system_wal_fold::native::outer_io_queued()
}

/// A background snapshot owner holds the snapshot reserve.
pub(crate) unsafe fn background_owner_holds_reserve() -> bool {
    super::native_checkpoint::holds_reserve()
        || super::system_wal_fold::native::holds_reserve()
        || super::system_wal_batch_native::holds_reserve()
}

/// Claim the next command of a background snapshot owner that holds the reserve: its own
/// header recheck read, or its next commit command. Used by a nested frame whose foreground
/// work waits on that reserve, so the holder progresses from any nesting.
pub(crate) unsafe fn claim_background_snapshot_io() -> Option<SnapshotClaim> {
    let recheck = |id: Option<u64>| id.and_then(|id| snapshot_storage::claim_storage_io_for(id));
    recheck(super::native_checkpoint::recheck_id())
        .or_else(|| super::native_checkpoint::claim_next())
        .or_else(|| recheck(super::system_wal_fold::native::recheck_id()))
        .or_else(|| super::system_wal_fold::native::claim_next())
        .or_else(|| super::system_wal_batch_native::claim_next())
}

/// Claim at most one request from an owner already retained in the executive. No caller may
/// create a physical command from a copied LBA or an unheld snapshot lease.
pub(crate) unsafe fn claim_next_native_snapshot_io() -> Option<SnapshotClaim> {
    let generic = || snapshot_storage::claim_next_storage_io()
        .or_else(|| super::native_checkpoint::claim_next())
        .or_else(|| super::system_wal_fold::native::claim_next())
        .or_else(|| super::system_wal_batch_native::claim_next())
        .or_else(|| super::hive_wal::claim_next_native_hive_io().map(
            |(ticket, mount, operation, input)| SnapshotClaim::from_hive(
                mount, operation, input, ticket)))
        .or_else(|| crate::registry_mutation_work::claim_next_native_wal_io());
    let relation = || claim_retained_relation_wal_io();
    let claim = if *core::ptr::addr_of!(RELATION_WAL_FIRST) {
        relation().or_else(generic)
    } else {
        generic().or_else(relation)
    };
    if claim.is_some() {
        *core::ptr::addr_of_mut!(RELATION_WAL_FIRST) =
            !*core::ptr::addr_of!(RELATION_WAL_FIRST);
    }
    claim
}

pub(crate) unsafe fn claim_relation_header_recheck(id: u64) -> Option<SnapshotClaim> {
    snapshot_storage::claim_storage_io_for(id)
}

/// A retained registry mutation may claim only its own authenticated header recheck.
/// The caller separately requires the normally published native storage route.
pub(crate) unsafe fn claim_registry_header_recheck(id: u64) -> Option<SnapshotClaim> {
    snapshot_storage::claim_storage_io_for(id)
}

/// Claim only a native WAL command from the provider mutation retained by Receive.
pub(crate) unsafe fn claim_registry_wal_for(id: u64) -> Option<SnapshotClaim> {
    crate::registry_mutation_work::claim_native_wal_io_for(id)
}

/// Claim only a command of the mutable-hive journal whose retained edit a nested frame awaits.
pub(crate) unsafe fn claim_mutable_hive_wal_for(id: u64) -> Option<SnapshotClaim> {
    super::hive_wal::claim_native_hive_io_for(id)
}

pub(crate) unsafe fn claim_retained_relation_wal_io() -> Option<SnapshotClaim> {
    crate::driver_launch::claim_native_relation_wal_io()
}

pub(crate) unsafe fn mark_entered_native_snapshot_io(claim: &SnapshotClaim) -> Result<(), u32> {
    match &claim.owner {
        SnapshotOwnerToken::Hive(ticket) => {
            super::hive_wal::mark_native_hive_io_entered(ticket)?;
            if ticket.enters_wal_effect() {
                crate::mutable_hive_mutation_work::mark_prepared_entered(ticket.owner_id())?;
            }
            Ok(())
        }
        SnapshotOwnerToken::Mutation { work_id, request } =>
            crate::registry_mutation_work::mark_native_wal_io_entered(*work_id, *request),
        SnapshotOwnerToken::SystemBatch { epoch, mount, request } =>
            super::system_wal_batch_native::mark_entered(*epoch, *mount, *request),
        SnapshotOwnerToken::RelationWal { claim } =>
            crate::driver_launch::mark_native_relation_wal_entered(claim.owner, claim.request),
        SnapshotOwnerToken::Storage(ticket) => snapshot_storage::mark_storage_io_entered(ticket),
        SnapshotOwnerToken::Checkpoint(ticket) => super::native_checkpoint::mark_entered(ticket),
        SnapshotOwnerToken::Fold(ticket) => super::system_wal_fold::native::mark_entered(ticket),
    }
}

pub(crate) unsafe fn release_unentered_native_snapshot_io(claim: SnapshotClaim) -> Result<(), u32> {
    match claim.owner {
        SnapshotOwnerToken::Hive(ticket) => super::hive_wal::release_unentered_native_hive_io(ticket),
        SnapshotOwnerToken::Mutation { work_id, request } =>
            crate::registry_mutation_work::release_unentered_native_wal_io(work_id, request),
        SnapshotOwnerToken::SystemBatch { epoch, mount, request } =>
            super::system_wal_batch_native::release_unentered(epoch, mount, request),
        SnapshotOwnerToken::RelationWal { claim } =>
            crate::driver_launch::release_unentered_native_relation_wal(claim.owner, claim.request),
        SnapshotOwnerToken::Storage(ticket) => snapshot_storage::release_unentered_storage_io(ticket),
        SnapshotOwnerToken::Checkpoint(ticket) => super::native_checkpoint::release_unentered(ticket),
        SnapshotOwnerToken::Fold(ticket) => super::system_wal_fold::native::release_unentered(ticket),
    }
}

/// A permanent local refusal cannot be retried as though the exact command was busy.
pub(crate) unsafe fn refuse_unentered_native_snapshot_io(
    claim: SnapshotClaim, status: nt_status::NtStatus,
) -> Result<(), u32> {
    match claim.owner {
        SnapshotOwnerToken::Hive(ticket) => super::hive_wal::refuse_unentered_native_hive_io(ticket, status),
        SnapshotOwnerToken::Mutation { work_id, request } =>
            crate::registry_mutation_work::refuse_unentered_native_wal_io(work_id, request, status),
        SnapshotOwnerToken::SystemBatch { epoch, mount, request } =>
            super::system_wal_batch_native::refuse_unentered(epoch, mount, request, status),
        SnapshotOwnerToken::RelationWal { claim } =>
            crate::driver_launch::refuse_unentered_native_relation_wal(claim.owner, claim.request, status),
        SnapshotOwnerToken::Storage(ticket) => {
            let refusal = snapshot_storage::refuse_unentered_storage_io(ticket, status);
            wake_settled_header_recheck_owner();
            refusal
        }
        SnapshotOwnerToken::Checkpoint(ticket) => super::native_checkpoint::refuse_unentered(ticket, status),
        SnapshotOwnerToken::Fold(ticket) => super::system_wal_fold::native::refuse_unentered(ticket, status),
    }
}

/// A registry mutation refused at storage admission waits for its header recheck, not for
/// its retry delay. Once the recheck has a terminal state, ready that exact row.
unsafe fn wake_settled_header_recheck_owner() {
    if let Some(id) = snapshot_storage::settled_header_recheck_id() {
        crate::registry_mutation_work::wake_header_recheck_waiter(id);
    }
}

/// Native requests reserve owners have completed. Read through [`completed_requests`].
static COMPLETED_REQUESTS: AtomicU64 = AtomicU64::new(0);

/// Any change proves some reserve owner advanced.
pub(super) fn completed_requests() -> u64 {
    COMPLETED_REQUESTS.load(Ordering::Relaxed)
}

pub(crate) unsafe fn complete_native_snapshot_io(
    claim: SnapshotClaim, result: Result<&[u8], nt_status::NtStatus>,
) -> Result<SnapshotCompletion, u32> {
    COMPLETED_REQUESTS.fetch_add(1, Ordering::Relaxed);
    match claim.owner {
        SnapshotOwnerToken::Hive(ticket) => {
            let (completion, ready) = super::hive_wal::complete_native_hive_io(ticket, result)?;
            if let Some(ready) = ready {
                // This runs only after an inline physical terminal or the pending IRP's
                // authenticated completion and strict ACK. A numeric ID is never an ACK.
                crate::mutable_hive_mutation_work::wake_completed_hive_journal(ready);
            }
            Ok(completion)
        }
        SnapshotOwnerToken::Mutation { work_id, request } =>
            crate::registry_mutation_work::complete_native_wal_io(work_id, request, result),
        SnapshotOwnerToken::SystemBatch { epoch, mount, request } =>
            super::system_wal_batch_native::complete(epoch, mount, request, result),
        SnapshotOwnerToken::RelationWal { claim } =>
            crate::driver_launch::complete_native_relation_wal_io(claim.owner, claim.request, result),
        SnapshotOwnerToken::Storage(ticket) => {
            let completion = snapshot_storage::complete_storage_io(ticket, result);
            wake_settled_header_recheck_owner();
            completion
        }
        SnapshotOwnerToken::Checkpoint(ticket) => super::native_checkpoint::complete(ticket, result),
        SnapshotOwnerToken::Fold(ticket) => super::system_wal_fold::native::complete(ticket, result),
    }
}
