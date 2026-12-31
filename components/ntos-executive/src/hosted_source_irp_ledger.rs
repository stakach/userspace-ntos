//! Root-owned lifetime authority for driver-allocated and caller-projected source IRPs.

use super::*;
use nt_io_manager::irp_request_flags::system_buffer_of;
use nt_io_manager::pending_irp_graph::captured::{CapturedGraph, GraphRoles, PreparedInventory};
use nt_io_manager::pending_irp_graph::GraphReleaseKind;
use nt_io_manager::pending_irp_graph_retirement::{retire_whole_graph, RETIRE_WHOLE_GRAPH};
use nt_io_manager::retained_query_path_forward::SourceIrpTicket;
use nt_io_manager::scsi_source_retention::{
    ScsiSourceChildren, ScsiSourceRetentionLedger,
};
use nt_io_manager::scsi_srb_transport::{ScsiSrbRoute, WDM_X64_LEGACY_SRB_SIZE};
use nt_io_manager::source_device_transfer::{
    DeviceTransferKind, SourceDeviceTransfer, SourceDeviceTransferBuffers,
};
use nt_io_manager::source_irp_auxiliary::{
    SourceIrpAuxiliary, SourceIrpAuxiliaryError, SourceIrpAuxiliaryLedger, SourceIrpAuxiliaryPhase,
    SourceIrpCompletionOwner, SourceMdlAllocationIdentity, SourceMemoryIdentity,
    SourcePoolAllocationIdentity,
};
use nt_io_manager::source_irp_auxiliary_buffer::{
    classify_source_auxiliary_buffer, matches_captured_buffered_control,
    CapturedBufferedControlOutput, SourceAuxiliaryBufferKind, SourceAuxiliaryBufferRequest,
};
use nt_io_manager::source_irp_caller_ack::CallerTerminalAcks;
use nt_io_manager::source_irp_ledger::{
    SourceIrpAllocation, SourceIrpForwardIdentity, SourceIrpLedger, SourceIrpLedgerError,
    SourceIrpRequestorWitnessId, SourceIrpUseTicket,
    SourceIrpForwardTerminalRelease, SourceIrpOwner, SourceIrpRetirement,
    SourcePoolFreeAdmission,
};
use nt_io_manager::source_irp_lifecycle_operation::SourceIrpLifecycleOperation;
use nt_io_manager::source_irp_requestor_bindings::{
    ProjectedRequestorHeader, SourceIrpRequestorBindings, SourceIrpRequestorRelease,
    SourceIrpRequestorReservation,
};
use nt_process::native_handle::NativeIrpRequestorReference;
use nt_io_manager::start_io_native_owner::{
    PendingStartIoNodeIdentity, PendingStartIoQueueIdentity, StartIoAdmission,
};

static LOCK: AtomicU64 = AtomicU64::new(0);
static mut LEDGER: SourceIrpLedger = SourceIrpLedger::new();
static mut AUXILIARY: SourceIrpAuxiliaryLedger = SourceIrpAuxiliaryLedger::new();
static mut SCSI_CHILDREN: ScsiSourceRetentionLedger = ScsiSourceRetentionLedger::new();
static PROJECTED_REGISTRATION_COLLISIONS: AtomicU64 = AtomicU64::new(0);
static IOREUSE_REFUSAL_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static IOREUSE_SCSI_SUCCESS_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static SCSI_AFTER_CALLBACK_REFUSAL_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static mut CALLER_PROJECTIONS: Option<Vec<CallerProjection>> = None;
static mut CALLER_ACKS: CallerTerminalAcks = CallerTerminalAcks::new();
pub(super) const BIND_REQUESTOR: u64 = 17;
pub(super) const QUERY_REQUESTOR_PROCESS: u64 = 18;
pub(super) const SET_DEVICE_TO_VERIFY: u64 = 23;
pub(super) const GET_DEVICE_TO_VERIFY: u64 = 24;
pub(super) const FINISH_LOCAL_COMPLETION: u64 =
    SourceIrpLifecycleOperation::FinishLocalCompletion.wire();
pub(super) const FREE_COMPLETED_SYSTEM_BUFFER: u64 =
    SourceIrpLifecycleOperation::FreeCompletedSystemBuffer.wire();
static REQUESTOR_LOCK: AtomicU64 = AtomicU64::new(0);
static NEXT_REQUESTOR_WITNESS: AtomicU64 = AtomicU64::new(1);
static mut REQUESTOR_BINDINGS: SourceIrpRequestorBindings<NativeIrpRequestorReference> =
    SourceIrpRequestorBindings::new();

struct RequestorGuard;
impl Drop for RequestorGuard {
    fn drop(&mut self) { REQUESTOR_LOCK.store(0, Ordering::Release); }
}

fn requestor_lock() -> RequestorGuard {
    while REQUESTOR_LOCK.compare_exchange_weak(
        0, 1, Ordering::Acquire, Ordering::Relaxed,
    ).is_err() { crate::yield_now(); }
    RequestorGuard
}

fn requestor_bindings() -> &'static mut SourceIrpRequestorBindings<NativeIrpRequestorReference> {
    // Serialized independently for pre-lock reservation and below source/pool for publication.
    unsafe { &mut *core::ptr::addr_of_mut!(REQUESTOR_BINDINGS) }
}

fn next_requestor_witness() -> Option<SourceIrpRequestorWitnessId> {
    let mut next = NEXT_REQUESTOR_WITNESS.load(Ordering::Relaxed);
    loop {
        let following = next.checked_add(1)?;
        match NEXT_REQUESTOR_WITNESS.compare_exchange_weak(
            next, following, Ordering::AcqRel, Ordering::Relaxed,
        ) {
            Ok(_) => return SourceIrpRequestorWitnessId::new(next),
            Err(current) => next = current,
        }
    }
}

type RequestorRelease = (NativeIrpRequestorReference, SourceIrpRequestorRelease);

/// The packet bytes and witness have already changed under source/pool locks. A failed PM
/// release stays in the table's reserved slot, and must not cause a replay of that mutation.
fn release_current_requestor(
    irp: u64,
    (mut reference, mut release): RequestorRelease,
) {
    let result = unsafe { crate::service_sec_image::with_provider_process_manager(|pm| {
        reference.release(pm)
    }) };
    let diagnostic = {
        let _guard = requestor_lock();
        match result {
            Ok(()) if requestor_bindings().finish_release(&mut release) => None,
            Ok(()) => Some(0),
            Err(status) => {
                if let Err(reference) = requestor_bindings()
                    .quarantine_release(&mut release, reference)
                { core::mem::forget(reference); }
                Some(status as u64)
            }
        }
    };
    if let Some(detail) = diagnostic {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, BIND_REQUESTOR, irp, detail]); }
    }
}

/// Called only under source→pool locks, after the packet's successful byte commit.
fn clear_current_requestor(
    ticket: SourceIrpTicket,
    source: SourceIrpAllocation,
) -> Result<Option<RequestorRelease>, SourceIrpLedgerError> {
    let identity = SourceIrpForwardIdentity::new(ticket, source)
        .ok_or(SourceIrpLedgerError::WrongIdentity)?;
    let _guard = requestor_lock();
    requestor_bindings().clear_current(ledger(), identity)
}

fn preflight_current_requestor(
    ticket: SourceIrpTicket,
    source: SourceIrpAllocation,
) -> Result<(), SourceIrpLedgerError> {
    let identity = SourceIrpForwardIdentity::new(ticket, source)
        .ok_or(SourceIrpLedgerError::WrongIdentity)?;
    let _guard = requestor_lock();
    requestor_bindings().preflight_current(ledger(), identity)
}

/// Native free and exact ledger retirement already completed under source/pool locks.
fn take_retired_requestor(
    ticket: SourceIrpTicket,
    source: SourceIrpAllocation,
) -> Result<Option<RequestorRelease>, SourceIrpLedgerError> {
    let identity = SourceIrpForwardIdentity::new(ticket, source)
        .ok_or(SourceIrpLedgerError::WrongIdentity)?;
    let _guard = requestor_lock();
    unsafe { requestor_bindings().take_after_verified_retirement(ledger(), identity) }
}

/// Consume the caller's exact terminal receipt after the source row has retired. The
/// requestor owner moves out under the source lock, then PM release runs without it.
fn consume_hosted_caller_ack(
    instance_index: usize,
    ticket: SourceIrpTicket,
    stack_count: u64,
) -> (i32, u64, u64) {
    let (status, irp, release, fault) = {
        let _guard = lock();
        let Some(index) = caller_projections().iter().position(|row| {
            row.ticket == ticket
                && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
                && row.allocation.domain == ticket.domain
        }) else {
            return if stack_count == 0 && caller_acks().authenticates(
                SourceIrpOwner::HostedCaller(instance_index), ticket,
            ) { (STATUS_SUCCESS, 0, 0) } else { (STATUS_INVALID_HANDLE, 0, 0) };
        };
        let row = &caller_projections()[index];
        if stack_count != 0 || !row.terminal_finished {
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
        let allocation = row.allocation;
        let node = row.node;
        let _durable = crate::allocator::enter_durable();
        if caller_acks().consume(allocation.owner, node, ticket).is_err() {
            return (STATUS_INSUFFICIENT_RESOURCES, 0, 0);
        }
        match take_retired_requestor(ticket, allocation) {
            Ok(release) => {
                caller_projections().swap_remove(index);
                (STATUS_SUCCESS, allocation.component_address, release, false)
            }
            Err(_) => (STATUS_INVALID_HANDLE, allocation.component_address, None, true),
        }
    };
    if fault {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, BIND_REQUESTOR, irp, 13]); }
    }
    if let Some(release) = release {
        release_current_requestor(irp, release);
    }
    (status, 0, 0)
}

fn caller_acks() -> &'static mut CallerTerminalAcks {
    // Serialized by the source-IRP ownership lock alongside the caller projections.
    unsafe { &mut *core::ptr::addr_of_mut!(CALLER_ACKS) }
}

struct CallerProjection {
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
    node: u64,
    node_generation: u64,
    canonical_irp_id: u64,
    graph: CapturedGraph,
    terminal_started: bool,
    terminal_finished: bool,
    released_members: u16,
    replacement: Option<SourcePoolAllocationIdentity>,
    replacement_released: bool,
}

impl CallerProjection {
    /// Whether this projection still owns the packet at `raw_irp`. Once the packet's memory is
    /// freed the pool may give its address to another lane before the terminal finishes (#1261).
    fn holds_packet(&self, raw_irp: u64) -> bool {
        self.allocation.component_address == raw_irp
            && !self.graph.packet_released(self.released_members)
    }
}

fn caller_projections() -> &'static mut Vec<CallerProjection> {
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(CALLER_PROJECTIONS) };
    slot.get_or_insert_with(Vec::new)
}

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(0, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        crate::yield_now();
    }
    Guard
}

fn ledger() -> &'static mut SourceIrpLedger {
    // The lock is held at every call site; no reference survives an external operation.
    unsafe { &mut *core::ptr::addr_of_mut!(LEDGER) }
}

fn auxiliary() -> &'static mut SourceIrpAuxiliaryLedger {
    // Serialized by the source-IRP ownership lock alongside the primary ledger.
    unsafe { &mut *core::ptr::addr_of_mut!(AUXILIARY) }
}

fn scsi_children() -> &'static mut ScsiSourceRetentionLedger {
    // Serialized by the source-IRP ownership lock, including free and MDL-release admission.
    unsafe { &mut *core::ptr::addr_of_mut!(SCSI_CHILDREN) }
}

/// Capture every independently allocated source object and register its free guard under the
/// same source/pool locks. There is no window in which a copied SRB can be freed and reused
/// before retention becomes visible to ExFreePool/MmFreePagesFromMdl.
/// Per-call observation copied out before logging, so diagnostics never print
/// while the source or pool ownership locks are held. `data_origin` is 0 before
/// its ownership check, 1 for a proved pool allocation, or 2 for a stack attempt.
pub(super) struct ScsiCaptureDiagnostic {
    pub stage: &'static [u8],
    pub srb: u64,
    pub mdl: u64,
    pub data: u64,
    pub transfer: u32,
    pub mdl_size: i16,
    pub mdl_flags: i16,
    pub mdl_count: u32,
    pub registry_length: u32,
    pub registry_va: u64,
    pub registry_locked: u8,
    pub data_origin: u8,
}

impl Default for ScsiCaptureDiagnostic {
    fn default() -> Self {
        Self { stage: b"start", srb: 0, mdl: 0, data: 0, transfer: 0,
            mdl_size: 0, mdl_flags: 0, mdl_count: 0,
            registry_length: 0, registry_va: 0, registry_locked: 0, data_origin: 0 }
    }
}

pub(super) fn capture_scsi_children(
    instance_index: usize,
    source: SourceIrpAllocation,
    ticket: SourceIrpTicket,
    use_ticket: SourceIrpUseTicket,
    target_device: u64,
    route: ScsiSrbRoute,
    channel: &crate::spawn_hosts::PumpChannel,
    reply: u64,
    diagnostic: &mut ScsiCaptureDiagnostic,
) -> Option<(ScsiSourceChildren, Vec<u8>, Option<Vec<u8>>, Vec<u8>, Option<Vec<u8>>, Option<hosted_source_stack_lease::SourceStackLeaseId>, Option<hosted_source_stack_lease::SourceStackLeaseId>)> {
    diagnostic.stage = b"source-owner";
    let _guard = lock();
    let inst = instance(instance_index)?;
    if source.domain != ticket.domain
        || instance_domain_identity(inst) != Some(source.domain)
        || !ledger().admits_forward(ticket, source)
    { return None; }
    diagnostic.stage = b"source-pool";
    let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va)? };
    let mut current = allocation_unlocked(instance_index, inst,
        source.component_address, source.bytes, source.stack_count)?;
    current.owner = source.owner;
    if current != source { return None; }
    diagnostic.stage = b"source-irp";
    let irp_exec = unsafe { hosted_pool_allocation_exec_va(
        inst.exec_pool_va, source.component_address, source.bytes,
    )? };
    let irp = unsafe { read_unaligned(irp_exec as *const nt_kernel_abi::Irp) };
    let stack_address = hosted_source_irp_stack::next_stack_address(source, &irp)?;
    let stack_exec = irp_exec.checked_add(stack_address.checked_sub(source.component_address)?)?;
    let stack_bytes = unsafe { core::slice::from_raw_parts(
        stack_exec as *const u8, WDM_X64_IO_STACK_LOCATION_SIZE,
    ) };
    diagnostic.stage = b"source-stack";
    let stack = nt_io_manager::decode_wdm_kernel_built_scsi_stack(stack_bytes).ok()?;
    let nt_io_manager::WdmIoStackParameters::Scsi { srb: srb_address } = stack.parameters
    else { return None };
    diagnostic.srb = srb_address;
    if stack.device_object != target_device || stack.file_object != 0
        || irp.associated_irp_system_buffer.0 != 0 || irp.user_buffer.0 != 0
    { return None; }
    let source_identity = hosted_source_stack_lease::ScsiStackSource::new(
        SourceIrpForwardIdentity::new(ticket, source)?, use_ticket,
    )?;
    diagnostic.stage = b"srb-owner";
    let (srb_identity, srb_bytes, stack_lease) = if let Some(allocation) = unsafe {
        pool_range_identity_unlocked(inst, srb_address, WDM_X64_LEGACY_SRB_SIZE as u64)
    } {
        let srb_exec = inst.exec_pool_va.checked_add(srb_address.checked_sub(FSD_POOL_VADDR)?)?;
        let mut bytes = [0u8; WDM_X64_LEGACY_SRB_SIZE];
        bytes.copy_from_slice(unsafe { core::slice::from_raw_parts(
            srb_exec as *const u8, WDM_X64_LEGACY_SRB_SIZE,
        ) });
        (nt_io_manager::scsi_source_retention::ScsiSrbSource::Pool {
            allocation, component_address: srb_address,
        }, bytes, None)
    } else {
        let (lease, range, bytes) = unsafe {
            hosted_source_stack_lease::capture_scsi(channel, reply, source_identity, srb_address)?
        };
        (nt_io_manager::scsi_source_retention::ScsiSrbSource::Stack {
            range, component_address: srb_address,
        }, bytes, Some(lease))
    };
    let mut data_stack_lease = None;
    let result = (|| {
    let srb_slice = &srb_bytes[..];
    diagnostic.stage = b"srb-shape";
    if u16::from_le_bytes(srb_slice[..2].try_into().ok()?) as usize != WDM_X64_LEGACY_SRB_SIZE {
        return None;
    }
    // A chained SRB requires a separately owned and bounded graph; the native lane only
    // supports one legacy request block.
    if u64::from_le_bytes(srb_slice[0x28..0x30].try_into().ok()?) != 0 { return None; }
    let sense_length = srb_slice[0x0b];
    let sense_address = u64::from_le_bytes(srb_slice[0x20..0x28].try_into().ok()?);
    diagnostic.stage = b"sense-owner";
    let (sense_identity, sense_bytes) = if sense_length == 0 {
        (None, None)
    } else {
        let allocation = unsafe { pool_range_identity_unlocked(
            inst, sense_address, u64::from(sense_length),
        )? };
        let identity = SourceMemoryIdentity::Pool {
            allocation,
            component_address: sense_address,
            bytes: u64::from(sense_length),
        };
        let sense_exec = inst.exec_pool_va.checked_add(sense_address.checked_sub(FSD_POOL_VADDR)?)?;
        let sense_slice = unsafe { core::slice::from_raw_parts(
            sense_exec as *const u8, usize::from(sense_length),
        ) };
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(usize::from(sense_length)).ok()?;
        bytes.extend_from_slice(sense_slice);
        (Some(identity), Some(bytes))
    };
    let transfer_length = u32::from_le_bytes(srb_slice[0x10..0x14].try_into().ok()?);
    let data_address = u64::from_le_bytes(srb_slice[0x18..0x20].try_into().ok()?);
    diagnostic.transfer = transfer_length;
    diagnostic.data = data_address;
    diagnostic.mdl = irp.mdl_address.0;
    diagnostic.stage = b"transfer-shape";
    let (mdl_identity, mdl_bytes, data_identity, data_stack, data_bytes) = if transfer_length == 0 {
        if irp.mdl_address.0 != 0 { return None; }
        (None, None, None, None, Vec::new())
    } else {
        let mdl_address = irp.mdl_address.0;
        if mdl_address == 0 || data_address == 0 { return None; }
        diagnostic.stage = b"mdl-identity";
        if unsafe { exact_pool_identity_unlocked(inst, mdl_address, nt_mdl::MDL_SIZE as u64) }.is_some() {
            if let Some(mdl_exec) = inst.exec_pool_va.checked_add(mdl_address.checked_sub(FSD_POOL_VADDR)?) {
                diagnostic.mdl_size = unsafe { read_unaligned((mdl_exec + nt_mdl::MDL_OFF_SIZE) as *const i16) };
                diagnostic.mdl_flags = unsafe { read_unaligned((mdl_exec + nt_mdl::MDL_OFF_FLAGS) as *const i16) };
                diagnostic.mdl_count = unsafe { read_unaligned((mdl_exec + nt_mdl::MDL_OFF_BYTE_COUNT) as *const u32) };
            }
        }
        if let Some(key) = hosted_mdl_key(source.domain, mdl_address) {
            let registry = unsafe { hosted_mdl_registry_mut() };
            if let Some(id) = registry.id_for(key) {
                diagnostic.registry_length = registry.byte_count(id).unwrap_or(0);
                diagnostic.registry_va = registry.virtual_address(id).unwrap_or(0);
                diagnostic.registry_locked = u8::from(registry.is_locked(id));
            }
        }
        let (mdl_identity, mapped_address) = unsafe {
            mdl_identity_unlocked(inst, source.domain, mdl_address, transfer_length)?
        };
        diagnostic.stage = b"mdl-data-address";
        if mapped_address != data_address { return None; }
        let mdl_exec = inst.exec_pool_va.checked_add(mdl_address.checked_sub(FSD_POOL_VADDR)?)?;
        let mdl_slice = unsafe { core::slice::from_raw_parts(
            mdl_exec as *const u8, nt_mdl::MDL_SIZE,
        ) };
        diagnostic.stage = b"data-owner";
        let (data_identity, data_stack, data) = if let Some(data_allocation) = unsafe {
            pool_range_identity_unlocked(inst, data_address, u64::from(transfer_length))
        } {
            diagnostic.data_origin = 1;
            let data_exec = inst.exec_pool_va.checked_add(data_address.checked_sub(FSD_POOL_VADDR)?)?;
            let data_slice = unsafe { core::slice::from_raw_parts(data_exec as *const u8,
                transfer_length as usize) };
            let mut data = Vec::new();
            data.try_reserve_exact(transfer_length as usize).ok()?;
            data.extend_from_slice(data_slice);
            (SourceMemoryIdentity::Pool {
                allocation: data_allocation,
                component_address: data_address,
                bytes: u64::from(transfer_length),
            }, None, data)
        } else {
            diagnostic.data_origin = 2;
            diagnostic.stage = b"data-stack-lease";
            let (lease, range, exec_address, data) = unsafe {
                hosted_source_stack_lease::capture_scsi_data(
                    channel, reply, source_identity, data_address, transfer_length,
                )?
            };
            data_stack_lease = Some(lease);
            (SourceMemoryIdentity::MappedRange {
                component_address: data_address,
                bytes: u64::from(transfer_length),
                exec_address,
            }, Some(range), data)
        };
        diagnostic.stage = b"mdl-snapshot";
        let mut mdl = Vec::new();
        mdl.try_reserve_exact(nt_mdl::MDL_SIZE).ok()?;
        mdl.extend_from_slice(mdl_slice);
        (Some(mdl_identity), Some(mdl), Some(data_identity), data_stack, data)
    };
    let mut srb = Vec::new();
    diagnostic.stage = b"srb-snapshot";
    srb.try_reserve_exact(WDM_X64_LEGACY_SRB_SIZE).ok()?;
    srb.extend_from_slice(srb_slice);
    let children = ScsiSourceChildren {
        source, ticket, use_ticket, route, srb: srb_identity, sense: sense_identity,
        sense_length, mdl: mdl_identity,
        data: data_identity, data_stack, transfer_length,
    };
    diagnostic.stage = b"children-retain";
    scsi_children().retain(children).ok()?;
    diagnostic.stage = b"accepted";
    Some((children, srb, mdl_bytes, data_bytes, sense_bytes, stack_lease, data_stack_lease))
    })();
    if result.is_none() {
        if let Some(lease) = data_stack_lease {
            let _ = unsafe { hosted_source_stack_lease::release_scsi_data(lease, source_identity) };
        }
        if let Some(lease) = stack_lease {
            // No provider was entered. An exact release is safe; a lease that became
            // indeterminate stays pinned so its physical stack cannot be recycled.
            let _ = unsafe { hosted_source_stack_lease::release_scsi(lease, source_identity) };
        }
    }
    result
}

fn scsi_data_stack_matches(
    children: ScsiSourceChildren,
    data_stack_lease: Option<hosted_source_stack_lease::SourceStackLeaseId>,
) -> bool {
    match (children.data, children.data_stack, data_stack_lease) {
        (Some(SourceMemoryIdentity::MappedRange {
            component_address, bytes, exec_address,
        }), Some(range), Some(lease)) => {
            u32::try_from(bytes).ok() == Some(children.transfer_length)
                && unsafe { hosted_source_stack_lease::scsi_data_matches(
                    lease,
                    hosted_source_stack_lease::ScsiStackSource::new(
                        SourceIrpForwardIdentity::new(children.ticket, children.source)
                            .expect("retained SCSI source identity"), children.use_ticket,
                    ).expect("retained SCSI use identity"),
                    range, component_address, children.transfer_length, exec_address,
                ) }
        }
        (Some(SourceMemoryIdentity::Pool { .. }), None, None) | (None, None, None) => true,
        _ => false,
    }
}

pub(super) fn scsi_children_match_current(
    instance_index: usize, children: ScsiSourceChildren,
    stack_lease: Option<hosted_source_stack_lease::SourceStackLeaseId>,
    data_stack_lease: Option<hosted_source_stack_lease::SourceStackLeaseId>,
) -> bool {
    let _guard = lock();
    if !scsi_children().contains_exact(children)
        || !ledger().admits_forward(children.ticket, children.source)
    { return false; }
    let Some(inst) = instance(instance_index) else { return false; };
    if instance_domain_identity(inst) != Some(children.source.domain) { return false; }
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return false;
    };
    let mut observed = unsafe { allocation_unlocked(instance_index, inst,
        children.source.component_address, children.source.bytes, children.source.stack_count) };
    if let Some(source) = observed.as_mut() { source.owner = children.source.owner; }
    observed == Some(children.source)
        && match children.srb {
            nt_io_manager::scsi_source_retention::ScsiSrbSource::Pool { allocation, component_address } =>
                unsafe { srb_pool_matches_unlocked(inst, allocation, component_address) },
            nt_io_manager::scsi_source_retention::ScsiSrbSource::Stack { range, component_address } =>
                stack_lease.is_some_and(|lease| unsafe {
                    hosted_source_stack_lease::scsi_matches(
                        lease,
                        hosted_source_stack_lease::ScsiStackSource::new(
                            SourceIrpForwardIdentity::new(children.ticket, children.source)
                                .expect("retained SCSI source identity"), children.use_ticket,
                        ).expect("retained SCSI use identity"),
                        range,
                        component_address,
                    )
                }),
        }
        && children.sense.is_none_or(|sense| unsafe {
            scsi_sense_matches_unlocked(inst, sense, children.sense_length)
        })
        && children.mdl.is_none_or(|mdl| unsafe {
            mdl_identity_matches_unlocked(inst, children.source.domain, mdl)
        })
        && scsi_data_stack_matches(children, data_stack_lease)
        && children.data.is_none_or(|data| match data {
            SourceMemoryIdentity::Pool { .. } => unsafe {
                memory_identity_matches_unlocked(instance_index, inst, data)
            },
            SourceMemoryIdentity::MappedRange { .. } => true,
        })
}

/// A terminal source callback may unlock its MDL before returning
/// MORE_PROCESSING_REQUIRED. The exact source allocation and child row remain
/// owned through provider ACK and source completion.
fn scsi_after_callback_phase(
    phase: Option<nt_io_manager::scsi_source_retention::ScsiSourcePhase>,
    _deferred_free_requested: bool,
) -> bool {
    use nt_io_manager::scsi_source_retention::ScsiSourcePhase;
    matches!(phase,
        Some(ScsiSourcePhase::Terminal | ScsiSourcePhase::SourcePublished
            | ScsiSourcePhase::ProviderAcknowledged
            | ScsiSourcePhase::SourceCompleted | ScsiSourcePhase::ReadyToRelease))
}

/// A source use can be reused only after copyback publication. Keep the first
/// failed retained-identity gate visible without changing its admission rule.
fn trace_scsi_after_callback_refusal(stage: u64, children: ScsiSourceChildren) {
    if SCSI_AFTER_CALLBACK_REFUSAL_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 4 { return; }
    print_str(b"[scsi-after-callback-refusal] stage/irp/use=");
    print_u64(stage);
    print_str(b"/");
    print_hex64(children.source.component_address);
    print_str(b"/");
    print_u64(children.use_ticket.epoch().get());
    print_str(b"\n");
}

pub(super) fn scsi_children_match_after_callback(
    instance_index: usize, children: ScsiSourceChildren,
    stack_lease: Option<hosted_source_stack_lease::SourceStackLeaseId>,
    data_stack_lease: Option<hosted_source_stack_lease::SourceStackLeaseId>,
) -> bool {
    let _guard = lock();
    let deferred_free_requested = ledger().deferred_free_requested(children.ticket);
    if !scsi_children().contains_exact(children) {
        trace_scsi_after_callback_refusal(1, children);
        return false;
    }
    if !scsi_after_callback_phase(
            scsi_children().phase(children.use_ticket),
            deferred_free_requested,
        ) {
        trace_scsi_after_callback_refusal(2, children);
        return false;
    }
    if !ledger().admits_forward(children.ticket, children.source) {
        trace_scsi_after_callback_refusal(3, children);
        return false;
    }
    let Some(inst) = instance(instance_index) else {
        trace_scsi_after_callback_refusal(4, children);
        return false;
    };
    if instance_domain_identity(inst) != Some(children.source.domain) {
        trace_scsi_after_callback_refusal(5, children);
        return false;
    }
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        trace_scsi_after_callback_refusal(6, children);
        return false;
    };
    if !(unsafe { scsi_registered_pool_matches_unlocked(inst, children.source) }) {
        trace_scsi_after_callback_refusal(7, children);
        return false;
    }
    if !(deferred_free_requested || match children.srb {
                nt_io_manager::scsi_source_retention::ScsiSrbSource::Pool { allocation, component_address } =>
                    unsafe { srb_pool_matches_unlocked(inst, allocation, component_address) },
                nt_io_manager::scsi_source_retention::ScsiSrbSource::Stack { .. } => true,
            }) {
        trace_scsi_after_callback_refusal(8, children);
        return false;
    }
    if !(deferred_free_requested || children.sense.is_none_or(|sense| unsafe {
            scsi_sense_matches_unlocked(inst, sense, children.sense_length)
        })) {
        trace_scsi_after_callback_refusal(9, children);
        return false;
    }
    if !(deferred_free_requested || children.mdl.is_none_or(|mdl| unsafe {
            mdl_identity_retained_matches_unlocked(inst, children.source.domain, mdl)
        })) {
        trace_scsi_after_callback_refusal(10, children);
        return false;
    }
    if !(deferred_free_requested || children.data.is_none_or(|data| match data {
            SourceMemoryIdentity::Pool { .. } => unsafe {
                memory_identity_matches_unlocked(instance_index, inst, data)
            },
            SourceMemoryIdentity::MappedRange { .. } => true,
        })) {
        trace_scsi_after_callback_refusal(11, children);
        return false;
    }
    if !scsi_data_stack_matches(children, data_stack_lease) {
        trace_scsi_after_callback_refusal(12, children);
        return false;
    }
    if !(match children.srb {
            nt_io_manager::scsi_source_retention::ScsiSrbSource::Pool { .. } => true,
            nt_io_manager::scsi_source_retention::ScsiSrbSource::Stack { range, component_address } =>
                stack_lease.is_some_and(|lease| unsafe {
                    hosted_source_stack_lease::scsi_matches(
                        lease,
                        hosted_source_stack_lease::ScsiStackSource::new(
                            SourceIrpForwardIdentity::new(children.ticket, children.source)
                                .expect("retained SCSI source identity"), children.use_ticket,
                        ).expect("retained SCSI use identity"),
                        range,
                        component_address,
                    )
                }),
        }) {
        trace_scsi_after_callback_refusal(13, children);
        return false;
    }
    true
}

/// After source copyback is published, the caller may free or repurpose its
/// transfer buffer. Completion and ACK still require the exact retained use,
/// provider IRP, registered source allocation and physical pool generation.
pub(super) fn scsi_published_source_matches(
    instance_index: usize, children: ScsiSourceChildren, provider_irp: IrpId,
) -> bool {
    let _guard = lock();
    if !scsi_children().published_source_owned(children, provider_irp)
        || !ledger().admits_forward(children.ticket, children.source)
    { return false; }
    let Some(inst) = instance(instance_index) else { return false; };
    if instance_domain_identity(inst) != Some(children.source.domain) { return false; }
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return false;
    };
    unsafe { scsi_registered_pool_matches_unlocked(inst, children.source) }
}

pub(super) fn abandon_scsi_children(children: ScsiSourceChildren) -> bool {
    let _guard = lock();
    scsi_children().abandon_prepared(children).is_ok()
}

pub(super) fn scsi_children_enter(children: ScsiSourceChildren, provider_irp: IrpId) -> bool {
    let _guard = lock();
    scsi_children().enter(children, provider_irp).is_ok()
}

pub(super) fn scsi_children_pending(children: ScsiSourceChildren, provider_irp: IrpId) -> bool {
    let _guard = lock();
    scsi_children().pending(children, provider_irp).is_ok()
}

pub(super) fn scsi_children_uncertain(children: ScsiSourceChildren, provider_irp: IrpId) -> bool {
    let _guard = lock();
    scsi_children().uncertain(children, provider_irp).is_ok()
}

pub(super) fn scsi_children_terminal(children: ScsiSourceChildren, provider_irp: IrpId) -> bool {
    let _guard = lock();
    scsi_children().terminal(children, provider_irp).is_ok()
}

pub(super) fn publish_scsi_source(children: ScsiSourceChildren, provider_irp: IrpId) -> bool {
    let _guard = lock();
    scsi_children().publish_source(children, provider_irp).is_ok()
}

pub(super) fn scsi_children_acknowledge(children: ScsiSourceChildren, provider_irp: IrpId) -> bool {
    let _guard = lock();
    scsi_children().acknowledge(children, provider_irp).is_ok()
}

pub(super) fn scsi_children_source_completed(
    children: ScsiSourceChildren, provider_irp: IrpId,
) -> bool {
    let _guard = lock();
    scsi_children().source_completed(children, provider_irp).is_ok()
}

pub(super) fn release_scsi_children(children: ScsiSourceChildren) -> bool {
    let _guard = lock();
    scsi_children().release(children).is_ok()
}

pub(super) unsafe fn pool_range_identity_unlocked(
    inst: DriverInstance,
    component_address: u64,
    bytes: u64,
) -> Option<SourcePoolAllocationIdentity> {
    if bytes == 0 || component_address < FSD_POOL_VADDR {
        return None;
    }
    let used = hosted_pool_used(inst.exec_pool_va);
    if used < POOL_DATA_OFF || used > FSD_POOL_FRAMES.checked_mul(0x1000)? {
        return None;
    }
    let offset = component_address.checked_sub(FSD_POOL_VADDR)?;
    let allocation = nt_io_manager::hosted_pool_range::walk_hosted_pool_allocation(
        FSD_POOL_FRAMES * 0x1000,
        used,
        POOL_DATA_OFF,
        offset,
        bytes,
        |header| {
            let address = inst.exec_pool_va.checked_add(header)?;
            Some(read_volatile(address as *const u64))
        },
    )?;
    let base = FSD_POOL_VADDR.checked_add(allocation.base)?;
    if hosted_instance_pool_allocation_is_free_unlocked(inst, base) != Some(false) {
        return None;
    }
    let exec = inst.exec_pool_va.checked_add(allocation.base)?;
    let generation = read_volatile((exec - 8) as *const u64);
    (generation != 0).then_some(SourcePoolAllocationIdentity {
        component_address: base,
        capacity: allocation.capacity,
        pool_generation: generation,
    })
}

pub(super) unsafe fn exact_pool_identity_unlocked(
    inst: DriverInstance,
    component_address: u64,
    bytes: u64,
) -> Option<SourcePoolAllocationIdentity> {
    let identity = pool_range_identity_unlocked(inst, component_address, bytes)?;
    (identity.component_address == component_address).then_some(identity)
}

/// Whether a request block is still in the allocation it was captured from.
unsafe fn srb_pool_matches_unlocked(
    inst: DriverInstance, allocation: SourcePoolAllocationIdentity, component_address: u64,
) -> bool {
    pool_range_identity_unlocked(inst, component_address, WDM_X64_LEGACY_SRB_SIZE as u64)
        == Some(allocation)
}

/// An older SCSI use retains physical storage while IoReuseIrp can rewrite
/// its header. Observe the exact pool generation, not old mutable IRP fields.
unsafe fn scsi_registered_pool_matches_unlocked(
    inst: DriverInstance, allocation: SourceIrpAllocation,
) -> bool {
    exact_pool_identity_unlocked(inst, allocation.component_address, allocation.bytes)
        .is_some_and(|pool| pool.pool_generation == allocation.pool_generation
            && pool.capacity >= allocation.bytes)
}

/// A retained sense buffer may be embedded in a larger transfer packet. Recheck the
/// exact allocation generation and the original byte range before source copyback.
pub(super) unsafe fn scsi_sense_matches_unlocked(
    inst: DriverInstance,
    sense: SourceMemoryIdentity,
    length: u8,
) -> bool {
    match sense {
        SourceMemoryIdentity::Pool { allocation, component_address, bytes }
            if length != 0 && bytes == u64::from(length) => {
                pool_range_identity_unlocked(inst, component_address, bytes) == Some(allocation)
            }
        _ => false,
    }
}

/// Capture constructor-owned graph members under the root pool lock, before the driver can
/// mutate an IRP field or recycle an allocation address. A File slot has its own physical owner.
unsafe fn capture_projected_graph_unlocked(
    inst: DriverInstance,
    source: SourceIrpAllocation,
    entry: PendingIrp,
) -> Option<PreparedInventory> {
    if entry.owns_fo || entry.completion.completed().is_some() {
        return None;
    }
    let pointers = entry.allocation_pointers();
    let graph = entry.allocation_graph();
    let mut members = [SourcePoolAllocationIdentity {
        component_address: 0,
        capacity: 0,
        pool_generation: 0,
    }; 10];
    let mut count = 0;
    for candidate in graph.allocations() {
        if candidate.release_kind != GraphReleaseKind::Pool {
            return None;
        }
        members[count] = exact_pool_identity_unlocked(inst, candidate.pointer, 1)?;
        count += 1;
    }
    PreparedInventory::prepare(source, pointers, 0, &members[..count]).ok()
}

/// Caller-owned children are excluded from generic pool free while their captured physical
/// generation remains live. The caller holds the source ledger and shared pool locks.
unsafe fn caller_graph_protects_current_member_unlocked(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    address: u64,
) -> bool {
    let Some(current) = pool_range_identity_unlocked(inst, address, 1) else {
        return false;
    };
    caller_projections().iter().any(|row| {
        row.allocation.domain == domain && (row.graph.protects_current_member(current)
            || !row.replacement_released && row.replacement == Some(current))
    })
}

unsafe fn mapped_memory_identity_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    runtime: Option<HostedDriverThreadRuntime>,
    component_address: u64,
    bytes: u64,
) -> Option<SourceMemoryIdentity> {
    // A pool address needs an exact live allocation identity. The generic window
    // translation cannot establish allocation lifetime or generation.
    if (FSD_POOL_VADDR..FSD_POOL_VADDR + FSD_POOL_FRAMES * 0x1000)
        .contains(&component_address)
    {
        let allocation = pool_range_identity_unlocked(inst, component_address, bytes)?;
        return Some(SourceMemoryIdentity::Pool {
            allocation,
            component_address,
            bytes,
        });
    }
    let exec_address =
        component_to_exec_va_for_instance(instance_index, inst, component_address, bytes).or_else(
            || {
                runtime.and_then(|runtime| {
                    hosted_worker_component_to_exec_va(runtime, component_address, bytes)
                })
            },
        )?;
    Some(SourceMemoryIdentity::MappedRange {
        component_address,
        bytes,
        exec_address,
    })
}

unsafe fn memory_identity_matches_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    identity: SourceMemoryIdentity,
) -> bool {
    match identity {
        SourceMemoryIdentity::Pool {
            allocation,
            component_address,
            bytes,
        } => pool_range_identity_unlocked(inst, component_address, bytes) == Some(allocation),
        SourceMemoryIdentity::MappedRange {
            component_address,
            bytes,
            exec_address,
        } => {
            if (FSD_POOL_VADDR..FSD_POOL_VADDR + FSD_POOL_FRAMES * 0x1000)
                .contains(&component_address)
            {
                return false;
            }
            component_to_exec_va_for_instance(instance_index, inst, component_address, bytes)
                .or_else(|| {
                    hosted_driver_runtime_for_worker_component_range(
                        instance_index,
                        component_address,
                        bytes,
                    )
                    .and_then(|runtime| {
                        hosted_worker_component_to_exec_va(runtime, component_address, bytes)
                    })
                })
                == Some(exec_address)
        }
    }
}

/// The locked MDL at `mdl` and the address it describes. It may describe more than `transfer`
/// bytes: a driver can send a part of its buffer, and the request says how much.
unsafe fn mdl_identity_unlocked(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    mdl: u64,
    transfer: u32,
) -> Option<(SourceMdlAllocationIdentity, u64)> {
    let pool = exact_pool_identity_unlocked(inst, mdl, nt_mdl::MDL_SIZE as u64)?;
    let key = hosted_mdl_key(domain, mdl)?;
    hosted_mdl_registration::adopt_built_unlocked(inst, key).ok()?;
    let registry = hosted_mdl_registry_mut();
    let id = registry.id_for(key)?;
    let described = registry.byte_count(id)?;
    if described < transfer || !registry.is_locked(id) {
        return None;
    }
    let virtual_address = registry.virtual_address(id)?;
    let mdl_exec = inst.exec_pool_va + mdl.saturating_sub(FSD_POOL_VADDR);
    let raw_flags = read_unaligned((mdl_exec + nt_mdl::MDL_OFF_FLAGS) as *const i16);
    let raw_mapped = read_unaligned((mdl_exec + nt_mdl::MDL_OFF_MAPPED_SYSTEM_VA) as *const u64);
    let raw_start = read_unaligned((mdl_exec + nt_mdl::MDL_OFF_START_VA) as *const u64);
    let raw_offset = read_unaligned((mdl_exec + nt_mdl::MDL_OFF_BYTE_OFFSET) as *const u32);
    let raw_size = read_unaligned((mdl_exec + nt_mdl::MDL_OFF_SIZE) as *const i16);
    let partial = raw_flags & nt_mdl::MDL_PARTIAL != 0;
    if nt_mdl::mdl_allocation_size(virtual_address, described)
        .is_none_or(|required| raw_size < required as i16 || pool.capacity < raw_size as u64)
        || read_unaligned((mdl_exec + nt_mdl::MDL_OFF_BYTE_COUNT) as *const u32) != described
        || (if partial {
            !registry.is_partial_key(key)
                || registry.allocated_bytes_for_key(key) != Some(raw_size as u16)
        } else {
            !nt_mdl::source_mdl_has_retained_mapping(
                raw_flags, raw_mapped, virtual_address,
            )
        })
        || raw_start.checked_add(u64::from(raw_offset)) != Some(virtual_address)
    {
        return None;
    }
    Some((
        SourceMdlAllocationIdentity {
            pool,
            registry_generation: registry.generation(id)?,
        },
        virtual_address,
    ))
}

unsafe fn mdl_identity_matches_unlocked(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    mdl: SourceMdlAllocationIdentity,
) -> bool {
    if exact_pool_identity_unlocked(inst, mdl.pool.component_address, nt_mdl::MDL_SIZE as u64)
        != Some(mdl.pool)
    {
        return false;
    }
    let Some(key) = hosted_mdl_key(domain, mdl.pool.component_address) else {
        return false;
    };
    let registry = hosted_mdl_registry_mut();
    registry.id_for(key).is_some_and(|id| {
        registry.generation(id) == Some(mdl.registry_generation) && registry.is_locked(id)
    })
}

/// Once a provider result is terminal, a callback may have unlocked the
/// partial MDL's source. The target still has to be the same physical pool
/// allocation and registry generation retained at capture.
unsafe fn mdl_identity_retained_matches_unlocked(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    mdl: SourceMdlAllocationIdentity,
) -> bool {
    if exact_pool_identity_unlocked(inst, mdl.pool.component_address, nt_mdl::MDL_SIZE as u64)
        != Some(mdl.pool)
    {
        return false;
    }
    let Some(key) = hosted_mdl_key(domain, mdl.pool.component_address) else {
        return false;
    };
    let registry = hosted_mdl_registry_mut();
    registry.id_for(key).is_some_and(|id| {
        registry.generation(id) == Some(mdl.registry_generation)
    })
}

fn memory_component_address(identity: SourceMemoryIdentity) -> u64 {
    match identity {
        SourceMemoryIdentity::Pool {
            component_address, ..
        }
        | SourceMemoryIdentity::MappedRange {
            component_address, ..
        } => component_address,
    }
}

fn memory_bytes(identity: SourceMemoryIdentity) -> u64 {
    match identity {
        SourceMemoryIdentity::Pool { bytes, .. }
        | SourceMemoryIdentity::MappedRange { bytes, .. } => bytes,
    }
}

/// Read the source's selected stack, not a lower driver's current stack. The
/// offsets follow the WDM x64 IO_STACK_LOCATION serializer in nt-io-manager.
unsafe fn source_auxiliary_buffer_request(irp: u64, stack: u64) -> SourceAuxiliaryBufferRequest {
    let major = read_unaligned(stack as *const u8);
    let minor = read_unaligned((stack + 1) as *const u8);
    let stack_length = if matches!(major, major::IRP_MJ_READ | major::IRP_MJ_WRITE) {
        read_unaligned((stack + 0x08) as *const u32)
    } else if major == major::IRP_MJ_SYSTEM_CONTROL && minor == 8 {
        read_unaligned((stack + 0x18) as *const u32)
    } else { 0 };
    let control = major == major::IRP_MJ_DEVICE_CONTROL;
    SourceAuxiliaryBufferRequest {
        major,
        minor,
        stack_length,
        control_code: if control { read_unaligned((stack + 0x18) as *const u32) } else { 0 },
        control_input_length: if control { read_unaligned((stack + 0x10) as *const u32) } else { 0 },
        control_output_length: if control { read_unaligned((stack + 0x08) as *const u32) } else { 0 },
        control_type3_input_buffer: if control { read_unaligned((stack + 0x20) as *const u64) } else { 0 },
        irp_flags: read_unaligned((irp + 0x10) as *const u32),
        system_buffer: read_unaligned((irp + 0x18) as *const u64),
        mdl: read_unaligned((irp + 0x08) as *const u64),
        user_buffer: read_unaligned((irp + 0x70) as *const u64),
    }
}

unsafe fn capture_auxiliary_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    caller: &HostedDriverCaller,
    expected_thread: u64,
    ticket: SourceIrpTicket,
    source: SourceIrpAllocation,
    wmi_registration: Option<nt_io_manager::HostedDevicePointerRegistration>,
) -> Option<SourceIrpAuxiliary> {
    let irp =
        hosted_pool_allocation_exec_va(inst.exec_pool_va, source.component_address, source.bytes)?;
    if allocation_unlocked(
        instance_index,
        inst,
        source.component_address,
        source.bytes,
        source.stack_count,
    ) != Some(source)
    {
        return None;
    }
    let current_location = read_unaligned((irp + WDM_X64_IRP_CURRENT_LOCATION_OFFSET) as *const u8);
    let current_stack = read_unaligned((irp + 0xb8) as *const u64);
    if current_location != source.stack_count + 1
        || current_stack != source.component_address + source.bytes
    {
        return None;
    }
    let stack = irp + source.bytes - WDM_X64_IO_STACK_LOCATION_SIZE as u64;
    let request = source_auxiliary_buffer_request(irp, stack);
    let major = request.major;
    let flags = request.irp_flags;
    let system_address = request.system_buffer;
    let mdl_address = request.mdl;
    let user_buffer = request.user_buffer;
    let Some(buffer_contract) = classify_source_auxiliary_buffer(request) else { return None; };
    let wmi_reginfo = buffer_contract.kind == SourceAuxiliaryBufferKind::WmiReginfo;
    let transfer = matches!(buffer_contract.kind,
        SourceAuxiliaryBufferKind::Read | SourceAuxiliaryBufferKind::Write);
    let buffered_control = buffer_contract.kind
        == SourceAuxiliaryBufferKind::BufferedControlOutput;
    let length = buffer_contract.system_length;
    if system_address != 0 && mdl_address != 0 {
        return None;
    }
    if wmi_reginfo {
        let wmi_provider_id = read_unaligned((stack + 0x08) as *const u64);
        let wmi_data_path = read_unaligned((stack + 0x10) as *const u64);
        let wmi_buffer = read_unaligned((stack + 0x20) as *const u64);
        let device_object = read_unaligned((stack + 0x28) as *const u64);
        if length < 24 || flags != (IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER)
            || mdl_address != 0 || user_buffer != 0
            || system_address == 0 || wmi_buffer == 0
            || wmi_buffer != system_address || wmi_provider_id != device_object
            || wmi_data_path != 0
            || !wmi_registration.is_some_and(|registration| {
                registration.domain() == source.domain
                    && registration.address() == device_object
            })
        {
            return None;
        }
    }

    let system_buffer = if system_address != 0 {
        let expected = IRP_BUFFERED_IO
            | IRP_DEALLOCATE_BUFFER
            | if major == major::IRP_MJ_READ || buffered_control {
                IRP_INPUT_OPERATION
            } else {
                0
            };
        if length == 0 || (!wmi_reginfo && (!transfer && !buffered_control || flags != expected)) {
            return None;
        }
        Some(exact_pool_identity_unlocked(
            inst,
            system_address,
            u64::from(length),
        )?)
    } else {
        None
    };

    let (mdl, mdl_buffer_address) = if mdl_address != 0 {
        if !transfer || length == 0 || flags != 0 || user_buffer != 0 {
            return None;
        }
        let (identity, virtual_address) =
            mdl_identity_unlocked(inst, source.domain, mdl_address, length)?;
        (Some(identity), Some(virtual_address))
    } else {
        (None, None)
    };

    let output_length = if buffered_control { buffer_contract.output_length } else { length };
    let transfer_address = if output_length == 0 || major == major::IRP_MJ_WRITE && system_buffer.is_some()
    {
        None
    } else if let Some(address) = mdl_buffer_address {
        Some(address)
    } else {
        (user_buffer != 0).then_some(user_buffer)
    };
    if (transfer || buffered_control) && output_length != 0 && transfer_address.is_none() {
        return None;
    }
    if !transfer && !wmi_reginfo && !buffered_control
        && (flags != 0 || system_address != 0 || mdl_address != 0 || user_buffer != 0)
    {
        return None;
    }
    let transfer_buffer = transfer_address.and_then(|address| {
        mapped_memory_identity_unlocked(
            instance_index,
            inst,
            caller.runtime,
            address,
            u64::from(output_length),
        )
    });
    if transfer_address.is_some() && transfer_buffer.is_none() {
        return None;
    }

    let event_address = read_unaligned((irp + 0x50) as *const u64);
    let iosb_address = read_unaligned((irp + 0x48) as *const u64);
    let thread_object = read_unaligned((irp + 0x98) as *const u64);
    let event = mapped_memory_identity_unlocked(
        instance_index,
        inst,
        caller.runtime,
        event_address,
        nt_kernel_exec::kevent::kevent_layout::SIZE_OF as u64,
    )?;
    let iosb =
        mapped_memory_identity_unlocked(instance_index, inst, caller.runtime, iosb_address, 16)?;
    let event_exec = match event {
        SourceMemoryIdentity::Pool {
            allocation,
            component_address,
            ..
        } => {
            inst.exec_pool_va
                + allocation.component_address.saturating_sub(FSD_POOL_VADDR)
                + component_address.saturating_sub(allocation.component_address)
        }
        SourceMemoryIdentity::MappedRange { exec_address, .. } => exec_address,
    };
    if read_unaligned(event_exec as *const u8) > 1
        || read_unaligned(
            (event_exec + nt_kernel_exec::kevent::kevent_layout::SIZE as u64) as *const u8,
        ) != 6
        || read_unaligned(
            (event_exec + nt_kernel_exec::kevent::kevent_layout::WAIT_LIST_HEAD as u64)
                as *const u64,
        ) != event_address + nt_kernel_exec::kevent::kevent_layout::WAIT_LIST_HEAD as u64
        || read_unaligned(
            (event_exec + nt_kernel_exec::kevent::kevent_layout::WAIT_LIST_HEAD as u64 + 8)
                as *const u64,
        ) != event_address + nt_kernel_exec::kevent::kevent_layout::WAIT_LIST_HEAD as u64
    {
        return None;
    }
    if thread_object == 0 || thread_object != expected_thread {
        return None;
    }
    Some(SourceIrpAuxiliary {
        source,
        ticket,
        system_buffer,
        mdl,
        transfer_buffer,
        buffered_control: buffered_control.then(||
            CapturedBufferedControlOutput {
                code: request.control_code,
                output_length: buffer_contract.output_length,
            },
        ),
        completion: SourceIrpCompletionOwner {
            thread_handle: caller.thread_handle,
            thread_object,
            event,
            iosb,
        },
    })
}

/// A registered source IRP keeps its allocation live. This address is only a
/// selector for the physical catalog, never authority: capture rechecks the
/// stack under catalog and pool locks before admitting the source packet.
unsafe fn wmi_device_selector(inst: DriverInstance, source: SourceIrpAllocation) -> u64 {
    if source.bytes < WDM_X64_IO_STACK_LOCATION_SIZE as u64 {
        return 0;
    }
    let Some(irp) = hosted_pool_allocation_exec_va(
        inst.exec_pool_va, source.component_address, source.bytes,
    ) else {
        return 0;
    };
    let stack = irp + source.bytes - WDM_X64_IO_STACK_LOCATION_SIZE as u64;
    if read_unaligned(stack as *const u8) == major::IRP_MJ_SYSTEM_CONTROL
        && read_unaligned((stack + 1) as *const u8) == 8
    {
        read_unaligned((stack + 0x28) as *const u64)
    } else {
        0
    }
}

unsafe fn auxiliary_matches_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    auxiliary: SourceIrpAuxiliary,
    phase: SourceIrpAuxiliaryPhase,
) -> bool {
    let Some(irp) = hosted_pool_allocation_exec_va(
        inst.exec_pool_va,
        auxiliary.source.component_address,
        auxiliary.source.bytes,
    ) else {
        return false;
    };
    let expected_system = auxiliary
        .system_buffer
        .map_or(0, |child| child.component_address);
    let expected_mdl = auxiliary
        .mdl
        .map_or(0, |child| child.pool.component_address);
    let expected_transfer = auxiliary
        .transfer_buffer
        .map_or(0, memory_component_address);
    let expected_user = if auxiliary.mdl.is_some() {
        0
    } else if auxiliary.system_buffer.is_some() {
        if auxiliary.transfer_buffer.is_some() {
            expected_transfer
        } else {
            0
        }
    } else {
        expected_transfer
    };
    if allocation_unlocked(
        instance_index,
        inst,
        auxiliary.source.component_address,
        auxiliary.source.bytes,
        auxiliary.source.stack_count,
    ) != Some(auxiliary.source)
        || read_unaligned((irp + 0x18) as *const u64) != expected_system
        || read_unaligned((irp + 0x08) as *const u64) != expected_mdl
        || read_unaligned((irp + 0x70) as *const u64) != expected_user
        || read_unaligned((irp + 0x98) as *const u64) != auxiliary.completion.thread_object
        || read_unaligned((irp + 0x50) as *const u64)
            != memory_component_address(auxiliary.completion.event)
        || read_unaligned((irp + 0x48) as *const u64)
            != memory_component_address(auxiliary.completion.iosb)
        || !memory_identity_matches_unlocked(instance_index, inst, auxiliary.completion.event)
        || !memory_identity_matches_unlocked(instance_index, inst, auxiliary.completion.iosb)
    {
        return false;
    }
    if phase == SourceIrpAuxiliaryPhase::Protected {
        if let Some(control) = auxiliary.buffered_control {
            let Some(stack) = auxiliary.source.bytes
                .checked_sub(WDM_X64_IO_STACK_LOCATION_SIZE as u64)
                .and_then(|offset| irp.checked_add(offset))
            else { return false; };
            if !matches_captured_buffered_control(
                source_auxiliary_buffer_request(irp, stack), control,
            ) {
                return false;
            }
        }
    }
    if phase == SourceIrpAuxiliaryPhase::Completing {
        return true;
    }
    auxiliary.system_buffer.is_none_or(|child| {
        exact_pool_identity_unlocked(inst, child.component_address, 1) == Some(child)
    }) && auxiliary.mdl.is_none_or(|mdl| {
        if !mdl_identity_matches_unlocked(inst, auxiliary.source.domain, mdl) {
            return false;
        }
        let Some(key) = hosted_mdl_key(auxiliary.source.domain, mdl.pool.component_address) else {
            return false;
        };
        let registry = hosted_mdl_registry_mut();
        registry
            .id_for(key)
            .is_some_and(|id| registry.virtual_address(id) == Some(expected_transfer))
    }) && auxiliary
        .transfer_buffer
        .is_none_or(|buffer| memory_identity_matches_unlocked(instance_index, inst, buffer))
}

fn allocation(
    instance_index: usize,
    inst: DriverInstance,
    component_address: u64,
    bytes: u64,
    stack_count: u8,
) -> Option<SourceIrpAllocation> {
    let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va)? };
    allocation_unlocked(instance_index, inst, component_address, bytes, stack_count)
}

fn allocation_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    component_address: u64,
    bytes: u64,
    stack_count: u8,
) -> Option<SourceIrpAllocation> {
    if !(1..=32).contains(&stack_count) {
        return None;
    }
    let expected = (WDM_X64_IRP_SIZE as u64)
        .checked_add((stack_count as u64).checked_mul(WDM_X64_IO_STACK_LOCATION_SIZE as u64)?)?;
    if bytes != expected || expected > u16::MAX as u64 {
        return None;
    }
    if unsafe { hosted_instance_pool_allocation_is_free_unlocked(inst, component_address) }
        != Some(false)
    {
        return None;
    }
    let exec_address =
        unsafe { hosted_pool_allocation_exec_va(inst.exec_pool_va, component_address, bytes)? };
    let pool_generation = unsafe { read_volatile((exec_address - 8) as *const u64) };
    let valid_header = unsafe {
        read_unaligned(exec_address as *const u16) == WDM_X64_IO_TYPE_IRP
            && read_unaligned((exec_address + 2) as *const u16) as u64 == bytes
            && read_unaligned((exec_address + WDM_X64_IRP_STACK_COUNT_OFFSET) as *const u8)
                == stack_count
    };
    if !valid_header || pool_generation == 0 {
        return None;
    }
    Some(SourceIrpAllocation {
        owner: SourceIrpOwner::HostedDriver(instance_index),
        domain: instance_domain_identity(inst)?,
        component_address,
        bytes,
        stack_count,
        pool_generation,
    })
}

unsafe fn projected_node(
    instance_index: usize,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
    expected_kind: u64,
    expected_generation: Option<u64>,
) -> Option<(u64, PendingIrp)> {
    if !pending_irp_node_valid(node) || raw_irp == 0 {
        return None;
    }
    let win = ExecVaWindow::try_for_instance(instance_index)?;
    let mut cursor = read_volatile((win.data_va + FSD_PENDING_IRP_HEAD_OFF) as *const u64);
    let mut found = false;
    for _ in 0..POOL_FREE_LIST_MAX {
        if cursor == 0 {
            break;
        }
        let exec = pending_irp_node_exec_va(win, cursor)?;
        if cursor == node {
            found = true;
            break;
        }
        cursor = read_volatile(exec as *const u64);
    }
    if !found {
        return None;
    }
    let exec_node = pending_irp_node_exec_va(win, node)?;
    let state = pending_irp_owner_state(exec_node).load(Ordering::Acquire);
    let generation = state & !HOSTED_IRP_STATE_MASK;
    if hosted_irp_state_kind(state) != expected_kind
        || generation == 0
        || expected_generation.is_some_and(|expected| expected != generation)
        || pending_irp_canonical_id(exec_node).load(Ordering::Acquire) != canonical_irp_id
        || pending_irp_raw_irp(exec_node).load(Ordering::Acquire) != raw_irp
    {
        return None;
    }
    let entry = read_volatile(pending_irp_entry_address(exec_node) as *const PendingIrp);
    (entry.irp == raw_irp).then_some((generation, entry))
}

unsafe fn projected_registration(
    instance_index: usize,
    inst: DriverInstance,
    ch: &crate::spawn_hosts::PumpChannel,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
) -> Option<(SourceIrpAllocation, u64, PendingIrp)> {
    let active = active_hosted_irp_transfer_mut(ch.shared_va, canonical_irp_id)?;
    if !ch.caps.dispatch_server
        || active.source_instance != instance_index
        || read_volatile((ch.shared_va + SH_REQ_CONTROL_ID) as *const u64)
            != canonical_irp_id
        || read_volatile((ch.shared_va + SH_ACTIVE_IRP) as *const u64) != raw_irp
    {
        return None;
    }
    projected_registration_packet(instance_index, inst, node, canonical_irp_id, raw_irp)
}

/// Common physical packet check after the ingress-specific owner has authenticated the active
/// canonical dispatch. The primary pump supplies its retained transfer; a target IRQ lane will
/// supply its root-owned dispatch row and exact service cursor before calling this function.
unsafe fn projected_registration_packet(
    instance_index: usize,
    inst: DriverInstance,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
) -> Option<(SourceIrpAllocation, u64, PendingIrp)> {
    let (node_generation, entry) = projected_node(
        instance_index,
        node,
        canonical_irp_id,
        raw_irp,
        HOSTED_IRP_DISPATCHING,
        None,
    )?;
    if entry.source_ticket_id != 0 || entry.source_ticket_generation != 0 {
        return None;
    }
    let header =
        hosted_pool_allocation_exec_va(inst.exec_pool_va, raw_irp, WDM_X64_IRP_SIZE as u64)?;
    let stack_count = read_unaligned((header + WDM_X64_IRP_STACK_COUNT_OFFSET) as *const u8);
    let bytes = (WDM_X64_IRP_SIZE as u64)
        .checked_add((stack_count as u64).checked_mul(WDM_X64_IO_STACK_LOCATION_SIZE as u64)?)?;
    let mut allocation = allocation_unlocked(instance_index, inst, raw_irp, bytes, stack_count)?;
    allocation.owner = SourceIrpOwner::HostedCaller(instance_index);
    Some((allocation, node_generation, entry))
}


/// The source lock remains held through this observation and the name retirement
/// request. Active transfer provenance alone cannot replace the exact registered graph.
fn registered_create_name_source(
    instance_index: usize,
    domain: HostedDomainIdentity,
    owner: hosted_device_allocations::CreateNameOwner,
) -> Option<SourceIrpAllocation> {
    let mut rows = caller_projections().iter().filter(|row| {
        row.canonical_irp_id == owner.canonical_irp
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            && row.allocation.domain == domain && !row.terminal_started && !row.terminal_finished
    });
    let row = rows.next()?;
    if rows.next().is_some() { return None; }
    (row.graph.source().ticket() == row.ticket
        && row.graph.source().allocation() == row.allocation
        && ledger().registered(row.allocation.owner, domain, row.allocation.component_address)
            == Some((row.ticket, row.allocation))).then_some(row.allocation)
}

/// Reconcile an already authenticated CREATE terminal or retiring File binding under
/// the same source -> catalog -> pool ownership order as ordinary source retirement.
/// The storage catalog owns adoption and the actual old-name physical free.
pub(super) unsafe fn reconcile_file_create_name(
    instance_index: usize,
    inst: DriverInstance,
    file_id: u64,
    file_address: u64,
    binding_generation: u64,
    canonical_irp: Option<u64>,
    retiring: bool,
) -> Result<(), nt_status::NtStatus> {
    let domain = instance_domain_identity(inst).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if !inst.used || instance(instance_index).is_none_or(|current| {
        instance_domain_identity(current) != Some(domain) || current.pml4 != inst.pml4
            || current.exec_pool_va != inst.exec_pool_va || current.pool_frame_base != inst.pool_frame_base
    }) {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let _guard = lock();
    hosted_device_allocations::reconcile_create_name(
        inst, file_id, file_address, binding_generation, canonical_irp, retiring,
        |identity| create_name_source_allocation_unowned(instance_index, inst, domain, identity),
    )
}

/// Called only under the source and pool locks. Both the original and replacement
/// must remain outside all other source ownership. File teardown does not retire mutex
/// registrations, so even idle registrations are ineligible for adoption as a name.
unsafe fn create_name_source_allocation_unowned(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    identity: SourcePoolAllocationIdentity,
) -> bool {
    let address = identity.component_address;
    let pool = (address, identity.pool_generation);
    exact_pool_identity_unlocked(inst, address, 1) == Some(identity)
        && matches!(ledger().pool_free_admission(instance_index, domain, address),
            Ok(SourcePoolFreeAdmission::Unregistered))
        && !caller_graph_protects_current_member_unlocked(inst, domain, address)
        && [SourceIrpOwner::HostedDriver(instance_index), SourceIrpOwner::HostedCaller(instance_index)]
            .iter().all(|owner| !auxiliary().protected_pool_child(*owner, domain, address)
                && !scsi_children().protects_pool(*owner, domain, identity))
        && !hosted_driver_dynamic_type::owns_type_allocation(instance_index, address)
        && !hosted_driver_dynamic_type::owns_object_allocation(instance_index, address)
        && !hosted_mmio_broker::hosted_pool_owned_mmio::has_source_rows(inst, address)
        && !hosted_driver_kmutex::has_pool_registration(domain, pool)
        && !hosted_driver_guarded_mutex::has_pool_registration(domain, pool)

}

/// Allocation lifetime effects shared by authenticated ordinary and IRQ arena ingress.
/// This does not admit IRPs or construct a logical caller on behalf of an interrupt lane.
pub(super) fn retire_allocation(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    op: u64,
    component_address: u64,
    create_name: Option<hosted_device_allocations::CreateNameOwner>,
) -> (i32, u64, u64) {
    let mut release = None;
    let mut post_commit_fault = false;
    let result = retire_allocation_inner(
        instance_index, inst, domain, op, component_address, create_name, &mut release,
        &mut post_commit_fault,
    );
    if post_commit_fault {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, op, component_address, 0]); }
    }
    if let Some(owner) = release {
        // Native free and ledger retirement already committed. A PM refusal keeps its
        // reference quarantined and reports the fault; it cannot authorize free replay.
        release_current_requestor(component_address, owner);
    }
    result
}

fn retire_allocation_inner(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    op: u64,
    component_address: u64,
    create_name: Option<hosted_device_allocations::CreateNameOwner>,
    release: &mut Option<RequestorRelease>,
    post_commit_fault: &mut bool,
) -> (i32, u64, u64) {
    if !matches!(op, 2 | 3)
        || component_address == 0
        || !inst.used
        || instance_domain_identity(inst) != Some(domain)
    {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    if op == 3 && unsafe {
        hosted_driver_dynamic_type::owns_type_allocation(instance_index, component_address)
            || hosted_driver_dynamic_type::owns_object_allocation(instance_index, component_address)
    } {
        return (nt_status::NtStatus::DELETE_PENDING.raw(), 0, 0);
    }
    let _guard = lock();
    let create_registration = create_name.filter(|_| op == 3)
        .and_then(|owner| registered_create_name_source(instance_index, domain, owner));
    let create_name = create_name.filter(|_| create_registration.is_some());
    let (_projection_guard, selected_name) =
        match hosted_device_allocations::source_create_name_free_admission(
            inst, component_address, create_name,
        ) {
            Ok(admission) => admission,
            Err(status) => return (status.raw(), 0, 0),
        };
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return (nt_hosted_runtime::HOSTED_POOL_BUSY, 0, 0);
    };
    let pool_identity = if op == 3 {
        unsafe { exact_pool_identity_unlocked(inst, component_address, 1) }
    } else { None };
    if op == 3 && pool_identity.is_none() {
        // Nothing is allocated there: the block was already freed, or never was one.
        unsafe { trace_free_of_unallocated(inst.exec_pool_va, component_address); }
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    // Refuse before prepare_driver_free changes a registered source-IRP row. The common
    // low-level free repeats this fence for every internal retirement path.
    if op == 3 && unsafe {
        hosted_mmio_broker::hosted_pool_owned_mmio::has_source_rows(inst, component_address)
    } {
        return (nt_status::NtStatus::DEVICE_BUSY.raw(), 0, 0);
    }
    if unsafe { caller_graph_protects_current_member_unlocked(inst, domain, component_address) } {
        // A contradictory source graph cannot stand in for the selected File
        // name's durable receipt. Ordinary source-owned deferred frees remain.
        let status = if selected_name { nt_status::NtStatus::DEVICE_BUSY }
            else { nt_status::NtStatus::PENDING };
        return (status.raw(), 0, 0);
    }
    if op == 3
        && auxiliary().protected_pool_child(
            SourceIrpOwner::HostedDriver(instance_index),
            domain,
            component_address,
        )
        || pool_identity.is_some_and(|block| scsi_children().protects_pool(
            SourceIrpOwner::HostedDriver(instance_index), domain, block,
        ))
    {
        let status = if selected_name { nt_status::NtStatus::DEVICE_BUSY }
            else { nt_status::NtStatus::PENDING };
        return (status.raw(), 0, 0);
    }
    let mutex_pool = pool_identity.map(|identity| (identity.component_address, identity.pool_generation));
    if mutex_pool.is_some_and(|pool| !hosted_driver_kmutex::pool_free_admission(domain, pool)
        || !hosted_driver_guarded_mutex::pool_free_admission(domain, pool)) {
        return (nt_status::NtStatus::DELETE_PENDING.raw(), 0, 0);
    }
    let owner = match ledger().pool_free_admission(instance_index, domain, component_address) {
        Ok(SourcePoolFreeAdmission::Unregistered) => {
            if selected_name {
                let (Some(owner), Some(expected), Some(source)) =
                    (create_name, pool_identity, create_registration)
                else { return (STATUS_INVALID_HANDLE, 0, 0); };
                if unsafe { exact_pool_identity_unlocked(inst, source.component_address, source.bytes) }
                    .is_none_or(|live| live.pool_generation != source.pool_generation)
                {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                // The exact catalog owner retains the original allocation.
                // PENDING means the actual deferred request is now durable.
                return match unsafe { hosted_device_allocations::defer_create_name_free_unlocked(
                    &_projection_guard, inst, owner, expected,
                ) } {
                    Ok(()) => (nt_status::NtStatus::PENDING.raw(), 0, 0),
                    Err(status) => (status.raw(), 0, 0),
                };
            }
            return if op == 3
                && unsafe { hosted_instance_pool_allocation_is_free_unlocked(inst, component_address) }
                    == Some(false)
                && unsafe { hosted_instance_pool_free_unlocked(inst, component_address) }
            {
                if let Some(pool) = mutex_pool {
                    hosted_driver_kmutex::pool_freed(domain, pool);
                    hosted_driver_guarded_mutex::pool_freed(domain, pool);
                }
                (STATUS_SUCCESS, 0, 0)
            } else {
                (STATUS_INVALID_HANDLE, 0, 0)
            };
        }
        Ok(SourcePoolFreeAdmission::DriverOwned(owner)) if !selected_name => owner,
        Ok(SourcePoolFreeAdmission::DriverOwned(_) | SourcePoolFreeAdmission::Protected(_)) | Err(_) => {
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
    };
    if allocation_unlocked(instance_index, inst, component_address, owner.bytes, owner.stack_count)
        != Some(owner)
    {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    let Some((ticket, registered)) = ledger().registered(owner.owner, domain, component_address)
    else { return (STATUS_INVALID_HANDLE, 0, 0); };
    if registered != owner || !auxiliary_retirement_ready(ticket, owner) {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    match ledger().prepare_driver_free(instance_index, domain, component_address) {
        Ok(SourceIrpRetirement::Retired(ticket)) => {
            if !unsafe { hosted_instance_pool_free_unlocked(inst, component_address) } {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            if let Some(pool) = mutex_pool {
                hosted_driver_kmutex::pool_freed(domain, pool);
                hosted_driver_guarded_mutex::pool_freed(domain, pool);
            }
            if ledger().retire(ticket, owner).is_err() {
                *post_commit_fault = true;
            } else {
                match auxiliary().retire(ticket, owner) {
                    Ok(_) | Err(SourceIrpAuxiliaryError::NotFound) => {
                        match take_retired_requestor(ticket, owner) {
                            Ok(current) => *release = current,
                            Err(_) => *post_commit_fault = true,
                        }
                    }
                    Err(_) => *post_commit_fault = true,
                }
            }
            (STATUS_SUCCESS, ticket.id.get(), ticket.generation.get())
        }
        Ok(SourceIrpRetirement::Deferred(ticket)) => (
            nt_status::NtStatus::PENDING.raw(), ticket.id.get(), ticket.generation.get(),
        ),
        Err(SourceIrpLedgerError::Pinned) => (nt_status::NtStatus::DELETE_PENDING.raw(), 0, 0),
        Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
    }
}

fn auxiliary_retirement_ready(ticket: SourceIrpTicket, source: SourceIrpAllocation) -> bool {
    matches!(auxiliary().retirement_ready(ticket, source),
        Ok(()) | Err(SourceIrpAuxiliaryError::NotFound))
}

fn begin_local_completion(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    component_address: u64,
) -> (i32, u64, u64) {
    let _guard = lock();
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let Some((ticket, source)) = ledger().registered(
        SourceIrpOwner::HostedDriver(instance_index),
        domain,
        component_address,
    ) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let Ok((owner, phase)) = auxiliary().snapshot(ticket, source) else {
        return (nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw(), 0, 0);
    };
    if phase != SourceIrpAuxiliaryPhase::Protected
        || !unsafe { auxiliary_matches_unlocked(instance_index, inst, owner, phase) }
    {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    match auxiliary().begin_completion(ticket, source) {
        Ok(owner) => (
            STATUS_SUCCESS,
            owner.transfer_buffer.map_or(0, memory_bytes),
            ticket.generation.get(),
        ),
        Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
    }
}

/// Called only after the arena broker authenticated the live IRQ lane and service grant.
/// The same source ticket, allocation, and auxiliary phase checks govern ordinary callers.
pub(super) fn begin_irq_local_completion(
    instance_index: usize,
    domain_id: u64,
    domain_cookie: u64,
    component_address: u64,
) -> (i32, u64, u64) {
    let Some(inst) = instance(instance_index) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Some(domain) = instance_domain_identity(inst) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    if domain.domain_id.raw() != domain_id || domain.cookie != domain_cookie {
        return (STATUS_ACCESS_DENIED, 0, 0);
    }
    begin_local_completion(instance_index, inst, domain, component_address)
}

/// The local completion stack has finished its copyback. Root validates the
/// published source and exact child generation, then performs the physical free
/// and records its receipt under the same source and pool locks.
fn free_completed_system_buffer(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    irp: u64,
    system_buffer: u64,
    pool_generation: u64,
) -> (i32, u64, u64) {
    if irp == 0 || system_buffer == 0 || pool_generation == 0 {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    }
    let _guard = lock();
    let Ok(_projection_guard) = hosted_device_allocations::generic_free_admission(inst, system_buffer)
    else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) })
    else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Some((ticket, source)) = ledger().registered(
        SourceIrpOwner::HostedDriver(instance_index), domain, irp,
    ) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Ok((captured_auxiliary, phase)) = auxiliary().snapshot(ticket, source)
    else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Some(expected) = captured_auxiliary.system_buffer else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let Some(exec_irp) = (unsafe { hosted_pool_allocation_exec_va(
        inst.exec_pool_va, irp, source.bytes,
    ) }) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    if phase != SourceIrpAuxiliaryPhase::Completing
        || !unsafe { auxiliary_matches_unlocked(instance_index, inst, captured_auxiliary, phase) }
        || unsafe { read_unaligned((exec_irp + 0x10) as *const u32) } & IRP_DEALLOCATE_BUFFER == 0
        || expected.component_address != system_buffer
        || expected.pool_generation != pool_generation
        || unsafe { exact_pool_identity_unlocked(inst, system_buffer, 1) } != Some(expected)
    {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    match auxiliary().free_system_buffer_once(ticket, source, expected, |buffer| unsafe {
        hosted_instance_pool_free_unlocked(inst, buffer.component_address)
    }) {
        Ok(receipt) => (
            STATUS_SUCCESS, receipt.ticket().id.get(), receipt.ticket().generation.get(),
        ),
        Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
    }
}

pub(super) fn free_irq_completed_system_buffer(
    instance_index: usize,
    domain_id: u64,
    domain_cookie: u64,
    irp: u64,
    system_buffer: u64,
    pool_generation: u64,
) -> (i32, u64, u64) {
    let Some(inst) = instance(instance_index) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Some(domain) = instance_domain_identity(inst) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    if domain.domain_id.raw() != domain_id || domain.cookie != domain_cookie {
        return (STATUS_ACCESS_DENIED, 0, 0);
    }
    free_completed_system_buffer(instance_index, inst, domain, irp, system_buffer, pool_generation)
}

/// Called only after the native driver-local completion stack returned Terminal
/// and local IOSB/event/free processing finished. A prior callback IoFreeIrp
/// merely sets free_requested and cannot create this receipt. A callback need
/// not request IoFreeIrp for its actual terminal to be recorded.
fn finish_native_local_completion(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    component_address: u64,
) -> (i32, u64, u64) {
    let _guard = lock();
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let Some((ticket, allocation)) = ledger().registered(
        SourceIrpOwner::HostedDriver(instance_index), domain, component_address,
    ) else {
        return (nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw(), 0, 0);
    };
    let mut current = allocation_unlocked(instance_index, inst, component_address,
        allocation.bytes, allocation.stack_count);
    if let Some(owner) = current.as_mut() { owner.owner = allocation.owner; }
    if current != Some(allocation) || !ledger().matches(allocation.owner, allocation, ticket) {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    match ledger().mark_driver_local_terminal(ticket, allocation) {
        Ok(()) => (STATUS_SUCCESS, ticket.id.get(), ticket.generation.get()),
        // An ordinary registered driver-local IRP has no retained forward arm.
        // Its terminal is real, but there is no #426 source row to notify.
        Err(_) => (nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw(), 0, 0),
    }
}

pub(super) fn finish_irq_local_completion(
    instance_index: usize,
    domain_id: u64,
    domain_cookie: u64,
    component_address: u64,
) -> (i32, u64, u64) {
    let Some(inst) = instance(instance_index) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    let Some(domain) = instance_domain_identity(inst) else { return (STATUS_INVALID_HANDLE, 0, 0); };
    if domain.domain_id.raw() != domain_id || domain.cookie != domain_cookie {
        return (STATUS_ACCESS_DENIED, 0, 0);
    }
    finish_native_local_completion(instance_index, inst, domain, component_address)
}

pub(super) fn verify_held_source_terminal(
    source: SourceIrpForwardIdentity,
) -> bool {
    let allocation = source.allocation();
    let SourceIrpOwner::HostedDriver(instance_index) = allocation.owner else { return false };
    let Some(inst) = instance(instance_index) else { return false };
    if instance_domain_identity(inst) != Some(allocation.domain) { return false; }
    let _guard = lock();
    if !ledger().matches(allocation.owner, allocation, source.ticket())
        || !ledger().driver_local_terminal_completed(source.ticket(), allocation)
    {
        return false;
    }
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return false;
    };
    let mut current = allocation_unlocked(instance_index, inst, allocation.component_address,
        allocation.bytes, allocation.stack_count);
    if let Some(owner) = current.as_mut() { owner.owner = allocation.owner; }
    current == Some(allocation)
}

/// The retained Pending source completion worker has returned Terminal. Verify
/// its exact physical post-finish receipt before the root sends phase 2. Caller
/// projections use their own ticket-bound canonical completion receipt.
pub(super) fn verify_pending_source_terminal(source: SourceIrpForwardIdentity) -> bool {
    let allocation = source.allocation();
    match allocation.owner {
        SourceIrpOwner::HostedDriver(_) => verify_held_source_terminal(source),
        SourceIrpOwner::HostedCaller(_) =>
            caller_terminal_ready(source.ticket(), allocation),
        SourceIrpOwner::Win32k => false,
    }
}

/// Commit `IoInitializeIrp`/`IoReuseIrp` in the provider's mapped pool while the
/// physical allocation and every source owner are serialized. The caller's pointer
/// selects storage only; exact allocation identity and ownership are rederived here.
#[derive(Default)]
struct IrpMutationDiagnostic {
    stage: &'static [u8],
    pool_generation: u64,
    owner: u8,
    ticket: u64,
    ticket_generation: u64,
    mutation_error: u8,
    auxiliary_present: u8,
    free_requested: u8,
    scsi_use_epoch: u64,
}

fn trace_ioreuse_refusal(instance_index: usize, irp: u64, diagnostic: &IrpMutationDiagnostic) {
    if IOREUSE_REFUSAL_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 4 { return; }
    print_str(b"[ioreuse-refusal] stage/instance/irp/pool-gen/owner/ticket/gen/mutation/aux/free=");
    print_str(diagnostic.stage);
    print_str(b"/");
    print_u64(instance_index as u64);
    print_str(b"/");
    print_hex64(irp);
    print_str(b"/");
    print_u64(diagnostic.pool_generation);
    print_str(b"/");
    print_u64(u64::from(diagnostic.owner));
    print_str(b"/");
    print_u64(diagnostic.ticket);
    print_str(b"/");
    print_u64(diagnostic.ticket_generation);
    print_str(b"/");
    print_u64(u64::from(diagnostic.mutation_error));
    print_str(b"/");
    print_u64(u64::from(diagnostic.auxiliary_present));
    print_str(b"/");
    print_u64(u64::from(diagnostic.free_requested));
    print_str(b"\n");
}

fn mutate_local_irp_packet(
    instance_index: usize,
    inst: DriverInstance,
    operation: u64,
    irp: u64,
    argument: u64,
    flags: u64,
) -> (i32, u64, u64) {
    let mut diagnostic = IrpMutationDiagnostic::default();
    let mut release = None;
    let mut post_commit_fault = false;
    let result = mutate_local_irp_packet_inner(
        instance_index, inst, operation, irp, argument, flags, &mut diagnostic, &mut release,
        &mut post_commit_fault,
    );
    if post_commit_fault {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, operation, irp, 0]); }
    }
    if let Some(owner) = release {
        // The packet bytes are already committed. The table retains a refused PM release;
        // reporting it must not invite IoReuseIrp/IoInitializeIrp to replay those bytes.
        release_current_requestor(irp, owner);
    }
    if operation == hosted_irp_lifecycle_exports::REUSE && result.0 == STATUS_INVALID_HANDLE {
        trace_ioreuse_refusal(instance_index, irp, &diagnostic);
    } else if operation == hosted_irp_lifecycle_exports::REUSE
        && result.0 == STATUS_SUCCESS && diagnostic.scsi_use_epoch != 0
        && IOREUSE_SCSI_SUCCESS_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) < 32
    {
        print_str(b"[ioreuse-scsi] instance/irp/registration/epoch=");
        print_u64(instance_index as u64);
        print_str(b"/");
        print_hex64(irp);
        print_str(b"/");
        print_u64(diagnostic.ticket);
        print_str(b"/");
        print_u64(diagnostic.scsi_use_epoch);
        print_str(b"\n");
    }
    result
}

fn mutate_local_irp_packet_inner(
    instance_index: usize,
    inst: DriverInstance,
    operation: u64,
    irp: u64,
    argument: u64,
    flags: u64,
    diagnostic: &mut IrpMutationDiagnostic,
    release: &mut Option<RequestorRelease>,
    post_commit_fault: &mut bool,
) -> (i32, u64, u64) {
    diagnostic.stage = b"shape";
    let initialize = operation == hosted_irp_lifecycle_exports::INITIALIZE;
    if irp == 0 || irp & 15 != 0 {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    }
    let (stack_count, apc_environment) = if initialize {
        if flags & !0xffff != 0 || argument > u16::MAX as u64 {
            return (STATUS_INVALID_PARAMETER, 0, 0);
        }
        (flags as u8, (flags >> 8) as u8)
    } else {
        if flags > 1 || argument > u32::MAX as u64 {
            return (STATUS_INVALID_PARAMETER, 0, 0);
        }
        (0, flags as u8)
    };
    if apc_environment > 1 {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    }
    diagnostic.stage = b"domain";
    let Some(domain) = instance_domain_identity(inst) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let _source_guard = lock();
    diagnostic.stage = b"pool-lock";
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    diagnostic.stage = b"pool-identity";
    let Some(identity) = (unsafe {
        exact_pool_identity_unlocked(inst, irp, WDM_X64_IRP_SIZE as u64)
    }) else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    diagnostic.pool_generation = identity.pool_generation;
    let Some(header_exec) = (unsafe {
        hosted_pool_allocation_exec_va(inst.exec_pool_va, irp, WDM_X64_IRP_SIZE as u64)
    }) else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    let (packet_size, stack_count) = if initialize {
        (argument as u16, stack_count)
    } else {
        unsafe {
            (read_unaligned((header_exec + 2) as *const u16),
                read_unaligned((header_exec + WDM_X64_IRP_STACK_COUNT_OFFSET) as *const u8))
        }
    };
    if packet_size as usize > identity.capacity as usize
        || (packet_size as usize) < WDM_X64_IRP_SIZE
        || !(1..=32).contains(&stack_count)
        || caller_projections().iter().any(|row| {
            row.allocation.domain == domain && row.holds_packet(irp)
        })
    {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    }
    diagnostic.stage = b"ledger-admission";
    let mut scsi_reuse = None;
    let mut current_requestor = None;
    match ledger().pool_free_admission(instance_index, domain, irp) {
        Ok(SourcePoolFreeAdmission::Unregistered) => {},
        Ok(SourcePoolFreeAdmission::DriverOwned(owner)) => {
            diagnostic.owner = 1;
            let Some((ticket, registered)) = ledger().registered(
                SourceIrpOwner::HostedDriver(instance_index), domain, irp,
            ) else {
                diagnostic.stage = b"registration-missing";
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            diagnostic.ticket = ticket.id.get();
            diagnostic.ticket_generation = ticket.generation.get();
            diagnostic.stage = b"registration-shape";
            if registered != owner || owner.pool_generation != identity.pool_generation
                || owner.bytes != packet_size as u64 || owner.stack_count != stack_count
            {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            if ledger().reclaim_completed_forward(ticket, owner) {
                // The forward lets go in the next root turn. Nothing has changed yet.
                return (nt_status::NtStatus::DEVICE_BUSY.raw(), 0, 0);
            }
            diagnostic.stage = b"mutation-ready";
            let mutation = ledger().mutation_ready(ticket, owner);
            diagnostic.mutation_error = match mutation {
                Ok(()) => 0,
                Err(SourceIrpLedgerError::Pinned) => 1,
                Err(SourceIrpLedgerError::RetirementStarted) => 2,
                Err(SourceIrpLedgerError::WrongIdentity) => 3,
                Err(_) => 4,
            };
            if mutation.is_err()
                && !(operation == hosted_irp_lifecycle_exports::REUSE
                    && mutation == Err(SourceIrpLedgerError::Pinned))
            {
                diagnostic.free_requested = u8::from(ledger().deferred_free_requested(ticket));
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            diagnostic.stage = b"auxiliary";
            diagnostic.auxiliary_present = u8::from(auxiliary().snapshot(ticket, owner).is_ok());
            if diagnostic.auxiliary_present != 0 {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            if operation == hosted_irp_lifecycle_exports::REUSE
                && ledger().scsi_reuse_needed(ticket, owner)
            {
                scsi_reuse = Some((ticket, owner));
            } else if mutation.is_err() {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            current_requestor = Some((ticket, owner));
        }
        Ok(SourcePoolFreeAdmission::Protected(owner)) => {
            diagnostic.stage = b"protected-owner";
            diagnostic.owner = match owner.owner {
                SourceIrpOwner::HostedDriver(_) => 1,
                SourceIrpOwner::HostedCaller(_) => 2,
                _ => 3,
            };
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
        Err(_) => {
            diagnostic.stage = b"ledger-error";
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
    }
    let Some(exec) = (unsafe {
        hosted_pool_allocation_exec_va(inst.exec_pool_va, irp, u64::from(packet_size))
    }) else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    let packet = unsafe { core::slice::from_raw_parts_mut(exec as *mut u8, usize::from(packet_size)) };
    if let Some((ticket, source)) = current_requestor {
        if preflight_current_requestor(ticket, source).is_err() {
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
    }
    if let Some((ticket, owner)) = scsi_reuse {
        // Validate the fallible packet transformation before consuming the
        // next exact-use epoch. Commit the bytes only after the ledger admits
        // every older use's source-publication receipt.
        let mut staged = Vec::new();
        if staged.try_reserve_exact(packet.len()).is_err() {
            return (STATUS_INSUFFICIENT_RESOURCES, 0, 0);
        }
        staged.extend_from_slice(packet);
        if nt_io_manager::reuse_wdm_irp_packet(
            &mut staged, irp, argument as u32 as i32, false, apc_environment,
        ).is_err() {
            return (STATUS_INVALID_PARAMETER, 0, 0);
        }
        diagnostic.stage = b"scsi-use-publication";
        let use_ticket = match ledger().plan_scsi_reuse(ticket, owner, |old_use| {
            scsi_children().source_published(old_use)
        }) {
            Ok(use_ticket) => use_ticket,
            Err(_) => return (STATUS_INVALID_HANDLE, 0, 0),
        };
        diagnostic.scsi_use_epoch = use_ticket.epoch().get();
        packet.copy_from_slice(&staged);
        if let Some((ticket, source)) = current_requestor {
            match clear_current_requestor(ticket, source) {
                Ok(owner) => *release = owner,
                Err(_) => *post_commit_fault = true,
            }
        }
        return (STATUS_SUCCESS, 0, 0);
    }
    let result = if initialize {
        nt_io_manager::initialize_wdm_irp_packet(
            packet, irp, packet_size, stack_count, apc_environment,
        )
    } else {
        nt_io_manager::reuse_wdm_irp_packet(
            packet, irp, argument as u32 as i32, false, apc_environment,
        )
    };
    match result {
        Ok(()) => {
            if let Some((ticket, source)) = current_requestor {
                match clear_current_requestor(ticket, source) {
                    Ok(owner) => *release = owner,
                    Err(_) => *post_commit_fault = true,
                }
            }
            (STATUS_SUCCESS, 0, 0)
        }
        Err(_) => (STATUS_INVALID_PARAMETER, 0, 0),
    }
}

/// Perform the void export's effect under every owner that can retire or recycle
/// its source packet and requestor ETHREAD. The address arguments select candidates
/// only; the source ticket, physical pool generation, canonical PM, and device
/// registry establish authority.
fn set_hard_error_or_verify_device(
    instance_index: usize,
    inst: DriverInstance,
    irp: u64,
    device: u64,
) -> (i32, u64, u64) {
    let Some(domain) = instance_domain_identity(inst) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let _source_guard = lock();
    match hosted_device_allocations::with_live_verify_device_registration(
        inst, domain, device,
        |registration| set_hard_error_or_verify_device_locked(
            instance_index, inst, domain, irp, device, registration,
        ),
    ) {
        Ok(result) => result,
        Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
    }
}

// The source, allocation catalog, and pool locks remain held by the caller. A canonical
// retirement cannot invalidate this exact registration before the ETHREAD write completes.
fn set_hard_error_or_verify_device_locked(
    instance_index: usize,
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    irp: u64,
    device: u64,
    registration: Option<nt_io_manager::HostedDevicePointerRegistration>,
) -> (i32, u64, u64) {
    let source_registration = [
        SourceIrpOwner::HostedDriver(instance_index),
        SourceIrpOwner::HostedCaller(instance_index),
    ].into_iter().find_map(|owner| ledger().registered(owner, domain, irp));
    let Some((ticket, allocation)) = source_registration else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let Some(current) = allocation_unlocked(
        instance_index, inst, irp, allocation.bytes, allocation.stack_count,
    ) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    if current.pool_generation != allocation.pool_generation
        || current.domain != domain
        || !matches!(allocation.owner,
            SourceIrpOwner::HostedDriver(_) | SourceIrpOwner::HostedCaller(_))
    {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    let Some(source) = SourceIrpForwardIdentity::new(ticket, allocation) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    let Some(exec) = (unsafe {
        hosted_pool_allocation_exec_va(inst.exec_pool_va, irp, WDM_X64_IRP_SIZE as u64)
    }) else {
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    // IRP.Tail.Overlay.Thread is at +0x98 in the hosted AMD64 WDM projection.
    let irp_thread = unsafe { read_unaligned((exec + 0x98) as *const u64) };
    let result = unsafe { crate::service_sec_image::with_provider_process_manager(|pm| {
        let canonical_thread = pm.tid_for_kernel_thread_object(irp_thread)
            .and_then(|tid| pm.thread_lifetime(tid).filter(|lifetime| {
                pm.validate_thread_lifetime(*lifetime)
                    && pm.thread_kernel_object(tid) == Some(irp_thread)
            }))
            .map(|_| irp_thread);
        let write = nt_io_manager::hard_error_verify_device::plan_hard_error_verify_device(
            ledger(), source, irp_thread, canonical_thread, device,
            registration.map(|registration| registration.device_id()),
        ).map_err(|_| nt_process::STATUS_INVALID_HANDLE)?;
        if let Some((thread, _)) = write {
            crate::ps_object_backing::set_thread_device_to_verify(pm, thread, registration)?;
        }
        Ok(())
    }) };
    match result {
        Ok(()) => (STATUS_SUCCESS, 0, 0),
        Err(status) => (status as i32, 0, 0),
    }
}

/// `IoSetDeviceToVerify`.
fn store_device_to_verify(
    inst: DriverInstance, domain: HostedDomainIdentity, thread: u64, device: u64,
) -> Result<(), i32> {
    hosted_device_allocations::with_live_verify_device_registration(
        inst, domain, device,
        |registration| unsafe {
            crate::service_sec_image::with_provider_process_manager(|pm| {
                crate::ps_object_backing::set_thread_device_to_verify(pm, thread, registration)
            })
        },
    )
    .map_err(nt_status::NtStatus::raw)?
    .map_err(|status| status as i32)
}

/// `IoGetDeviceToVerify`: the pointer `domain` has for the device, or 0.
fn load_device_to_verify(domain: HostedDomainIdentity, thread: u64) -> Result<u64, i32> {
    let registration = unsafe {
        crate::service_sec_image::with_provider_process_manager(|pm| {
            crate::ps_object_backing::thread_device_to_verify(pm, thread)
        })
    }.map_err(|status| status as i32)?;
    Ok(registration.map_or(0, |registration| {
        hosted_device_allocations::live_address(domain, registration.device_id()).unwrap_or(0)
    }))
}

/// IoAllocateIrp's registration of one exact pool packet for an authenticated driver instance:
/// its primary channel, or the IRQ lane of a DPC. Returns `(status, ticket, generation)`.
pub(super) fn register_for(
    instance_index: usize,
    inst: DriverInstance,
    component_address: u64,
    bytes: u64,
    stack_count: u64,
) -> (i32, u64, u64) {
    let Some(stack_count) = u8::try_from(stack_count).ok() else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    let _guard = lock();
    let Some(allocation) = allocation(instance_index, inst, component_address, bytes, stack_count)
    else {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    };
    match ledger().register(allocation) {
        Ok(ticket) => (STATUS_SUCCESS, ticket.id.get(), ticket.generation.get()),
        Err(SourceIrpLedgerError::AlreadyLive) => {
            (nt_status::NtStatus::OBJECT_NAME_COLLISION.raw(), 0, 0)
        }
        Err(SourceIrpLedgerError::Exhausted) => (STATUS_INSUFFICIENT_RESOURCES, 0, 0),
        Err(_) => (STATUS_INVALID_PARAMETER, 0, 0),
    }
}

/// Release a PM reference that was acquired before its current-header witness was published.
/// A refused release retains the owner and reports after dropping the requestor-table lock.
fn release_unpublished_requestor(
    reservation: &mut SourceIrpRequestorReservation,
    mut reference: NativeIrpRequestorReference,
    irp: u64,
    status: i32,
) -> (i32, u64, u64) {
    let released = unsafe {
        crate::service_sec_image::with_provider_process_manager(|pm| reference.release(pm))
    };
    if let Err(release_status) = released {
        // A PM refusal keeps the move-only owner in its reserved slot. Report only after
        // dropping the table lock; an entered mapping may not be replayed or forgotten.
        {
            let _guard = requestor_lock();
            if let Err(reference) = requestor_bindings()
                .quarantine_reservation(reservation, reference)
            {
                core::mem::forget(reference);
            }
        }
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, BIND_REQUESTOR, irp, release_status as u64]); }
    }
    let cancelled = {
        let _guard = requestor_lock();
        requestor_bindings().cancel_reservation(reservation)
    };
    if !cancelled {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, BIND_REQUESTOR, irp, 0]); }
    }
    (status, 0, 0)
}

struct PreparedProjectedRequestor {
    header: ProjectedRequestorHeader,
    witness: Option<SourceIrpRequestorWitnessId>,
    reservation: Option<SourceIrpRequestorReservation>,
    reference: Option<NativeIrpRequestorReference>,
    post_commit_fault: Option<u64>,
}

/// A referenced requestor is already owned before entering this function. Both pump-backed and
/// IRQ-backed caller projections reserve the same witness slot and publish the same packet
/// header; only their physical ingress and Ps projection differ.
fn prepare_projected_owned_reference(
    irp: u64,
    mode: nt_types::AccessMode,
    mut reservation: SourceIrpRequestorReservation,
    reference: NativeIrpRequestorReference,
    project: impl FnOnce(&NativeIrpRequestorReference) -> Result<(), u32>,
) -> Result<PreparedProjectedRequestor, i32> {
    let header = reference.thread_body()
        .ok_or(STATUS_INVALID_HANDLE)
        .and_then(|thread| ProjectedRequestorHeader::caller(
            thread, mode, reference.apc_environment(),
        ).map_err(|_| STATUS_INVALID_HANDLE));
    let projected = if header.is_ok() { project(&reference) } else { Ok(()) };
    let witness = next_requestor_witness();
    match (header, projected, witness) {
        (Ok(header), Ok(()), Some(witness)) => Ok(PreparedProjectedRequestor {
            header, witness: Some(witness), reservation: Some(reservation),
            reference: Some(reference), post_commit_fault: None,
        }),
        (header, projected, witness) => {
            let status = header.err().or_else(|| projected.err().map(|status| status as i32))
                .unwrap_or(if witness.is_none() { STATUS_INSUFFICIENT_RESOURCES }
                    else { STATUS_INVALID_HANDLE });
            release_unpublished_requestor(&mut reservation, reference, irp, status);
            Err(status)
        }
    }
}

/// Complete an op6 refusal only after its source and pool guards have dropped. A surprising
/// post-registration refusal retains the PM owner and source row for the fatal report.
fn finish_projected_requestor_registration(
    mut prepared: PreparedProjectedRequestor,
    irp: u64,
    result: (i32, u64, u64),
) -> (i32, u64, u64) {
    if let Some(detail) = prepared.post_commit_fault {
        if let (Some(reservation), Some(reference)) =
            (prepared.reservation.as_mut(), prepared.reference.take())
        {
            let _guard = requestor_lock();
            if let Err(reference) = requestor_bindings()
                .quarantine_reservation(reservation, reference)
            { core::mem::forget(reference); }
        }
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, 6, irp, detail]); }
    }
    if let (Some(reservation), Some(reference)) =
        (prepared.reservation.as_mut(), prepared.reference.take())
    {
        return release_unpublished_requestor(reservation, reference, irp, result.0);
    }
    result
}

/// Prepare PM ownership and provider mappings before the source/pool-locked op6 transaction.
/// The active transfer carries the authenticated caller from its root dispatch, not the
/// provider worker's current thread or a requestor TID supplied in component memory.
fn prepare_projected_requestor(
    ch: &crate::spawn_hosts::PumpChannel,
    instance_index: usize,
    inst: DriverInstance,
    canonical_irp_id: u64,
    irp: u64,
) -> Result<PreparedProjectedRequestor, i32> {
    let provenance = unsafe { active_hosted_irp_transfer_mut(ch.shared_va, canonical_irp_id) }
        .filter(|active| active.source_instance == instance_index
            && active.source_domain == instance_domain_identity(inst)
            && !active.source_registered)
        .map(|active| active.requestor_provenance)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let super::ProjectedRequestorProvenance::Caller(caller) = provenance else {
        return Ok(PreparedProjectedRequestor {
            header: ProjectedRequestorHeader::threadless_kernel(),
            witness: None, reservation: None, reference: None, post_commit_fault: None,
        });
    };
    let mut reservation = {
        let _guard = requestor_lock();
        requestor_bindings().reserve_slot()
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?
    };
    let reference = match unsafe {
        crate::service_sec_image::with_provider_process_manager(|pm| {
            pm.reference_native_irp_requestor(caller)
        })
    } {
        Ok(reference) => reference,
        Err(status) => {
            let cancelled = {
                let _guard = requestor_lock();
                requestor_bindings().cancel_reservation(&mut reservation)
            };
            if !cancelled { unsafe { crate::provider_bugcheck::report(0xc4,
                [FSD_SERVICE_SOURCE_IRP_LABEL, 6, irp, status as u64]); } }
            return Err(status as i32);
        }
    };
    prepare_projected_owned_reference(irp, caller.mode(), reservation, reference, |reference| {
        unsafe { driver_ps_context::project(inst, caller) }
            .and_then(|_| unsafe {
                driver_ps_context::project_irp_effective_process(inst, reference)
            })
    })
}

/// The IRQ target inherits a checked source IRP requestor owner. Duplicate the retained PM
/// reference for the target packet without recapturing a potentially exited source thread.
/// This runs after the root's exact target grant check and outside source/pool locks.
fn prepare_projected_irq_requestor(
    inst: DriverInstance,
    irp: u64,
    source_reference: Option<&NativeIrpRequestorReference>,
    mode: nt_types::AccessMode,
) -> Result<PreparedProjectedRequestor, i32> {
    let Some(source_reference) = source_reference else {
        return if mode == nt_types::AccessMode::KernelMode {
            Ok(PreparedProjectedRequestor {
                header: ProjectedRequestorHeader::threadless_kernel(),
                witness: None, reservation: None, reference: None, post_commit_fault: None,
            })
        } else { Err(STATUS_INVALID_HANDLE) };
    };
    let mut reservation = {
        let _guard = requestor_lock();
        requestor_bindings().reserve_slot()
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?
    };
    let reference = match unsafe {
        crate::service_sec_image::with_provider_process_manager(|pm| {
            pm.duplicate_native_irp_requestor(source_reference)
        })
    } {
        Ok(reference) => reference,
        Err(status) => {
            let cancelled = {
                let _guard = requestor_lock();
                requestor_bindings().cancel_reservation(&mut reservation)
            };
            if !cancelled { unsafe { crate::provider_bugcheck::report(0xc4,
                [FSD_SERVICE_SOURCE_IRP_LABEL, 6, irp, status as u64]); } }
            return Err(status as i32);
        }
    };
    prepare_projected_owned_reference(irp, mode, reservation, reference, |reference| unsafe {
        driver_ps_context::project_irp_referenced_caller(inst, reference)
    })
}

/// Bind the exact thread written by IoBuildDeviceIoControlRequest. Projection may grant
/// provider mappings and therefore runs before source/pool locks. The reserved table slot
/// makes the later witness publication allocation-free while those locks are held.
fn bind_current_requestor(
    ch: &crate::spawn_hosts::PumpChannel,
    instance_index: usize,
    inst: DriverInstance,
    irp: u64,
    observed_thread: u64,
) -> (i32, u64, u64) {
    let caller = match unsafe { crate::provider_registry_caller::resolve(ch) } {
        Ok(caller) => caller,
        Err(status) => return (status as i32, 0, 0),
    };
    let expected_thread = match unsafe { driver_ps_context::project(inst, caller) } {
        Ok((_, _, _, thread, _)) if thread != 0 && thread == observed_thread => thread,
        _ => return (STATUS_INVALID_HANDLE, 0, 0),
    };
    let mut reservation = {
        let _guard = requestor_lock();
        match requestor_bindings().reserve_slot() {
            Ok(reservation) => reservation,
            Err(_) => return (STATUS_INSUFFICIENT_RESOURCES, 0, 0),
        }
    };
    let reference = match unsafe {
        crate::service_sec_image::with_provider_process_manager(|pm| {
            pm.reference_native_irp_requestor(caller)
        })
    } {
        Ok(reference) => reference,
        Err(status) => {
            let cancelled = {
                let _guard = requestor_lock();
                requestor_bindings().cancel_reservation(&mut reservation)
            };
            if !cancelled {
                unsafe { crate::provider_bugcheck::report(0xc4,
                    [FSD_SERVICE_SOURCE_IRP_LABEL, BIND_REQUESTOR, irp, status as u64]); }
            }
            return (status as i32, 0, 0);
        }
    };
    if let Err(status) = unsafe {
        driver_ps_context::project_irp_effective_process(inst, &reference)
    } {
        return release_unpublished_requestor(&mut reservation, reference, irp, status as i32);
    }
    let header = match ProjectedRequestorHeader::caller(
        expected_thread, caller.mode(), reference.apc_environment(),
    ) {
        Ok(header) => header,
        Err(_) => return release_unpublished_requestor(
            &mut reservation, reference, irp, STATUS_INVALID_HANDLE,
        ),
    };
    match bind_current_requestor_locked(
        instance_index, inst, irp, header, &mut reservation, reference,
    ) {
        Ok(()) => (STATUS_SUCCESS, 0, 0),
        Err((error, reference)) => {
            let status = match error {
                SourceIrpLedgerError::Exhausted => STATUS_INSUFFICIENT_RESOURCES,
                _ => STATUS_INVALID_HANDLE,
            };
            release_unpublished_requestor(&mut reservation, reference, irp, status)
        }
    }
}

fn bind_current_requestor_locked(
    instance_index: usize,
    inst: DriverInstance,
    irp: u64,
    header: ProjectedRequestorHeader,
    reservation: &mut SourceIrpRequestorReservation,
    reference: NativeIrpRequestorReference,
) -> Result<(), (SourceIrpLedgerError, NativeIrpRequestorReference)> {
    let error = SourceIrpLedgerError::WrongIdentity;
    let Some(domain) = instance_domain_identity(inst) else { return Err((error, reference)); };
    let _source_guard = lock();
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return Err((error, reference));
    };
    let Some((ticket, source)) = ledger().registered(
        SourceIrpOwner::HostedDriver(instance_index), domain, irp,
    ) else { return Err((error, reference)); };
    if allocation_unlocked(instance_index, inst, irp, source.bytes, source.stack_count)
        != Some(source) { return Err((error, reference)); }
    let Some(exec) = (unsafe {
        hosted_pool_allocation_exec_va(inst.exec_pool_va, irp, WDM_X64_IRP_SIZE as u64)
    }) else { return Err((error, reference)); };
    let actual_thread = unsafe { read_unaligned((exec + 0x98) as *const u64) };
    if actual_thread != header.thread_body() { return Err((error, reference)); }
    let Some(witness) = next_requestor_witness() else {
        return Err((SourceIrpLedgerError::Exhausted, reference));
    };
    let Some(identity) = SourceIrpForwardIdentity::new(ticket, source) else {
        return Err((error, reference));
    };
    let _requestor_guard = requestor_lock();
    requestor_bindings().bind_reserved(
        ledger(), reservation, identity, header, witness, reference,
    )?;
    // The builder's zero mode/APC bytes are pre-bind observations. The root publishes all
    // three authenticated fields under the same source and pool owner before driver entry.
    let packet = unsafe { core::slice::from_raw_parts_mut(exec as *mut u8, WDM_X64_IRP_SIZE) };
    nt_io_manager::write_wdm_irp_requestor(packet, header)
        .expect("the exact live IRP header is WDM_X64_IRP_SIZE bytes");
    Ok(())
}

/// Resolve the current IRP header through its exact source registration and retained PM owner.
/// The requestor guard pins the move-only row after source and pool guards are dropped, so PM
/// validation cannot race a clear/retirement or run under native allocation locks.
pub(super) fn query_checked_requestor_process(
    instance_index: usize,
    inst: DriverInstance,
    irp: u64,
    query: u64,
) -> (i32, u64) {
    let Some(query) = nt_process::IrpRequestorQuery::from_raw(query) else {
        return (STATUS_INVALID_PARAMETER, 0);
    };
    let (requestor_guard, reference, apc_environment) = {
        let Some(domain) = instance_domain_identity(inst) else {
            return (STATUS_INVALID_HANDLE, 0);
        };
        let _source_guard = lock();
        let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
            return (STATUS_INVALID_HANDLE, 0);
        };
        let driver = ledger().registered(
            SourceIrpOwner::HostedDriver(instance_index), domain, irp,
        );
        let caller = ledger().registered(
            SourceIrpOwner::HostedCaller(instance_index), domain, irp,
        );
        let (ticket, source) = match (driver, caller) {
            (Some(source), None) | (None, Some(source)) => source,
            _ => return (STATUS_INVALID_HANDLE, 0),
        };
        if matches!(source.owner, SourceIrpOwner::HostedCaller(_))
            && !caller_projections().iter().any(|row| {
                row.ticket == ticket && row.allocation == source
            })
        { return (STATUS_INVALID_HANDLE, 0); }
        let mut actual = allocation_unlocked(
            instance_index, inst, irp, source.bytes, source.stack_count,
        );
        if let Some(actual) = actual.as_mut() { actual.owner = source.owner; }
        if actual != Some(source) { return (STATUS_INVALID_HANDLE, 0); }
        let Some(exec) = (unsafe {
            hosted_pool_allocation_exec_va(inst.exec_pool_va, irp, WDM_X64_IRP_SIZE as u64)
        }) else { return (STATUS_INVALID_HANDLE, 0); };
        let packet = unsafe {
            core::slice::from_raw_parts(exec as *const u8, WDM_X64_IRP_SIZE)
        };
        let Ok((thread, apc_environment)) = nt_io_manager::read_wdm_irp_requestor(packet)
        else { return (STATUS_INVALID_HANDLE, 0); };
        let Some(identity) = SourceIrpForwardIdentity::new(ticket, source) else {
            return (STATUS_INVALID_HANDLE, 0);
        };
        let requestor_guard = requestor_lock();
        let reference = match requestor_bindings().checked_current(ledger(), identity, thread) {
            Ok(reference) => reference,
            Err(_) => return (STATUS_INVALID_HANDLE, 0),
        };
        (requestor_guard, reference, apc_environment)
    };
    let result = match reference {
        Some(reference) => unsafe {
            crate::service_sec_image::with_provider_process_manager(|pm| {
                let process =
                    reference.checked_process_body_for_apc_environment(pm, apc_environment)?;
                query.answer(pm, process)
            })
        },
        None => Ok(0),
    };
    drop(requestor_guard);
    match result {
        Ok(process) => (STATUS_SUCCESS, process),
        Err(status) => (status as i32, 0),
    }
}

/// Give a target IRP an independent PM owner of its pinned source's authenticated requestor.
/// The requestor row remains guarded while source/pool locks are dropped for PM validation;
/// neither the packet's raw Thread nor the current DPC thread is recaptured as a caller.
pub(super) fn duplicate_forward_requestor(
    pin: &nt_io_manager::forward_projection::HostedForwardSourcePin,
) -> Result<(Option<NativeIrpRequestorReference>, nt_types::AccessMode), i32> {
    let identity = pin.identity();
    let allocation = identity.allocation();
    let instance_index = match allocation.owner {
        SourceIrpOwner::HostedDriver(index) | SourceIrpOwner::HostedCaller(index) => index,
        SourceIrpOwner::Win32k => return Err(STATUS_INVALID_HANDLE),
    };
    let inst = instance(instance_index).ok_or(STATUS_INVALID_HANDLE)?;
    if instance_domain_identity(inst) != Some(allocation.domain) {
        return Err(STATUS_INVALID_HANDLE);
    }
    let (requestor_guard, reference, mode) = {
        let _source_guard = lock();
        let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }
            .ok_or(STATUS_INVALID_HANDLE)?;
        if ledger().registered(
            allocation.owner, allocation.domain, allocation.component_address,
        ) != Some((identity.ticket(), allocation)) {
            return Err(STATUS_INVALID_HANDLE);
        }
        if matches!(allocation.owner, SourceIrpOwner::HostedCaller(_))
            && !caller_projections().iter().any(|row| {
                row.ticket == identity.ticket() && row.allocation == allocation
            })
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let mut current = allocation_unlocked(
            instance_index, inst, allocation.component_address,
            allocation.bytes, allocation.stack_count,
        );
        if let Some(current) = current.as_mut() { current.owner = allocation.owner; }
        if current != Some(allocation) { return Err(STATUS_INVALID_HANDLE); }
        let exec = unsafe { hosted_pool_allocation_exec_va(
            inst.exec_pool_va, allocation.component_address, WDM_X64_IRP_SIZE as u64,
        ) }.ok_or(STATUS_INVALID_HANDLE)?;
        let packet = unsafe { core::slice::from_raw_parts(exec as *const u8, WDM_X64_IRP_SIZE) };
        let (thread, apc_environment) = nt_io_manager::read_wdm_irp_requestor(packet)
            .map_err(|_| STATUS_INVALID_HANDLE)?;
        let mode = match packet[nt_io_manager::WDM_X64_IRP_REQUESTOR_MODE_OFFSET] {
            0 => nt_types::AccessMode::KernelMode,
            1 => nt_types::AccessMode::UserMode,
            _ => return Err(STATUS_INVALID_HANDLE),
        };
        let header = if thread == 0 {
            if mode != nt_types::AccessMode::KernelMode || apc_environment != 0 {
                return Err(STATUS_INVALID_HANDLE);
            }
            ProjectedRequestorHeader::threadless_kernel()
        } else {
            ProjectedRequestorHeader::caller(thread, mode, apc_environment)
                .map_err(|_| STATUS_INVALID_HANDLE)?
        };
        let requestor_guard = requestor_lock();
        let reference = requestor_bindings()
            .checked_current_header(ledger(), identity, header)
            .map_err(|_| STATUS_INVALID_HANDLE)?;
        (requestor_guard, reference, mode)
    };
    let duplicated = match reference {
        Some(reference) => unsafe {
            crate::service_sec_image::with_provider_process_manager(|pm| {
                pm.duplicate_native_irp_requestor(reference)
            })
        }.map(Some).map_err(|status| status as i32),
        None => Ok(None),
    };
    drop(requestor_guard);
    duplicated.map(|reference| (reference, mode))
}

/// Admit a DPC's `IofCallDriver(device, irp)` from the lane's authenticated source: the packet
/// must be a live IRP the instance may forward, and its next stack location must name `device`,
/// a DEVICE_OBJECT whose canonical registration another domain's provider dispatches.
pub(super) unsafe fn admit_call_driver(
    source: hosted_forward_projection::ForwardSource,
    irp: u64,
    device: u64,
) -> Result<nt_io_manager::forward_projection::CallDriverAdmission,
            nt_io_manager::forward_projection::CallDriverRefusal> {
    use nt_io_manager::forward_projection::{CallDriverRefusal, SourcePacketMemory};
    struct Pool(hosted_source_pool_memory::SourcePoolMemory);
    impl SourcePacketMemory for Pool {
        fn irp(&self, address: u64) -> Option<nt_kernel_abi::Irp> { self.0.read_value(address) }
        fn stack_location(&self, address: u64) -> Option<nt_kernel_abi::IoStackLocation> {
            self.0.read_value(address)
        }
    }
    let memory = Pool(
        hosted_source_pool_memory::SourcePoolMemory::new(source.instance())
            .ok_or(CallDriverRefusal::ForeignIrp)?,
    );
    let _guard = lock();
    nt_io_manager::forward_projection::admit_call_driver(
        io_manager_mut(), ledger(), source.index(), source.domain(), irp, device, &memory,
        |device_id| hosted_forward_projection::target_provider(device_id)
            .and_then(|(_, provider)| instance_domain_identity(provider)),
    )
}

/// Revalidate the admission's exact allocation generation under the source ledger lock and
/// retain its ticket before any target lane is prepared or published. The returned owner must
/// reach a proved no-effect rollback or canonical terminal acknowledgement.
pub(super) fn pin_admitted_forward(
    source: hosted_forward_projection::ForwardSource,
    admission: nt_io_manager::forward_projection::CallDriverAdmission,
) -> Result<nt_io_manager::forward_projection::HostedForwardSourcePin,
            nt_io_manager::forward_projection::CallDriverRefusal> {
    let _guard = lock();
    nt_io_manager::forward_projection::HostedForwardSourcePin::acquire_admitted(
        ledger(), source.index(), admission.allocation,
    )
    .inspect(|_| unsafe { hosted_caller_pins::note(admission.allocation.owner) })
    .map_err(|_| nt_io_manager::forward_projection::CallDriverRefusal::ForeignIrp)
}

/// The target was never published. Reconcile the exact source pin under its ledger lock;
/// a failed unpin retains its receipt and must be reported as fatal, never as retryable refusal.
pub(super) fn rollback_unentered_forward_pin(
    pin: nt_io_manager::forward_projection::HostedForwardSourcePin,
) -> bool {
    use nt_io_manager::forward_projection::{
        HostedForwardPublicationEffect, HostedForwardPublicationOutcome,
    };
    let pending = pin.publish(|_| HostedForwardPublicationEffect::<(), ()>::NoEffect(()));
    let _guard = lock();
    match pending.reconcile(ledger()) {
        HostedForwardPublicationOutcome::Refused(()) => true,
        HostedForwardPublicationOutcome::RollbackFailed((), pin, _) => {
            core::mem::forget(pin);
            false
        }
        _ => false,
    }
}

/// Reacquire only the source ledger lock after target publication. The callback that published
/// the target ran outside this lock; Accepted returns the same held pin to the durable root row,
/// while NoEffect consumes it exactly once before any source cleanup.
pub(super) fn reconcile_forward_publication<T, E>(
    pending: nt_io_manager::forward_projection::PendingHostedForwardPublication<T, E>,
) -> nt_io_manager::forward_projection::HostedForwardPublicationOutcome<T, E> {
    let _guard = lock();
    pending.reconcile(ledger())
}

#[derive(Clone, Copy)]
enum ProjectedRegistrationRoute<'a> {
    Primary(&'a crate::spawn_hosts::PumpChannel, Option<HostedCreateSourceProof>),
    Irq,
}

/// Record which owner blocked the incoming packet before it could enter a provider.
fn trace_projected_registration_collision(
    irp: u64, node: u64, node_generation: u64, incoming: SourceIrpAllocation,
    projection: Option<&CallerProjection>, prior: Option<(SourceIrpTicket, SourceIrpAllocation)>,
) {
    let sample = PROJECTED_REGISTRATION_COLLISIONS.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 16 && !sample.is_power_of_two() { return; }
    use core::fmt::Write;
    let mut record = nt_printf::record::RecordBuffer::<768>::new();
    let _ = writeln!(record,
        "[caller-irp-registration-collision] sample={} irp={:#x} domain={:?} raw={:#x} generation={} node={:#x}/{} projection={:?} ledger={:?}",
        sample, irp, incoming.domain, incoming.component_address, incoming.pool_generation,
        node, node_generation, projection.map(|row| (
            row.canonical_irp_id, row.allocation.component_address, row.allocation.pool_generation,
            row.node, row.node_generation, row.ticket.id.get(), row.terminal_started,
            row.terminal_finished, row.released_members,
        )), prior);
    sel4_rt::print_record(record.bytes());
}

/// Publish one canonical caller packet after ingress-specific authority has been established.
/// Both primary and IRQ lanes use the same physical node, graph, ACK and requestor transaction;
/// only the primary ingress reads or marks its active pump transfer.
fn register_projected_packet(
    route: ProjectedRegistrationRoute<'_>,
    instance_index: usize,
    inst: DriverInstance,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
    mut prepared: PreparedProjectedRequestor,
) -> (i32, u64, u64) {
    let result = (|| {
        let _guard = lock();
        let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) })
        else { return (STATUS_INVALID_HANDLE, 0, 0); };
        let Some((allocation, node_generation, entry)) = (unsafe {
            match route {
                ProjectedRegistrationRoute::Primary(ch, _) => projected_registration(
                    instance_index, inst, ch, node, canonical_irp_id, raw_irp,
                ),
                ProjectedRegistrationRoute::Irq => projected_registration_packet(
                    instance_index, inst, node, canonical_irp_id, raw_irp,
                ),
            }
        }) else { return (STATUS_INVALID_PARAMETER, 0, 0); };
        let Some(prepared_graph) = (unsafe {
            capture_projected_graph_unlocked(inst, allocation, entry)
        }) else { return (STATUS_INVALID_PARAMETER, 0, 0); };
        let projection = caller_projections().iter().find(|row| {
            row.allocation.domain == allocation.domain
                && (row.holds_packet(raw_irp)
                    || row.node == node && row.node_generation == node_generation)
        });
        let prior = [SourceIrpOwner::HostedDriver(instance_index),
            SourceIrpOwner::HostedCaller(instance_index)]
            .into_iter().find_map(|owner| ledger().registered(owner, allocation.domain, raw_irp));
        if projection.is_some() || prior.is_some() {
            trace_projected_registration_collision(
                canonical_irp_id, node, node_generation, allocation, projection, prior,
            );
            return (nt_status::NtStatus::OBJECT_NAME_COLLISION.raw(), 0, 0);
        }
        let Some(exec) = (unsafe {
            hosted_pool_allocation_exec_va(inst.exec_pool_va, raw_irp, WDM_X64_IRP_SIZE as u64)
        }) else { return (STATUS_INVALID_HANDLE, 0, 0); };
        let packet = unsafe {
            core::slice::from_raw_parts_mut(exec as *mut u8, WDM_X64_IRP_SIZE)
        };
        if nt_io_manager::read_wdm_irp_requestor(packet) != Ok((0, 0)) {
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
        if caller_projections().try_reserve(1).is_err() {
            return (STATUS_INSUFFICIENT_RESOURCES, 0, 0);
        }
        {
            // Make room before source registration, preserving the previous node's
            // receipt if a later no-effect step refuses this projection.
            let _durable = crate::allocator::enter_durable();
            if caller_acks().prepare_node(allocation.owner, node).is_err() {
                return (STATUS_INSUFFICIENT_RESOURCES, 0, 0);
            }
        }
        let ticket = match ledger().register(allocation) {
            Ok(ticket) => ticket,
            Err(SourceIrpLedgerError::Exhausted) =>
                return (STATUS_INSUFFICIENT_RESOURCES, 0, 0),
            Err(SourceIrpLedgerError::AlreadyLive) => {
                trace_projected_registration_collision(canonical_irp_id, node, node_generation,
                    allocation, None, ledger().registered(allocation.owner, allocation.domain, raw_irp));
                return (nt_status::NtStatus::OBJECT_NAME_COLLISION.raw(), 0, 0);
            }
            Err(_) => return (STATUS_INVALID_PARAMETER, 0, 0),
        };
        let source = match SourceIrpForwardIdentity::new(ticket, allocation) {
            Some(source) => source,
            None => {
                if ledger().cancel_unentered_hosted_caller_registration(ticket, allocation)
                    .is_err() { prepared.post_commit_fault = Some(ticket.id.get()); }
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
        };
        let graph = match prepared_graph.bind(source) {
            Ok(graph) => graph,
            Err(_) => {
                if ledger().cancel_unentered_hosted_caller_registration(ticket, allocation)
                    .is_err() { prepared.post_commit_fault = Some(ticket.id.get()); }
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
        };
        if let Some(reference) = prepared.reference.take() {
            let _requestor_guard = requestor_lock();
            let binding = requestor_bindings().bind_reserved(
                ledger(), prepared.reservation.as_mut().unwrap(), source,
                prepared.header, prepared.witness.unwrap(), reference,
            );
            if let Err((_, reference)) = binding {
                prepared.reference = Some(reference);
                drop(_requestor_guard);
                if ledger().cancel_unentered_hosted_caller_registration(ticket, allocation)
                    .is_err() { prepared.post_commit_fault = Some(ticket.id.get()); }
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            prepared.reservation = None;
        }
        if nt_io_manager::write_wdm_irp_requestor(packet, prepared.header).is_err() {
            prepared.post_commit_fault = Some(ticket.id.get());
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
        caller_projections().push(CallerProjection {
            ticket, allocation, node, node_generation, canonical_irp_id, graph,
            terminal_started: false, terminal_finished: false, released_members: 0,
            replacement: None, replacement_released: false,
        });
        if !caller_acks().publish_node(allocation.owner, node) {
            prepared.post_commit_fault = Some(ticket.id.get());
            return (STATUS_INVALID_HANDLE, 0, 0);
        }
        if let ProjectedRegistrationRoute::Primary(ch, create_registration) = route {
            let active = unsafe { active_hosted_irp_transfer_mut(ch.shared_va, canonical_irp_id) }
                .expect("registered caller source lost its active dispatch");
            active.source_registered = true;
            active.create_registration = create_registration;
        }
        (STATUS_SUCCESS, ticket.id.get(), ticket.generation.get())
    })();
    finish_projected_requestor_registration(prepared, raw_irp, result)
}

/// Register the exact target-lane packet after a root-issued dispatch grant has matched the
/// service cursor and all three packet claims. Physical node validation precedes PM duplication
/// and Ps mapping; the shared publisher rechecks the node before any source-ledger effect.
pub(super) fn register_projected_irq(
    instance_index: usize,
    inst: DriverInstance,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
    source_reference: Option<&NativeIrpRequestorReference>,
    mode: nt_types::AccessMode,
) -> (i32, u64, u64) {
    if !precheck_projected_irq(instance_index, inst, node, canonical_irp_id, raw_irp) {
        return (STATUS_INVALID_PARAMETER, 0, 0);
    }
    let prepared = match prepare_projected_irq_requestor(
        inst, raw_irp, source_reference, mode,
    ) {
        Ok(prepared) => prepared,
        Err(status) => return (status, 0, 0),
    };
    register_projected_packet(ProjectedRegistrationRoute::Irq,
        instance_index, inst, node, canonical_irp_id, raw_irp, prepared)
}

/// No-effect physical precheck for a root-issued target grant. The broker calls this before
/// consuming its one-shot grant; registration repeats the check after PM projection.
pub(super) fn precheck_projected_irq(
    instance_index: usize,
    inst: DriverInstance,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
) -> bool {
    let _guard = lock();
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) })
    else { return false; };
    let Some((allocation, _, _)) = (unsafe { projected_registration_packet(
        instance_index, inst, node, canonical_irp_id, raw_irp,
    ) }) else { return false; };
    let Some(exec) = (unsafe { hosted_pool_allocation_exec_va(
        inst.exec_pool_va, allocation.component_address, WDM_X64_IRP_SIZE as u64,
    ) }) else { return false; };
    let packet = unsafe { core::slice::from_raw_parts(exec as *const u8, WDM_X64_IRP_SIZE) };
    nt_io_manager::read_wdm_irp_requestor(packet) == Ok((0, 0))
}

pub(super) fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    op: u64,
    component_address: u64,
    bytes: u64,
    stack_count: u64,
    caller_badge: u64,
    active_reply_cap: u64,
) -> (i32, u64, u64) {
    let Some((instance_index, inst)) = instance_for_pump_channel(ch, active_reply_cap) else {
        if op == hosted_irp_lifecycle_exports::REUSE {
            trace_ioreuse_refusal(usize::MAX, component_address,
                &IrpMutationDiagnostic { stage: b"channel", ..Default::default() });
        }
        return (STATUS_INVALID_HANDLE, 0, 0);
    };
    if hosted_driver_pump_caller_tcb(ch, active_reply_cap, caller_badge).is_none() {
        if op == hosted_irp_lifecycle_exports::REUSE {
            trace_ioreuse_refusal(instance_index, component_address,
                &IrpMutationDiagnostic { stage: b"caller-tcb", ..Default::default() });
        }
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    match op {
        nt_hosted_runtime::LET_HOLDER_RUN if bytes == 0 && stack_count == 0 => {
            unsafe { hosted_pool_lock::let_holder_run(inst, component_address) };
            (STATUS_SUCCESS, 0, 0)
        }
        QUERY_REQUESTOR_PROCESS if stack_count == 0 => {
            if hosted_driver_caller(instance_index, inst, caller_badge).is_none() {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            let (status, process) =
                query_checked_requestor_process(instance_index, inst, component_address, bytes);
            (status, process, 0)
        }
        BIND_REQUESTOR if stack_count == 0 => {
            if hosted_driver_caller(instance_index, inst, caller_badge).is_none() {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            bind_current_requestor(ch, instance_index, inst, component_address, bytes)
        }
        SET_DEVICE_TO_VERIFY | GET_DEVICE_TO_VERIFY if stack_count == 0 => {
            let Some(domain) = hosted_driver_caller(instance_index, inst, caller_badge)
                .and_then(|_| instance_domain_identity(inst))
            else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let result = if op == SET_DEVICE_TO_VERIFY {
                store_device_to_verify(inst, domain, component_address, bytes).map(|()| 0)
            } else {
                load_device_to_verify(domain, component_address)
            };
            match result {
                Ok(device) => (STATUS_SUCCESS, device, 0),
                Err(status) => (status, 0, 0),
            }
        }
        14 if stack_count == 0 => {
            if hosted_driver_caller(instance_index, inst, caller_badge).is_none() {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            set_hard_error_or_verify_device(instance_index, inst, component_address, bytes)
        }
        hosted_irp_lifecycle_exports::INITIALIZE
        | hosted_irp_lifecycle_exports::REUSE
        | FINISH_LOCAL_COMPLETION => match SourceIrpLifecycleOperation::from_wire(op) {
            Some(SourceIrpLifecycleOperation::Initialize | SourceIrpLifecycleOperation::Reuse) =>
                mutate_local_irp_packet(
                    instance_index, inst, op, component_address, bytes, stack_count,
                ),
            Some(SourceIrpLifecycleOperation::FinishLocalCompletion)
                if bytes == 0 && stack_count == 0 =>
            {
                let Some(domain) = instance_domain_identity(inst) else {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                };
                if hosted_driver_caller(instance_index, inst, caller_badge).is_none() {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                finish_native_local_completion(instance_index, inst, domain, component_address)
            }
            _ => (STATUS_INVALID_PARAMETER, 0, 0),
        },
        1 => register_for(instance_index, inst, component_address, bytes, stack_count),
        4 if bytes == 0 && stack_count == 0 => {
            let Some(domain) = instance_domain_identity(inst) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let Some(caller) = hosted_driver_caller(instance_index, inst, caller_badge) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let expected_thread = match unsafe { crate::provider_registry_caller::resolve(ch) }
                .and_then(|native_caller| unsafe {
                    driver_ps_context::project(inst, native_caller)
                        .map(|(_, _, _, thread, _)| thread)
                }) {
                Ok(thread) if thread != 0 => thread,
                _ => return (STATUS_INVALID_HANDLE, 0, 0),
            };
            let _guard = lock();
            let Some((ticket, source)) = ledger().registered(
                SourceIrpOwner::HostedDriver(instance_index),
                domain,
                component_address,
            ) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let selector = unsafe { wmi_device_selector(inst, source) };
            match hosted_device_allocations::with_live_verify_device_registration(
                inst, domain, selector, |registration| {
                    let Some(owner) = (unsafe {
                        capture_auxiliary_unlocked(
                            instance_index, inst, &caller, expected_thread, ticket, source,
                            registration,
                        )
                    }) else {
                        return (STATUS_INVALID_PARAMETER, 0, 0);
                    };
                    match auxiliary().register(owner) {
                        Ok(()) => (STATUS_SUCCESS, ticket.id.get(), ticket.generation.get()),
                        Err(SourceIrpAuxiliaryError::NoCapacity) => {
                            (STATUS_INSUFFICIENT_RESOURCES, 0, 0)
                        }
                        Err(SourceIrpAuxiliaryError::AlreadyLive) => {
                            (nt_status::NtStatus::OBJECT_NAME_COLLISION.raw(), 0, 0)
                        }
                        Err(_) => (STATUS_INVALID_PARAMETER, 0, 0),
                    }
                },
            ) {
                Ok(result) => result,
                Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
            }
        }
        5 if bytes == 0 && stack_count == 0 => {
            let Some(domain) = instance_domain_identity(inst) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let Some(_caller) = hosted_driver_caller(instance_index, inst, caller_badge) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            begin_local_completion(instance_index, inst, domain, component_address)
        }
        FREE_COMPLETED_SYSTEM_BUFFER if bytes != 0 && stack_count != 0 => {
            let Some(domain) = instance_domain_identity(inst) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            if hosted_driver_caller(instance_index, inst, caller_badge).is_none() {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            free_completed_system_buffer(
                instance_index, inst, domain, component_address, bytes, stack_count,
            )
        }
        2 | 3 if bytes == 0 && stack_count == 0 => {
            let Some(domain) = instance_domain_identity(inst) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            if op == 3 {
                if let Some(status) = unsafe {
                    hosted_dxg_registration::defer_allocation_cookie_free(
                        ch, instance_index, inst, domain, component_address,
                        caller_badge, active_reply_cap)
                } {
                    return (status, 0, 0);
                }
                if let Some(status) = unsafe {
                    hosted_dxg_registration::defer_context_cookie_free(
                        ch, instance_index, inst, domain, component_address,
                        caller_badge, active_reply_cap)
                } {
                    return (status, 0, 0);
                }
                if let Some(status) = unsafe {
                    hosted_dxg_registration::defer_device_cookie_free(
                        ch, instance_index, inst, domain, component_address,
                        caller_badge, active_reply_cap)
                } {
                    return (status, 0, 0);
                }
                if let Some(status) = unsafe {
                    hosted_dxg_registration::defer_process_cookie_free(
                        ch, instance_index, inst, domain, component_address,
                        caller_badge, active_reply_cap)
                } {
                    return (status, 0, 0);
                }
            }
            let create_name = if op == 3 {
                unsafe { active_hosted_create_name_owner(
                    ch, instance_index, inst, domain, component_address, caller_badge, active_reply_cap,
                ) }
            } else { None };
            retire_allocation(instance_index, inst, domain, op, component_address, create_name)
        }
        6 => {
            let node = component_address;
            let canonical_irp_id = bytes;
            let raw_irp = stack_count;
            // Capture the physical origin before any source registration effects.
            // Non-CREATE and older registration paths retain their exact existing behavior.
            let create_registration = if unsafe {
                active_hosted_irp_transfer_mut(ch.shared_va, canonical_irp_id)
                    .is_some_and(|active| active.file_create.is_some())
            } {
                instance_domain_identity(inst).and_then(|domain| unsafe {
                    capture_create_source_call(ch, instance_index, inst, domain,
                        caller_badge, active_reply_cap, [6, node, canonical_irp_id, raw_irp])
                })
            } else { None };
            let prepared = match prepare_projected_requestor(
                ch, instance_index, inst, canonical_irp_id, raw_irp,
            ) {
                Ok(prepared) => prepared,
                Err(status) => return (status, 0, 0),
            };
            register_projected_packet(ProjectedRegistrationRoute::Primary(ch, create_registration),
                instance_index, inst, node, canonical_irp_id, raw_irp, prepared)
        }
        7 | 8 | 9 | 10 | 11 | 12 | 13 => projected_graph_control_for_instance(
            instance_index, inst, op, component_address, bytes, stack_count,
        ),
        RETIRE_WHOLE_GRAPH => match retire_whole_graph(stack_count, |step, argument| {
            projected_graph_control_for_instance(
                instance_index, inst, step as u64, component_address, bytes, argument,
            )
        }) {
            Ok(()) => (STATUS_SUCCESS, 0, 0),
            Err(refusal) => (refusal.status, refusal.step as u64, 0),
        },
        _ => (STATUS_INVALID_PARAMETER, 0, 0),
    }
}

/// The same exact-instance graph policy serves a pump-authenticated caller and a
/// root-authenticated projected IRQ dispatch. Neither route treats a ticket alone as authority.
fn projected_graph_control_for_instance(
    instance_index: usize,
    inst: DriverInstance,
    op: u64,
    component_address: u64,
    bytes: u64,
    stack_count: u64,
) -> (i32, u64, u64) {
    match op {
        11 => {
            // An op6 ticket exists for every projected caller IRP. Only a live physical
            // forward/StartIo pin requires the inline terminal to use READY publication.
            let node = component_address;
            let canonical_irp_id = bytes;
            let raw_irp = stack_count;
            let _guard = lock();
            let Some(row) = caller_projections().iter().find(|row| {
                row.node == node
                    && row.canonical_irp_id == canonical_irp_id
                    && row.allocation.component_address == raw_irp
                    && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            }) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let node_generation = row.node_generation;
            let ticket = row.ticket;
            let allocation = row.allocation;
            let Some((_, entry)) = (unsafe {
                projected_node(
                    instance_index,
                    node,
                    canonical_irp_id,
                    raw_irp,
                    HOSTED_IRP_COMPLETED_DISPATCH,
                    Some(node_generation),
                )
            }) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            if entry.source_ticket_id != ticket.id.get()
                || entry.source_ticket_generation != ticket.generation.get()
            {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            match ledger().retirement_ready(ticket, allocation) {
                Ok(()) => (STATUS_SUCCESS, 0, 0),
                Err(SourceIrpLedgerError::Pinned) => (STATUS_SUCCESS, 1, 0),
                Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
            }
        }
        12 | 13 => {
            let Some(domain) = instance_domain_identity(inst) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let Some(ticket) = SourceIrpTicket::new(domain, component_address, bytes) else {
                return (STATUS_INVALID_PARAMETER, 0, 0);
            };
            if op == 13 {
                return consume_hosted_caller_ack(instance_index, ticket, stack_count);
            }
            let _guard = lock();
            let Some(index) = caller_projections().iter().position(|row| {
                row.ticket == ticket
                    && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
                    && row.allocation.domain == domain
            }) else {
                // Only the exact ticket last consumed on one of this instance's pending
                // nodes authenticates a duplicate metadata ACK.
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let row = &caller_projections()[index];
            // Read-only receipt. Indices 0..10 address immutable initial members;
            // 10 is the adopted replacement, 11 the terminal ledger effect, and 12 op7.
            match stack_count {
                0..=9 => {
                    let Ok(member_index) = usize::try_from(stack_count) else {
                        return (STATUS_INVALID_PARAMETER, 0, 0);
                    };
                    if member_index >= row.graph.initial_members().len() || !row.terminal_started {
                        return (STATUS_INVALID_HANDLE, 0, 0);
                    }
                    (STATUS_SUCCESS, u64::from(row.released_members & (1u16 << member_index) != 0), 0)
                }
                10 if row.terminal_started && row.replacement.is_some() =>
                    (STATUS_SUCCESS, u64::from(row.replacement_released), 0),
                11 if row.terminal_started => (STATUS_SUCCESS, u64::from(row.terminal_finished), 0),
                12 if row.terminal_started => (
                    STATUS_SUCCESS,
                    row.graph.initial_members().len() as u64,
                    row.replacement.map_or(0, |identity| identity.component_address),
                ),
                _ => (STATUS_INVALID_HANDLE, 0, 0),
            }
        }
        7 | 8 | 9 | 10 => {
            let Some(domain) = instance_domain_identity(inst) else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            let Some(ticket) = SourceIrpTicket::new(domain, component_address, bytes) else {
                return (STATUS_INVALID_PARAMETER, 0, 0);
            };
            // The committed StartIo path holds FIRST_PACKET_LOCK across its local WDM write
            // and row publication, then takes the hosted pool lock. Acquire in that same order
            // before this op7 terminal observation so neither path can see a half publication.
            let _first_packet_guard = (op == 7).then(hosted_start_io::lock_first_packets);
            let _guard = lock();
            let member_index = if op == 9 {
                let Ok(index) = usize::try_from(stack_count) else {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                };
                index
            } else {
                0
            };
            let (raw_irp, member_address) = if op == 9 {
                let Some(row) = caller_projections().iter().find(|row| row.ticket == ticket) else {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                };
                let Some(member) = row.graph.initial_members().get(member_index) else {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                };
                (row.allocation.component_address, member.allocation.component_address)
            } else if op == 10 {
                let Some(row) = caller_projections().iter().find(|row| row.ticket == ticket) else {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                };
                (row.allocation.component_address, stack_count)
            } else {
                (stack_count, stack_count)
            };
            let Some((row_owner, row_node, row_canonical_irp_id, row_generation, source_allocation)) = caller_projections()
                .iter()
                .find(|row| row.ticket == ticket && row.allocation.component_address == raw_irp)
                .map(|row| (row.allocation.owner, row.node, row.canonical_irp_id,
                    row.node_generation, row.allocation))
            else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            if row_owner != SourceIrpOwner::HostedCaller(instance_index)
                || unsafe {
                    projected_node(
                        instance_index,
                        row_node,
                        row_canonical_irp_id,
                        raw_irp,
                        HOSTED_IRP_CONSUMING,
                        Some(row_generation),
                    )
                }
                .is_none_or(|(_, entry)| {
                    entry.source_ticket_id != ticket.id.get()
                        || entry.source_ticket_generation != ticket.generation.get()
                })
            {
                return (STATUS_INVALID_HANDLE, 0, 0);
            }
            let completion = if op == 7 {
                unsafe {
                    projected_node(instance_index, row_node, row_canonical_irp_id, raw_irp,
                        HOSTED_IRP_CONSUMING, Some(row_generation))
                }.and_then(|(_, entry)| entry.completion.completed())
            } else {
                None
            };
            let replacement_address = if op == 7 {
                completion.map(|completion| completion.reclaim).filter(|reclaim| {
                    *reclaim != 0 && !caller_projections().iter().any(|row|
                        row.ticket == ticket && row.graph.initial_members().iter().any(|member|
                            member.allocation.component_address == *reclaim))
                })
            } else {
                None
            };
            let free_address = if op == 9 || op == 10 {
                Some(member_address)
            } else {
                replacement_address
            };
            let _projection_guard = if let Some(address) = free_address {
                match hosted_device_allocations::generic_free_admission(inst, address) {
                    Ok(guard) => Some(guard),
                    Err(status) => return (status.raw(), 0, 0),
                }
            } else {
                None
            };
            let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) })
            else {
                return (STATUS_INVALID_HANDLE, 0, 0);
            };
            if op == 7 {
                let mut current = allocation_unlocked(
                    instance_index,
                    inst,
                    raw_irp,
                    source_allocation.bytes,
                    source_allocation.stack_count,
                );
                if let Some(allocation) = current.as_mut() {
                    allocation.owner = SourceIrpOwner::HostedCaller(instance_index);
                }
                if current != Some(source_allocation) {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                let Some(completion) = completion else { return (STATUS_INVALID_HANDLE, 0, 0); };
                let replacement = if completion.reclaim == 0 {
                    None
                } else {
                    if completion.flags & IRP_DEALLOCATE_BUFFER == 0 {
                        return (STATUS_INVALID_HANDLE, 0, 0);
                    }
                    let original = caller_projections().iter().find(|row| row.ticket == ticket)
                        .and_then(|row| row.graph.initial_members().iter().copied().find(|member|
                            member.allocation.component_address == completion.reclaim));
                    if let Some(member) = original {
                        if !member.roles.intersects(GraphRoles::DATA | GraphRoles::AUX_DATA)
                            || unsafe { exact_pool_identity_unlocked(inst, completion.reclaim, 1) }
                                != Some(member.allocation)
                        {
                            return (STATUS_INVALID_HANDLE, 0, 0);
                        }
                        None
                    } else {
                        let reclaim = completion.reclaim;
                        if ledger().pool_free_admission(instance_index, domain, reclaim)
                            != Ok(SourcePoolFreeAdmission::Unregistered)
                            || auxiliary().owns_pool_child_in_domain(domain, reclaim)
                            || unsafe { caller_graph_protects_current_member_unlocked(inst, domain, reclaim) }
                            || caller_projections().iter().any(|candidate|
                                candidate.allocation.domain == domain
                                    && candidate.replacement.is_some_and(|identity|
                                        identity.component_address == reclaim))
                        {
                            return (STATUS_INVALID_HANDLE, 0, 0);
                        }
                        Some(match unsafe { exact_pool_identity_unlocked(inst, reclaim, 1) } {
                            Some(identity) => identity,
                            None => return (STATUS_INVALID_HANDLE, 0, 0),
                        })
                    }
                };
                let Some(observed) = PendingStartIoNodeIdentity::new(
                    row_node, row_generation, row_canonical_irp_id, raw_irp, ticket,
                ) else { return (STATUS_INVALID_HANDLE, 0, 0); };
                if hosted_start_io::observe_terminal_before_retirement(ledger(), observed).is_err() {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                match ledger().begin_hosted_caller_retirement(ticket, source_allocation) {
                    Ok(()) => {
                        let row = caller_projections().iter_mut()
                            .find(|candidate| candidate.ticket == ticket)
                            .expect("entered caller projection");
                        row.replacement = replacement;
                        row.terminal_started = true;
                        (STATUS_SUCCESS, row.graph.initial_members().len() as u64,
                            row.replacement.map_or(0, |identity| identity.component_address))
                    }
                    Err(SourceIrpLedgerError::Pinned) => {
                        (nt_status::NtStatus::DELETE_PENDING.raw(), 0, 0)
                    }
                    Err(_) => (STATUS_INVALID_HANDLE, 0, 0),
                }
            } else if op == 9 {
                let Some(row) = caller_projections().iter_mut().find(|candidate| {
                    candidate.ticket == ticket && candidate.allocation.component_address == raw_irp
                }) else { return (STATUS_INVALID_HANDLE, 0, 0); };
                if !row.terminal_started {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                // The ticket and index select one immutable captured member. The
                // native caller cannot substitute a completion-time graph address.
                let Some(member) = row.graph.initial_members().get(member_index).copied()
                else { return (STATUS_INVALID_HANDLE, 0, 0); };
                let bit = 1u16 << member_index;
                if row.released_members & bit != 0
                    || unsafe { exact_pool_identity_unlocked(inst, member_address, 1) }
                        != Some(member.allocation)
                {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                // A projected direct-I/O MDL is a registered physical owner, not
                // merely a pool block. Keep its registry identity until all
                // partial mappings/read leases have drained, then retire that
                // identity with this exact captured graph member.
                let registered_mdl = if member.roles.contains(GraphRoles::MDL) {
                    let Some(key) = hosted_mdl_key(domain, member_address) else {
                        return (STATUS_INVALID_HANDLE, 0, 0);
                    };
                    if unsafe { hosted_mdl_registry_mut().id_for(key) }.is_some() {
                        if let Err(error) = unsafe { hosted_mdl_registry_mut().can_free_key(key) } {
                            return (hosted_mdl_status(error).raw(), 0, 0);
                        }
                        Some(key)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if !unsafe { hosted_instance_pool_free_unlocked(inst, member_address) } {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                if let Some(key) = registered_mdl {
                    unsafe { hosted_mdl_registry_mut().free_key(key) }
                        .expect("captured MDL changed between exact pool and registry retirement");
                }
                // A definite refusal leaves the captured member pending for exact retry.
                row.released_members |= bit;
                if member.roles.contains(GraphRoles::IRP) {
                    ledger().release_hosted_caller_memory(ticket, row.allocation)
                        .expect("a retiring caller row owns the packet it just freed");
                }
                (STATUS_SUCCESS, 0, 0)
            } else if op == 10 {
                let Some(row) = caller_projections().iter_mut().find(|candidate| {
                    candidate.ticket == ticket && candidate.allocation.component_address == raw_irp
                }) else { return (STATUS_INVALID_HANDLE, 0, 0); };
                let Some(replacement) = row.replacement else { return (STATUS_INVALID_HANDLE, 0, 0); };
                if !row.terminal_started || row.replacement_released
                    || replacement.component_address != member_address
                    || unsafe { exact_pool_identity_unlocked(inst, member_address, 1) } != Some(replacement)
                {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                if !unsafe { hosted_instance_pool_free_unlocked(inst, member_address) } {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                // The local free is synchronous under the source and pool locks.
                row.replacement_released = true;
                (STATUS_SUCCESS, 0, 0)
            } else {
                let Some(row) = caller_projections().iter().find(|candidate| candidate.ticket == ticket)
                else { return (STATUS_INVALID_HANDLE, 0, 0); };
                if !row.terminal_started
                    || row.released_members != (1u16 << row.graph.initial_members().len()) - 1
                    || row.replacement.is_some() && !row.replacement_released
                {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                // Each op9 result settled under this lock with the exact captured
                // generation. The pool may have reused the source address meanwhile;
                // its current free-list state is no longer the old owner's proof.
                if ledger()
                    .finish_hosted_caller_retirement(ticket, row.allocation)
                    .is_err()
                {
                    return (STATUS_INVALID_HANDLE, 0, 0);
                }
                let row = caller_projections().iter_mut()
                    .find(|candidate| candidate.ticket == ticket)
                    .expect("finished caller IRP lost its root-side projection receipt");
                row.terminal_finished = true;
                (STATUS_SUCCESS, 0, 0)
            }
        }
        _ => (STATUS_INVALID_PARAMETER, 0, 0),
    }
}

/// Root IRQ entry: the broker first verifies its active dispatch cursor and retained row.
/// Recheck the physical target instance before entering the shared graph policy.
pub(super) fn projected_graph_control_irq(
    instance_index: usize,
    inst: DriverInstance,
    op: u64,
    component_address: u64,
    bytes: u64,
    stack_count: u64,
) -> (i32, u64, u64) {
    if instance(instance_index).is_none_or(|current|
        current.pml4 != inst.pml4 || current.exec_pool_va != inst.exec_pool_va
            || instance_domain_identity(current) != instance_domain_identity(inst))
    {
        return (STATUS_INVALID_HANDLE, 0, 0);
    }
    projected_graph_control_for_instance(instance_index, inst, op,
        component_address, bytes, stack_count)
}

/// Rows and heap bytes of the caller terminal ACK receipts for the periodic census. `None`
/// while another lane holds the ledger: a census must never wait on an ownership lock.
pub(super) fn caller_terminal_ack_census() -> Option<(usize, usize)> {
    LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).ok()?;
    let _guard = Guard;
    Some((caller_acks().len(), caller_acks().retained_bytes()))
}

pub(super) fn drain_caller_terminal_acks(instance_index: usize) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if caller_projections().iter().any(|row|
        row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)) {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    caller_acks().drain_owner(SourceIrpOwner::HostedCaller(instance_index));
    Ok(())
}

/// Admit only an op6-published caller packet. This obtains real source and device pins, but it
/// does not enqueue the packet or authorize a callback. The native StartIo adapter must recheck
/// the node phase while it owns the physical queue lock before its eventual local WDM commit.
pub(super) fn admit_projected_start_io_packet(
    instance_index: usize,
    inst: DriverInstance,
    observed: PendingStartIoNodeIdentity,
    dispatch_device: nt_io_manager::HostedDevicePointerRegistration,
) -> Result<StartIoAdmission, i32> {
    let _source_guard = lock();
    let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }
        .ok_or(STATUS_INVALID_HANDLE)?;
    let (generation, entry) = unsafe {
        projected_node(
            instance_index,
            observed.node,
            observed.canonical_irp_id,
            observed.raw_irp,
            HOSTED_IRP_DISPATCHING,
            Some(observed.generation),
        )
    }
    .ok_or(STATUS_INVALID_HANDLE)?;
    if generation != observed.generation
        || entry.source_ticket_id != observed.source.id.get()
        || entry.source_ticket_generation != observed.source.generation.get()
    {
        return Err(STATUS_INVALID_HANDLE);
    }
    let source = caller_projections()
        .iter()
        .find(|row| {
            row.node == observed.node
                && row.node_generation == observed.generation
                && row.canonical_irp_id == observed.canonical_irp_id
                && row.ticket == observed.source
                && row.allocation.component_address == observed.raw_irp
                && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
                && !row.terminal_started
        })
        .map(|row| row.allocation)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let mut physical = allocation_unlocked(
        instance_index,
        inst,
        source.component_address,
        source.bytes,
        source.stack_count,
    )
    .ok_or(STATUS_INVALID_HANDLE)?;
    physical.owner = SourceIrpOwner::HostedCaller(instance_index);
    if physical != source {
        return Err(STATUS_INVALID_HANDLE);
    }
    let registered = PendingStartIoQueueIdentity::new(observed, dispatch_device)
        .ok_or(STATUS_INVALID_HANDLE)?;
    StartIoAdmission::acquire_projected(
        io_manager_mut(),
        ledger(),
        source,
        registered,
        observed,
        dispatch_device,
    )
    .inspect(|_| unsafe { hosted_caller_pins::note(source.owner) })
    .map_err(|_| STATUS_INVALID_HANDLE)
}

/// Reconstruct the component's packet observation from the root-issued op6 row. The caller's
/// node address is only a selector; its ticket, generation and canonical ID come from this row
/// and are revalidated by `admit_projected_start_io_packet` before any queue effect.
pub(super) fn observed_projected_start_io_packet(
    instance_index: usize,
    node: u64,
    raw_irp: u64,
) -> Option<PendingStartIoNodeIdentity> {
    let _guard = lock();
    let row = caller_projections().iter().find(|row| {
        row.node == node
            && row.allocation.component_address == raw_irp
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            && !row.terminal_started
    })?;
    let (generation, entry) = unsafe {
        projected_node(
            instance_index,
            row.node,
            row.canonical_irp_id,
            raw_irp,
            HOSTED_IRP_DISPATCHING,
            Some(row.node_generation),
        )
    }?;
    if entry.source_ticket_id != row.ticket.id.get()
        || entry.source_ticket_generation != row.ticket.generation.get()
    {
        return None;
    }
    PendingStartIoNodeIdentity::new(
        node,
        generation,
        row.canonical_irp_id,
        raw_irp,
        row.ticket,
    )
}

/// Prove that a native lower-edge call still belongs to the exact active caller projection.
/// The op6 row and live node generation prevent a recycled raw IRP address from consuming a
/// staged provider terminal belonging to an earlier dispatch.
pub(super) fn active_caller_projection_matches(
    instance_index: usize,
    canonical_irp_id: u64,
    raw_irp: u64,
    expected_minor: u8,
) -> bool {
    let _guard = lock();
    let Some(row) = caller_projections().iter().find(|row| {
        row.canonical_irp_id == canonical_irp_id
            && row.allocation.component_address == raw_irp
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            && !row.terminal_started
    }) else {
        return false;
    };
    unsafe {
        projected_node(
            instance_index,
            row.node,
            canonical_irp_id,
            raw_irp,
            HOSTED_IRP_DISPATCHING,
            Some(row.node_generation),
        )
        .is_some_and(|(_, entry)| {
            entry.major == major::IRP_MJ_PNP
                && entry.minor == expected_minor
                && entry.source_ticket_id == row.ticket.id.get()
                && entry.source_ticket_generation == row.ticket.generation.get()
        })
    }
}

/// Resolve the exact canonical outer IRP while its source packet is still in the
/// caller's entered dispatch. A raw IRP address or FileId alone cannot identify
/// this owner after node or pool reuse.
pub(super) fn active_caller_file_lifecycle_outer(
    instance_index: usize,
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
    major: u8,
    file: nt_io_manager::FileId,
) -> Option<nt_io_manager::IrpId> {
    if !matches!(major, major::IRP_MJ_CREATE | major::IRP_MJ_CLEANUP | major::IRP_MJ_CLOSE)
        || allocation.owner != SourceIrpOwner::HostedCaller(instance_index)
    {
        return None;
    }
    let _guard = lock();
    let row = caller_projections().iter().find(|row| {
        row.ticket == ticket && row.allocation == allocation && !row.terminal_started
    })?;
    let (_, entry) = unsafe {
        projected_node(
            instance_index,
            row.node,
            row.canonical_irp_id,
            allocation.component_address,
            HOSTED_IRP_DISPATCHING,
            Some(row.node_generation),
        )
    }?;
    if entry.major != major
        || entry.canonical_file_id != file.0
        || entry.source_ticket_id != ticket.id.get()
        || entry.source_ticket_generation != ticket.generation.get()
        || entry.completion.completed().is_some()
    {
        return None;
    }
    Some(nt_io_manager::IrpId(row.canonical_irp_id))
}

/// Bind a nested internal-control lower call to the exact FSD caller packet currently inside
/// its class MajorFunction. The canonical id, op6 ticket, pending-node generation and raw IRP
/// must all match; a same-shaped packet at a recycled address cannot borrow this authority.
pub(super) fn active_caller_internal_control_matches(
    instance_index: usize,
    canonical_irp_id: u64,
    raw_irp: u64,
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
) -> bool {
    let _guard = lock();
    let Some(row) = caller_projections().iter().find(|row| {
        row.canonical_irp_id == canonical_irp_id
            && row.allocation.component_address == raw_irp
            && row.allocation == allocation
            && row.ticket == ticket
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            && !row.terminal_started
    }) else {
        return false;
    };
    unsafe {
        projected_node(
            instance_index,
            row.node,
            canonical_irp_id,
            raw_irp,
            HOSTED_IRP_DISPATCHING,
            Some(row.node_generation),
        )
        .is_some_and(|(_, entry)| {
            entry.major == major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                && entry.control_method == nt_io_abi::ioctl::METHOD_NEITHER as u8
                && entry.source_ticket_id == ticket.id.get()
                && entry.source_ticket_generation == ticket.generation.get()
                && entry.completion.completed().is_none()
        })
    }
}

/// Final physical node check for the StartIo queue commit. The caller already owns the exact
/// source pin and hosted pool guard; no source-ledger lock may be taken in this order.
pub(super) unsafe fn projected_start_io_node_matches_locked(
    instance_index: usize,
    observed: PendingStartIoNodeIdentity,
    terminal_ready: bool,
) -> bool {
    let kinds: &[u64] = if terminal_ready {
        &[HOSTED_IRP_READY, HOSTED_IRP_PUBLISHED]
    } else {
        &[HOSTED_IRP_DISPATCHING]
    };
    kinds.iter().any(|&kind| projected_node(
        instance_index, observed.node, observed.canonical_irp_id, observed.raw_irp,
        kind, Some(observed.generation),
    ).is_some_and(|(_, entry)| {
        entry.source_ticket_id == observed.source.id.get()
            && entry.source_ticket_generation == observed.source.generation.get()
            && (!terminal_ready || entry.completion.completed().is_some())
    }))
}

/// A linked packet may be selected only while its exact caller node is still dispatching or
/// pending. READY/COMPLETED means another path ended this source before WDM dequeue.
pub(super) unsafe fn projected_start_io_queued_node_matches_locked(
    instance_index: usize,
    observed: PendingStartIoNodeIdentity,
) -> bool {
    [HOSTED_IRP_DISPATCHING, HOSTED_IRP_PENDING].iter().any(|&kind| {
        projected_node(instance_index, observed.node, observed.canonical_irp_id,
            observed.raw_irp, kind, Some(observed.generation))
            .is_some_and(|(_, entry)| {
                entry.source_ticket_id == observed.source.id.get()
                    && entry.source_ticket_generation == observed.source.generation.get()
                    && entry.completion.completed().is_none()
            })
    })
}

/// A current packet may be withdrawn by Next before terminal completion. Its retained source
/// pin keeps the physical allocation alive; the exact pending generation is still checked under
/// the caller's FIRST→source→pool lock chain.
pub(super) unsafe fn projected_start_io_live_node_matches_locked(
    instance_index: usize,
    observed: PendingStartIoNodeIdentity,
) -> bool {
    [HOSTED_IRP_DISPATCHING, HOSTED_IRP_PENDING].iter().any(|&kind| {
        projected_node(instance_index, observed.node, observed.canonical_irp_id,
            observed.raw_irp, kind, Some(observed.generation))
            .is_some_and(|(_, entry)| {
                entry.source_ticket_id == observed.source.id.get()
                    && entry.source_ticket_generation == observed.source.generation.get()
                    && entry.completion.completed().is_none()
            })
    })
}

pub(super) unsafe fn projected_start_io_copying_node_matches_locked(
    instance_index: usize,
    observed: PendingStartIoNodeIdentity,
) -> bool {
    projected_node(instance_index, observed.node, observed.canonical_irp_id,
        observed.raw_irp, HOSTED_IRP_COPYING, Some(observed.generation))
        .is_some_and(|(_, entry)| {
            entry.source_ticket_id == observed.source.id.get()
                && entry.source_ticket_generation == observed.source.generation.get()
                && entry.completion.completed().is_some()
        })
}

pub(super) fn projected_start_io_terminal_ready(
    instance_index: usize,
    observed: PendingStartIoNodeIdentity,
) -> bool {
    let _guard = lock();
    caller_projections().iter().any(|row| {
        row.node == observed.node
            && row.node_generation == observed.generation
            && row.canonical_irp_id == observed.canonical_irp_id
            && row.ticket == observed.source
            && row.allocation.component_address == observed.raw_irp
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            && !row.terminal_started
    }) && unsafe { projected_start_io_node_matches_locked(instance_index, observed, true) }
}

/// Checked no-effect release. A failed device release leaves the source pin held; callers retain
/// both values and retry only this local release, never a WDM queue effect or foreign Reply.
pub(super) fn release_projected_start_io_packet(
    registration: nt_io_manager::HostedDevicePointerRegistration,
    identity: SourceIrpForwardIdentity,
    device: &mut nt_io_manager::HostedDeviceProjectionReference,
    source: &mut nt_io_manager::start_io_native_owner::StartIoSourcePin,
) -> Result<(), i32> {
    let _guard = lock();
    if device.registration() != registration
        || source.identity() != identity
        || !ledger().admits_forward(identity.ticket(), identity.allocation())
    {
        return Err(STATUS_INVALID_HANDLE);
    }
    if device.is_held() {
        device.release(io_manager_mut()).map_err(|status| status.raw())?;
    }
    source.release(ledger()).map_err(|_| STATUS_INVALID_HANDLE)
}

pub(super) fn pin(
    instance_index: usize,
    domain: HostedDomainIdentity,
    component_address: u64,
) -> Option<(SourceIrpTicket, SourceIrpAllocation)> {
    let inst = instance(instance_index)?;
    if instance_domain_identity(inst)? != domain {
        return None;
    }
    let _guard = lock();
    let (ticket, owner) = ledger()
        .pin_hosted_forward(instance_index, domain, component_address)
        .ok()?;
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        let _ = ledger().unpin(ticket);
        return None;
    };
    let mut current = allocation_unlocked(
        instance_index,
        inst,
        component_address,
        owner.bytes,
        owner.stack_count,
    );
    if let Some(allocation) = current.as_mut() {
        allocation.owner = owner.owner;
    }
    if current != Some(owner) {
        let _ = ledger().unpin(ticket);
        return None;
    }
    match auxiliary().snapshot(ticket, owner) {
        Ok((auxiliary, phase))
            if phase == SourceIrpAuxiliaryPhase::Protected
                && unsafe {
                    auxiliary_matches_unlocked(instance_index, inst, auxiliary, phase)
                } => {}
        Err(SourceIrpAuxiliaryError::NotFound) => {}
        _ => {
            let _ = ledger().unpin(ticket);
            return None;
        }
    }
    unsafe { hosted_caller_pins::note(owner.owner) };
    Some((ticket, owner))
}

/// Return only the Protected auxiliary of an exact pinned hosted source IRP.
/// The caller retains the pin and must recheck this receipt before source
/// copyback; neither an address nor the packet's current pointers confer
/// authority after the provider has entered.
/// The memory a fileless READ of this pinned source fills.
pub(super) fn device_transfer_buffers(
    instance_index: usize,
    owner: SourceIrpAllocation,
    ticket: SourceIrpTicket,
    kind: DeviceTransferKind,
    length: u32,
) -> Option<SourceDeviceTransferBuffers> {
    let _guard = lock();
    let inst = instance(instance_index)?;
    let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va)? };
    unsafe { device_transfer_buffers_unlocked(instance_index, inst, owner, ticket, kind, length) }
}

/// A packet from `IoBuildSynchronousFsdRequest` has the memory it was published with. The I/O
/// manager does not track one from `IoBuildAsynchronousFsdRequest`: it names its own buffers, which
/// its driver keeps until its completion routine ran. One the driver was sent has what root
/// projected with it: its buffer is in the driver's pool until root's dispatch ends.
unsafe fn device_transfer_buffers_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    owner: SourceIrpAllocation,
    ticket: SourceIrpTicket,
    kind: DeviceTransferKind,
    length: u32,
) -> Option<SourceDeviceTransferBuffers> {
    if instance_domain_identity(inst) != Some(owner.domain)
        || !ledger().matches(owner.owner, owner, ticket)
        || !ledger().admits_forward(ticket, owner)
    {
        return None;
    }
    let mut current = allocation_unlocked(
        instance_index, inst, owner.component_address, owner.bytes, owner.stack_count,
    );
    if let Some(current) = current.as_mut() { current.owner = owner.owner; }
    if current != Some(owner) { return None; }
    match owner.owner {
        SourceIrpOwner::HostedDriver(index) if index == instance_index => {
            match auxiliary().snapshot(ticket, owner) {
                Ok((auxiliary, phase)) => (phase == SourceIrpAuxiliaryPhase::Protected
                    && auxiliary_matches_unlocked(instance_index, inst, auxiliary, phase))
                    .then(|| SourceDeviceTransferBuffers::built(auxiliary)).flatten(),
                Err(SourceIrpAuxiliaryError::NotFound) =>
                    packet_transfer_buffers_unlocked(inst, owner, ticket, kind, length),
                Err(_) => None,
            }
        }
        SourceIrpOwner::HostedCaller(index) if index == instance_index =>
            packet_transfer_buffers_unlocked(inst, owner, ticket, kind, length),
        _ => None,
    }
}

/// The buffers that the packet itself names, in the driver's pool.
unsafe fn packet_transfer_buffers_unlocked(
    inst: DriverInstance,
    owner: SourceIrpAllocation,
    ticket: SourceIrpTicket,
    kind: DeviceTransferKind,
    length: u32,
) -> Option<SourceDeviceTransferBuffers> {
    if !kind.has_data() {
        return Some(SourceDeviceTransferBuffers {
            source: owner, ticket, memory: None, system_buffer: None, mdl: None, completion: None,
        });
    }
    let irp = hosted_pool_allocation_exec_va(
        inst.exec_pool_va, owner.component_address, owner.bytes,
    )?;
    let system_address = system_buffer_of(
        read_unaligned((irp + 0x10) as *const u32), read_unaligned((irp + 0x18) as *const u64),
    );
    let mdl_address = read_unaligned((irp + 0x08) as *const u64);
    let bytes = u64::from(length);
    let system_buffer = if system_address != 0 {
        Some(exact_pool_identity_unlocked(inst, system_address, bytes)?)
    } else {
        None
    };
    let (mdl, address) = if mdl_address != 0 {
        let (mdl, virtual_address) =
            mdl_identity_unlocked(inst, owner.domain, mdl_address, length)?;
        (Some(mdl), virtual_address)
    } else {
        (None, read_unaligned((irp + 0x70) as *const u64))
    };
    // A buffered WRITE was copied when its packet was built.
    let memory = if kind == DeviceTransferKind::Write && system_buffer.is_some() {
        None
    } else {
        Some(SourceMemoryIdentity::Pool {
            allocation: pool_range_identity_unlocked(inst, address, bytes)?,
            component_address: address,
            bytes,
        })
    };
    Some(SourceDeviceTransferBuffers {
        source: owner,
        ticket,
        memory,
        system_buffer,
        mdl,
        completion: None,
    })
}

/// Where the executive reaches the data of a captured transfer, after its whole buffer graph was
/// found unchanged.
unsafe fn device_transfer_data_unlocked(
    instance_index: usize,
    inst: DriverInstance,
    captured: SourceDeviceTransfer,
) -> Option<u64> {
    let buffers = device_transfer_buffers_unlocked(
        instance_index, inst, captured.source, captured.ticket, captured.kind, captured.length,
    )?;
    if buffers != captured.buffers {
        return None;
    }
    if let Some(mdl) = buffers.mdl {
        let (current, virtual_address) = mdl_identity_unlocked(
            inst, captured.source.domain, mdl.pool.component_address, captured.length,
        )?;
        if current != mdl || Some(virtual_address) != buffers.memory.map(memory_component_address) {
            return None;
        }
    }
    let pool_address = |component_address: u64|
        inst.exec_pool_va.checked_add(component_address.checked_sub(FSD_POOL_VADDR)?);
    if let Some(system) = buffers.system_buffer {
        if pool_range_identity_unlocked(
            inst, system.component_address, u64::from(captured.length),
        ) != Some(system) {
            return None;
        }
        return pool_address(system.component_address);
    }
    match buffers.memory? {
        SourceMemoryIdentity::Pool { component_address, .. } => pool_address(component_address),
        SourceMemoryIdentity::MappedRange { exec_address, .. } => Some(exec_address),
    }
}

/// Copy the bytes that a captured WRITE gives to the lower driver.
pub(super) fn copy_device_transfer_input(
    instance_index: usize,
    captured: SourceDeviceTransfer,
    input: &mut [u8],
) -> bool {
    if input.len() != captured.input_length() as usize { return false; }
    if input.is_empty() { return true; }
    let copied = (|| {
        let _guard = lock();
        let inst = instance(instance_index)?;
        let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va)? };
        unsafe {
            let data = device_transfer_data_unlocked(instance_index, inst, captured)?;
            core::ptr::copy(data as *const u8, input.as_mut_ptr(), input.len());
        }
        Some(())
    })();
    copied.is_some()
}

/// Publish a terminal fileless transfer into the source's retained packet, and what a READ
/// returned into its buffer graph. The source-local IoCompleteRequest later copies buffered
/// output to the caller and signals its IOSB/event. No provider result is synthesized here.
pub(super) fn publish_device_transfer_result(
    instance_index: usize,
    captured: SourceDeviceTransfer,
    status: i32,
    information: u64,
    output: &[u8],
) -> bool {
    if output.len() != captured.output_length() as usize
        || captured.length != 0 && information > u64::from(captured.length)
    {
        return false;
    }
    let published = (|| {
        let _guard = lock();
        let inst = instance(instance_index)?;
        let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va)? };
        let data = if captured.length == 0 {
            let buffers = unsafe { device_transfer_buffers_unlocked(
                instance_index, inst, captured.source, captured.ticket, captured.kind, 0,
            )? };
            if buffers != captured.buffers { return None; }
            None
        } else {
            Some(unsafe { device_transfer_data_unlocked(instance_index, inst, captured)? })
        };
        let irp = unsafe { hosted_pool_allocation_exec_va(
            inst.exec_pool_va, captured.source.component_address, captured.source.bytes,
        )? };
        unsafe {
            if let Some(data) = data.filter(|_| !output.is_empty()) {
                core::ptr::copy(output.as_ptr(), data as *mut u8, information as usize);
            }
            write_unaligned((irp + WDM_X64_IRP_IO_STATUS_STATUS_OFFSET) as *mut i32, status);
            write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64,
                information);
        }
        Some(())
    })();
    published.is_some() && arm_deferred_free(captured.ticket)
}

pub(super) fn pin_scsi(
    instance_index: usize,
    domain: HostedDomainIdentity,
    component_address: u64,
) -> Option<(SourceIrpTicket, SourceIrpUseTicket, SourceIrpAllocation)> {
    let inst = instance(instance_index)?;
    if instance_domain_identity(inst)? != domain { return None; }
    let _guard = lock();
    let (ticket, owner) = ledger().registered(
        SourceIrpOwner::HostedDriver(instance_index), domain, component_address,
    )?;
    let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va)? };
    let mut current = allocation_unlocked(
        instance_index, inst, component_address, owner.bytes, owner.stack_count,
    );
    if let Some(allocation) = current.as_mut() { allocation.owner = owner.owner; }
    if current != Some(owner) { return None; }
    match auxiliary().snapshot(ticket, owner) {
        Ok((auxiliary, phase))
            if phase == SourceIrpAuxiliaryPhase::Protected
                && unsafe { auxiliary_matches_unlocked(instance_index, inst, auxiliary, phase) } => {}
        Err(SourceIrpAuxiliaryError::NotFound) => {}
        _ => return None,
    }
    let use_ticket = ledger().pin_scsi_use(ticket, owner).ok()?;
    Some((ticket, use_ticket, owner))
}

/// Whether the driver's block at `component_address` is still the one that root recorded.
/// Needs no pool lock.
unsafe fn known_unlocked(inst: DriverInstance, component_address: u64, generation: u64) -> bool {
    hosted_pool_arena(inst.exec_pool_va).known_generation(component_address) == Some(generation)
}

/// Whether the pinned request is intact and may be forwarded or completed. Root has records of
/// every block involved, so a stopped thread of the driver that holds its pool lock cannot make
/// an intact request look like one that is gone.
pub(super) fn matches(
    instance_index: usize,
    owner: SourceIrpAllocation,
    ticket: SourceIrpTicket,
) -> bool {
    let _guard = lock();
    if !matches!(
        owner.owner,
        SourceIrpOwner::HostedDriver(instance) | SourceIrpOwner::HostedCaller(instance)
            if instance == instance_index
    ) || !ledger().matches(owner.owner, owner, ticket)
        || !ledger().admits_forward(ticket, owner)
    {
        return false;
    }
    let Some(inst) = instance(instance_index) else {
        return false;
    };
    if !unsafe { known_unlocked(inst, owner.component_address, owner.pool_generation) } {
        return false;
    }
    let mut current = allocation_unlocked(
        instance_index,
        inst,
        owner.component_address,
        owner.bytes,
        owner.stack_count,
    );
    if let Some(allocation) = current.as_mut() {
        allocation.owner = owner.owner;
    }
    if current != Some(owner) {
        return false;
    }
    match auxiliary().snapshot(ticket, owner) {
        Ok((auxiliary, phase)) => unsafe {
            auxiliary.pool_blocks(phase).all(|block| {
                known_unlocked(inst, block.component_address, block.pool_generation)
            }) && auxiliary_matches_unlocked(instance_index, inst, auxiliary, phase)
        },
        Err(SourceIrpAuxiliaryError::NotFound) => true,
        Err(_) => false,
    }
}

fn partial_source_in_flight_unlocked(
    instance_index: usize,
    domain: HostedDomainIdentity,
    source_mdl: u64,
) -> bool {
    let Some(source_key) = hosted_mdl_key(domain, source_mdl) else {
        return false;
    };
    scsi_children().protects_partial_source_in_flight(
        SourceIrpOwner::HostedDriver(instance_index), domain, |target_mdl| {
            hosted_mdl_key(domain, target_mdl).is_some_and(|target_key| unsafe {
                hosted_mdl_registry_mut().is_partial_target_of(source_key, target_key)
            })
        },
    )
}

/// A source may be unlocked by its terminal completion callback, but not while
/// a partial target still owns a pending or uncertain provider effect.
pub(super) fn partial_source_retirement_allowed(
    instance_index: usize,
    domain: HostedDomainIdentity,
    source_mdl: u64,
) -> bool {
    let _guard = lock();
    !partial_source_in_flight_unlocked(instance_index, domain, source_mdl)
}

pub(super) fn mdl_release_allowed(
    instance_index: usize,
    domain: HostedDomainIdentity,
    mdl: u64,
) -> bool {
    let Some(inst) = instance(instance_index) else { return false; };
    if instance_domain_identity(inst) != Some(domain) { return false; }
    let _guard = lock();
    !unsafe { caller_graph_protects_current_member_unlocked(inst, domain, mdl) }
        && !auxiliary().protected_pool_child(SourceIrpOwner::HostedDriver(instance_index), domain, mdl)
        && !scsi_children().protects_mdl(SourceIrpOwner::HostedDriver(instance_index), domain, mdl)
        && !partial_source_in_flight_unlocked(instance_index, domain, mdl)
}

pub(super) fn unpin(ticket: SourceIrpTicket) -> bool {
    let _guard = lock();
    ledger().unpin(ticket).is_ok()
}

pub(super) fn abandon_scsi_use(
    use_ticket: SourceIrpUseTicket, allocation: SourceIrpAllocation,
) -> bool {
    let _guard = lock();
    ledger().abandon_scsi_use(use_ticket, allocation).is_ok()
}

pub(super) fn arm_scsi_deferred_free(
    use_ticket: SourceIrpUseTicket, allocation: SourceIrpAllocation,
) -> bool {
    let _guard = lock();
    ledger().arm_scsi_deferred_free(use_ticket, allocation).is_ok()
}

pub(super) fn complete_scsi_use(
    use_ticket: SourceIrpUseTicket, allocation: SourceIrpAllocation,
) -> bool {
    let SourceIrpOwner::HostedDriver(index) = allocation.owner else { return false; };
    let Some(inst) = instance(index) else { return false; };
    if instance_domain_identity(inst) != Some(allocation.domain) { return false; }
    let _guard = lock();
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return false;
    };
    (unsafe { scsi_registered_pool_matches_unlocked(inst, allocation) })
        && ledger().complete_scsi_use(use_ticket, allocation).is_ok()
}

unsafe fn caller_terminal_ready_unlocked(ticket: SourceIrpTicket, allocation: SourceIrpAllocation) -> bool {
    let SourceIrpOwner::HostedCaller(instance_index) = allocation.owner else { return false; };
    let Some(inst) = instance(instance_index) else { return false; };
    if instance_domain_identity(inst) != Some(allocation.domain) { return false; }
    let mut current = allocation_unlocked(instance_index, inst, allocation.component_address,
        allocation.bytes, allocation.stack_count);
    if let Some(current) = current.as_mut() { current.owner = allocation.owner; }
    if current != Some(allocation) { return false; }
    let Some((node, canonical_irp_id, node_generation)) = caller_projections().iter()
        .find(|row| row.ticket == ticket && row.allocation == allocation)
        .map(|row| (row.node, row.canonical_irp_id, row.node_generation))
    else { return false; };
    if !ledger().admits_forward(ticket, allocation) { return false; }
    [HOSTED_IRP_COMPLETED_DISPATCH, HOSTED_IRP_COMPLETED_CANCEL, HOSTED_IRP_READY,
        HOSTED_IRP_PUBLISHED, HOSTED_IRP_COPYING, HOSTED_IRP_CONSUMING].iter().any(|kind| {
        projected_node(instance_index, node, canonical_irp_id,
            allocation.component_address, *kind, Some(node_generation))
            .is_some_and(|(_, entry)| entry.source_ticket_id == ticket.id.get()
                && entry.source_ticket_generation == ticket.generation.get()
                && entry.completion.completed().is_some())
    })
}

pub(super) fn caller_terminal_ready(ticket: SourceIrpTicket, allocation: SourceIrpAllocation) -> bool {
    let _guard = lock();
    let SourceIrpOwner::HostedCaller(index) = allocation.owner else { return false; };
    let Some(inst) = instance(index) else { return false; };
    if instance_domain_identity(inst) != Some(allocation.domain) { return false; }
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else { return false; };
    unsafe { caller_terminal_ready_unlocked(ticket, allocation) }
}

/// Read a later terminal from the exact op6 packet while its source and physical
/// pool are locked. A raw IRP or ticket supplied by the worker is only a lookup
/// claim; the retained projection and current allocation must still agree.
pub(super) fn verify_projected_irq_terminal(
    instance_index: usize,
    inst: DriverInstance,
    node: u64,
    canonical_irp_id: u64,
    raw_irp: u64,
    ticket_id: u64,
    ticket_generation: u64,
) -> Option<(u32, u64)> {
    let current = instance(instance_index)?;
    let domain = instance_domain_identity(inst)?;
    if current.pml4 != inst.pml4 || current.exec_pool_va != inst.exec_pool_va
        || instance_domain_identity(current) != Some(domain)
    {
        return None;
    }
    let ticket = SourceIrpTicket::new(domain, ticket_id, ticket_generation)?;
    let _guard = lock();
    let (allocation, node_generation) = caller_projections().iter()
        .find(|row| row.ticket == ticket
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
            && row.allocation.domain == domain
            && row.node == node && row.canonical_irp_id == canonical_irp_id
            && row.allocation.component_address == raw_irp)
        .map(|row| (row.allocation, row.node_generation))?;
    let _pool_guard = unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }?;
    if !unsafe { caller_terminal_ready_unlocked(ticket, allocation) } {
        return None;
    }
    for kind in [HOSTED_IRP_COMPLETED_DISPATCH, HOSTED_IRP_COMPLETED_CANCEL,
        HOSTED_IRP_READY, HOSTED_IRP_PUBLISHED, HOSTED_IRP_COPYING, HOSTED_IRP_CONSUMING]
    {
        let Some((_, entry)) = (unsafe { projected_node(instance_index, node,
            canonical_irp_id, raw_irp, kind, Some(node_generation)) }) else {
            continue;
        };
        if entry.source_ticket_id == ticket_id
            && entry.source_ticket_generation == ticket_generation
        {
            let completion = entry.completion.completed()?;
            return Some((completion.status, completion.information));
        }
    }
    None
}

/// Keep the original canonical consumer out of graph retirement while a forwarding owner is live.
pub(super) fn caller_completion_publishable(
    instance_index: usize, node: u64, node_generation: u64, canonical_irp_id: u64,
    raw_irp: u64, ticket_id: u64, ticket_generation: u64,
) -> bool {
    // First packet publication and callback-return ACK use FIRST before the source and pool
    // locks. A READY claim remains component-owned while this exact terminal observation runs.
    let _first_packet_guard = hosted_start_io::lock_first_packets();
    let _guard = lock();
    let Some(inst) = instance(instance_index) else { return false; };
    let Some(domain) = instance_domain_identity(inst) else { return false; };
    if ticket_id == 0 && ticket_generation == 0 {
        return !caller_projections().iter().any(|row|
            row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index)
                && row.allocation.domain == domain
                && (row.node == node || row.holds_packet(raw_irp)));
    }
    let Some(ticket) = SourceIrpTicket::new(domain, ticket_id, ticket_generation) else { return false; };
    let Some(row_allocation) = caller_projections().iter().find(|row|
        row.ticket == ticket && row.node == node && row.node_generation == node_generation
            && row.canonical_irp_id == canonical_irp_id && row.allocation.component_address == raw_irp
            && row.allocation.owner == SourceIrpOwner::HostedCaller(instance_index))
        .map(|row| row.allocation)
    else { return false; };
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return false;
    };
    let valid_ready = unsafe {
        projected_node(instance_index, node, canonical_irp_id, raw_irp,
            HOSTED_IRP_COPYING, Some(node_generation))
    }.is_some_and(|(_, entry)| {
        entry.source_ticket_id == ticket_id
            && entry.source_ticket_generation == ticket_generation
            && entry.completion.completed().is_some()
    });
    if !valid_ready || !unsafe { caller_terminal_ready_unlocked(ticket, row_allocation) } {
        return false;
    }
    let Some(observed) = PendingStartIoNodeIdentity::new(
        node, node_generation, canonical_irp_id, raw_irp, ticket,
    ) else { return false; };
    // An active DriverStartIo callback retains its only physical source guard. The exact
    // completion remains READY and the next poll retries after callback-return ACK.
    let queued = match hosted_start_io::settle_queued_terminal_locked(
        ledger(), instance_index, inst, observed,
    ) {
        Ok(queued) => queued,
        Err(_) => return false,
    };
    if !queued && hosted_start_io::observe_terminal_before_retirement(ledger(), observed).is_err() {
        return false;
    }
    ledger().retirement_ready(ticket, row_allocation).is_ok()
}

/// The pool lock is acquired before releasing any pin. A lock refusal has no ownership effect.
/// Driver free is local under both locks; any failure after the final claim is nonreplayable.
pub(super) fn release_pending_terminal(ticket: SourceIrpTicket, allocation: SourceIrpAllocation) -> bool {
    release_terminal_with_mode(ticket, allocation, false)
}

/// #426 phase-2 release requires the independently recorded native source
/// terminal. A driver free request retires exact pool storage; a completed
/// no-free source only drops its forward pin/arm; a caller projection keeps its
/// original packet while releasing the terminal pin.
pub(super) fn release_forward_terminal(
    ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
) -> bool {
    release_terminal_with_mode(ticket, allocation, true)
}

fn release_terminal_with_mode(
    ticket: SourceIrpTicket, allocation: SourceIrpAllocation,
    forward_terminal: bool,
) -> bool {
    let mut release = None;
    let mut post_commit_fault = None;
    let completed = release_pending_terminal_inner(
        ticket, allocation, forward_terminal, &mut release, &mut post_commit_fault,
    );
    if let Some(operation) = post_commit_fault {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, operation,
             allocation.component_address, ticket.id.get()]); }
    }
    if let Some(owner) = release {
        release_current_requestor(allocation.component_address, owner);
    }
    completed
}

fn release_pending_terminal_inner(
    ticket: SourceIrpTicket,
    allocation: SourceIrpAllocation,
    forward_terminal: bool,
    release: &mut Option<RequestorRelease>,
    post_commit_fault: &mut Option<u64>,
) -> bool {
    let _guard = lock();
    let index = match allocation.owner {
        SourceIrpOwner::HostedDriver(index) | SourceIrpOwner::HostedCaller(index) => index,
        SourceIrpOwner::Win32k => return false,
    };
    let Some(inst) = instance(index) else { return false; };
    if instance_domain_identity(inst) != Some(allocation.domain) { return false; }
    let Ok(_projection_guard) = hosted_device_allocations::generic_free_admission(
        inst, allocation.component_address,
    ) else { return false; };
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else { return false; };
    let mut current = allocation_unlocked(index, inst, allocation.component_address,
        allocation.bytes, allocation.stack_count);
    if let Some(current) = current.as_mut() { current.owner = allocation.owner; }
    if current != Some(allocation) { return false; }
    if matches!(allocation.owner, SourceIrpOwner::HostedCaller(_)) {
        if !unsafe { caller_terminal_ready_unlocked(ticket, allocation) } { return false; }
        return ledger().release_hosted_caller_terminal_pin(ticket, allocation).is_ok();
    }
    if !auxiliary_retirement_ready(ticket, allocation) { return false; }
    match auxiliary().snapshot(ticket, allocation) {
        Ok((owner, phase)) if unsafe { auxiliary_matches_unlocked(index, inst, owner, phase) } => {}
        Err(SourceIrpAuxiliaryError::NotFound) => {}
        _ => return false,
    }
    if forward_terminal || ledger().driver_kept_irp(ticket) {
        match ledger().finish_driver_forward_after_terminal(ticket, allocation) {
            Ok(SourceIrpForwardTerminalRelease::KeepAllocation) => return true,
            Ok(SourceIrpForwardTerminalRelease::RetireAllocation) => {}
            _ => return false,
        }
    } else {
        match ledger().begin_deferred_driver_retirement(ticket, allocation) {
            Ok(SourceIrpRetirement::Deferred(_)) => return true,
            Ok(SourceIrpRetirement::Retired(exact)) if exact == ticket => {}
            _ => return false,
        }
    }
    let retired = unsafe { hosted_instance_pool_free_unlocked(inst, allocation.component_address) }
        && ledger().retire(ticket, allocation).is_ok();
    if !retired {
        *post_commit_fault = Some(2);
        return false;
    }
    match auxiliary().retire(ticket, allocation) {
        Ok(_) | Err(SourceIrpAuxiliaryError::NotFound) => {}
        Err(_) => {
            *post_commit_fault = Some(6);
            return false;
        }
    }
    match take_retired_requestor(ticket, allocation) {
        Ok(current) => *release = current,
        Err(_) => {
            *post_commit_fault = Some(BIND_REQUESTOR);
            return false;
        }
    }
    true
}

/// Consume one exact SCSI use after source completion and provider ACK. A
/// concurrent newer use retains its own pin; only the final use may free the
/// registered physical allocation.
pub(super) fn release_pending_scsi_terminal(
    use_ticket: SourceIrpUseTicket, allocation: SourceIrpAllocation,
) -> bool {
    let mut release = None;
    let mut post_commit_fault = None;
    let completed = release_pending_scsi_terminal_inner(
        use_ticket, allocation, &mut release, &mut post_commit_fault,
    );
    if let Some(operation) = post_commit_fault {
        unsafe { crate::provider_bugcheck::report(0xc4,
            [FSD_SERVICE_SOURCE_IRP_LABEL, operation,
             allocation.component_address, use_ticket.registration().id.get()]); }
    }
    if let Some(owner) = release {
        release_current_requestor(allocation.component_address, owner);
    }
    completed
}

fn release_pending_scsi_terminal_inner(
    use_ticket: SourceIrpUseTicket,
    allocation: SourceIrpAllocation,
    release: &mut Option<RequestorRelease>,
    post_commit_fault: &mut Option<u64>,
) -> bool {
    let SourceIrpOwner::HostedDriver(index) = allocation.owner else { return false; };
    let ticket = use_ticket.registration();
    let _guard = lock();
    let Some(inst) = instance(index) else { return false; };
    if instance_domain_identity(inst) != Some(allocation.domain) { return false; }
    let Ok(_projection_guard) = hosted_device_allocations::generic_free_admission(
        inst, allocation.component_address,
    ) else { return false; };
    let Some(_pool_guard) = (unsafe { hosted_instance_pool_lock(inst.exec_pool_va) }) else {
        return false;
    };
    if !unsafe { scsi_registered_pool_matches_unlocked(inst, allocation) } { return false; }
    if !auxiliary_retirement_ready(ticket, allocation) { return false; }
    match auxiliary().snapshot(ticket, allocation) {
        Ok((owner, phase)) if unsafe { auxiliary_matches_unlocked(index, inst, owner, phase) } => {}
        Err(SourceIrpAuxiliaryError::NotFound) => {}
        _ => return false,
    }
    match ledger().begin_deferred_scsi_retirement(use_ticket, allocation) {
        Ok(SourceIrpRetirement::Deferred(_)) => return true,
        Ok(SourceIrpRetirement::Retired(exact)) if exact == ticket => {}
        _ => return false,
    }
    let retired = unsafe { hosted_instance_pool_free_unlocked(inst, allocation.component_address) }
        && ledger().retire(ticket, allocation).is_ok();
    if !retired {
        *post_commit_fault = Some(2);
        return false;
    }
    match auxiliary().retire(ticket, allocation) {
        Ok(_) | Err(SourceIrpAuxiliaryError::NotFound) => {}
        Err(_) => {
            *post_commit_fault = Some(6);
            return false;
        }
    }
    match take_retired_requestor(ticket, allocation) {
        Ok(current) => *release = current,
        Err(_) => {
            *post_commit_fault = Some(BIND_REQUESTOR);
            return false;
        }
    }
    true
}

/// The driver has finished with a completed forward: it freed the IRP, or it uses it again.
pub(super) fn driver_finished(ticket: SourceIrpTicket) -> bool {
    let _guard = lock();
    ledger().deferred_free_requested(ticket) || ledger().driver_kept_irp(ticket)
}

pub(super) fn arm_deferred_free(ticket: SourceIrpTicket) -> bool {
    let _guard = lock();
    ledger().arm_deferred_free(ticket).is_ok()
}

pub(super) fn deferred_free_requested(ticket: SourceIrpTicket) -> bool {
    let _guard = lock();
    ledger().deferred_free_requested(ticket)
}

pub(super) fn live_for_instance(instance_index: usize, domain: HostedDomainIdentity) -> usize {
    let _guard = lock();
    ledger().live_for_owner(SourceIrpOwner::HostedDriver(instance_index), domain)
}
