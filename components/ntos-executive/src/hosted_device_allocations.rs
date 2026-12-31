//! Physical allocation ownership for hosted-pool Device projections, independent of IoManager.
use super::*;
use nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity;
use nt_io_manager::{
    HostedDevicePointerRegistration, ProjectionAllocationLedger, ProjectionAllocationOwner,
};

#[path = "hosted_dma_adapter_pair.rs"]
mod dma_adapter_pair;
#[path = "hosted_dma_private_graph.rs"]
mod dma_private_graph;
#[path = "hosted_dma_owned_sg_alias.rs"]
pub(crate) mod dma_owned_sg_alias;
pub(super) use dma_private_graph::Kind as DmaPrivateKind;
pub(super) use dma_private_graph::DmaPrivateMappingId;
use dma_private_graph::DmaPrivateMappingKind;
#[path = "hosted_interrupt_projection.rs"]
mod interrupt_projection;

pub(super) unsafe fn provision_interrupt_projection(
    inst: DriverInstance, binding: HostedDeviceBinding,
    grant: HostedInterruptGrantIdentity,
) -> Result<(u64, u64), nt_status::NtStatus> {
    interrupt_projection::provision(inst, binding, grant)
}

pub(super) unsafe fn validate_interrupt_projection(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::validate(inst, binding, address)
}

pub(super) unsafe fn prepared_interrupt_projection_owner(
    inst: DriverInstance, address: u64,
) -> Result<(HostedDeviceBinding, HostedInterruptGrantIdentity, u64), nt_status::NtStatus> {
    interrupt_projection::prepared_owner(inst, address)
}

pub(super) unsafe fn has_live_interrupt_projection_for_binding(
    inst: DriverInstance,
    binding: HostedDeviceBinding,
) -> Result<Option<(u64, u64, Option<(u64, u64)>)>, nt_status::NtStatus> {
    interrupt_projection::has_live_for_binding(inst, binding)
}

pub(super) unsafe fn bind_interrupt_projection(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
    interrupt_id: u64, grant_generation: u64,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::bind(inst, binding, address, interrupt_id, grant_generation)
}

pub(super) unsafe fn mark_interrupt_projection_effect_started(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::mark_effect_started(inst, binding, address)
}

pub(super) fn admit_interrupt_projection_canonical_retirement(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
    connection: (u64, u64),
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::admits_canonical_retirement(inst, binding, address, connection)
}

pub(super) unsafe fn interrupt_projection_connection_for_retirement(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
) -> Result<Option<(u64, u64)>, nt_status::NtStatus> {
    interrupt_projection::connection_for_retirement(inst, binding, address)
}

pub(super) fn mark_interrupt_projection_canonical_retired(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
    connection: (u64, u64),
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::mark_canonical_retired(inst, binding, address, connection)
}

pub(super) unsafe fn retire_interrupt_projection_physical(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::retire_physical(inst, binding, address)
}

pub(super) unsafe fn cancel_prepared_interrupt_projection(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::cancel_prepared(inst, binding, address)
}

pub(super) unsafe fn cancel_interrupt_projection_after_proven_no_effect(
    inst: DriverInstance, binding: HostedDeviceBinding, address: u64,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::cancel_after_proven_no_effect(inst, binding, address)
}

pub(super) unsafe fn drain_interrupt_projection_tombstones(
    inst: DriverInstance,
) -> Result<(), nt_status::NtStatus> {
    interrupt_projection::drain_tombstones(inst)
}

pub(super) unsafe fn provision_dma_adapter_pair(
    inst: DriverInstance, lease_id: u64,
) -> Result<(u64, u64), nt_status::NtStatus> {
    dma_adapter_pair::provision_dma_adapter_pair(inst, lease_id)
}

pub(super) unsafe fn retire_dma_adapter_pair(
    inst: DriverInstance, lease_id: u64, adapter_address: u64,
    put: impl FnOnce() -> Result<(), nt_status::NtStatus>,
) -> Result<(), nt_status::NtStatus> {
    dma_adapter_pair::retire_dma_adapter_pair(inst, lease_id, adapter_address, put)
}

pub(super) fn has_dma_adapter_pair(lease_id: u64) -> bool {
    let _catalog = lock();
    dma_adapter_pair::has_lease(lease_id)
}

pub(super) unsafe fn drain_dma_adapter_tombstones(
    inst: DriverInstance,
) -> Result<(), nt_status::NtStatus> {
    dma_adapter_pair::drain_dma_adapter_tombstones(inst)
}

pub(super) unsafe fn provision_dma_private_graph(
    inst: DriverInstance, lease_id: u64, request_id: u64, kind: DmaPrivateKind,
    borrowed_list: u64,
) -> Result<(u64, u64, u64), nt_status::NtStatus> {
    if kind == DmaPrivateKind::ScatterGatherOwned {
        return dma_owned_sg_alias::provision(inst, lease_id, request_id);
    }
    dma_private_graph::provision(inst, lease_id, request_id, kind, borrowed_list)
}

pub(super) unsafe fn record_dma_private_mapping(
    inst: DriverInstance, lease_id: u64, map: u64, logical: u64,
    backing: u64, length: u64,
    register: impl FnOnce() -> Result<u64, nt_status::NtStatus>,
) -> Result<u64, nt_status::NtStatus> {
    let record = if dma_owned_sg_alias::contains(map) {
        dma_owned_sg_alias::record_mapping(inst, lease_id, map, logical, backing, length,
            DmaPrivateMappingKind::Transfer,
            || register().map(DmaPrivateMappingId::Transfer))
    } else {
        dma_private_graph::record_mapping(inst, lease_id, map, logical, backing, length,
            DmaPrivateMappingKind::Transfer,
            || register().map(DmaPrivateMappingId::Transfer))
    }?;
    match record {
        DmaPrivateMappingId::Transfer(id) => Ok(id),
        DmaPrivateMappingId::Coherent(_) => Err(nt_status::NtStatus::INVALID_HANDLE),
    }
}

pub(super) unsafe fn record_dma_private_coherent_alias(
    inst: DriverInstance, lease_id: u64, map: u64, logical: u64,
    backing: u64, length: u64,
    register: impl FnOnce() -> Result<nt_dma_manager::CoherentReservationAlias, nt_status::NtStatus>,
) -> Result<nt_dma_manager::CoherentReservationAlias, nt_status::NtStatus> {
    let record = if dma_owned_sg_alias::contains(map) {
        dma_owned_sg_alias::record_mapping(inst, lease_id, map, logical, backing, length,
            DmaPrivateMappingKind::Coherent,
            || register().map(DmaPrivateMappingId::Coherent))
    } else {
        dma_private_graph::record_mapping(inst, lease_id, map, logical, backing, length,
            DmaPrivateMappingKind::Coherent,
            || register().map(DmaPrivateMappingId::Coherent))
    }?;
    match record {
        DmaPrivateMappingId::Coherent(alias) => Ok(alias),
        DmaPrivateMappingId::Transfer(_) => Err(nt_status::NtStatus::INVALID_HANDLE),
    }
}

pub(super) unsafe fn dma_private_mapping_receipt(
    inst: DriverInstance, map: u64, logical: u64, backing: u64, length: u64,
) -> Option<(u64, u64)> {
    let receipt = if dma_owned_sg_alias::contains(map) {
        dma_owned_sg_alias::mapping_receipt(inst, map, logical, backing, length,
            DmaPrivateMappingKind::Transfer)
    } else {
        dma_private_graph::mapping_receipt(inst, map, logical, backing, length,
            DmaPrivateMappingKind::Transfer)
    }?;
    match receipt {
        (lease, DmaPrivateMappingId::Transfer(id)) => Some((lease, id)),
        (_, DmaPrivateMappingId::Coherent(_)) => None,
    }
}

pub(super) unsafe fn dma_private_coherent_alias_receipt(
    inst: DriverInstance, map: u64, logical: u64, backing: u64, length: u64,
) -> Option<(u64, nt_dma_manager::CoherentReservationAlias)> {
    let receipt = if dma_owned_sg_alias::contains(map) {
        dma_owned_sg_alias::mapping_receipt(inst, map, logical, backing, length,
            DmaPrivateMappingKind::Coherent)
    } else {
        dma_private_graph::mapping_receipt(inst, map, logical, backing, length,
            DmaPrivateMappingKind::Coherent)
    }?;
    match receipt {
        (lease, DmaPrivateMappingId::Coherent(alias)) => Some((lease, alias)),
        (_, DmaPrivateMappingId::Transfer(_)) => None,
    }
}

pub(super) unsafe fn retire_dma_private_graph(
    inst: DriverInstance, lease_id: u64, address: u64, whole_graph: bool,
    release: impl FnMut(u64) -> Result<(), nt_status::NtStatus>,
) -> Result<(), nt_status::NtStatus> {
    let mut release = release;
    let retire = |id| match id {
        DmaPrivateMappingId::Transfer(id) => release(id),
        DmaPrivateMappingId::Coherent(_) => Err(nt_status::NtStatus::INVALID_HANDLE),
    };
    if dma_owned_sg_alias::contains(address) {
        dma_owned_sg_alias::retire(inst, lease_id, address, whole_graph, retire)
    } else {
        dma_private_graph::retire(inst, lease_id, address, whole_graph, retire)
    }
}

pub(super) unsafe fn retire_dma_private_graph_typed(
    inst: DriverInstance, lease_id: u64, address: u64, whole_graph: bool,
    release: impl FnMut(DmaPrivateMappingId) -> Result<(), nt_status::NtStatus>,
) -> Result<(), nt_status::NtStatus> {
    if dma_owned_sg_alias::contains(address) {
        dma_owned_sg_alias::retire(inst, lease_id, address, whole_graph, release)
    } else {
        dma_private_graph::retire(inst, lease_id, address, whole_graph, release)
    }
}

pub(super) unsafe fn dma_private_sg_members(
    inst: DriverInstance, lease_id: u64, list: u64,
) -> Result<(u64, u64), nt_status::NtStatus> {
    if dma_owned_sg_alias::contains(list) {
        dma_owned_sg_alias::sg_members(inst, lease_id, list)
    } else {
        dma_private_graph::sg_members(inst, lease_id, list)
    }
}

pub(super) unsafe fn copy_dma_private_sg_list(
    inst: DriverInstance, list: u64, destination: u64,
) -> Result<(), nt_status::NtStatus> {
    dma_owned_sg_alias::copy_list(inst, list, destination)
}

pub(super) unsafe fn retire_dma_private_lease(
    inst: DriverInstance, lease_id: u64,
    release: impl FnMut(u64) -> Result<(), nt_status::NtStatus>,
) -> Result<(), nt_status::NtStatus> {
    let mut release = release;
    dma_owned_sg_alias::retire_lease(inst, lease_id, |id| match id {
        DmaPrivateMappingId::Transfer(id) => release(id),
        DmaPrivateMappingId::Coherent(_) => Err(nt_status::NtStatus::INVALID_HANDLE),
    })?;
    dma_private_graph::retire_lease(inst, lease_id, |id| match id {
        DmaPrivateMappingId::Transfer(id) => release(id),
        DmaPrivateMappingId::Coherent(_) => Err(nt_status::NtStatus::INVALID_HANDLE),
    })
}

pub(super) unsafe fn retire_dma_private_lease_typed(
    inst: DriverInstance, lease_id: u64,
    release: impl FnMut(DmaPrivateMappingId) -> Result<(), nt_status::NtStatus>,
) -> Result<(), nt_status::NtStatus> {
    let mut release = release;
    dma_owned_sg_alias::retire_lease(inst, lease_id, &mut release)?;
    dma_private_graph::retire_lease(inst, lease_id, release)
}

pub(super) unsafe fn drain_dma_private_tombstones(
    inst: DriverInstance,
) -> Result<(), nt_status::NtStatus> {
    dma_owned_sg_alias::drain(inst)?;
    dma_private_graph::drain_tombstones(inst)
}

struct Row {
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    allocation: SourcePoolAllocationIdentity,
    staged_driver_object: Option<u64>,
    owned_vpb: Option<SourcePoolAllocationIdentity>,
    accepted: Option<HostedDevicePointerRegistration>,
    accepted_driver_object: Option<u64>,
    registration: Option<HostedDevicePointerRegistration>,
    canonical_live: bool,
    owner: ProjectionAllocationOwner,
    retirement_pending: bool,
}
static LOCK: AtomicU64 = AtomicU64::new(0);
static mut LEDGER: ProjectionAllocationLedger = ProjectionAllocationLedger::new();
static mut ROWS: Vec<Row> = Vec::new();
// Short-lived foreign callback input/output ranges. A pin protects the whole exact pool
// allocation, including interior pointers passed to the callback. A lost effect is quarantined.
struct TemporaryPinRow {
    id: u64,
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    allocation: SourcePoolAllocationIdentity,
    uncertain: bool,
}
static mut TEMPORARY_PINS: Vec<TemporaryPinRow> = Vec::new();
static mut NEXT_TEMPORARY_PIN_ID: u64 = 1;

/// Long-lived framebuffer grants are separate from callback pins. Their owner is the video
/// mapping transaction, and generic pool free remains excluded until the caller alias is gone.
struct VideoPinRow {
    id: u64,
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    allocation: SourcePoolAllocationIdentity,
    uncertain: bool,
}
static mut VIDEO_PINS: Vec<VideoPinRow> = Vec::new();
static mut NEXT_VIDEO_PIN_ID: u64 = 1;

fn video_pins() -> &'static mut Vec<VideoPinRow> {
    unsafe { &mut *core::ptr::addr_of_mut!(VIDEO_PINS) }
}

#[must_use = "retain through alias revocation and exact UNMAP ownership"]
pub(super) struct VideoPoolPin {
    id: u64,
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    allocation: SourcePoolAllocationIdentity,
    held: bool,
}

impl VideoPoolPin {
    pub(super) fn allocation(&self) -> SourcePoolAllocationIdentity { self.allocation }
    pub(super) fn domain(&self) -> HostedDomainIdentity { self.domain }
    pub(super) fn instance(&self) -> DriverInstance { self.instance }
}

fn temporary_pins() -> &'static mut Vec<TemporaryPinRow> {
    unsafe { &mut *core::ptr::addr_of_mut!(TEMPORARY_PINS) }
}

/// Exact physical pin receipt. Dropping this value does not release its pool exclusion.
#[must_use = "retain through callback acknowledgement; quarantine uncertain effects"]
pub(super) struct TemporaryPoolPin {
    id: u64,
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    allocation: SourcePoolAllocationIdentity,
    held: bool,
}

impl TemporaryPoolPin {
    pub(super) fn allocation(&self) -> SourcePoolAllocationIdentity {
        self.allocation
    }
}
// FILE_OBJECT storage has the same pool exclusion requirement as Device projections. Its
// constructor name is captured before the driver's CREATE callback can mutate FileName.Buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CreateNameOwner {
    pub(super) file_id: u64,
    pub(super) binding_generation: u64,
    pub(super) file_address: u64,
    pub(super) canonical_irp: u64,
}

struct FileStorageRow {
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    file_id: u64,
    file: SourcePoolAllocationIdentity,
    name: SourcePoolAllocationIdentity,
    publishing: bool,
    binding_generation: u64,
    canonical_unbound: bool,
    adopted_name: bool,
    name_freed: bool,
    file_freed: bool,
    deferred_name_owner: Option<CreateNameOwner>,
    deferred_name_replacement: Option<SourcePoolAllocationIdentity>,
}
static mut FILE_ROWS: Vec<FileStorageRow> = Vec::new();
#[derive(Clone, Copy)]
struct FileStorageAck {
    instance: DriverInstance,
    domain: HostedDomainIdentity,
    file_id: u64,
    file: SourcePoolAllocationIdentity,
    name: SourcePoolAllocationIdentity,
}
static mut FILE_ACKS: Vec<FileStorageAck> = Vec::new();
fn file_rows() -> &'static mut Vec<FileStorageRow> {
    unsafe { &mut *core::ptr::addr_of_mut!(FILE_ROWS) }
}
fn file_acks() -> &'static mut Vec<FileStorageAck> {
    unsafe { &mut *core::ptr::addr_of_mut!(FILE_ACKS) }
}
fn contains_allocation(identity: SourcePoolAllocationIdentity, address: u64) -> bool {
    address >= identity.component_address
        && address < identity.component_address.saturating_add(identity.capacity)
}
fn protects_file_member(row: &FileStorageRow, address: u64) -> bool {
    (!row.file_freed && contains_allocation(row.file, address))
        || (!row.name_freed && contains_allocation(row.name, address))
        || row.deferred_name_replacement.is_some_and(|replacement| contains_allocation(replacement, address))
}

pub(super) struct Guard;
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
fn rows() -> &'static mut Vec<Row> {
    unsafe { &mut *core::ptr::addr_of_mut!(ROWS) }
}
fn ledger() -> &'static mut ProjectionAllocationLedger {
    unsafe { &mut *core::ptr::addr_of_mut!(LEDGER) }
}
fn same_arena(a: DriverInstance, b: DriverInstance) -> bool {
    instance_domain_identity(a) == instance_domain_identity(b)
        && a.exec_pool_va == b.exec_pool_va
        && a.pool_frame_base == b.pool_frame_base
        && a.pml4 == b.pml4
}
fn same_pool(a: DriverInstance, b: DriverInstance) -> bool {
    a.exec_pool_va != 0
        && a.exec_pool_va == b.exec_pool_va
        && a.pool_frame_base == b.pool_frame_base
}
fn validate_arena(inst: DriverInstance) -> Result<HostedDomainIdentity, nt_status::NtStatus> {
    if !inst.used || inst.exec_pool_va == 0 || inst.pool_frame_base == 0 || inst.pml4 == 0 {
        return Err(nt_status::NtStatus::ACCESS_DENIED);
    }
    instance_domain_identity(inst).ok_or(nt_status::NtStatus::ACCESS_DENIED)
}
unsafe fn allocation(
    inst: DriverInstance,
    address: u64,
) -> Result<SourcePoolAllocationIdentity, nt_status::NtStatus> {
    validate_arena(inst)?;
    let used = hosted_pool_used(inst.exec_pool_va);
    if used < POOL_DATA_OFF || used > FSD_POOL_FRAMES * 0x1000 {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let offset = address
        .checked_sub(FSD_POOL_VADDR)
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    if offset >= FSD_POOL_FRAMES * 0x1000 {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let found = nt_io_manager::hosted_pool_range::walk_hosted_pool_allocation(
        FSD_POOL_FRAMES * 0x1000,
        used,
        POOL_DATA_OFF,
        offset,
        1,
        |header| {
            if header.checked_add(8)? > used {
                return None;
            }
            Some(read_volatile(
                inst.exec_pool_va.checked_add(header)? as *const u64
            ))
        },
    )
    .filter(|found| found.base == offset)
    .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    let exec = inst
        .exec_pool_va
        .checked_add(found.base)
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    if hosted_instance_pool_allocation_is_free_unlocked(inst, address) != Some(false) {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let pool_generation = read_volatile((exec - 8) as *const u64);
    if pool_generation == 0 {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    Ok(SourcePoolAllocationIdentity {
        component_address: address,
        capacity: found.capacity,
        pool_generation,
    })
}

/// Resolve an interior byte range to one live allocation while the caller holds the allocator
/// lock. `allocation` itself deliberately accepts only a base address.
unsafe fn allocation_containing(
    inst: DriverInstance,
    address: u64,
    bytes: u64,
) -> Result<SourcePoolAllocationIdentity, nt_status::NtStatus> {
    validate_arena(inst)?;
    if bytes == 0 {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let used = hosted_pool_used(inst.exec_pool_va);
    if used < POOL_DATA_OFF || used > FSD_POOL_FRAMES * 0x1000 {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let offset = address
        .checked_sub(FSD_POOL_VADDR)
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    let found = nt_io_manager::hosted_pool_range::walk_hosted_pool_allocation(
        FSD_POOL_FRAMES * 0x1000,
        used,
        POOL_DATA_OFF,
        offset,
        bytes,
        |header| {
            if header.checked_add(8)? > used {
                return None;
            }
            Some(read_volatile(
                inst.exec_pool_va.checked_add(header)? as *const u64
            ))
        },
    )
    .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    let base = FSD_POOL_VADDR
        .checked_add(found.base)
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    let exact = allocation(inst, base)?;
    if exact.capacity != found.capacity {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    Ok(exact)
}

pub(super) unsafe fn pin_video_pool_range(
    inst: DriverInstance,
    address: u64,
    bytes: u64,
) -> Result<VideoPoolPin, nt_status::NtStatus> {
    let _durable = crate::allocator::enter_durable();
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let exact = allocation_containing(inst, address, bytes)?;
    if exact.component_address & 0xfff != 0 || exact.capacity & 0xfff != 0
        || ledger().protects_address(domain, exact.component_address)
        || rows().iter().any(|row| same_pool(row.instance, inst)
            && row.allocation.component_address == exact.component_address)
        || file_rows().iter().any(|row| same_pool(row.instance, inst)
            && protects_file_member(row, exact.component_address))
        || temporary_pins().iter().any(|row| same_pool(row.instance, inst)
            && contains_allocation(row.allocation, exact.component_address))
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    video_pins().try_reserve(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let id = NEXT_VIDEO_PIN_ID;
    NEXT_VIDEO_PIN_ID = id.checked_add(1)
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    video_pins().push(VideoPinRow { id, instance: inst, domain, allocation: exact, uncertain: false });
    Ok(VideoPoolPin { id, instance: inst, domain, allocation: exact, held: true })
}

pub(super) fn quarantine_video_pool_pin(pin: &VideoPoolPin) -> bool {
    let _guard = lock();
    let Some(row) = video_pins().iter_mut().find(|row| row.id == pin.id) else { return false; };
    if !pin.held || !same_arena(row.instance, pin.instance)
        || row.domain != pin.domain || row.allocation != pin.allocation { return false; }
    row.uncertain = true;
    true
}

pub(super) unsafe fn release_video_pool_pin(
    pin: &mut VideoPoolPin,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if !pin.held { return Err(nt_status::NtStatus::INVALID_HANDLE); }
    let index = video_pins().iter().position(|row| row.id == pin.id
        && same_arena(row.instance, pin.instance)
        && row.domain == pin.domain && row.allocation == pin.allocation)
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if video_pins()[index].uncertain { return Err(nt_status::NtStatus::DEVICE_BUSY); }
    let _pool = hosted_instance_pool_lock(pin.instance.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    video_pins().swap_remove(index);
    pin.held = false;
    Ok(())
}

/// Pin the exact live pool allocation containing a callback byte range before provider entry.
/// The catalog lock is taken before the pool lock, matching all generic free admissions, so a
/// successful capture cannot race the physical free. Multiple callbacks may pin one allocation;
/// each receipt must be acknowledged separately before generic free is admitted again.
pub(super) unsafe fn pin_temporary_pool_range(
    inst: DriverInstance,
    address: u64,
    bytes: u64,
) -> Result<TemporaryPoolPin, nt_status::NtStatus> {
    try_pin_temporary_pool_range(inst, address, bytes).map_err(|refusal| match refusal {
        PinRefusal::PoolBusy => nt_status::NtStatus::DEVICE_BUSY,
        PinRefusal::Refused(status) => status,
    })
}

/// Why a range was not pinned. Nothing changed in either case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PinRefusal {
    /// A thread of the driver holds the pool and cannot run. Asking again later can succeed.
    PoolBusy,
    Refused(nt_status::NtStatus),
}

impl From<nt_status::NtStatus> for PinRefusal {
    fn from(status: nt_status::NtStatus) -> Self {
        Self::Refused(status)
    }
}

pub(super) unsafe fn try_pin_temporary_pool_range(
    inst: DriverInstance,
    address: u64,
    bytes: u64,
) -> Result<TemporaryPoolPin, PinRefusal> {
    let _durable = crate::allocator::enter_durable();
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va).ok_or(PinRefusal::PoolBusy)?;
    let exact = allocation_containing(inst, address, bytes)?;
    if ledger().protects_address(domain, exact.component_address)
        || dma_adapter_pair::protects(inst, exact.component_address)
        || dma_private_graph::protects(inst, exact.component_address)
        || interrupt_projection::protects(inst, exact.component_address)
        || rows().iter().any(|row| {
            same_pool(row.instance, inst)
                && row.allocation.component_address == exact.component_address
        })
        || file_rows().iter().any(|row| {
            same_pool(row.instance, inst) && protects_file_member(row, exact.component_address)
        })
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY.into());
    }
    temporary_pins()
        .try_reserve(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let id = unsafe { NEXT_TEMPORARY_PIN_ID };
    let next = id
        .checked_add(1)
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    temporary_pins().push(TemporaryPinRow {
        id,
        instance: inst,
        domain,
        allocation: exact,
        uncertain: false,
    });
    unsafe {
        NEXT_TEMPORARY_PIN_ID = next;
    }
    Ok(TemporaryPoolPin {
        id,
        instance: inst,
        domain,
        allocation: exact,
        held: true,
    })
}

/// Allocate and pin one root-owned target IRP buffer under the catalog-to-pool lock order.
/// The address is never published until its exact physical row and generation are retained.
pub(super) unsafe fn allocate_temporary_pool_range(
    inst: DriverInstance,
    bytes: u64,
) -> Result<TemporaryPoolPin, nt_status::NtStatus> {
    if bytes == 0 { return Err(nt_status::NtStatus::INVALID_PARAMETER); }
    let _durable = crate::allocator::enter_durable();
    let _guard = lock();
    let domain = validate_arena(inst)?;
    temporary_pins().try_reserve(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let id = unsafe { NEXT_TEMPORARY_PIN_ID };
    let next = id.checked_add(1).ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let address = unsafe { hosted_instance_pool_alloc_unlocked(inst, bytes) }
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let exact = match unsafe { allocation(inst, address) } {
        Ok(exact) if exact.capacity >= bytes => exact,
        _ => {
            // The address was never published. Keep it allocated if its newly written pool
            // header is no longer exact; freeing an uncertain header could recycle live bytes.
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
    };
    temporary_pins().push(TemporaryPinRow {
        id, instance: inst, domain, allocation: exact, uncertain: false,
    });
    unsafe { NEXT_TEMPORARY_PIN_ID = next; }
    Ok(TemporaryPoolPin { id, instance: inst, domain, allocation: exact, held: true })
}

/// A lost or ambiguous callback effect never permits pool reuse, even if a later address and
/// contents appear unchanged. Keep this row until a separately proven terminal path exists.
pub(super) fn retain_temporary_pool_pin_uncertain(pin: &TemporaryPoolPin) -> bool {
    let _guard = lock();
    let Some(row) = temporary_pins().iter_mut().find(|row| row.id == pin.id) else {
        return false;
    };
    if !pin.held
        || !same_arena(row.instance, pin.instance)
        || row.domain != pin.domain
        || row.allocation != pin.allocation
    {
        return false;
    }
    row.uncertain = true;
    true
}

/// True also when the exact row has disappeared: callers must treat lost ownership as uncertain.
pub(super) fn temporary_pool_pin_uncertain(pin: &TemporaryPoolPin) -> bool {
    let _guard = lock();
    !pin.held
        || temporary_pins()
            .iter()
            .find(|row| {
                row.id == pin.id
                    && same_arena(row.instance, pin.instance)
                    && row.domain == pin.domain
                    && row.allocation == pin.allocation
            })
            .is_none_or(|row| row.uncertain)
}

fn temporary_pin_index(pin: &TemporaryPoolPin) -> Option<usize> {
    if !pin.held {
        return None;
    }
    temporary_pins().iter().position(|row| {
        row.id == pin.id
            && same_arena(row.instance, pin.instance)
            && row.domain == pin.domain
            && row.allocation == pin.allocation
            && !row.uncertain
    })
}

/// Root's address of a pinned allocation, or `None` when the pin no longer proves one. Every free
/// asks the pin catalog first, so the allocation is still the one that was pinned. This does not
/// need the pool lock, which a stopped thread of the driver may hold.
pub(super) fn temporary_pool_pin_exec(pin: &TemporaryPoolPin) -> Option<u64> {
    let _guard = lock();
    temporary_pin_index(pin)?;
    let offset = pin.allocation.component_address.checked_sub(FSD_POOL_VADDR)?;
    pin.instance.exec_pool_va.checked_add(offset)
}

/// Give up a pin whose allocation nobody was told about. Nothing depended on it, so only its
/// catalog row goes, and the pool lock is not needed.
pub(super) fn abandon_unused_temporary_pool_pin(
    pin: &mut TemporaryPoolPin,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    let index = temporary_pin_index(pin).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    temporary_pins().swap_remove(index);
    pin.held = false;
    Ok(())
}

/// Call only after the callback owner's real completion and reply acknowledgement have both
/// succeeded. This primitive verifies the pin's exact allocation generation; it does not prove
/// callback acknowledgement by itself. Failure retains the row and the caller's receipt.
pub(super) unsafe fn release_temporary_pool_pin(
    pin: &mut TemporaryPoolPin,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if !pin.held {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let index = temporary_pins()
        .iter()
        .position(|row| {
            row.id == pin.id
                && same_arena(row.instance, pin.instance)
                && row.domain == pin.domain
                && row.allocation == pin.allocation
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if temporary_pins()[index].uncertain {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let _pool = hosted_instance_pool_lock(pin.instance.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    temporary_pins().swap_remove(index);
    pin.held = false;
    Ok(())
}

/// Copy root-owned bytes into the pinned allocation before publishing it to a foreign class
/// callback. The row is marked uncertain before the write, then restored only after its exact
/// physical generation is revalidated under the same pool lock.
pub(super) unsafe fn write_temporary_pool_pin(
    pin: &TemporaryPoolPin,
    offset: u64,
    bytes: &[u8],
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if !pin.held
        || bytes.is_empty()
        || offset
            .checked_add(bytes.len() as u64)
            .is_none_or(|end| end > pin.allocation.capacity)
    {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let index = temporary_pins()
        .iter()
        .position(|row| {
            row.id == pin.id
                && same_arena(row.instance, pin.instance)
                && row.domain == pin.domain
                && row.allocation == pin.allocation
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if temporary_pins()[index].uncertain {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let _pool = hosted_instance_pool_lock(pin.instance.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let exec = pin
        .instance
        .exec_pool_va
        .checked_add(pin.allocation.component_address - FSD_POOL_VADDR)
        .and_then(|base| base.checked_add(offset))
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    temporary_pins()[index].uncertain = true;
    core::ptr::copy(bytes.as_ptr(), exec as *mut u8, bytes.len());
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    temporary_pins()[index].uncertain = false;
    Ok(())
}

/// Copy a live interior range while the exact pool generation and generic-free exclusion are
/// held under the same catalog to pool lock order. The parked IRQ worker owns concurrent writes
/// to callback records; this lease prevents physical reuse during the copy.
pub(super) unsafe fn copy_temporary_pool_pin(
    pin: &TemporaryPoolPin,
    offset: u64,
    destination: &mut [u8],
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if !pin.held
        || destination.is_empty()
        || offset
            .checked_add(destination.len() as u64)
            .is_none_or(|end| end > pin.allocation.capacity)
    {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let row = temporary_pins()
        .iter()
        .find(|row| {
            row.id == pin.id
                && same_arena(row.instance, pin.instance)
                && row.domain == pin.domain
                && row.allocation == pin.allocation
                && !row.uncertain
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let _ = row;
    let _pool = hosted_instance_pool_lock(pin.instance.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let exec = pin
        .instance
        .exec_pool_va
        .checked_add(pin.allocation.component_address - FSD_POOL_VADDR)
        .and_then(|base| base.checked_add(offset))
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    core::ptr::copy_nonoverlapping(exec as *const u8, destination.as_mut_ptr(), destination.len());
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    Ok(())
}

/// Free an allocation that root itself created and kept pinned for its entire lifetime. The
/// owner must first finish every callback ACK. No other temporary pin may still refer to the
/// allocation. An uncertain physical free leaves the row blocked and cannot be retried.
pub(super) unsafe fn retire_owned_temporary_pool_allocation(
    pin: &mut TemporaryPoolPin,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if !pin.held {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let index = temporary_pins()
        .iter()
        .position(|row| {
            row.id == pin.id
                && same_arena(row.instance, pin.instance)
                && row.domain == pin.domain
                && row.allocation == pin.allocation
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if temporary_pins()[index].uncertain
        || temporary_pins().iter().any(|row| {
            row.id != pin.id
                && same_pool(row.instance, pin.instance)
                && row.allocation == pin.allocation
        })
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let _pool = hosted_instance_pool_lock(pin.instance.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if allocation(pin.instance, pin.allocation.component_address)? != pin.allocation {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    temporary_pins()[index].uncertain = true;
    if !hosted_instance_pool_free_unlocked(pin.instance, pin.allocation.component_address) {
        return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
    }
    temporary_pins().swap_remove(index);
    pin.held = false;
    Ok(())
}

/// VideoPort transfers ownership of its monitor array to the successful IOCTL caller. The
/// win32k bridge is that caller's proxy: its typed lease proves the exact provider generation,
/// dependent free, and completion barrier before this physical free may be attempted.
pub(super) unsafe fn retire_transferred_monitor_array(
    pin: &mut TemporaryPoolPin,
    ownership: &nt_io_manager::video_monitor_array_projection::MonitorArrayProjection,
) -> Result<(), nt_status::NtStatus> {
    use nt_io_manager::video_monitor_array_projection::MonitorArrayAllocation;
    let source = MonitorArrayAllocation::new(pin.domain, pin.allocation)
        .map_err(|_| nt_status::NtStatus::INVALID_PARAMETER)?;
    if ownership.source() != source || !ownership.provider_retirement_ready() {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    retire_owned_temporary_pool_allocation(pin)
}

/// A sealed, acknowledged source IOCTL may stop after capture but before any dependent pointer
/// projection exists. Its successful VideoPort result still transferred ownership to the caller;
/// the retained exact pin is the authority to retire that unpublished allocation once.
pub(super) unsafe fn retire_unpublished_transferred_monitor_array(
    pin: &mut TemporaryPoolPin,
    source: nt_io_manager::video_monitor_array_projection::MonitorArrayAllocation,
) -> Result<(), nt_status::NtStatus> {
    use nt_io_manager::video_monitor_array_projection::MonitorArrayAllocation;
    if MonitorArrayAllocation::new(pin.domain, pin.allocation)
        .map_err(|_| nt_status::NtStatus::INVALID_PARAMETER)? != source
    {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    retire_owned_temporary_pool_allocation(pin)
}

fn projection_protects_address(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    address: u64,
    exempt_file_name: Option<usize>,
) -> bool {
    projection_protector(inst, domain, address, exempt_file_name).is_some()
}

/// What still uses the pool allocation at `address`, if anything does.
fn projection_protector(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    address: u64,
    exempt_file_name: Option<usize>,
) -> Option<&'static [u8]> {
    if ledger().protects_address(domain, address) {
        return Some(b"device-projection");
    }
    if dma_adapter_pair::protects(inst, address) || dma_private_graph::protects(inst, address) {
        return Some(b"dma-adapter");
    }
    if interrupt_projection::protects(inst, address) {
        return Some(b"interrupt");
    }
    if rows().iter().any(|row| {
        same_pool(row.instance, inst)
            && (contains_allocation(row.allocation, address)
                || row.owned_vpb.is_some_and(|vpb| contains_allocation(vpb, address)))
    }) {
        return Some(b"device");
    }
    if file_rows().iter().enumerate().any(|(index, row)| {
        same_pool(row.instance, inst)
            && if Some(index) == exempt_file_name {
                !row.file_freed && contains_allocation(row.file, address)
            } else {
                protects_file_member(row, address)
            }
    }) {
        return Some(b"file");
    }
    if temporary_pins().iter().any(|row| {
        same_pool(row.instance, inst) && contains_allocation(row.allocation, address)
    }) {
        return Some(b"temporary-pin");
    }
    video_pins().iter().any(|row| {
        same_pool(row.instance, inst) && contains_allocation(row.allocation, address)
    }).then_some(b"video-pin")
}

/// The block in `DEVICE_OBJECT.Vpb` is the device's. A file system that gives up a volume puts its
/// spare block there and owns the first one from then on (`FatSwapVpb`, `CdSwapVpb`).
/// The caller holds the pool lock.
unsafe fn follow_replaced_vpb_unlocked(inst: DriverInstance, domain: HostedDomainIdentity, index: usize) {
    const DEVICE_VPB: u64 = 0x38;
    let row = &rows()[index];
    let Some(owned) = row.owned_vpb else { return };
    let device = inst.exec_pool_va + (row.allocation.component_address - FSD_POOL_VADDR);
    let current = read_unaligned((device + DEVICE_VPB) as *const u64);
    if current == 0 || current == owned.component_address
        || projection_protects_address(inst, domain, current, None)
    {
        return;
    }
    if let Ok(vpb) = allocation(inst, current) {
        if vpb.capacity >= nt_io_manager::WDM_X64_VPB_SIZE as u64 {
            rows()[index].owned_vpb = Some(vpb);
        }
    }
}

fn create_name_row(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    owner: CreateNameOwner,
    address: u64,
) -> Option<usize> {
    if owner.canonical_irp == 0 || owner.binding_generation == 0 {
        return None;
    }
    file_rows().iter().position(|row| {
        same_arena(row.instance, inst) && row.domain == domain
            && row.file_id == owner.file_id && row.file.component_address == owner.file_address
            && row.binding_generation == owner.binding_generation
            && !row.publishing && !row.canonical_unbound && !row.file_freed && !row.name_freed
            && row.name.component_address == address
            && row.deferred_name_owner.is_none_or(|current| current == owner)
            && row.deferred_name_replacement.is_none()
    })
}

/// The returned lock spans the subsequent generic free, preventing publication in between.
pub(super) fn generic_free_admission(
    inst: DriverInstance,
    address: u64,
) -> Result<Guard, nt_status::NtStatus> {
    source_create_name_free_admission(inst, address, None).map(|(guard, _)| guard)
}

/// Only an authenticated CREATE source can select the old name, and only the selected
/// File name exclusion may be skipped. The caller must still check all source pool owners.
/// True requires deferred retirement under this guard; it never permits physical free.
pub(super) fn source_create_name_free_admission(
    inst: DriverInstance,
    address: u64,
    owner: Option<CreateNameOwner>,
) -> Result<(Guard, bool), nt_status::NtStatus> {
    let guard = lock();
    let domain = validate_arena(inst)?;
    let selected = owner.and_then(|owner| create_name_row(inst, domain, owner, address));
    if let Some(index) = rows().iter().position(|row| {
        same_pool(row.instance, inst) && !row.retirement_pending
            && row.owned_vpb.is_some_and(|vpb| vpb.component_address == address)
    }) {
        // SAFETY: the pool lock is held for the look at the device and its new block.
        unsafe {
            let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
                .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
            follow_replaced_vpb_unlocked(inst, domain, index);
        }
    }
    if let Some(protector) = projection_protector(inst, domain, address, selected) {
        trace_pool_free_refusal(address, protector);
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    Ok((guard, selected.is_some()))
}

/// Commit a deferred old-name retirement after the source admission and pool lock.
/// Retain the original physical generation until an authenticated terminal reconciliation.
pub(super) unsafe fn defer_create_name_free_unlocked(
    _guard: &Guard,
    inst: DriverInstance,
    owner: CreateNameOwner,
    expected: SourcePoolAllocationIdentity,
) -> Result<(), nt_status::NtStatus> {
    let domain = validate_arena(inst)?;
    let index = create_name_row(inst, domain, owner, expected.component_address)
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if projection_protects_address(inst, domain, expected.component_address, Some(index)) {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let row = &mut file_rows()[index];
    if expected != row.name || allocation(inst, row.name.component_address)? != row.name
        || allocation(inst, row.file.component_address)? != row.file
    {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let file_exec = inst.exec_pool_va + row.file.component_address - FSD_POOL_VADDR;
    if read_unaligned((file_exec + 0x60) as *const u64) != row.name.component_address {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    row.deferred_name_owner = Some(owner);
    Ok(())
}

/// Conservative presence check before ordinary CREATE terminal handling. Either identity
/// is enough to require exact reconciliation; contradictory completion fields must not
/// hide a pending owner. This observation grants no retirement authority.
pub(super) fn has_pending_create_name_for_terminal(
    file_id: Option<u64>,
    canonical_irp: u64,
) -> bool {
    let _guard = lock();
    file_rows().iter().any(|row| {
        row.deferred_name_owner.is_some_and(|owner| {
            file_id == Some(row.file_id) || file_id == Some(owner.file_id)
                || canonical_irp != 0 && canonical_irp == owner.canonical_irp
        })
    })
}

/// Find the pending owner of the actual canonical CREATE before terminal publication.
/// The terminal caller authenticates this instance and canonical File/IRP; the selector
/// is read-only and reconciliation rechecks the returned binding under both locks.
pub(super) fn pending_create_name_for_file(
    inst: DriverInstance,
    file_id: u64,
    canonical_irp: u64,
) -> Result<Option<(u64, u64)>, nt_status::NtStatus> {
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let mut candidates = file_rows().iter().filter(|row| {
        row.file_id == file_id && row.deferred_name_owner.is_some()
            && (same_arena(row.instance, inst) || same_pool(row.instance, inst))
    });
    let Some(row) = candidates.next() else { return Ok(None); };
    let owner = row.deferred_name_owner.ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if candidates.next().is_some() || !same_arena(row.instance, inst) || row.domain != domain
        || row.publishing || row.canonical_unbound || row.file_freed || row.name_freed
        || owner.canonical_irp != canonical_irp || owner.file_id != file_id
        || owner.file_address != row.file.component_address
        || owner.binding_generation != row.binding_generation || row.binding_generation == 0
    {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    Ok(Some((row.file.component_address, row.binding_generation)))
}

/// Reconcile only a name retirement previously requested by the exact CREATE owner.
/// The caller owns source admission; the callback checks other source ownership under the
/// existing source -> catalog -> pool order.
/// A binding-only request is restricted to the authenticated retiring File path.
pub(super) unsafe fn reconcile_create_name(
    inst: DriverInstance,
    file_id: u64,
    file_address: u64,
    binding_generation: u64,
    canonical_irp: Option<u64>,
    retiring: bool,
    mut source_can_retire: impl FnMut(SourcePoolAllocationIdentity) -> bool,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let Some(index) = file_rows().iter().position(|row| {
        same_arena(row.instance, inst) && row.domain == domain && row.file_id == file_id
            && row.file.component_address == file_address && row.binding_generation == binding_generation
            && binding_generation != 0 && !row.publishing
    }) else { return Err(nt_status::NtStatus::INVALID_HANDLE); };
    let Some(owner) = file_rows()[index].deferred_name_owner else { return Ok(()); };
    if canonical_irp.is_some_and(|irp| irp != owner.canonical_irp)
        || canonical_irp.is_none() && !retiring
    {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let row = &file_rows()[index];
    let (file, old_name, staged) = (row.file, row.name, row.deferred_name_replacement);
    if row.file_freed || row.name_freed || row.canonical_unbound
        || allocation(inst, file_address)? != file
        || allocation(inst, old_name.component_address)? != old_name
    {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let file_exec = inst.exec_pool_va + file_address - FSD_POOL_VADDR;
    let length = read_unaligned((file_exec + 0x58) as *const u16) as u64;
    let maximum = read_unaligned((file_exec + 0x5a) as *const u16) as u64;
    let address = read_unaligned((file_exec + 0x60) as *const u64);
    if address == old_name.component_address || address == 0 {
        // An unsuccessful CREATE can still leave the original name or an empty
        // descriptor. Keep the original allocation owned until exact teardown.
        // Never discard an already-staged replacement on descriptor changes.
        if !retiring || staged.is_some() || address == 0 && (length != 0 || maximum != 0) {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        if projection_protects_address(inst, domain, old_name.component_address, Some(index))
            || !source_can_retire(old_name)
        {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        file_rows()[index].deferred_name_owner = None;
        return Ok(());
    }
    if length > maximum || maximum == 0 || length & 1 != 0 || maximum & 1 != 0
        || length == 0 && !retiring
    {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let replacement = allocation(inst, address)?;
    if maximum > replacement.capacity || staged.is_some_and(|expected| replacement != expected) {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    // The selected row may retain this exact candidate from a previous attempt;
    // every other projection and this row's File body still exclude ownership.
    if projection_protects_address(inst, domain, address, Some(index))
        || !source_can_retire(replacement)
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    // Protect the new generation before attempting the original free. Both remain
    // catalog-owned on a no-effect refusal; retry cannot adopt another generation.
    file_rows()[index].deferred_name_replacement = Some(replacement);
    if projection_protects_address(inst, domain, old_name.component_address, Some(index))
        || !source_can_retire(old_name)
        || !hosted_instance_pool_free_unlocked(inst, old_name.component_address)
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let row = &mut file_rows()[index];
    row.name = replacement;
    row.adopted_name = true;
    row.deferred_name_replacement = None;
    row.deferred_name_owner = None;
    Ok(())
}

/// The caller holds the canonical File publication lease. Keep the catalog and pool
/// locked through the copy so neither allocation can be recycled between validation
/// and use. An ordinary provider may still supply a different live name descriptor.
pub(super) unsafe fn with_reparse_file_storage<T>(
    inst: DriverInstance,
    file_id: u64,
    address: u64,
    binding_generation: u64,
    copy: impl FnOnce(SourcePoolAllocationIdentity, Option<SourcePoolAllocationIdentity>) -> Result<T, u32>,
) -> Result<T, u32> {
    let _guard = lock();
    let invalid = nt_status::NtStatus::INVALID_HANDLE.raw() as u32;
    let domain = validate_arena(inst).map_err(|_| invalid)?;
    let row = file_rows().iter().find(|row| {
        same_arena(row.instance, inst) && row.domain == domain && row.file_id == file_id
            && row.file.component_address == address && row.binding_generation == binding_generation
            && binding_generation != 0 && !row.publishing && !row.canonical_unbound
            && !row.file_freed && !row.name_freed
    }).ok_or(invalid)?;
    let busy = nt_status::NtStatus::DEVICE_BUSY.raw() as u32;
    if row.deferred_name_owner.is_some() || row.deferred_name_replacement.is_some() {
        return Err(busy);
    }
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va).ok_or(busy)?;
    let adopted = row.adopted_name.then_some(row.name);
    if allocation(inst, address).ok() != Some(row.file)
        || adopted.is_some_and(|name| allocation(inst, name.component_address).ok() != Some(name))
    {
        return Err(invalid);
    }
    copy(row.file, adopted)
}

/// Capture both exact physical allocations while CREATE still owns the unentered driver call.
#[derive(Debug)]
pub(super) struct FileStorageCaptureError {
    pub(super) status: nt_status::NtStatus,
    /// The failed operation did not install an owner and no other physical row owns either member.
    pub(super) no_root_owner: bool,
}

pub(super) unsafe fn protect_file_storage(
    inst: DriverInstance,
    file_id: u64,
    address: u64,
) -> Result<(), FileStorageCaptureError> {
    let _durable = crate::allocator::enter_durable();
    let _guard = lock();
    let mut name_address = 0;
    let result = (|| -> Result<(), nt_status::NtStatus> {
        let domain = validate_arena(inst)?;
        let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
            .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
        let file = allocation(inst, address)?;
        if file.capacity < WDM_X64_FILE_OBJECT_SIZE as u64 {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        let exec = inst.exec_pool_va + address - FSD_POOL_VADDR;
        name_address = read_unaligned((exec + 0x60) as *const u64);
        if name_address == 0 || name_address == address {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        let name = allocation(inst, name_address)?;
        if dma_adapter_pair::protects(inst, address)
            || dma_private_graph::protects(inst, address)
            || interrupt_projection::protects(inst, address)
            || dma_adapter_pair::protects(inst, name_address)
            || dma_private_graph::protects(inst, name_address)
            || interrupt_projection::protects(inst, name_address)
            || file_rows().iter().any(|row| {
            (row.domain == domain || same_pool(row.instance, inst))
                && (protects_file_member(row, address)
                    || protects_file_member(row, name_address))
        }) || rows().iter().any(|row| {
            same_pool(row.instance, inst)
                && (contains_allocation(row.allocation, address)
                    || contains_allocation(row.allocation, name_address))
        }) || temporary_pins().iter().any(|row| {
            same_pool(row.instance, inst)
                && (contains_allocation(row.allocation, address)
                    || contains_allocation(row.allocation, name_address))
        }) {
            return Err(nt_status::NtStatus::OBJECT_NAME_COLLISION);
        }
        file_rows().try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        file_rows().push(FileStorageRow {
            instance: inst, domain, file_id, file, name,
            publishing: true, binding_generation: 0,
            canonical_unbound: false, name_freed: false, file_freed: false,
            adopted_name: false,
            deferred_name_owner: None, deferred_name_replacement: None,
        });
        Ok(())
    })();
    result.map_err(|status| {
        let owned = file_rows().iter().any(|row| {
            same_pool(row.instance, inst)
                && (protects_file_member(row, address)
                    || name_address != 0 && protects_file_member(row, name_address))
        }) || rows().iter().any(|row| {
            same_pool(row.instance, inst)
                && (contains_allocation(row.allocation, address)
                    || name_address != 0 && contains_allocation(row.allocation, name_address))
        }) || dma_adapter_pair::protects(inst, address)
            || interrupt_projection::protects(inst, address)
            || dma_private_graph::protects(inst, address)
            || name_address != 0 && dma_adapter_pair::protects(inst, name_address)
            || name_address != 0 && interrupt_projection::protects(inst, name_address)
            || name_address != 0 && dma_private_graph::protects(inst, name_address)
            || temporary_pins().iter().any(|row| {
            same_pool(row.instance, inst)
                && (contains_allocation(row.allocation, address)
                    || name_address != 0 && contains_allocation(row.allocation, name_address))
        });
        FileStorageCaptureError {
            status,
            no_root_owner: !owned,
        }
    })
}

pub(super) fn mark_file_unbound_exact(
    inst: DriverInstance, file_id: u64, address: u64, generation: u64,
) -> bool {
    let _guard = lock();
    let Some(row) = file_rows().iter_mut().find(|row| {
        same_arena(row.instance, inst) && row.file_id == file_id
            && row.file.component_address == address
            && !row.publishing && row.binding_generation == generation && generation != 0
            && row.deferred_name_owner.is_none()
    }) else { return false; };
    row.canonical_unbound = true;
    true
}

/// A QUERY may mark absent only the physical row observed before consulting IoManager.
/// Zero/no row and publishing rows have no retirement authority.
pub(super) fn file_storage_bound_generation(
    inst: DriverInstance, file_id: u64, address: u64,
) -> Option<u64> {
    let _guard = lock();
    file_rows().iter().find(|row| {
        same_arena(row.instance, inst) && row.file_id == file_id
            && row.file.component_address == address && !row.publishing
            && row.binding_generation != 0
    }).map(|row| row.binding_generation)
}

pub(super) fn mark_file_bound(
    inst: DriverInstance, file_id: u64, address: u64, generation: u64,
) -> bool {
    if generation == 0 { return false; }
    let _guard = lock();
    let Some(row) = file_rows().iter_mut().find(|row| {
        same_arena(row.instance, inst) && row.file_id == file_id
            && row.file.component_address == address && row.publishing
    }) else { return false; };
    row.publishing = false;
    row.binding_generation = generation;
    true
}

/// Undo a just-captured row only after synchronous canonical bind returned a definite error.
/// The driver has not entered and no File publication exists for this attempt.
pub(super) fn cancel_unpublished_file_capture(
    inst: DriverInstance,
    file_id: u64,
    address: u64,
) -> bool {
    let _guard = lock();
    let Some(index) = file_rows().iter().position(|row| {
        same_arena(row.instance, inst) && row.file_id == file_id
            && row.file.component_address == address
            && row.publishing && !row.canonical_unbound && !row.name_freed && !row.file_freed
    }) else {
        return false;
    };
    file_rows().swap_remove(index);
    true
}

/// The single authenticated physical free attempt; each member is acknowledged independently.
/// A failed or uncertain attempt retains its row, barring address reuse and generic free.
pub(super) unsafe fn retire_file_storage(
    inst: DriverInstance,
    file_id: u64,
    address: u64,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let index = file_rows().iter().position(|row| {
        same_arena(row.instance, inst) && row.domain == domain
            && row.file_id == file_id && row.file.component_address == address
    }).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    let row = &mut file_rows()[index];
    if row.publishing || !row.canonical_unbound || row.deferred_name_owner.is_some() {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if !row.name_freed {
        if allocation(inst, row.name.component_address)? != row.name
            || !hosted_instance_pool_free_unlocked(inst, row.name.component_address)
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        row.name_freed = true;
    }
    if !row.file_freed {
        if allocation(inst, row.file.component_address)? != row.file
            || !hosted_instance_pool_free_unlocked(inst, row.file.component_address)
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        row.file_freed = true;
    }
    // Keep the exact physical receipt until the component has observed this result. A lost
    // op9 reply cannot be interpreted as permission to issue another physical free.
    Ok(())
}

pub(super) fn file_storage_retirement_disposition(
    inst: DriverInstance, file_id: u64, address: u64, file_generation: u64,
) -> Result<u64, nt_status::NtStatus> {
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let row = file_rows().iter().find(|row| {
        same_arena(row.instance, inst) && row.domain == domain
            && row.file_id == file_id && row.file.component_address == address
            && row.file.pool_generation == file_generation && row.canonical_unbound
    }).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    Ok(u64::from(row.name_freed) | (u64::from(row.file_freed) << 1))
}

pub(super) fn acknowledge_file_storage_retirement(
    inst: DriverInstance, file_id: u64, address: u64, file_generation: u64,
) -> Result<(), nt_status::NtStatus> {
    let _durable = crate::allocator::enter_durable();
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let Some(index) = file_rows().iter().position(|row| {
        same_arena(row.instance, inst) && row.domain == domain
            && row.file_id == file_id && row.file.component_address == address
            && row.file.pool_generation == file_generation && row.canonical_unbound
            && row.name_freed && row.file_freed && row.deferred_name_owner.is_none()
    }) else {
        return if file_acks().iter().any(|ack| {
            same_arena(ack.instance, inst) && ack.domain == domain
                && ack.file_id == file_id && ack.file.component_address == address
                && ack.file.pool_generation == file_generation
        }) { Ok(()) } else { Err(nt_status::NtStatus::INVALID_HANDLE) };
    };
    let row = &file_rows()[index];
    file_acks().try_reserve(1).map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    file_acks().push(FileStorageAck {
        instance: row.instance, domain: row.domain, file_id: row.file_id,
        file: row.file, name: row.name,
    });
    file_rows().swap_remove(index);
    Ok(())
}

/// Rows and heap bytes of the tables here that keep one record per completed operation
/// until instance teardown: File storage ACKs, DMA private-graph tombstones and DMA adapter
/// tombstones. `None` while another lane holds the catalog.
pub(super) fn retained_record_census() -> Option<[(usize, usize); 3]> {
    LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).ok()?;
    let _guard = Guard;
    Some([
        (file_acks().len(), file_acks().capacity() * core::mem::size_of::<FileStorageAck>()),
        dma_private_graph::tombstone_census(),
        dma_adapter_pair::tombstone_census(),
    ])
}

pub(super) fn drain_file_storage_acknowledgements(
    inst: DriverInstance,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    if file_rows().iter().any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst)) {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    file_acks().retain(|ack| !same_arena(ack.instance, inst));
    Ok(())
}

pub(super) unsafe fn protect_allocation(
    inst: DriverInstance,
    address: u64,
) -> Result<(), nt_status::NtStatus> {
    protect_allocation_exact(inst, address, None)
}

pub(super) unsafe fn protect_allocation_exact(
    inst: DriverInstance,
    address: u64,
    expected: Option<SourcePoolAllocationIdentity>,
) -> Result<(), nt_status::NtStatus> {
    let _durable = crate::allocator::enter_durable();
    let _guard = lock();
    let domain = validate_arena(inst)?;
    let _pool =
        hosted_instance_pool_lock(inst.exec_pool_va).ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let current = allocation(inst, address)?;
    if expected.is_some_and(|expected| expected != current) {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    if dma_adapter_pair::protects(inst, address)
        || dma_private_graph::protects(inst, address)
        || interrupt_projection::protects(inst, address) {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if rows().iter().any(|row| {
        (row.domain == domain || same_pool(row.instance, inst)) && !same_arena(row.instance, inst)
    }) {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    if file_rows()
        .iter()
        .any(|row| same_pool(row.instance, inst) && protects_file_member(row, address))
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if temporary_pins()
        .iter()
        .any(|row| same_pool(row.instance, inst) && contains_allocation(row.allocation, address))
    {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if let Some(row) = rows()
        .iter()
        .find(|row| row.domain == domain && row.allocation.component_address == address)
    {
        return if same_arena(row.instance, inst)
            && row.allocation == current
            && !row.retirement_pending
        {
            Ok(())
        } else {
            Err(nt_status::NtStatus::INVALID_PARAMETER)
        };
    }
    rows()
        .try_reserve(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    let owner = ledger().stage(domain, current)?;
    rows().push(Row {
        instance: inst,
        domain,
        allocation: current,
        staged_driver_object: None,
        owned_vpb: None,
        accepted: None,
        accepted_driver_object: None,
        registration: None,
        canonical_live: false,
        owner,
        retirement_pending: false,
    });
    Ok(())
}

pub(super) fn publish_registration(
    inst: DriverInstance,
    registration: HostedDevicePointerRegistration,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    let row = rows()
        .iter_mut()
        .find(|row| {
            same_arena(row.instance, inst)
                && row.allocation.component_address == registration.address()
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if row.retirement_pending {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if row.accepted != Some(registration) {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    if row.registration == Some(registration) {
        return if row.canonical_live { Ok(()) } else {
            Err(nt_status::NtStatus::INVALID_HANDLE)
        };
    }
    ledger().attach_registration(&row.owner, registration)?;
    row.registration = Some(registration);
    row.canonical_live = true;
    Ok(())
}

/// Capture the constructor's list owner under both physical locks before canonical bind.
/// A later provider mutation of DEVICE_OBJECT.DriverObject cannot redirect native unlink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeviceListOwner {
    Linked,
    Unlinked,
    /// Another driver's device. Its copied DRIVER_OBJECT has no device list to unlink from.
    Foreign,
}

pub(super) unsafe fn stage_device_projection(
    inst: DriverInstance, address: u64, list_owner: DeviceListOwner, expected_device_type: u32,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let current = allocation(inst, address)?;
    let row_index = rows()
        .iter()
        .position(|row| same_arena(row.instance, inst)
            && row.allocation.component_address == address)
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if rows()[row_index].retirement_pending || rows()[row_index].accepted.is_some()
        || rows()[row_index].allocation != current
        || current.capacity < WDM_X64_DEVICE_OBJECT_SIZE as u64 {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let offset = address.checked_sub(FSD_POOL_VADDR)
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    let exec = inst.exec_pool_va.checked_add(offset)
        .and_then(|base| base.checked_add(0x08))
        .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
    let driver_object = read_unaligned(exec as *const u64);
    let next_device = read_unaligned((exec + 8) as *const u64);
    let device_type = read_unaligned((exec + 0x40) as *const u32);
    let vpb_address = read_unaligned((exec - 8 + 0x38) as *const u64);
    if device_type != expected_device_type || vpb_address != 0 || rows()[row_index].owned_vpb.is_some() {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    if (list_owner == DeviceListOwner::Linked && driver_object == 0)
        || (list_owner == DeviceListOwner::Unlinked
            && (driver_object != 0 || next_device != 0))
        || (list_owner == DeviceListOwner::Foreign && (driver_object == 0 || next_device != 0)) {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    // The executive allocates the VPB while holding the authenticated provider pool lock.
    // Provider-writable DEVICE_OBJECT.Vpb is a view, never free authority.
    let owned_vpb = if nt_io_manager::device_type_needs_vpb(device_type) {
        let vpb_address = hosted_instance_pool_alloc_unlocked(inst, nt_io_manager::WDM_X64_VPB_SIZE as u64)
            .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let vpb = match allocation(inst, vpb_address) {
            Ok(vpb) => vpb,
            Err(status) => {
                assert!(hosted_instance_pool_free_unlocked(inst, vpb_address));
                return Err(status);
            }
        };
        if vpb.capacity < nt_io_manager::WDM_X64_VPB_SIZE as u64 {
            assert!(hosted_instance_pool_free_unlocked(inst, vpb_address));
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        let vpb_exec = inst.exec_pool_va + (vpb_address - FSD_POOL_VADDR);
        let bytes = core::slice::from_raw_parts_mut(vpb_exec as *mut u8, nt_io_manager::WDM_X64_VPB_SIZE);
        if nt_io_manager::write_wdm_vpb(bytes, address).is_err() {
            assert!(hosted_instance_pool_free_unlocked(inst, vpb_address));
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        Some(vpb)
    } else { None };
    rows()[row_index].staged_driver_object =
        Some(if list_owner == DeviceListOwner::Foreign { 0 } else { driver_object });
    rows()[row_index].owned_vpb = owned_vpb;
    if let Some(vpb) = owned_vpb {
        write_unaligned((exec - 8 + 0x38) as *mut u64, vpb.component_address);
    }
    Ok(())
}

/// Retain the minted canonical token before fallible physical catalog publication. A failed
/// later attach still leaves exact provenance for canonical cleanup and physical retirement.
pub(super) fn record_accepted_registration(
    inst: DriverInstance,
    registration: HostedDevicePointerRegistration,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    let row = rows()
        .iter_mut()
        .find(|row| same_arena(row.instance, inst)
            && row.allocation.component_address == registration.address())
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if row.retirement_pending || row.accepted.is_some_and(|accepted| accepted != registration) {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let driver_object = row.staged_driver_object
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    row.accepted_driver_object = Some(driver_object);
    row.accepted = Some(registration);
    Ok(())
}

#[must_use = "retain physical retirement across failed or uncertain effects"]
pub(super) struct Retirement {
    domain: HostedDomainIdentity,
    allocation: SourcePoolAllocationIdentity,
}

#[must_use = "keep allocation exclusion through the native free and acknowledgement"]
pub(super) struct LocalRetirement {
    receipt: Retirement,
    _pool: ExecutivePoolLockGuard,
    _guard: Guard,
}

/// Read-only validation while the exact physical catalog and allocator are both excluded.
/// The caller must perform no native effect until checked admission returns successfully.
pub(super) struct RetirementPreflight {
    domain: HostedDomainIdentity,
    accepted_driver_object: Option<u64>,
    owned_vpb: Option<SourcePoolAllocationIdentity>,
}

impl RetirementPreflight {
    pub(super) fn accepted_driver_object(&self) -> Option<u64> {
        self.accepted_driver_object
    }
    pub(super) unsafe fn owned_vpb_for_retirement(
        &self, inst: DriverInstance,
    ) -> Result<Option<SourcePoolAllocationIdentity>, nt_status::NtStatus> {
        let Some(vpb) = self.owned_vpb else { return Ok(None); };
        if allocation(inst, vpb.component_address)? != vpb {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        Ok(Some(vpb))
    }
    pub(super) unsafe fn related_allocation_exec(
        &self,
        address: u64,
    ) -> Result<u64, nt_status::NtStatus> {
        let row = rows()
            .iter()
            .find(|row| row.domain == self.domain && row.allocation.component_address == address)
            .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        if row.allocation.capacity < WDM_X64_DEVICE_OBJECT_SIZE as u64
            || allocation(row.instance, address)? != row.allocation
        {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        row.instance
            .exec_pool_va
            .checked_add(address - FSD_POOL_VADDR)
            .ok_or(nt_status::NtStatus::INVALID_PARAMETER)
    }
}

pub(super) unsafe fn admit_retirement(
    inst: DriverInstance,
    address: u64,
    registration: Option<HostedDevicePointerRegistration>,
) -> Result<LocalRetirement, nt_status::NtStatus> {
    admit_retirement_checked(inst, address, registration, |_| Ok(())).map(|(receipt, ())| receipt)
}

/// Structural refusals are known to have no native effect and leave the exact owner available.
/// Once this returns, callers must retain the pending row through every uncertain native effect.
pub(super) unsafe fn admit_retirement_checked<T>(
    inst: DriverInstance,
    address: u64,
    registration: Option<HostedDevicePointerRegistration>,
    check: impl FnOnce(&RetirementPreflight) -> Result<T, nt_status::NtStatus>,
) -> Result<(LocalRetirement, T), nt_status::NtStatus> {
    let guard = lock();
    let domain = validate_arena(inst)?;
    let pool =
        hosted_instance_pool_lock(inst.exec_pool_va).ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let current = allocation(inst, address)?;
    let index = rows()
        .iter()
        .position(|row| {
            same_arena(row.instance, inst) && row.allocation.component_address == address
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if rows()[index].retirement_pending {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    if rows()[index].accepted != registration {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    follow_replaced_vpb_unlocked(inst, domain, index);
    let checked = check(&RetirementPreflight {
        domain,
        accepted_driver_object: rows()[index].accepted_driver_object,
        owned_vpb: rows()[index].owned_vpb,
    })?;
    let row = &mut rows()[index];
    if row.registration.is_none() && registration.is_some() {
        ledger().attach_registration(&row.owner, registration.unwrap())?;
        row.registration = registration;
    }
    ledger().begin_retirement(&row.owner, domain, current, registration)?;
    row.retirement_pending = true;
    Ok((LocalRetirement {
        receipt: Retirement {
            domain,
            allocation: current,
        },
        _pool: pool,
        _guard: guard,
        },
        checked,
    ))
}

/// Called only by the exact native free owner after an acknowledged physical free.
pub(super) fn finish_retirement(retirement: LocalRetirement) -> Result<(), nt_status::NtStatus> {
    acknowledge(&retirement.receipt)
}

fn acknowledge(receipt: &Retirement) -> Result<(), nt_status::NtStatus> {
    let index = rows()
        .iter()
        .position(|row| row.domain == receipt.domain && row.allocation == receipt.allocation)
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    ledger().acknowledge_free(&mut rows()[index].owner)?;
    rows().swap_remove(index);
    Ok(())
}

pub(super) unsafe fn capture_allocation(
    inst: DriverInstance,
    address: u64,
) -> Result<SourcePoolAllocationIdentity, nt_status::NtStatus> {
    validate_arena(inst)?;
    let _pool =
        hosted_instance_pool_lock(inst.exec_pool_va).ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    allocation(inst, address)
}

/// Resolve an interior output cell to its exact physical pool allocation.
/// The caller retains the returned generation across a parked callback and
/// rechecks it before copyout; owned Device projections remain free excluded
/// by their registration, while other allocations need a temporary pin.
pub(super) unsafe fn capture_range_allocation(
    inst: DriverInstance,
    address: u64,
    bytes: u64,
) -> Result<SourcePoolAllocationIdentity, nt_status::NtStatus> {
    validate_arena(inst)?;
    let _pool =
        hosted_instance_pool_lock(inst.exec_pool_va).ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    allocation_containing(inst, address, bytes)
}

/// Free one row-owned graph member only when its original physical allocation is still live.
/// The caller clears its ownership bit only after this exact free acknowledges success.
pub(super) unsafe fn free_captured_allocation(
    inst: DriverInstance,
    expected: SourcePoolAllocationIdentity,
) -> bool {
    let Ok(_projection) = generic_free_admission(inst, expected.component_address) else {
        return false;
    };
    let Some(_pool) = hosted_instance_pool_lock(inst.exec_pool_va) else {
        return false;
    };
    if allocation(inst, expected.component_address) != Ok(expected) {
        return false;
    }
    hosted_instance_pool_free_unlocked(inst, expected.component_address)
}

/// Root rollback may free only the exact captured constructor set, not another chain.
pub(super) unsafe fn validate_rollback_allocations(
    inst: DriverInstance,
    driver: u64,
    pdo: u64,
    previous_head: u64,
    delete_pdo: bool,
    expected: &[u64],
) -> Result<(), nt_status::NtStatus> {
    validate_arena(inst)?;
    let _guard = lock();
    let _pool =
        hosted_instance_pool_lock(inst.exec_pool_va).ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    for (index, address) in expected.iter().enumerate() {
        if expected[..index].contains(address) {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        let row = rows()
            .iter()
            .find(|row| {
                same_arena(row.instance, inst) && row.allocation.component_address == *address
            })
            .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        if row.retirement_pending || allocation(inst, *address)? != row.allocation {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
    }
    let mut count = usize::from(delete_pdo);
    if delete_pdo && !expected.contains(&pdo) {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    let mut current = if driver == 0 {
        0
    } else {
        let (exec, capacity) = hosted_pool_allocation_exec_range(inst.exec_pool_va, driver)
            .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
        if capacity < WDM_X64_DRIVER_OBJECT_SIZE as u64 {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        read_unaligned((exec + 0x08) as *const u64)
    };
    while current != previous_head {
        if count >= expected.len() || current == 0 || current == pdo || !expected.contains(&current)
        {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        allocation(inst, current)?;
        let (exec, capacity) = hosted_pool_allocation_exec_range(inst.exec_pool_va, current)
            .ok_or(nt_status::NtStatus::INVALID_PARAMETER)?;
        if capacity < WDM_X64_DEVICE_OBJECT_SIZE as u64 {
            return Err(nt_status::NtStatus::INVALID_PARAMETER);
        }
        current = read_unaligned((exec + 0x10) as *const u64);
        count += 1;
    }
    if count != expected.len() {
        return Err(nt_status::NtStatus::INVALID_PARAMETER);
    }
    Ok(())
}

pub(super) fn registration(
    inst: DriverInstance,
    address: u64,
) -> Result<Option<HostedDevicePointerRegistration>, nt_status::NtStatus> {
    let _guard = lock();
    rows()
        .iter()
        .find(|row| same_arena(row.instance, inst) && row.allocation.component_address == address)
        .map(|row| row.canonical_live.then_some(row.registration).flatten())
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)
}

/// Retire the canonical anchor and invalidate the physical catalog as one serialized step.
/// A source RPC holding the catalog lock can therefore never observe an already retired token.
pub(super) fn retire_canonical_pointer(
    io: &mut ExecutiveIoManager,
    registration: HostedDevicePointerRegistration,
) -> Result<(), nt_status::NtStatus> {
    let _guard = lock();
    io.retire_hosted_device_pointer(registration)?;
    for row in rows().iter_mut() {
        if row.registration == Some(registration) {
            row.canonical_live = false;
        }
    }
    Ok(())
}

/// The pointer `domain` has for a device, its own or that of a copy.
pub(super) fn live_address(
    domain: HostedDomainIdentity,
    device: nt_io_manager::DeviceId,
) -> Option<u64> {
    let _guard = lock();
    rows().iter()
        .filter(|row| row.canonical_live && !row.retirement_pending)
        .filter_map(|row| row.registration)
        .find(|registration| registration.domain() == domain && registration.device_id() == device)
        .map(|registration| registration.address())
}

/// The source owner is already locked. Acquire the allocation catalog before the pool, matching
/// the physical retirement order, and hold both through the requestor ETHREAD write.
pub(super) fn with_live_verify_device_registration<T>(
    inst: DriverInstance,
    domain: HostedDomainIdentity,
    address: u64,
    use_registration: impl FnOnce(Option<HostedDevicePointerRegistration>) -> T,
) -> Result<T, nt_status::NtStatus> {
    let _guard = lock();
    let selected = if address == 0 { None } else {
        let mut matches = rows().iter().filter(|row| {
            row.registration.is_some_and(|registration| {
                registration.domain() == domain && registration.address() == address
            })
        });
        let row = matches.next().ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        if matches.next().is_some() || !row.canonical_live || row.retirement_pending {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        Some((row.instance, row.domain, row.allocation,
            row.registration.expect("selected published registration")))
    };
    let physical_pool = selected.map_or(inst.exec_pool_va, |(owner, _, _, _)| owner.exec_pool_va);
    let (first_pool, second_pool) = if inst.exec_pool_va <= physical_pool {
        (inst.exec_pool_va, physical_pool)
    } else {
        (physical_pool, inst.exec_pool_va)
    };
    let _first = unsafe { hosted_instance_pool_lock(first_pool) }
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    let _second = if second_pool == first_pool { None } else {
        Some(unsafe { hosted_instance_pool_lock(second_pool) }
            .ok_or(nt_status::NtStatus::DEVICE_BUSY)?)
    };
    let registration = if let Some((owner, physical_domain, exact, registration)) = selected {
        if unsafe { allocation(owner, address) }? != exact
            || ledger().physical_allocation_for_registration(registration)
                != Some((physical_domain, exact))
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        Some(registration)
    } else { None };
    Ok(use_registration(registration))
}

/// Prove the physical allocation behind one already identified published Device projection.
/// The registration may name a logical driver in another domain; the supplied instance is the
/// physical pool owner. Callers must separately revalidate the registration in IoManager and
/// the provider dependency before using this allocation as a dispatch route.
pub(super) unsafe fn published_allocation_for_registration(
    inst: DriverInstance,
    registration: HostedDevicePointerRegistration,
) -> Result<SourcePoolAllocationIdentity, nt_status::NtStatus> {
    let _guard = lock();
    let physical = validate_arena(inst)?;
    let row = rows()
        .iter()
        .find(|row| {
            same_arena(row.instance, inst)
                && row.domain == physical
                && row.allocation.component_address == registration.address()
                && row.registration == Some(registration)
        })
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
    if row.retirement_pending {
        return Err(nt_status::NtStatus::DEVICE_BUSY);
    }
    let exact = row.allocation;
    if ledger().physical_allocation_for_registration(registration) != Some((physical, exact)) {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    let _pool = hosted_instance_pool_lock(inst.exec_pool_va)
        .ok_or(nt_status::NtStatus::DEVICE_BUSY)?;
    if allocation(inst, registration.address())? != exact {
        return Err(nt_status::NtStatus::INVALID_HANDLE);
    }
    Ok(exact)
}

/// Cleanup provenance includes a canonical bind accepted before a later physical publication
/// refusal. Live callers use `registration`, which exposes only fully published rows.
pub(super) fn accepted_registration(
    inst: DriverInstance,
    address: u64,
) -> Result<Option<HostedDevicePointerRegistration>, nt_status::NtStatus> {
    let _guard = lock();
    rows()
        .iter()
        .find(|row| same_arena(row.instance, inst) && row.allocation.component_address == address)
        .map(|row| row.accepted)
        .ok_or(nt_status::NtStatus::INVALID_HANDLE)
}

pub(super) fn instance_quiesced(inst: DriverInstance) -> bool {
    let _guard = lock();
    !dma_adapter_pair::owns_pool(inst)
        && !dma_private_graph::owns_pool(inst)
        && !dma_owned_sg_alias::has_arena(inst)
        && !interrupt_projection::owns_pool(inst)
        && !file_rows().iter().any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
        && !rows()
            .iter()
            .any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
        && !temporary_pins()
        .iter()
        .any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
        && !video_pins()
        .iter()
        .any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
}

pub(super) fn instance_ready_to_drain_dma_tombstones(inst: DriverInstance) -> bool {
    let _guard = lock();
    !dma_adapter_pair::has_live_pair(inst)
        && !dma_private_graph::has_live_graph(inst)
        && !dma_owned_sg_alias::has_pending_effects(inst)
        && !interrupt_projection::has_live(inst)
        && !file_rows().iter().any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
        && !rows().iter().any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
        && !temporary_pins().iter().any(|row| same_arena(row.instance, inst) || same_pool(row.instance, inst))
}

pub(super) fn protects_allocation(inst: DriverInstance, address: u64) -> bool {
    let _guard = lock();
    dma_adapter_pair::protects(inst, address)
        || dma_private_graph::protects(inst, address)
        || interrupt_projection::protects(inst, address)
        || rows().iter().any(|row| {
        (same_arena(row.instance, inst) || same_pool(row.instance, inst))
            && address >= row.allocation.component_address
            && address < row.allocation.component_address + row.allocation.capacity
    })
}
