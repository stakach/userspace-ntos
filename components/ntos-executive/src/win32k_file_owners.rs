//! Per-open win32k FILE_OBJECT ownership backed by exact routed handle and I/O identities.

use alloc::vec::Vec;
use core::ptr::{addr_of, addr_of_mut};

use nt_io_manager::{
    consumer_file_projection::{ConsumerFileProjection, PreparedConsumerFileReference},
    DeviceId, FileId, FileReference,
    HostedDomainIdentity, HostedFileIdentity, HostedFilePublicationLease, HostedFileWaitLeaseLedger,
    WDM_X64_FILE_OBJECT_EVENT_OFFSET, WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET,
    WDM_X64_FILE_OBJECT_SIZE,
};
use nt_process::{
    native_handle::{NativeHandleCaller, NativeHandleScope}, HandleObject, ProcessId,
};

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Building,
    Live,
    Retiring,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BuildError {
    BusyNoEffect,
    Indeterminate,
    Status(i32),
}

struct Row {
    id: u64,
    owner: ProcessId,
    handle: u64,
    file_id: FileId,
    device_id: DeviceId,
    domain: HostedDomainIdentity,
    address: u64,
    allocation: Option<crate::win32k_subsystem::RootProviderPoolAllocation>,
    identity: Option<HostedFileIdentity>,
    projection: Option<ConsumerFileProjection>,
    phase: Phase,
    pending: usize,
    // One canonical completion-state reference protects the pending/live File projection.
    completion_held: bool,
    handle_closed: bool,
    failure: Option<i32>,
}

static mut ROWS: Vec<Row> = Vec::new();
static mut NEXT_ID: u64 = 1;
static mut WAIT_LEASES: HostedFileWaitLeaseLedger = HostedFileWaitLeaseLedger::new();
static mut WAIT_RECEIPTS: Vec<WaitReceipt> = Vec::new();

struct WaitReceipt {
    token: u64,
    row_id: u64,
    identity: HostedFileIdentity,
    releasing: bool,
    publication: Option<HostedFilePublicationLease>,
    reference: Option<FileReference>,
}

unsafe fn wait_leases() -> &'static mut HostedFileWaitLeaseLedger {
    &mut *addr_of_mut!(WAIT_LEASES)
}

unsafe fn wait_receipts() -> &'static mut Vec<WaitReceipt> {
    &mut *addr_of_mut!(WAIT_RECEIPTS)
}

unsafe fn rows() -> &'static mut Vec<Row> {
    &mut *addr_of_mut!(ROWS)
}

unsafe fn row(id: u64) -> Option<&'static mut Row> {
    rows().iter_mut().find(|row| row.id == id)
}

unsafe fn id_for_handle(owner: ProcessId, handle: u64, file_id: FileId) -> Option<u64> {
    rows().iter().find(|row| {
        row.owner == owner && row.handle == handle && row.file_id == file_id
    }).map(|row| row.id)
}

unsafe fn id_for_address(address: u64) -> Option<u64> {
    rows().iter().find(|row| row.address == address && address != 0).map(|row| row.id)
}

pub(crate) unsafe fn quiescent() -> bool {
    rows().is_empty() && wait_receipts().is_empty()
}

/// The publication lease held by the caller fences this exact root-owned allocation.
pub(crate) unsafe fn mode_projection_address(identity: HostedFileIdentity) -> Result<Option<u64>, u32> {
    let Some(owner) = rows().iter().find(|row| row.identity == Some(identity)) else {
        return Ok(None);
    };
    if owner.phase != Phase::Live || owner.file_id != identity.file_id()
        || owner.address != identity.address()
    {
        return Err(STATUS_INVALID_HANDLE as u32);
    }
    let allocation = owner.allocation.ok_or(STATUS_INVALID_HANDLE as u32)?;
    if allocation.address() != owner.address
        || allocation.length() < WDM_X64_FILE_OBJECT_SIZE as u64
    {
        return Err(STATUS_INVALID_HANDLE as u32);
    }
    Ok(Some(allocation.address()))
}

/// Admit an embedded FILE_OBJECT Event only while the exact projection is still referenced.
/// The row pin is recorded before acquiring independently owned canonical receipts, so
/// retirement cannot recycle its address during any external I/O-manager operation.
pub(crate) unsafe fn acquire_wait_identity_for_event(
    domain: HostedDomainIdentity,
    event: u64,
) -> Result<(HostedFileIdentity, u64), i32> {
    let id = rows()
        .iter()
        .find(|row| {
            row.address != 0
                && row.address.checked_add(WDM_X64_FILE_OBJECT_EVENT_OFFSET as u64) == Some(event)
        })
        .map(|row| row.id)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let identity = wait_identity_for_row(id, false)?;
    if identity.domain() != domain {
        return Err(STATUS_INVALID_HANDLE);
    }
    wait_receipts()
        .try_reserve(1)
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    let token = wait_leases().acquire(id, identity).map_err(|status| status.raw())?;
    wait_receipts().push(WaitReceipt {
        token,
        row_id: id,
        identity,
        releasing: false,
        publication: None,
        reference: None,
    });

    let result = (|| -> Result<(), i32> {
        let reference = io_manager_mut()
            .retain_file_reference(identity.file_id())
            .map_err(|status| status.raw())?;
        wait_receipts()
            .iter_mut()
            .find(|receipt| receipt.token == token)
            .ok_or(STATUS_INVALID_HANDLE)?
            .reference = Some(reference);
        let publication = io_manager_mut()
            .lease_hosted_file_identity(identity)
            .map_err(|status| status.raw())?;
        wait_receipts()
            .iter_mut()
            .find(|receipt| receipt.token == token)
            .ok_or(STATUS_INVALID_HANDLE)?
            .publication = Some(publication);
        Ok(())
    })();
    if let Err(status) = result {
        if release_wait_identity(identity.domain(), token).is_err() {
            park();
        }
        return Err(status);
    }
    Ok((identity, token))
}

/// Retain the token and any unreleased receipts on uncertainty. Redrive may complete a
/// partially released token without requiring LIFO pointer-reference behavior.
pub(crate) unsafe fn release_wait_identity(domain: HostedDomainIdentity, token: u64) -> Result<(), i32> {
    let index = wait_receipts()
        .iter()
        .position(|receipt| token != 0 && receipt.token == token)
        .ok_or(STATUS_INVALID_HANDLE)?;
    let receipt = &mut wait_receipts()[index];
    if receipt.identity.domain() != domain {
        return Err(STATUS_INVALID_HANDLE);
    }
    receipt.releasing = true;
    if let Some(reference) = receipt.reference.as_mut() {
        io_manager_mut()
            .release_file_reference(reference)
            .map_err(|status| status.raw())?;
        receipt.reference = None;
    }
    if let Some(publication) = receipt.publication.as_mut() {
        io_manager_mut()
            .release_hosted_file_publication(publication)
            .map_err(|status| status.raw())?;
        receipt.publication = None;
    }
    wait_leases()
        .release(receipt.token, receipt.row_id, receipt.identity)
        .map_err(|status| status.raw())?;
    let row_id = receipt.row_id;
    wait_receipts().swap_remove(index);
    if row(row_id).is_some_and(|owner| owner.phase == Phase::Retiring) {
        let _ = retire(row_id);
    }
    Ok(())
}

pub(crate) unsafe fn wait_identity_for_canonical(
    file_id: u64,
    binding_generation: u64,
) -> Result<HostedFileIdentity, i32> {
    let id = rows()
        .iter()
        .find(|row| {
            row.identity.is_some_and(|identity| {
                identity.file_id().raw() == file_id
                    && identity.binding_generation() == binding_generation
            })
        })
        .map(|row| row.id)
        .ok_or(STATUS_INVALID_HANDLE)?;
    wait_identity_for_row(id, true)
}

unsafe fn wait_identity_for_row(id: u64, allow_wait_lease: bool) -> Result<HostedFileIdentity, i32> {
    let row = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    if row.phase == Phase::Building {
        return Err(STATUS_INVALID_HANDLE);
    }
    let identity = row.identity.ok_or(STATUS_INVALID_HANDLE)?;
    let projection = row.projection.as_ref().ok_or(STATUS_INVALID_HANDLE)?;
    if ((row.phase == Phase::Uncertain || projection.pointer_reference_count() == 0)
        && !(allow_wait_lease && wait_leases().has_lease(id, identity)))
        || io_manager_mut()
            .hosted_file_identity_at(identity.domain(), identity.file_id(), identity.address())
            .map_err(|status| status.raw())?
            != Some(identity)
    {
        return Err(STATUS_INVALID_HANDLE);
    }
    Ok(identity)
}

/// Keep the visible WDM Event header coherent with the canonical completion table. Wait
/// admission and selection never trust this field as authority.
pub(crate) unsafe fn sync_event_signal(file_id: u64, signaled: bool) {
    for row in rows().iter() {
        if row.phase != Phase::Uncertain
            && row.address != 0
            && row.identity.is_some_and(|identity| identity.file_id().raw() == file_id)
            && row.projection.is_some()
        {
            let state = (row.address + WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET as u64)
                as *const core::sync::atomic::AtomicI32;
            (*state).store(i32::from(signaled), core::sync::atomic::Ordering::Release);
        }
    }
}

/// Each call owns a separately prepared canonical File reference. The first caller builds one
/// consumer-local body; later callers adopt their already owned references into that same body.
/// A pool Busy leaves the Building row and its exact allocation receipts unchanged.
pub(crate) unsafe fn try_build(
    id: u64,
    prepared: &mut Option<PreparedConsumerFileReference>,
) -> Result<u64, BuildError> {
    let owner = row(id).ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
    if let Some(status) = owner.failure {
        return Err(BuildError::Status(status));
    }
    if owner.phase == Phase::Uncertain || !owner.completion_held {
        return Err(BuildError::Indeterminate);
    }
    let (file_id, device_id) = (owner.file_id, owner.device_id);
    let receipt = prepared.as_ref().ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
    if receipt.file_id() != file_id || receipt.device_id() != device_id
        || receipt.domain() != owner.domain
    {
        return Err(BuildError::Status(STATUS_INVALID_HANDLE));
    }
    if let Some(projection) = row(id).and_then(|owner| owner.projection.as_mut()) {
        let receipt = prepared.take().ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
        return match receipt.adopt_existing(io_manager_mut(), projection) {
            Ok(pointer) => Ok(pointer),
            Err((status, receipt)) => {
                *prepared = Some(receipt);
                Err(BuildError::Status(status.raw()))
            }
        };
    }
    if row(id).is_some_and(|owner| owner.phase != Phase::Building) {
        return Err(BuildError::Status(STATUS_INVALID_HANDLE));
    }
    win32k_device_consumer::try_ensure_projection(device_id).map_err(|error| match error {
        win32k_device_consumer::ProjectionError::BusyNoEffect => BuildError::BusyNoEffect,
        win32k_device_consumer::ProjectionError::Indeterminate => BuildError::Indeterminate,
        win32k_device_consumer::ProjectionError::Status(status) => BuildError::Status(status),
    })?;
    try_allocate_file_body(id)?;
    let address = row(id).ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?.address;
    if row(id).is_some_and(|owner| owner.identity.is_none()) {
        let identity = receipt.bind_file_identity(io_manager_mut(), address)
            .map_err(|status| BuildError::Status(status.raw()))?;
        row(id).ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?.identity = Some(identity);
    }
    let identity = row(id).and_then(|owner| owner.identity)
        .ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
    let registration = win32k_device_consumer::file_device_registration(device_id, receipt.domain())
        .map_err(BuildError::Status)?;
    // Pool admission can yield while canonical I/O changes the Event. The row's
    // completion reference also preserves this state after the opening handle closes.
    // Read it after the last pool operation, before the memory-only body adoption.
    let handler = crate::service_sec_image::registry_live_handler_pointer()
        .map_err(|_| BuildError::Indeterminate)?;
    let signaled = (*handler).file_completion.is_signaled(file_id.raw())
        .map_err(|_| BuildError::Indeterminate)?;
    let bytes = core::slice::from_raw_parts_mut(address as *mut u8, WDM_X64_FILE_OBJECT_SIZE);
    let receipt = prepared.take().ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
    let projection = match receipt.adopt(io_manager_mut(), identity, registration, bytes) {
        Ok(projection) => projection,
        Err((status, receipt)) => {
            *prepared = Some(receipt);
            return Err(BuildError::Status(status.raw()));
        }
    };
    let offset = WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET;
    bytes[offset..offset + 4].copy_from_slice(&i32::from(signaled).to_le_bytes());
    let owner = row(id).ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
    owner.projection = Some(projection);
    if owner.handle_closed && owner.projection.as_ref().is_some_and(|projection| projection.opening_handle_is_open()) {
        // Adoption already consumed a canonical pointer reference. An impossible close
        // mismatch cannot be reported as an ordinary failed build or replayed safely.
        if owner.projection.as_mut().is_none_or(|projection| projection.handle_closed(identity).is_err()) {
            owner.phase = Phase::Uncertain;
            return Err(BuildError::Indeterminate);
        }
    }
    owner.phase = if owner.handle_closed { Phase::Retiring } else { Phase::Live };
    Ok(address)
}

/// The only native pool allocation for a File body. A held component gate returns Busy with
/// no partial Row or allocator effect; a successful receipt is recorded before publication.
unsafe fn try_allocate_file_body(id: u64) -> Result<(), BuildError> {
    if row(id).is_some_and(|owner| owner.allocation.is_some()) {
        return Ok(());
    }
    let allocation = crate::win32k_subsystem::try_allocate_root_provider_pool_allocation(
        WDM_X64_FILE_OBJECT_SIZE as u64,
    ).map_err(|error| match error {
        crate::win32k_subsystem::RootPoolError::BusyNoEffect => BuildError::BusyNoEffect,
        crate::win32k_subsystem::RootPoolError::Indeterminate => BuildError::Indeterminate,
        crate::win32k_subsystem::RootPoolError::InvalidIdentity =>
            BuildError::Status(STATUS_INVALID_HANDLE),
        crate::win32k_subsystem::RootPoolError::InsufficientResources =>
            BuildError::Status(STATUS_INSUFFICIENT_RESOURCES),
    })?;
    let owner = row(id).ok_or(BuildError::Status(STATUS_INVALID_HANDLE))?;
    owner.address = allocation.address();
    owner.allocation = Some(allocation);
    Ok(())
}

/// Release the row's completion reference once logical projection retirement is complete.
/// The non-handle release cannot start CLEANUP, but may retire its completion-port binding.
unsafe fn release_completion_reference(id: u64) -> Result<(), i32> {
    let owner = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    if !owner.completion_held {
        return Ok(());
    }
    let file_id = owner.file_id.raw();
    let handler = crate::service_sec_image::registry_live_handler_pointer()
        .map_err(|status| status as i32)?;
    let release = (*handler).file_completion.release_file(file_id)
        .map_err(|status| status as i32)?;
    owner.completion_held = false;
    (*handler).complete_file_reference_release(file_id, release);
    Ok(())
}

/// Retire exact receipts before returning the native allocation to the provider pool.
unsafe fn retire(id: u64) -> Result<(), i32> {
    if !wait_leases().can_retire(id) {
        return Err(nt_status::NtStatus::DEVICE_BUSY.raw());
    }
    let owner = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    if owner.phase != Phase::Retiring || owner.pending != 0 {
        return Err(nt_status::NtStatus::DEVICE_BUSY.raw());
    }
    if let Some(projection) = owner.projection.as_mut() {
        if !projection.is_ready_to_retire() {
            return Err(nt_status::NtStatus::DEVICE_BUSY.raw());
        }
        win32k_device_consumer::retire_file_owner(projection)?;
        owner.projection = None;
        owner.identity = None;
    }
    if let Some(identity) = owner.identity {
        win32k_device_consumer::retire_file_projection(identity)?;
        owner.identity = None;
    }
    // A subsequent Busy/uncertain pool retirement owns only the physical allocation.
    release_completion_reference(id)?;
    let owner = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    if let Some(allocation) = owner.allocation {
        if allocation.address() != owner.address {
            owner.phase = Phase::Uncertain;
            return Err(STATUS_INVALID_HANDLE);
        }
        let retired = crate::win32k_subsystem::try_retire_root_provider_pool_allocation(allocation);
        let owner = row(id).ok_or(STATUS_INVALID_HANDLE)?;
        match retired {
            Ok(()) => {},
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) =>
                return Err(nt_status::NtStatus::DEVICE_BUSY.raw()),
            Err(_) => {
                owner.phase = Phase::Uncertain;
                return Err(STATUS_INVALID_HANDLE);
            }
        }
        owner.address = 0;
        owner.allocation = None;
    }
    let index = rows().iter().position(|row| row.id == id).ok_or(STATUS_INVALID_HANDLE)?;
    rows().swap_remove(index);
    Ok(())
}

/// Admission authenticates a typed process handle and retains a canonical File before a
/// retained service Reply is parked. No native pool effect occurs here.
pub(crate) unsafe fn prepare_reference_handle(
    caller: NativeHandleCaller,
    handle: u64,
    access: u32,
    mode: u8,
    domain: HostedDomainIdentity,
) -> Result<(u64, PreparedConsumerFileReference, u32, u32), i32> {
    let _durable = crate::allocator::enter_durable();
    (|| -> Result<(u64, PreparedConsumerFileReference, u32, u32), i32> {
        if mode > 1 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let (owner, file_id, device_id, grant, attributes) =
            crate::service_sec_image::with_provider_process_manager(|pm| {
                pm.validate_native_handle_caller(caller)?;
                let (file_id, device_id) = pm.lookup_native_routed_file_handle(caller, handle, 0)?;
                let target = pm.inspect_native_close_target(caller, handle)?;
                if target.object() != (HandleObject::RoutedFile { file_id, device_id }) {
                    return Err(STATUS_INVALID_HANDLE as u32);
                }
                let NativeHandleScope::Table { owner, .. } =
                    pm.decode_native_handle(caller, handle)? else {
                    return Err(STATUS_INVALID_HANDLE as u32);
                };
                let info = target.information();
                let grant = info.granted_access.ok_or(STATUS_INVALID_HANDLE as u32)?;
                Ok((owner, FileId(file_id), DeviceId(device_id), grant, info.attributes))
            }).map_err(|status| status as i32)?;
        if mode == 1 && access & !grant != 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        if let Some(id) = id_for_handle(owner, handle, file_id) {
            let row = row(id).ok_or(STATUS_INVALID_HANDLE)?;
            if row.device_id != device_id || row.domain != domain || row.phase == Phase::Uncertain
                || row.failure.is_some() || row.handle_closed || !row.completion_held
            {
                return Err(STATUS_INVALID_HANDLE);
            }
            let next = row.pending.checked_add(1).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            let receipt = ConsumerFileProjection::prepare_handle_reference(
                io_manager_mut(), file_id, device_id, domain,
            ).map_err(|status| status.raw())?;
            row.pending = next;
            return Ok((id, receipt, grant, attributes));
        }
        let next = (*addr_of!(NEXT_ID)).checked_add(1).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        rows().try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let handler = crate::service_sec_image::registry_live_handler_pointer()
            .map_err(|status| status as i32)?;
        (*handler).file_completion.retain_file(file_id.raw())
            .map_err(|status| status as i32)?;
        let prepared = ConsumerFileProjection::prepare_handle_reference(
            io_manager_mut(), file_id, device_id, domain,
        );
        let (phase, pending, failure) = match &prepared {
            Ok(_) => (Phase::Building, 1, None),
            Err(status) => (Phase::Retiring, 0, Some(status.raw())),
        };
        let id = *addr_of!(NEXT_ID);
        rows().push(Row {
            id, owner, handle, file_id, device_id, domain, address: 0, allocation: None,
            identity: None, projection: None, phase,
            pending, completion_held: true, handle_closed: false, failure,
        });
        *addr_of_mut!(NEXT_ID) = next;
        match prepared {
            Ok(receipt) => Ok((id, receipt, grant, attributes)),
            Err(status) => {
                // The failed preparation still owns the completion reference. If rollback
                // cannot finish now, the Retiring row preserves custody for redrive.
                let _ = retire(id);
                Err(status.raw())
            }
        }
    })()
}

pub(crate) unsafe fn fail_build(id: u64, status: i32) {
    if let Some(owner) = row(id) {
        if owner.phase == Phase::Building {
            owner.failure = Some(status);
            owner.phase = Phase::Retiring;
        }
    }
}

pub(crate) unsafe fn quarantine_build(id: u64) {
    if let Some(owner) = row(id) {
        owner.phase = Phase::Uncertain;
    }
}

pub(crate) unsafe fn finish_pending(id: u64) -> Result<(), i32> {
    let owner = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    owner.pending = owner.pending.checked_sub(1).ok_or(STATUS_INVALID_HANDLE)?;
    if owner.pending == 0 && owner.phase == Phase::Building {
        owner.phase = Phase::Retiring;
    }
    if owner.pending == 0 && owner.phase == Phase::Retiring {
        let _ = retire(id);
    }
    Ok(())
}

pub(crate) unsafe fn rollback_adopted_reference(id: u64) -> Result<(), i32> {
    let owner = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    let identity = owner.identity.ok_or(STATUS_INVALID_HANDLE)?;
    let projection = owner.projection.as_mut().ok_or(STATUS_INVALID_HANDLE)?;
    win32k_device_consumer::dereference_file_owner(projection, identity)
}

pub(crate) unsafe fn reference_pointer(domain: HostedDomainIdentity, address: u64) -> Result<u64, i32> {
    let id = id_for_address(address).ok_or(STATUS_INVALID_HANDLE)?;
    let row = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    if matches!(row.phase, Phase::Building | Phase::Uncertain) {
        return Err(STATUS_INVALID_HANDLE);
    }
    let identity = row.identity.ok_or(STATUS_INVALID_HANDLE)?;
    if identity.domain() != domain {
        return Err(STATUS_INVALID_HANDLE);
    }
    let projection = row.projection.as_mut().ok_or(STATUS_INVALID_HANDLE)?;
    win32k_device_consumer::reference_file_by_pointer(projection, identity)?;
    Ok((projection.pointer_reference_count() as u64).saturating_add(1))
}

pub(crate) unsafe fn dereference_pointer(domain: HostedDomainIdentity, address: u64) -> Result<u64, i32> {
    let id = id_for_address(address).ok_or(STATUS_INVALID_HANDLE)?;
    let row = row(id).ok_or(STATUS_INVALID_HANDLE)?;
    let identity = row.identity.ok_or(STATUS_INVALID_HANDLE)?;
    if identity.domain() != domain {
        return Err(STATUS_INVALID_HANDLE);
    }
    let projection = row.projection.as_mut().ok_or(STATUS_INVALID_HANDLE)?;
    win32k_device_consumer::dereference_file_owner(projection, identity)?;
    let count = projection.pointer_reference_count() as u64;
    if row.phase == Phase::Retiring {
        let _ = retire(id);
    }
    Ok(count.saturating_add(1))
}

pub(crate) unsafe fn try_related_device_address(
    domain: HostedDomainIdentity,
    address: u64,
) -> Result<u64, win32k_device_consumer::ProjectionError> {
    use win32k_device_consumer::ProjectionError;
    let id = id_for_address(address).ok_or(ProjectionError::Status(STATUS_INVALID_HANDLE))?;
    let row = row(id).ok_or(ProjectionError::Status(STATUS_INVALID_HANDLE))?;
    if matches!(row.phase, Phase::Building | Phase::Uncertain) {
        return Err(ProjectionError::Status(STATUS_INVALID_HANDLE));
    }
    let projection = row.projection.as_ref().ok_or(ProjectionError::Status(STATUS_INVALID_HANDLE))?;
    if projection.identity().domain() != domain {
        return Err(ProjectionError::Status(STATUS_INVALID_HANDLE));
    }
    if projection.pointer_reference_count() == 0 {
        return Err(ProjectionError::Status(STATUS_INVALID_HANDLE));
    }
    win32k_device_consumer::try_related_file_device_address(projection)
}

/// Capture a kernel FileObject independently of its possibly closed original handle.
pub(crate) unsafe fn capture_section_pointer(
    address: u64,
) -> Result<crate::driver_launch::hosted_file_capture::Capture, u32> {
    let id = id_for_address(address).ok_or(STATUS_INVALID_HANDLE as u32)?;
    let identity = wait_identity_for_row(id, false).map_err(|status| status as u32)?;
    let (file_id, device_id) = {
        let owner = row(id).ok_or(STATUS_INVALID_HANDLE as u32)?;
        if owner.identity != Some(identity) || owner.address != address {
            return Err(STATUS_INVALID_HANDLE as u32);
        }
        (owner.file_id.raw(), owner.device_id.raw())
    };
    // MmCreateSection's supplied FileObject path references the object directly;
    // the canonical backing policy still validates protection and storage rights.
    const KERNEL_FILE_DATA_ACCESS: u32 = 0x0001 | 0x0002 | 0x0020;
    crate::driver_launch::hosted_file_capture::capture_owned(
        file_id, device_id, KERNEL_FILE_DATA_ACCESS,
    )
}

/// Record a committed handle close without entering retirement or the live handler.
fn mark_row_handle_closed(row: &mut Row) {
    row.handle_closed = true;
    if row.phase == Phase::Live {
        let closed = match (row.identity, row.projection.as_mut()) {
            (Some(identity), Some(projection)) => projection.handle_closed(identity)
                .map_err(|status| status.raw()),
            _ => Err(STATUS_INVALID_HANDLE),
        };
        match closed {
            Ok(()) => row.phase = Phase::Retiring,
            Err(status) => {
                // The process-table close is committed. Preserve the exact row and receipts
                // rather than release a projection whose close state is inconsistent.
                row.phase = Phase::Uncertain;
                static COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                if COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 32 {
                    print_str(b"[win32k-file-close-quarantine] row=");
                    print_u64(row.id);
                    print_str(b" file=");
                    print_hex64(row.file_id.raw());
                    print_str(b" owner=");
                    print_u64(row.owner as u64);
                    print_str(b" handle=");
                    print_hex64(row.handle);
                    print_str(b" domain=");
                    print_hex64(row.domain.domain_id.raw());
                    print_str(b"/");
                    print_hex64(row.domain.cookie);
                    print_str(b" address=");
                    print_hex64(row.address);
                    print_str(b" binding=");
                    print_u64(row.identity.map_or(0, |identity| identity.binding_generation()));
                    print_str(b" status=");
                    print_hex64(status as u32 as u64);
                    print_str(b"\n");
                }
            }
        }
    }
}

/// The caller has already committed the exact typed process-table close.
pub(crate) unsafe fn handle_closed(
    owner: ProcessId,
    handle: u64,
    file_id: u64,
) {
    for row in rows().iter_mut().filter(|row| {
        row.owner == owner && row.handle == handle && row.file_id == FileId(file_id)
    }) {
        mark_row_handle_closed(row);
    }
    redrive();
}

/// A canonical final handle release covers every projection of this exact File, including
/// close paths that did not enter the routed-handle worker. The handler can start CLEANUP
/// after this memory-only transition; ordinary maintenance owns physical retirement.
pub(crate) unsafe fn mark_last_handle_closed(file_id: u64) {
    for row in rows().iter_mut().filter(|row| row.file_id == FileId(file_id)) {
        mark_row_handle_closed(row);
    }
}

pub(crate) unsafe fn redrive() {
    let mut cursor = 0;
    while let Some((token, domain)) = wait_receipts()
        .iter()
        .filter(|receipt| receipt.releasing && receipt.token > cursor)
        .map(|receipt| (receipt.token, receipt.identity.domain()))
        .min_by_key(|(token, _)| *token)
    {
        cursor = token;
        let _ = release_wait_identity(domain, token);
    }
    let mut cursor = 0;
    while let Some(id) = rows().iter().filter(|row| {
        row.phase == Phase::Retiring && row.id > cursor
    }).map(|row| row.id).min() {
        cursor = id;
        let _ = retire(id);
    }
}
