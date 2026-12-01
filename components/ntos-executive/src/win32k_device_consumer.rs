//! Canonical device projections for the independent win32k I/O consumer.

use super::*;
use nt_component_suspension::LaneDispatchIdentity;
use nt_provider_wait::{CatalogIdentity, ProviderDomainIdentity};

#[path = "win32k_device_consumer/identity_bridge.rs"]
mod identity_bridge;

#[derive(Clone, Copy)]
enum ProjectionAllocation {
    Live(crate::win32k_subsystem::RootProviderPoolAllocation),
    Quarantined {
        allocation: crate::win32k_subsystem::RootProviderPoolAllocation,
        status: i32,
    },
}

impl ProjectionAllocation {
    fn live(self) -> Option<crate::win32k_subsystem::RootProviderPoolAllocation> {
        match self {
            Self::Live(allocation) => Some(allocation),
            Self::Quarantined { .. } => None,
        }
    }
}

struct Projection {
    address: u64,
    device: nt_io_manager::DeviceId,
    registration: Option<nt_io_manager::HostedDevicePointerRegistration>,
    bound: bool,
    pdo_identity: Option<nt_pnp_manager::DevnodeIdentity>,
    owned_allocation: Option<ProjectionAllocation>,
}

struct Consumer {
    catalog: CatalogIdentity,
    provider: ProviderDomainIdentity,
    domain: HostedDomainIdentity,
    pml4: u64,
    retiring: bool,
    projections: Vec<Projection>,
}

static mut CONSUMER: Option<Consumer> = None;

#[derive(Clone, Copy, Default)]
pub(crate) struct ConsumerStats {
    pub projections: usize,
    pub references: usize,
    pub retiring: bool,
    pub domain: u64,
    pub cookie: u64,
}

pub(crate) unsafe fn stats() -> ConsumerStats {
    let Some(consumer) = (&*core::ptr::addr_of!(CONSUMER)).as_ref() else {
        return ConsumerStats::default();
    };
    ConsumerStats {
        projections: consumer.projections.len(),
        references: consumer
            .projections
            .iter()
            .filter(|p| p.registration.is_some())
            .count(),
        retiring: consumer.retiring,
        domain: consumer.domain.domain_id.raw(),
        cookie: consumer.domain.cookie,
    }
}

unsafe fn consumer_mut() -> Result<&'static mut Consumer, i32> {
    (&mut *core::ptr::addr_of_mut!(CONSUMER))
        .as_mut()
        .ok_or(STATUS_DEVICE_NOT_READY)
}

/// Retained pointer release is independent of the original handle caller and of new-consumer
/// admission. The authenticated physical provider must still own this exact consumer VSpace.
pub(crate) unsafe fn retained_consumer_domain(
    catalog: CatalogIdentity,
    provider: ProviderDomainIdentity,
    pml4: u64,
) -> Result<HostedDomainIdentity, i32> {
    if (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity() != Some(catalog)
        || crate::current_win32k_provider_domain() != Some(provider)
        || !crate::win32k_provider_domain_is_current(provider)
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let consumer = consumer_mut()?;
    identity_bridge::retained_domain(
        (consumer.catalog, consumer.provider, consumer.pml4, consumer.domain),
        (catalog, provider, pml4),
        io_manager_mut().hosted_domain_identity(consumer.domain.domain_id),
    ).ok_or(STATUS_ACCESS_DENIED)
}

/// Diagnostic observation only; it neither admits a request nor manufactures a zero for a missing
/// registration. Caller references are independent of the registration's enduring base reference.
pub(crate) unsafe fn pointer_reference_count(address: u64) -> Result<Option<u64>, i32> {
    let Some(consumer) = (&*core::ptr::addr_of!(CONSUMER)).as_ref() else {
        return Ok(None);
    };
    let registration = consumer
        .projections
        .iter()
        .find(|p| p.address == address)
        .and_then(|p| p.registration);
    registration
        .map(|registration| {
            io_manager_mut()
                .hosted_device_pointer_count(registration)
                .map_err(|status| status.raw())
        })
        .transpose()
}

unsafe fn live_consumer() -> Result<&'static mut Consumer, i32> {
    let consumer = consumer_mut()?;
    if consumer.retiring
        || (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS)).identity()
            != Some(consumer.catalog)
        || !crate::win32k_provider_domain_is_current(consumer.provider)
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(consumer)
}

/// Root-only registration before the genuine primary DriverEntry dispatch starts.
pub(crate) unsafe fn register_consumer(pml4: u64) -> Result<(), i32> {
    let _durable = crate::allocator::enter_durable();
    if pml4 == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let provider = crate::current_win32k_provider_domain().ok_or(STATUS_DEVICE_NOT_READY)?;
    let catalog = (&*core::ptr::addr_of!(crate::PROVIDER_WAIT_DOMAINS))
        .identity()
        .ok_or(STATUS_DEVICE_NOT_READY)?;
    if let Some(existing) = (&*core::ptr::addr_of!(CONSUMER)).as_ref() {
        return if !existing.retiring
            && existing.catalog == catalog
            && existing.provider == provider
            && existing.pml4 == pml4
        {
            Ok(())
        } else {
            Err(STATUS_ACCESS_DENIED)
        };
    }
    let domain = io_manager_mut().register_hosted_domain();
    *core::ptr::addr_of_mut!(CONSUMER) = Some(Consumer {
        catalog,
        provider,
        domain,
        pml4,
        retiring: false,
        projections: Vec::new(),
    });
    Ok(())
}

/// Admit the pointer ledger before native publication. Partial binding remains recorded for retry;
/// only the registered ledger anchor grants lifetime, independently of caller pointer references.
pub(crate) unsafe fn bind_projection(
    address: u64,
    device: nt_io_manager::DeviceId,
) -> Result<(), i32> {
    let _durable = crate::allocator::enter_durable();
    if address == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let consumer = live_consumer()?;
    let index = if let Some(index) = consumer
        .projections
        .iter()
        .position(|p| p.address == address)
    {
        if consumer.projections[index].device != device {
            return Err(STATUS_ACCESS_DENIED);
        }
        index
    } else {
        if consumer.projections.iter().any(|p| p.device == device) {
            return Err(STATUS_ACCESS_DENIED);
        }
        consumer
            .projections
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let pdo_identity = hosted_pnp_manager_mut().devnode_identity_for_pdo(device.raw());
        consumer.projections.push(Projection {
            address,
            device,
            registration: None,
            bound: false,
            pdo_identity,
            owned_allocation: None,
        });
        consumer.projections.len() - 1
    };
    io_manager_mut()
        .bind_hosted_device_identity(consumer.domain, address, device)
        .map_err(|e| e.raw())?;
    consumer.projections[index].bound = true;
    if let Some(registration) = consumer.projections[index].registration {
        io_manager_mut()
            .hosted_device_pointer_count(registration)
            .map_err(|e| e.raw())?;
    } else {
        let registration = io_manager_mut()
            .register_hosted_device_pointer(consumer.domain, address)
            .map_err(|e| e.raw())?;
        consumer.projections[index].registration = Some(registration);
    }
    Ok(())
}

/// A projection can only be retried when the pool lock was unavailable before allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProjectionError {
    BusyNoEffect,
    Indeterminate,
    Status(i32),
}

/// Project any canonical opening or attachment-top Device into win32k's VSpace. One durable
/// registration is shared by all File projections for that Device, including after handle close.
/// Pool acquisition is one attempt. Busy occurs before a new Projection row or native body
/// exists, so a retained caller may retry with its original owner and Reply intact.
pub(crate) unsafe fn try_ensure_projection(
    device: nt_io_manager::DeviceId,
) -> Result<u64, ProjectionError> {
    let _durable = crate::allocator::enter_durable();
    let consumer = live_consumer().map_err(ProjectionError::Status)?;
    if let Some(row) = consumer.projections.iter().find(|row| row.device == device) {
        if row.bound && row.registration.is_some() {
            return Ok(row.address);
        }
        if row.owned_allocation.is_none() {
            return Err(ProjectionError::Status(STATUS_DEVICE_NOT_READY));
        }
    }
    let io = io_manager_mut();
    let record = io.device(device).ok_or(ProjectionError::Status(STATUS_INVALID_DEVICE_REQUEST))?;
    if record.delete_pending || record.stack_size == 0 || io.driver(record.driver_id).is_none() {
        return Err(ProjectionError::Status(STATUS_INVALID_DEVICE_REQUEST));
    }
    let (device_type, flags, characteristics, stack_size) = (
        record.device_type.0,
        record.flags.bits(),
        record.characteristics.bits(),
        record.stack_size,
    );
    let pdo_identity = hosted_pnp_manager_mut().devnode_identity_for_pdo(device.raw());
    let driver_size = nt_io_manager::WDM_X64_DRIVER_OBJECT_SIZE as u64;
    let extension_size = nt_io_manager::WDM_X64_DRIVER_EXTENSION_SIZE as u64;
    let device_size = nt_io_manager::WdmDeviceObjectAllocationLayout::plan(0)
        .map_err(|_| ProjectionError::Status(STATUS_INVALID_PARAMETER))?.allocation_size() as u64;
    let size = driver_size + extension_size + device_size;
    let (base, address) = if let Some(row) = consumer.projections.iter().find(|row| row.device == device) {
        let allocation = row.owned_allocation.and_then(ProjectionAllocation::live)
            .ok_or(ProjectionError::Status(STATUS_DEVICE_NOT_READY))?;
        let (base, recorded_size) = (allocation.address(), allocation.length());
        if recorded_size != size || row.address != base + driver_size + extension_size {
            return Err(ProjectionError::Status(STATUS_INVALID_DEVICE_REQUEST));
        }
        (base, row.address)
    } else {
        consumer.projections.try_reserve(1)
            .map_err(|_| ProjectionError::Status(STATUS_INSUFFICIENT_RESOURCES))?;
        let allocation = crate::win32k_subsystem::try_allocate_root_provider_pool_allocation(size)
            .map_err(|error| match error {
                crate::win32k_subsystem::RootPoolError::BusyNoEffect => ProjectionError::BusyNoEffect,
                crate::win32k_subsystem::RootPoolError::Indeterminate => ProjectionError::Indeterminate,
                crate::win32k_subsystem::RootPoolError::InvalidIdentity
                    | crate::win32k_subsystem::RootPoolError::InsufficientResources =>
                    ProjectionError::Status(STATUS_INSUFFICIENT_RESOURCES),
            })?;
        let base = allocation.address();
        let address = base + driver_size + extension_size;
        // Retain the exact pool allocation even if native body initialization fails.
        consumer.projections.push(Projection {
            address,
            device,
            registration: None,
            bound: false,
            pdo_identity,
            owned_allocation: Some(ProjectionAllocation::Live(allocation)),
        });
        (base, address)
    };
    nt_io_manager::write_wdm_driver_object(
        core::slice::from_raw_parts_mut(base as *mut u8, driver_size as usize),
        nt_io_manager::WdmDriverObjectInit {
            size_field: driver_size as u16,
            device_object: address,
            driver_extension: base + driver_size,
            ..Default::default()
        },
    ).map_err(|_| ProjectionError::Status(STATUS_INVALID_PARAMETER))?;
    core::ptr::write_bytes((base + driver_size) as *mut u8, 0, extension_size as usize);
    nt_io_manager::write_wdm_device_object(
        core::slice::from_raw_parts_mut(address as *mut u8, device_size as usize),
        nt_io_manager::WdmDeviceObjectInit {
            device_object_address: address,
            driver_object: base,
            flags,
            characteristics,
            device_type,
            stack_size,
            ..Default::default()
        },
    ).map_err(|_| ProjectionError::Status(STATUS_INVALID_PARAMETER))?;
    bind_projection(address, device).map_err(ProjectionError::Status)?;
    Ok(address)
}

/// Return the exact enduring Device pointer receipt for a File builder after the one-attempt
/// projection step. The File owner adopts its own reference separately.
pub(crate) unsafe fn file_device_registration(
    device: nt_io_manager::DeviceId,
    domain: HostedDomainIdentity,
) -> Result<nt_io_manager::HostedDevicePointerRegistration, i32> {
    let consumer = live_consumer()?;
    if consumer.domain != domain {
        return Err(STATUS_ACCESS_DENIED);
    }
    let row = consumer.projections.iter().find(|row| row.device == device && row.bound)
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    let registration = row.registration.ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    if registration.address() != row.address
        || io_manager_mut().hosted_device_pointer_registration(domain, row.address) != Some(registration)
    {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    Ok(registration)
}

#[cfg(feature = "source-irp-integration")]
pub(crate) unsafe fn try_retain_probe_projection(
    device: nt_io_manager::DeviceId,
) -> Result<nt_io_manager::HostedDevicePointerRegistration, ProjectionError> {
    let address = try_ensure_projection(device)?;
    let registration = live_consumer().map_err(ProjectionError::Status)?.projections.iter()
        .find(|row| row.device == device && row.address == address && row.bound)
        .and_then(|row| row.registration)
        .ok_or(ProjectionError::Status(STATUS_DEVICE_NOT_READY))?;
    io_manager_mut().reference_hosted_device_pointer(registration)
        .map_err(|status| ProjectionError::Status(status.raw()))?;
    Ok(registration)
}

/// Root-only publication after a genuine open. The consumer's physical domain owns the File
/// address, independently of the hosted driver that completed CREATE.
pub(crate) unsafe fn bind_file_projection(
    address: u64,
    file: nt_io_manager::FileId,
    device: nt_io_manager::DeviceId,
) -> Result<nt_io_manager::HostedFileIdentity, i32> {
    let _durable = crate::allocator::enter_durable();
    if address == 0
        || address & 7 != 0
        || address
            .checked_add(nt_io_manager::WDM_X64_FILE_OBJECT_SIZE as u64)
            .is_none()
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let consumer = live_consumer()?;
    let projection = consumer
        .projections
        .iter()
        .find(|projection| projection.device == device && projection.bound)
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    let registration = projection
        .registration
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    let io = io_manager_mut();
    if io.hosted_device_by_identity(consumer.domain, projection.address) != Some(device) {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    io.hosted_device_pointer_count(registration)
        .map_err(|status| status.raw())?;
    let record = io.file(file).ok_or(nt_status::NtStatus::INVALID_HANDLE.raw())?;
    if record.device_id != device {
        return Err(STATUS_INVALID_DEVICE_REQUEST);
    }
    if record.state != nt_io_manager::FileState::Open {
        return Err(nt_status::NtStatus::FILE_CLOSED.raw());
    }
    io.bind_hosted_file_identity(consumer.domain, address, file)
        .map_err(|status| status.raw())
}

/// Publish the native File body only after both exact consumer bindings are recorded.
pub(crate) unsafe fn write_file_projection(
    identity: nt_io_manager::HostedFileIdentity,
    device: nt_io_manager::DeviceId,
) -> Result<(), i32> {
    let consumer = live_consumer()?;
    if identity.domain() != consumer.domain {
        return Err(STATUS_ACCESS_DENIED);
    }
    let registration = consumer
        .projections
        .iter()
        .find(|projection| projection.device == device && projection.bound)
        .and_then(|projection| projection.registration)
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    let bytes = core::slice::from_raw_parts_mut(
        identity.address() as *mut u8,
        nt_io_manager::WDM_X64_FILE_OBJECT_SIZE,
    );
    nt_io_manager::consumer_file_projection::write_consumer_wdm_file_object(
        io_manager_mut(),
        identity,
        registration,
        bytes,
    )
    .map_err(|status| status.raw())
}

pub(crate) unsafe fn create_file_projection(
    identity: nt_io_manager::HostedFileIdentity,
    device: nt_io_manager::DeviceId,
) -> Result<nt_io_manager::consumer_file_projection::ConsumerFileProjection, i32> {
    let consumer = live_consumer()?;
    if identity.domain() != consumer.domain {
        return Err(STATUS_ACCESS_DENIED);
    }
    let registration = consumer
        .projections
        .iter()
        .find(|projection| projection.device == device && projection.bound)
        .and_then(|projection| projection.registration)
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    nt_io_manager::consumer_file_projection::ConsumerFileProjection::new(
        io_manager_mut(),
        identity,
        registration,
    )
    .map_err(|status| status.raw())
}

pub(crate) unsafe fn reference_file_by_pointer(
    projection: &mut nt_io_manager::consumer_file_projection::ConsumerFileProjection,
    identity: nt_io_manager::HostedFileIdentity,
) -> Result<u64, i32> {
    live_consumer()?;
    projection
        .reference_by_pointer(io_manager_mut(), identity)
        .map_err(|status| status.raw())
}

pub(crate) unsafe fn dereference_file_owner(
    projection: &mut nt_io_manager::consumer_file_projection::ConsumerFileProjection,
    identity: nt_io_manager::HostedFileIdentity,
) -> Result<(), i32> {
    consumer_mut()?;
    projection
        .dereference(io_manager_mut(), identity)
        .map_err(|status| status.raw())
}

pub(crate) unsafe fn retire_file_owner(
    projection: &mut nt_io_manager::consumer_file_projection::ConsumerFileProjection,
) -> Result<(), i32> {
    consumer_mut()?;
    projection.retire(io_manager_mut()).map_err(|status| status.raw())
}

pub(crate) unsafe fn try_related_file_device_address(
    projection: &nt_io_manager::consumer_file_projection::ConsumerFileProjection,
) -> Result<u64, ProjectionError> {
    let consumer = live_consumer().map_err(ProjectionError::Status)?;
    if projection.identity().domain() != consumer.domain {
        return Err(ProjectionError::Status(STATUS_ACCESS_DENIED));
    }
    let top = io_manager_mut()
        .related_device_for_file(projection.identity().file_id())
        .map_err(|status| ProjectionError::Status(status.raw()))?;
    let _ = try_ensure_projection(top)?;
    let consumer = live_consumer().map_err(ProjectionError::Status)?;
    let registration = consumer
        .projections
        .iter()
        .find(|row| row.device == top && row.bound)
        .and_then(|row| row.registration)
        .ok_or(ProjectionError::Status(STATUS_INVALID_DEVICE_REQUEST))?;
    projection
        .related_top_device_address(io_manager_mut(), registration)
        .map_err(|status| ProjectionError::Status(status.raw()))
}

/// Exact receipt retirement remains available after consumer admission has closed. Unbind does
/// not free the native allocation; the owner must retain it until this call succeeds.
pub(crate) unsafe fn retire_file_projection(
    identity: nt_io_manager::HostedFileIdentity,
) -> Result<(), i32> {
    let consumer = consumer_mut()?;
    if identity.domain() != consumer.domain {
        return Err(STATUS_ACCESS_DENIED);
    }
    io_manager_mut()
        .unbind_hosted_file_identity(identity)
        .and_then(|outcome| match outcome {
            nt_io_manager::HostedFileUnbindOutcome::Removed => Ok(()),
            _ => Err(nt_status::NtStatus::INVALID_HANDLE),
        })
        .map_err(|status| status.raw())
}

/// A revalidatable observation, not a new device reference or permission to outlive a dispatch.
/// Ownership stays with the consumer projection; asynchronous I/O must acquire its own references.
#[derive(Clone, Copy)]
pub(crate) struct DeviceAccess {
    catalog: CatalogIdentity,
    provider: ProviderDomainIdentity,
    dispatch: LaneDispatchIdentity,
    domain: HostedDomainIdentity,
    address: u64,
    device: nt_io_manager::DeviceId,
    registration: nt_io_manager::HostedDevicePointerRegistration,
}

impl DeviceAccess {
    pub(crate) fn dispatch(&self) -> LaneDispatchIdentity {
        self.dispatch
    }
    pub(crate) fn domain(&self) -> HostedDomainIdentity {
        self.domain
    }
    pub(crate) fn address(&self) -> u64 {
        self.address
    }
    pub(crate) fn device(&self) -> nt_io_manager::DeviceId {
        self.device
    }

    pub(crate) fn registration(&self) -> nt_io_manager::HostedDevicePointerRegistration {
        self.registration
    }

    pub(crate) unsafe fn validate(&self) -> Result<(), i32> {
        let consumer = live_consumer()?;
        if consumer.catalog != self.catalog
            || consumer.provider != self.provider
            || consumer.domain != self.domain
            || crate::service_sec_image::component_execution_dispatch_identity(self.dispatch.lane())
                != Some(self.dispatch)
        {
            return Err(STATUS_ACCESS_DENIED);
        }
        if !consumer.projections.iter().any(|p| {
            p.address == self.address
                && p.bound
                && p.registration == Some(self.registration)
                && p.device == self.device
        }) || io_manager_mut().hosted_device_by_identity(self.domain, self.address)
            != Some(self.device)
            || io_manager_mut()
                .hosted_device_pointer_count(self.registration)
                .is_err()
        {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        Ok(())
    }

    /// PDO-only APIs additionally require the exact PnP incarnation captured at projection binding.
    /// A valid FDO remains a valid I/O target but does not acquire PDO property authority.
    pub(crate) unsafe fn require_pdo(&self) -> Result<nt_pnp_manager::DevnodeIdentity, i32> {
        self.validate()?;
        let consumer = live_consumer()?;
        let expected = consumer
            .projections
            .iter()
            .find(|p| p.address == self.address)
            .and_then(|p| p.pdo_identity)
            .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
        if hosted_pnp_manager_mut()
            .devnode_for_pdo(self.device.raw())
            .is_none()
            || hosted_pnp_manager_mut().devnode_identity_for_pdo(self.device.raw())
                != Some(expected)
        {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        Ok(expected)
    }
}

/// Authenticate the actual physical channel and active dispatch before interpreting a device
/// address. This common boundary accepts canonical FDOs and PDOs; operation policy comes later.
pub(crate) unsafe fn authenticate_channel(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
) -> Result<(LaneDispatchIdentity, HostedDomainIdentity), i32> {
    let consumer = live_consumer()?;
    if ch.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || ch.pml4 != consumer.pml4
        || ch.shared_va != crate::win32k_subsystem::WIN32K_SHARED_VADDR
        || ch.code_va != crate::win32k_subsystem::WIN32K_CODE_VA
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    let lane = crate::win32k_glue::win32k_physical_lane_for_channel(ch.tcb, ch.fault_ep, reply_cap)
        .ok_or(STATUS_ACCESS_DENIED)?;
    let dispatch = crate::service_sec_image::component_execution_dispatch_identity(lane)
        .ok_or(STATUS_ACCESS_DENIED)?;
    Ok((dispatch, consumer.domain))
}

pub(crate) unsafe fn authenticate(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    address: u64,
) -> Result<DeviceAccess, i32> {
    let (dispatch, domain) = authenticate_channel(ch, reply_cap)?;
    let consumer = live_consumer()?;
    let projection = consumer
        .projections
        .iter()
        .find(|p| p.address == address && p.bound && p.registration.is_some())
        .ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    let access = DeviceAccess {
        catalog: consumer.catalog,
        provider: consumer.provider,
        dispatch,
        domain,
        address,
        device: projection.device,
        registration: projection
            .registration
            .ok_or(STATUS_INVALID_DEVICE_REQUEST)?,
    };
    access.validate()?;
    Ok(access)
}

/// Not timeout cleanup: the caller must retire provider-local pointers and mappings and quiesce
/// every physical lane first. Failed retirement denies new admission and retains unfinished owners.
#[allow(dead_code)]
pub(crate) unsafe fn retire_quiescent_projections() -> Result<(), i32> {
    if !crate::video_device::video_file_owners_quiesced()
        || !super::win32k_file_owners::quiescent()
    {
        return Err(STATUS_DEVICE_NOT_READY);
    }
    let consumer = consumer_mut()?;
    consumer.retiring = true;
    if let Some(ProjectionAllocation::Quarantined { status, .. }) =
        consumer.projections.last().and_then(|row| row.owned_allocation)
    {
        return Err(status);
    }
    if !crate::win32k_glue::win32k_physical_lanes_quiescent()
        || crate::driver_launch::source_pnp_capture_outstanding()
        || crate::driver_launch::source_ioctl_capture_outstanding()
        || crate::driver_launch::source_fsd_capture_outstanding() {
        return Err(STATUS_DEVICE_NOT_READY);
    }
    super::win32k_device_properties::retire_quiescent_transfers(consumer.domain)?;
    super::win32k_device_interfaces::retire_quiescent_transfers(consumer.domain)?;
    while let Some(row) = consumer.projections.last_mut() {
        if let Some(registration) = row.registration {
            io_manager_mut()
                .unregister_hosted_device_pointer(registration)
                .map_err(|e| e.raw())?;
            row.registration = None;
        }
        if row.bound {
            if !io_manager_mut().unbind_hosted_device_identity(
                consumer.domain,
                row.address,
                row.device,
            ) {
                return Err(STATUS_ACCESS_DENIED);
            }
            row.bound = false;
        }
        if let Some(ProjectionAllocation::Quarantined { status, .. }) = row.owned_allocation {
            return Err(status);
        }
        if let Some(ProjectionAllocation::Live(allocation)) = row.owned_allocation {
            use crate::win32k_subsystem::RootPoolError;
            match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(allocation) {
                Ok(()) => row.owned_allocation = None,
                Err(error) => {
                    let status = match error {
                        RootPoolError::BusyNoEffect => STATUS_DEVICE_NOT_READY,
                        RootPoolError::InvalidIdentity => STATUS_ACCESS_DENIED,
                        RootPoolError::InsufficientResources => STATUS_INSUFFICIENT_RESOURCES,
                        RootPoolError::Indeterminate => nt_status::NtStatus::UNSUCCESSFUL.raw(),
                    };
                    if error != RootPoolError::BusyNoEffect {
                        // A non-Busy failure may follow an uncertain Free. Keep its exact
                        // receipt and refuse subsequent attempts instead of replaying it.
                        row.owned_allocation = Some(ProjectionAllocation::Quarantined {
                            allocation,
                            status,
                        });
                    }
                    return Err(status);
                }
            }
        }
        consumer.projections.pop();
    }
    io_manager_mut()
        .unregister_hosted_domain(consumer.domain)
        .map_err(|e| e.raw())?;
    *core::ptr::addr_of_mut!(CONSUMER) = None;
    Ok(())
}
