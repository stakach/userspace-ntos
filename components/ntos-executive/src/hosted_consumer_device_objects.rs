//! One owned consumer DEVICE_OBJECT registration shared by exact per-File leases.

use super::*;
use nt_io_manager::{
    consumer_device_projection::{ConsumerDeviceLease, ConsumerDeviceProjection},
    DeviceId, FileId, HostedDevicePointerRegistration, HostedDomainIdentity, WdmDeviceObjectInit,
    WdmDriverObjectInit, WdmDeviceObjectAllocationLayout, WDM_X64_DRIVER_EXTENSION_SIZE,
    WDM_X64_DRIVER_OBJECT_SIZE,
};
const STATUS_DEVICE_BUSY: i32 = nt_status::NtStatus::DEVICE_BUSY.raw();

struct Allocation {
    address: u64,
    identity: Option<nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity>,
}
struct Row {
    id: u64,
    instance_index: usize,
    domain: HostedDomainIdentity,
    pool_va: u64,
    pml4: u64,
    device: DeviceId,
    allocations: [Option<Allocation>; 3],
    projection: Option<ConsumerDeviceProjection>,
    registration: Option<HostedDevicePointerRegistration>,
    canonical_retired: bool,
    publication_blocked: bool,
    retiring: bool,
}
static mut ROWS: Vec<Row> = Vec::new();
static mut NEXT_ID: u64 = 1;

#[must_use = "release this File's shared consumer Device owner"]
pub(super) enum DeviceOwner {
    /// A pointer that the driver had. Its own owner retires it, after this reference is gone.
    Registered(HostedDevicePointerRegistration),
    Shared { row_id: u64, lease: ConsumerDeviceLease },
}
impl DeviceOwner {
    pub(super) fn registration(&self) -> HostedDevicePointerRegistration {
        match self {
            Self::Registered(registration) => *registration,
            Self::Shared { lease, .. } => lease.registration(),
        }
    }
}

fn rows() -> &'static mut Vec<Row> {
    unsafe { &mut *core::ptr::addr_of_mut!(ROWS) }
}
fn row(id: u64) -> &'static mut Row {
    rows()
        .iter_mut()
        .find(|row| row.id == id)
        .expect("shared consumer Device missing")
}

unsafe fn live_instance(id: u64) -> Result<DriverInstance, i32> {
    let owner = row(id);
    let inst = instance(owner.instance_index).ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    if instance_domain_identity(inst) != Some(owner.domain)
        || inst.exec_pool_va != owner.pool_va
        || inst.pml4 != owner.pml4
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(inst)
}

unsafe fn allocate(id: u64, slot: usize, bytes: usize) -> Result<(u64, u64), i32> {
    let inst = live_instance(id)?;
    let address =
        hosted_instance_pool_alloc(inst, bytes as u64).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
    // Retain the address before any subsequent lookup or write can refuse admission.
    row(id).allocations[slot] = Some(Allocation {
        address,
        identity: None,
    });
    let identity = hosted_device_allocations::capture_allocation(inst, address).map_err(|status| status.raw())?;
    row(id).allocations[slot].as_mut().unwrap().identity = Some(identity);
    hosted_device_allocations::protect_allocation_exact(inst, address, Some(identity)).map_err(|status| status.raw())?;
    let exec = inst.exec_pool_va.checked_add(address - FSD_POOL_VADDR).ok_or(STATUS_INVALID_PARAMETER)?;
    Ok((address, exec))
}

unsafe fn build(id: u64, name: &[u16], mut init: WdmDeviceObjectInit) -> Result<(), i32> {
    let (driver, driver_exec) = allocate(
        id,
        0,
        WDM_X64_DRIVER_OBJECT_SIZE + WDM_X64_DRIVER_EXTENSION_SIZE,
    )?;
    let layout = WdmDeviceObjectAllocationLayout::plan(init.driver_extension_size)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let (device, device_exec) = allocate(id, 1, layout.allocation_size())?;
    let length = name.len().checked_mul(2).ok_or(STATUS_INVALID_PARAMETER)?;
    let maximum = length.checked_add(2).ok_or(STATUS_INVALID_PARAMETER)?;
    let length = u16::try_from(length).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let maximum = u16::try_from(maximum).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let (name_address, name_exec) = allocate(id, 2, maximum as usize)?;
    let driver_bytes = core::slice::from_raw_parts_mut(
        driver_exec as *mut u8,
        WDM_X64_DRIVER_OBJECT_SIZE + WDM_X64_DRIVER_EXTENSION_SIZE,
    );
    nt_io_manager::write_wdm_driver_object(
        driver_bytes,
        WdmDriverObjectInit {
            size_field: WDM_X64_DRIVER_OBJECT_SIZE as u16,
            device_object: device,
            driver_extension: driver + WDM_X64_DRIVER_OBJECT_SIZE as u64,
            ..Default::default()
        },
    )
    .map_err(|_| STATUS_INVALID_PARAMETER)?;
    driver_bytes[0x38..0x3a].copy_from_slice(&length.to_le_bytes());
    driver_bytes[0x3a..0x3c].copy_from_slice(&maximum.to_le_bytes());
    driver_bytes[0x40..0x48].copy_from_slice(&name_address.to_le_bytes());
    for (index, unit) in name.iter().enumerate() {
        core::ptr::write_unaligned((name_exec + index as u64 * 2) as *mut u16, *unit);
    }
    core::ptr::write_unaligned((name_exec + length as u64) as *mut u16, 0);
    init.driver_object = driver;
    init.device_object_address = device;
    nt_io_manager::write_wdm_device_object(
        core::slice::from_raw_parts_mut(device_exec as *mut u8, layout.allocation_size()),
        init,
    )
    .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let registration = match register_hosted_device_projection(live_instance(id)?, row(id).domain, device, row(id).device) {
        Ok(registration) => registration,
        Err(error) => {
            row(id).registration = error.accepted_registration();
            row(id).publication_blocked = row(id).registration.is_none() && !error.cleanup_unbound;
            return Err(error.status.raw());
        }
    };
    row(id).registration = Some(registration);
    row(id).projection = Some(
        ConsumerDeviceProjection::new(io_manager_mut(), registration)
            .map_err(|status| status.raw())?,
    );
    Ok(())
}

unsafe fn retire(id: u64) -> Result<(), i32> {
    if !row(id).retiring {
        return Err(STATUS_DEVICE_BUSY);
    }
    let inst = live_instance(id)?;
    if row(id).publication_blocked { return Err(STATUS_DEVICE_BUSY); }
    if let Some(projection) = row(id).projection.as_mut() {
        if !projection.is_retired() {
            projection
                .begin_retirement(io_manager_mut())
                .map_err(|status| status.raw())?;
        }
        row(id).canonical_retired = true;
    } else if !row(id).canonical_retired {
        if let Some(registration) = row(id).registration {
        hosted_device_allocations::retire_canonical_pointer(io_manager_mut(), registration)
            .map_err(|status| status.raw())?;
        }
        row(id).canonical_retired = true;
    }
    for slot in (0..3).rev() {
        if let Some(allocation) = row(id).allocations[slot].as_ref() {
            let address = allocation.address;
            let identity = allocation.identity.ok_or(STATUS_INVALID_PARAMETER)?;
            let domain = row(id).registration.map_or(row(id).domain, |registration| registration.domain());
            let canonical_address = row(id).registration.map(|registration| registration.address())
                .or_else(|| row(id).allocations[1].as_ref().map(|allocation| allocation.address));
            if canonical_address.is_some_and(|address|
                io_manager_mut().hosted_device_by_identity(domain, address).is_some()
                    || io_manager_mut().hosted_device_pointer_registration(domain, address).is_some()) {
                return Err(STATUS_DEVICE_BUSY);
            }
            if io_manager_mut().hosted_device_by_identity(domain, address).is_some()
                || io_manager_mut().hosted_device_pointer_registration(domain, address).is_some() {
                return Err(STATUS_DEVICE_BUSY);
            }
            if !hosted_device_allocations::protects_allocation(inst, address) {
                hosted_device_allocations::protect_allocation_exact(inst, address, Some(identity)).map_err(|status| status.raw())?;
            }
            let registration = hosted_device_allocations::accepted_registration(inst, address).map_err(|status| status.raw())?;
            // Catalog provenance is checked only after the row-owned canonical retirement gate.
            // A failed catalog publication may leave None, but must never hide a live bind.
            if !row(id).canonical_retired || registration.is_some_and(|registration|
                slot != 1 || row(id).registration != Some(registration)) {
                return Err(STATUS_INVALID_HANDLE);
            }
            let retirement = hosted_device_allocations::admit_retirement(inst, address, registration)
                .map_err(|status| status.raw())?;
            let exec = hosted_pool_allocation_exec_va(inst.exec_pool_va, address, 1)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            if identity.component_address != address
                || hosted_instance_pool_allocation_is_free_unlocked(inst, address) != Some(false)
                || read_volatile((exec - 8) as *const u64) != identity.pool_generation
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            // This local allocator returns false only before either free-list store.
            if !hosted_instance_pool_free_unlocked(inst, address) {
                return Err(STATUS_DEVICE_BUSY);
            }
            hosted_device_allocations::finish_retirement(retirement).map_err(|status| status.raw())?;
            row(id).allocations[slot] = None;
        }
    }
    let index = rows().iter().position(|row| row.id == id).unwrap();
    rows().swap_remove(index);
    Ok(())
}

/// A device of another driver as this File's driver sees it. `describe` gives the owning driver's
/// name and the device's fields when a copy must be made.
pub(super) unsafe fn acquire_device(
    instance_index: usize,
    domain: HostedDomainIdentity,
    file: FileId,
    device: DeviceId,
    describe: impl FnOnce() -> Result<(Vec<u16>, WdmDeviceObjectInit), i32>,
) -> Result<DeviceOwner, i32> {
    let inst = instance(instance_index).ok_or(STATUS_INVALID_DEVICE_REQUEST)?;
    if instance_domain_identity(inst) != Some(domain) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let existing = rows()
        .iter()
        .find(|row| {
            row.instance_index == instance_index && row.domain == domain && row.device == device
        })
        .map(|row| row.id);
    let id = if let Some(id) = existing {
        live_instance(id)?;
        if row(id)
            .projection
            .as_ref()
            .is_none_or(|projection| projection.is_retired())
        {
            return Err(STATUS_DEVICE_BUSY);
        }
        id
    } else {
        // The driver may have the device already: its own, or a copy that it made (#1476).
        if let Some(address) = io_manager_mut().hosted_device_address_by_identity(domain, device) {
            let registration = io_manager_mut()
                .hosted_device_pointer_registration(domain, address)
                .ok_or(STATUS_INVALID_HANDLE)?;
            io_manager_mut()
                .reference_hosted_device_pointer(registration)
                .map_err(|status| status.raw())?;
            return Ok(DeviceOwner::Registered(registration));
        }
        let (name, init) = describe()?;
        let id = NEXT_ID;
        let next = id.checked_add(1).ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        rows()
            .try_reserve(1)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        rows().push(Row {
            id,
            instance_index,
            domain,
            pool_va: inst.exec_pool_va,
            pml4: inst.pml4,
            device,
            allocations: [None, None, None],
            projection: None,
            registration: None,
            canonical_retired: false,
            publication_blocked: false,
            retiring: false,
        });
        NEXT_ID = next;
        if let Err(status) = build(id, &name, init) {
            row(id).retiring = true;
            let _ = retire(id);
            return Err(status);
        }
        id
    };
    let lease = match row(id)
        .projection
        .as_mut()
        .ok_or(STATUS_DEVICE_BUSY)?
        .acquire(io_manager_mut(), file)
    {
        Ok(lease) => lease,
        Err(status) => {
            if row(id).projection.as_ref().unwrap().lease_count() == 0 {
                row(id).retiring = true;
                let _ = retire(id);
            }
            return Err(status.raw());
        }
    };
    row(id).retiring = false;
    Ok(DeviceOwner::Shared { row_id: id, lease })
}

pub(super) unsafe fn release_device(owner: &mut DeviceOwner) -> Result<(), i32> {
    let (row_id, lease) = match owner {
        DeviceOwner::Registered(registration) => {
            return io_manager_mut()
                .dereference_hosted_device_pointer(*registration)
                .map(|_| ())
                .map_err(|status| status.raw());
        }
        DeviceOwner::Shared { row_id, lease } => (*row_id, lease),
    };
    live_instance(row_id)?;
    let projection = row(row_id)
        .projection
        .as_mut()
        .ok_or(STATUS_INVALID_HANDLE)?;
    projection
        .release(io_manager_mut(), lease)
        .map_err(|status| status.raw())?;
    if projection.lease_count() == 0 {
        row(row_id).retiring = true;
    }
    // The exact lease is released once; physical cleanup has an independent retained journal.
    redrive();
    Ok(())
}

pub(super) unsafe fn redrive() {
    let mut after = 0;
    while let Some(id) = rows()
        .iter()
        .filter(|row| row.retiring && row.id > after)
        .map(|row| row.id)
        .min()
    {
        after = id;
        let _ = retire(id);
    }
}
