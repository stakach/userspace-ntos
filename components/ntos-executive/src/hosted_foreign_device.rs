//! A device of another driver, described so that a driver can make its own copy of it: the real
//! address means nothing in this driver's address space.

use super::*;
use crate::hosted_driver_projection::{
    create_foreign_device_projection, write_foreign_security, FOREIGN_DEVICE_FIXED_BYTES,
    FOREIGN_SECURITY_BYTES,
};

const DRIVER_NAME_MAX: usize = 260;

/// The device as root describes it on a lane's argument page.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ForeignDevice {
    /// The asking driver's pointer to the device; zero while it has none.
    pub address: u64,
    device_type: u32,
    flags: u32,
    characteristics: u32,
    stack_size: u32,
    name_units: u32,
    /// The path of the owner's driver object.
    name: [u16; DRIVER_NAME_MAX],
    security_length: u32,
    security: [u8; FOREIGN_SECURITY_BYTES],
}

impl ForeignDevice {
    /// Root only.
    pub(super) unsafe fn describe(
        domain: HostedDomainIdentity,
        id: nt_io_manager::DeviceId,
    ) -> Result<Self, nt_status::NtStatus> {
        let io = io_manager_mut();
        let device = io.device(id).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        let driver = io.driver(device.driver_id).ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        let path = driver.name.to_units();
        let mut name = [0; DRIVER_NAME_MAX];
        let units = path.len();
        name.get_mut(..units)
            .ok_or(nt_status::NtStatus::OBJECT_NAME_INVALID)?
            .copy_from_slice(&path);
        let mut security = [0; FOREIGN_SECURITY_BYTES];
        let stored = io.device_security(id)?;
        // One that is too long is left out: checks against the copy are refused then.
        let security_length = security.get_mut(..stored.len()).map_or(0, |place| {
            place.copy_from_slice(stored);
            stored.len()
        });
        Ok(Self {
            address: io.hosted_device_address_by_identity(domain, id).unwrap_or(0),
            device_type: device.device_type.0,
            flags: device.flags.bits(),
            characteristics: device.characteristics.bits(),
            stack_size: u32::from(device.stack_size),
            name_units: units as u32,
            name,
            security_length: security_length as u32,
            security,
        })
    }

    /// Driver side. The driver's pointer to the device: the one it has, or that of a new copy
    /// once `bind` made root accept it. Zero when there is none.
    pub(super) unsafe fn address_or_copy(&self, bind: impl FnOnce(u64) -> bool) -> u64 {
        if self.address != 0 {
            return self.address;
        }
        let units = (self.name_units as usize).min(DRIVER_NAME_MAX);
        let security = (self.security_length as usize).min(FOREIGN_SECURITY_BYTES);
        let copy = create_foreign_device_projection(
            self.device_type, self.flags, self.characteristics, self.stack_size as u8,
            &self.name[..units], &self.security[..security], pool_alloc, pool_free,
        );
        // Root may own the storage also after a refusal, so a refused copy is not freed here.
        copy.ok().filter(|device| bind(*device)).unwrap_or(0)
    }
}

/// Root only. The security of `device`, and maybe that of its whole stack, was changed: give it
/// to the copies that other drivers have.
pub(super) unsafe fn refresh_security(device: nt_io_manager::DeviceId) {
    let io = io_manager_mut();
    let mut next = io.device(device).map(|record| record.top_of_stack);
    while let Some((id, record)) = next.and_then(|id| Some((id, io.device(id)?))) {
        // Every driver in the owner's domain sees the device itself, which is no copy.
        let owner = instance_by_driver_id(record.driver_id.raw())
            .and_then(|(_, inst)| instance_domain_identity(inst));
        for inst in driver_instances().into_iter().flatten().filter(|inst| inst.used) {
            let copy = instance_domain_identity(*inst)
                .filter(|domain| Some(*domain) != owner)
                .and_then(|domain| io.hosted_device_address_by_identity(domain, id));
            let Some(copy) = copy else { continue };
            let view =
                hosted_instance_pool_allocation_exec_if_live(*inst, copy, FOREIGN_DEVICE_FIXED_BYTES);
            if let (Some(view), Ok(security)) = (view, io.device_security(id)) {
                write_foreign_security(view, copy, security);
            }
        }
        next = record.attached_to;
    }
}
