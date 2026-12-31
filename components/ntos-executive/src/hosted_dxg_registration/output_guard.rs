//! Memory of dxgkrnl that a miniport call reads or fills, held until the call has ended.

use super::*;

/// A provider output cell is either inside the exact published FDO or in a
/// separate pool allocation pinned for this callback. Interior pointers are
/// resolved to their physical allocation before the miniport is entered.
pub(super) struct StartOutputGuard {
    pub(super) address: u64,
    bytes: u64,
    pub(super) allocation: nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity,
    owned_fdo: Option<HostedDevicePointerRegistration>,
    pub(super) pin: Option<hosted_device_allocations::TemporaryPoolPin>,
}

impl StartOutputGuard {
    pub(super) unsafe fn capture(inst: DriverInstance, domain: HostedDomainIdentity,
        address: u64, bytes: u64,
        fdo_allocation: nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity,
        fdo: HostedDevicePointerRegistration) -> Result<Self, i32>
    {
        let allocation = hosted_device_allocations::capture_range_allocation(inst, address, bytes)
            .map_err(|status| status.raw())?;
        let owned_fdo = if allocation == fdo_allocation
            && io_manager_mut().hosted_device_pointer_registration(domain, fdo.address())
                == Some(fdo)
        {
            Some(fdo)
        } else {
            None
        };
        let pin = if owned_fdo.is_none() {
            let pin = hosted_device_allocations::pin_temporary_pool_range(inst, address, bytes)
                .map_err(|status| status.raw())?;
            if pin.allocation() != allocation {
                let mut pin = pin;
                let _ = hosted_device_allocations::release_temporary_pool_pin(&mut pin);
                return Err(STATUS_INVALID_PARAMETER);
            }
            Some(pin)
        } else {
            None
        };
        Ok(Self { address, bytes, allocation, owned_fdo, pin })
    }

    pub(super) unsafe fn live(&self, inst: DriverInstance, domain: HostedDomainIdentity) -> bool {
        hosted_device_allocations::capture_range_allocation(inst, self.address, self.bytes).ok()
            == Some(self.allocation)
            && self.owned_fdo.is_none_or(|fdo| {
                io_manager_mut().hosted_device_pointer_registration(domain, fdo.address())
                    == Some(fdo)
            })
            && self.pin.as_ref().is_none_or(|pin| {
                !hosted_device_allocations::temporary_pool_pin_uncertain(pin)
                    && pin.allocation() == self.allocation
            })
    }

    pub(super) unsafe fn write(&self, instance_index: usize, inst: DriverInstance,
        domain: HostedDomainIdentity,
        value: u32) -> Result<(), i32>
    {
        if self.bytes != 4 { return Err(STATUS_INVALID_PARAMETER); }
        self.write_bytes(instance_index, inst, domain, &value.to_le_bytes())
    }

    pub(super) unsafe fn write_bytes(&self, instance_index: usize, inst: DriverInstance,
        domain: HostedDomainIdentity, bytes: &[u8]) -> Result<(), i32>
    {
        if bytes.len() as u64 != self.bytes { return Err(STATUS_INVALID_PARAMETER); }
        if !self.live(inst, domain) { return Err(STATUS_INVALID_PARAMETER); }
        if let Some(pin) = self.pin.as_ref() {
            let offset = self.address - self.allocation.component_address;
            hosted_device_allocations::write_temporary_pool_pin(pin, offset, bytes)
                .map_err(|status| status.raw())
        } else {
            let exec = component_to_exec_va_for_instance(
                instance_index, inst, self.address, self.bytes)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            copy_bytes(exec, bytes.as_ptr() as u64, self.bytes);
            Ok(())
        }
    }

    pub(super) fn retain_uncertain(&self) {
        if let Some(pin) = self.pin.as_ref() {
            hosted_device_allocations::retain_temporary_pool_pin_uncertain(pin);
        }
    }

    pub(super) unsafe fn release(&mut self) -> Result<(), i32> {
        if let Some(pin) = self.pin.as_mut() {
            hosted_device_allocations::release_temporary_pool_pin(pin)
                .map_err(|status| status.raw())?;
            self.pin = None;
        }
        Ok(())
    }

    /// Complete a miniport-requested cookie free after its Destroy callback
    /// and retained Reply have both finished. The pin prevents interim reuse.
    pub(super) unsafe fn complete_deferred_free(&mut self) -> Result<(), i32> {
        let pin = self.pin.as_mut().ok_or(STATUS_INVALID_PARAMETER)?;
        hosted_device_allocations::retire_owned_temporary_pool_allocation(pin)
            .map_err(|status| status.raw())?;
        self.pin = None;
        Ok(())
    }
}

impl Drop for StartOutputGuard {
    fn drop(&mut self) {
        unsafe { let _ = self.release(); }
    }
}

/// A stack of the provider, as root maps it. dxgkrnl also calls a miniport from its work items
/// and from the threads that serve win32k, and each has a stack of its own (#1447).
pub(super) unsafe fn provider_stack_exec(
    instance: usize, inst: DriverInstance, address: u64, bytes: u64,
) -> Option<u64> {
    translate_component_range(address, bytes, FSD_STACK_VADDR, FSD_STACK_BYTES, inst.exec_stack_va)
        .or_else(|| hosted_worker_stack_exec_va(instance, address, bytes))
}

/// An argument belongs either to a stack of the parked provider or to an exact pool
/// allocation, pinned before the dependent miniport runs.
pub(super) enum DxgQueryOutputGuard {
    Stack { instance: usize, address: u64, bytes: u64, exec: u64, domain: HostedDomainIdentity },
    Pool(StartOutputGuard),
}

impl DxgQueryOutputGuard {
    pub(super) unsafe fn capture(instance: usize, inst: DriverInstance, domain: HostedDomainIdentity,
        address: u64, bytes: u64, fdo_allocation:
            nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity,
        fdo: HostedDevicePointerRegistration) -> Result<Self, i32>
    {
        if bytes == 0 { return Err(STATUS_INVALID_PARAMETER); }
        if let Some(exec) = provider_stack_exec(instance, inst, address, bytes) {
            return Ok(Self::Stack { instance, address, bytes, exec, domain });
        }
        Ok(Self::Pool(StartOutputGuard::capture(inst, domain, address, bytes,
            fdo_allocation, fdo)?))
    }

    pub(super) unsafe fn write_bytes(&self, instance_index: usize, inst: DriverInstance,
        domain: HostedDomainIdentity, bytes: &[u8]) -> Result<(), i32>
    {
        match self {
            Self::Stack { instance, bytes: expected, exec, .. } => {
                if *instance != instance_index || *expected != bytes.len() as u64
                    || !self.live(inst, domain)
                { return Err(STATUS_INVALID_PARAMETER); }
                copy_bytes(*exec, bytes.as_ptr() as u64, *expected);
                Ok(())
            }
            Self::Pool(guard) => guard.write_bytes(instance_index, inst, domain, bytes),
        }
    }

    pub(super) unsafe fn live(&self, inst: DriverInstance, domain: HostedDomainIdentity) -> bool {
        match self {
            Self::Stack { instance, address, bytes, exec, domain: held } => *held == domain
                && instance_domain_identity(inst) == Some(domain)
                && provider_stack_exec(*instance, inst, *address, *bytes) == Some(*exec),
            Self::Pool(guard) => guard.live(inst, domain),
        }
    }

    pub(super) fn retain_uncertain(&self) {
        if let Self::Pool(guard) = self { guard.retain_uncertain(); }
    }

    pub(super) unsafe fn release(&mut self) -> Result<(), i32> {
        if let Self::Pool(guard) = self { guard.release()?; }
        Ok(())
    }
}
