//! Retained source-domain packet for a control request to a device of another driver.

use super::hosted_source_pool_memory::SourcePoolMemory;
use super::*;
use nt_io_manager::{
    retained_query_path_forward::SourceIrpTicket,
    source_irp_ledger::{SourceIrpAllocation, SourceIrpOwner},
    lower_control_request::{DeviceCapabilitiesImage, LowerControlAnswer, LowerControlRequest},
    HostedDomainIdentity,
};
use nt_kernel_abi::{IoStackLocation, Irp};
use nt_security::ClientMemory;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CaptureError {
    InvalidCaller,
    InvalidSource,
    InvalidTarget,
}

#[must_use = "retain the source ticket through local callback and ACK"]
pub(super) struct CapturedLowerControl {
    instance_index: usize,
    allocation: SourceIrpAllocation,
    ticket: SourceIrpTicket,
    source_stack_address: u64,
    upper_address: u64,
    upper_device_id: nt_io_manager::DeviceId,
    lower_device_id: nt_io_manager::DeviceId,
    target_address: u64,
    request: LowerControlRequest,
    /// The driver's own pool copy of a capability query's structure; 0 for other requests.
    capabilities_address: u64,
    pinned: bool,
}

/// The request in a forwarded stack location. The structure of a capability query can be on the
/// driver's stack, so the driver hands over a pool copy of it.
fn forwarded_request(memory: &SourcePoolMemory, irp: &Irp, stack: &IoStackLocation,
    capabilities_address: u64) -> Option<LowerControlRequest> {
    let capabilities = match capabilities_address {
        0 => None,
        address => Some(memory.read_value::<DeviceCapabilitiesImage>(address)?),
    };
    LowerControlRequest::from_forwarded_stack(
        stack, irp.io_status.status, irp.io_status.information, capabilities)
        .filter(|request| request.capabilities().is_some() == capabilities.is_some())
}

impl CapturedLowerControl {
    pub(super) fn source_irp_address(&self) -> u64 { self.allocation.component_address }
    pub(super) fn source_domain(&self) -> HostedDomainIdentity { self.allocation.domain }
    pub(super) fn target_address(&self) -> u64 { self.target_address }
    pub(super) fn lower_device_id(&self) -> nt_io_manager::DeviceId { self.lower_device_id }
    pub(super) fn request(&self) -> LowerControlRequest { self.request }
    pub(super) fn source_ticket(&self) -> SourceIrpTicket { self.ticket }

    pub(super) fn validate_source(&self) -> Result<(), CaptureError> {
        if !self.pinned || !hosted_source_irp_ledger::matches(
            self.instance_index, self.allocation, self.ticket) {
            return Err(CaptureError::InvalidSource);
        }
        let instance = instance(self.instance_index).ok_or(CaptureError::InvalidSource)?;
        if instance_domain_identity(instance) != Some(self.allocation.domain) {
            return Err(CaptureError::InvalidSource);
        }
        Ok(())
    }

    fn validate_packet(&self) -> Result<SourcePoolMemory, CaptureError> {
        self.validate_source()?;
        let instance = instance(self.instance_index).ok_or(CaptureError::InvalidSource)?;
        let memory = unsafe { SourcePoolMemory::new(instance) }.ok_or(CaptureError::InvalidSource)?;
        let irp = memory.read_value::<Irp>(self.source_irp_address())
            .ok_or(CaptureError::InvalidSource)?;
        let next = super::hosted_source_irp_stack::next_stack_address(self.allocation, &irp)
            .ok_or(CaptureError::InvalidSource)?;
        let stack = memory.read_value::<IoStackLocation>(next)
            .ok_or(CaptureError::InvalidSource)?;
        let current = memory.read_value::<IoStackLocation>(irp.current_stack_location.0)
            .ok_or(CaptureError::InvalidSource)?;
        if next != self.source_stack_address || stack.major_function != self.request.major()
            || stack.minor_function != self.request.minor()
            || stack.device_object.0 != self.target_address || stack.file_object.0 != 0
            || forwarded_request(&memory, &irp, &stack, self.capabilities_address)
                != Some(self.request)
            || current.major_function != self.request.major()
            || current.device_object.0 != self.upper_address
            || io_manager_mut().hosted_device_by_identity(self.allocation.domain,
                self.upper_address) != Some(self.upper_device_id)
            || io_manager_mut().hosted_device_by_identity(self.allocation.domain,
                self.target_address) != Some(self.lower_device_id)
            || io_manager_mut().device(self.upper_device_id)
                .and_then(|device| device.attached_to) != Some(self.lower_device_id) {
            return Err(CaptureError::InvalidSource);
        }
        Ok(memory)
    }

    pub(super) fn publish_terminal(&self, answer: LowerControlAnswer,
        capabilities: Option<DeviceCapabilitiesImage>) -> Result<(), CaptureError> {
        let memory = self.validate_packet()?;
        let status_address = self.source_irp_address()
            .checked_add(WDM_X64_IRP_IO_STATUS_STATUS_OFFSET)
            .ok_or(CaptureError::InvalidSource)?;
        let information_address = self.source_irp_address()
            .checked_add(WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET)
            .ok_or(CaptureError::InvalidSource)?;
        if capabilities.is_some_and(|image| !memory.write(self.capabilities_address, &image))
            || answer.information.is_some_and(|information|
                !memory.write(information_address, &information.to_le_bytes()))
            || !memory.write(status_address, &answer.status.raw().to_le_bytes()) {
            return Err(CaptureError::InvalidSource);
        }
        Ok(())
    }

    pub(super) fn release(&mut self) -> Result<(), CaptureError> {
        if !self.pinned { return Err(CaptureError::InvalidSource); }
        if !hosted_source_irp_ledger::unpin(self.ticket) {
            return Err(CaptureError::InvalidSource);
        }
        self.pinned = false;
        Ok(())
    }

    pub(super) fn caller_terminal_ready(&self) -> bool {
        self.validate_source().is_ok()
            && hosted_source_irp_ledger::caller_terminal_ready(self.ticket, self.allocation)
    }

    pub(super) fn release_terminal(&mut self) -> Result<(), CaptureError> {
        if !self.pinned || !hosted_source_irp_ledger::release_pending_terminal(
            self.ticket, self.allocation) {
            return Err(CaptureError::InvalidSource);
        }
        self.pinned = false;
        Ok(())
    }

    /// PoRequestPowerIrp's completion routine may call IoFreeIrp while this forward still owns
    /// the packet. Only an authenticated hosted-driver allocation needs a deferred-free arm.
    pub(super) fn arm_callback_free(&self) -> Result<(), CaptureError> {
        self.validate_source()?;
        if matches!(self.allocation.owner, SourceIrpOwner::HostedDriver(_))
            && !hosted_source_irp_ledger::arm_deferred_free(self.ticket) {
            return Err(CaptureError::InvalidSource);
        }
        Ok(())
    }

    pub(super) fn release_after_native_completion(&mut self) -> Result<(), CaptureError> {
        self.validate_source()?;
        if matches!(self.allocation.owner, SourceIrpOwner::HostedDriver(_))
            && hosted_source_irp_ledger::deferred_free_requested(self.ticket) {
            self.release_terminal()
        } else {
            self.release()
        }
    }
}

pub(super) unsafe fn capture(ch: &crate::spawn_hosts::PumpChannel, reply_cap: u64,
    source_address: u64, target_address: u64, capabilities_address: u64)
    -> Result<CapturedLowerControl, CaptureError> {
    let (instance_index, instance) = instance_for_pump_channel(ch, reply_cap)
        .ok_or(CaptureError::InvalidCaller)?;
    let domain = instance_domain_identity(instance).ok_or(CaptureError::InvalidCaller)?;
    let (ticket, allocation) = hosted_source_irp_ledger::pin(instance_index, domain, source_address)
        .ok_or(CaptureError::InvalidSource)?;
    let result = (|| {
        let memory = SourcePoolMemory::new(instance).ok_or(CaptureError::InvalidSource)?;
        let irp = memory.read_value::<Irp>(source_address).ok_or(CaptureError::InvalidSource)?;
        let next = super::hosted_source_irp_stack::next_stack_address(allocation, &irp)
            .ok_or(CaptureError::InvalidSource)?;
        let stack = memory.read_value::<IoStackLocation>(next).ok_or(CaptureError::InvalidSource)?;
        let current = memory.read_value::<IoStackLocation>(irp.current_stack_location.0)
            .ok_or(CaptureError::InvalidSource)?;
        if stack.device_object.0 != target_address
            || stack.file_object.0 != 0 || target_address == 0 {
            return Err(CaptureError::InvalidTarget);
        }
        let request = forwarded_request(&memory, &irp, &stack, capabilities_address)
            .ok_or(CaptureError::InvalidSource)?;
        let upper_address = current.device_object.0;
        let upper_device_id = io_manager_mut().hosted_device_by_identity(domain, upper_address)
            .ok_or(CaptureError::InvalidTarget)?;
        let lower_device_id = io_manager_mut().hosted_device_by_identity(domain, target_address)
            .ok_or(CaptureError::InvalidTarget)?;
        if current.major_function != request.major() || current.file_object.0 != 0
            || io_manager_mut().device(upper_device_id).and_then(|d| d.attached_to)
                != Some(lower_device_id) {
            return Err(CaptureError::InvalidTarget);
        }
        Ok(CapturedLowerControl { instance_index, allocation, ticket,
            source_stack_address: next, upper_address, upper_device_id, lower_device_id,
            target_address, request, capabilities_address, pinned: true })
    })();
    if result.is_err() {
        assert!(hosted_source_irp_ledger::unpin(ticket), "unentered lower control capture rollback");
    }
    result
}
