//! Target-domain pool buffers retained for one root-owned IRQ-lane IRP dispatch.

use super::*;
use nt_hosted_runtime::{HostedIrqIrpPoolPin, HostedIrqLaneIdentity};

/// A component address is usable in this lane only while its exact pool generation remains
/// pinned. Two receipts on the same allocation intentionally report the same identity.
#[must_use = "retain until target terminal and exact source acknowledgement"]
pub(super) struct TargetIrpPoolPin {
    lane: HostedIrqLaneIdentity,
    pin: hosted_device_allocations::TemporaryPoolPin,
}

impl TargetIrpPoolPin {
    /// Allocate at least one byte even for a zero-length READ input. The bank still records the
    /// canonical zero transfer length, while both target addresses remain distinct and nonzero.
    pub(super) unsafe fn allocate_zeroed(
        instance_index: usize,
        inst: DriverInstance,
        lane: HostedIrqLaneIdentity,
        requested: usize,
    ) -> Result<Self, nt_status::NtStatus> {
        let domain = instance_domain_identity(inst)
            .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        let live = instance(instance_index)
            .ok_or(nt_status::NtStatus::INVALID_HANDLE)?;
        if lane.domain_id != domain.domain_id.raw()
            || lane.domain_cookie != domain.cookie
            || hosted_irq_lane_generation(instance_index, domain) != Some(lane.lane_generation)
            || live.pml4 != inst.pml4
            || live.exec_pool_va != inst.exec_pool_va
            || live.pool_frame_base != inst.pool_frame_base
        {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        let bytes = requested.max(1);
        let mut zeroes = Vec::new();
        zeroes.try_reserve_exact(bytes)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        zeroes.resize(bytes, 0);
        let mut pin = hosted_device_allocations::allocate_temporary_pool_range(inst, bytes as u64)?;
        if let Err(status) = hosted_device_allocations::write_temporary_pool_pin(&pin, 0, &zeroes) {
            if hosted_device_allocations::retire_owned_temporary_pool_allocation(&mut pin).is_err() {
                hosted_device_allocations::retain_temporary_pool_pin_uncertain(&pin);
                core::mem::forget(pin);
            }
            return Err(status);
        }
        Ok(Self { lane, pin })
    }

    /// Fill canonical input before target publication while the exact physical pin remains held.
    pub(super) unsafe fn write(&self, bytes: &[u8]) -> Result<(), nt_status::NtStatus> {
        if bytes.is_empty() { return Ok(()); }
        hosted_device_allocations::write_temporary_pool_pin(&self.pin, 0, bytes)
    }

    /// Read terminal output only after the worker's exact dispatch completion.
    pub(super) unsafe fn copy_output(&self, output: &mut [u8])
        -> Result<(), nt_status::NtStatus>
    {
        if output.is_empty() { return Ok(()); }
        hosted_device_allocations::copy_temporary_pool_pin(&self.pin, 0, output)
    }

    /// Called only after target completion and exact source ACK. Failure keeps the pin row.
    pub(super) unsafe fn retire_after_ack(&mut self) -> Result<(), nt_status::NtStatus> {
        hosted_device_allocations::retire_owned_temporary_pool_allocation(&mut self.pin)
    }

    /// A target lane that was never published cannot have observed this allocation. Release it
    /// during exact no-effect rollback, before any dispatch token or source acceptance exists.
    pub(super) unsafe fn retire_unpublished(&mut self) -> Result<(), nt_status::NtStatus> {
        hosted_device_allocations::retire_owned_temporary_pool_allocation(&mut self.pin)
    }

    /// The exact target arena page completed and was acknowledged with a typed NoEntry result.
    /// No provider code saw this allocation; the accepted source pin is reconciled separately.
    pub(super) unsafe fn retire_after_no_entry(&mut self) -> Result<(), nt_status::NtStatus> {
        hosted_device_allocations::retire_owned_temporary_pool_allocation(&mut self.pin)
    }

    /// An ambiguous target effect forbids physical reuse until a later terminal proof exists.
    pub(super) fn retain_uncertain(&self) -> bool {
        hosted_device_allocations::retain_temporary_pool_pin_uncertain(&self.pin)
    }
}

impl HostedIrqIrpPoolPin for TargetIrpPoolPin {
    fn lane(&self) -> HostedIrqLaneIdentity { self.lane }

    fn allocation_identity(&self) -> (u64, u64) {
        let allocation = self.pin.allocation();
        (allocation.component_address, allocation.pool_generation)
    }

    fn address(&self) -> u64 { self.pin.allocation().component_address }
    fn len(&self) -> u64 { self.pin.allocation().capacity }
}
