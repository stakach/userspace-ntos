//! Memory of a network card's DMA window that root uses for frames (#1164).
//!
//! A miniport hands the card the physical address of a frame, and the card reaches nothing but
//! its window. The driver and `ndis.sys` take their shared memory from the same window; the DMA
//! manager keeps the three apart.

use super::*;
use nt_dma_manager::CoherentWindowIdentity;

/// Where frames start, so that two never share a cache line.
pub(super) const FRAME_ALIGNMENT: u64 = 64;

/// The whole DMA window of the card that `driver` is running for.
pub(super) unsafe fn card_window(
    driver: usize, driver_inst: DriverInstance,
) -> Result<HostedProviderMarshalWindow, i32> {
    capture_provider_dma_call_context(driver, driver_inst).map(|context| window_of(&context))
}

fn window_of(context: &ProviderDmaCallContext) -> HostedProviderMarshalWindow {
    let (component_base, capacity, _) = context.grant;
    HostedProviderMarshalWindow { component_base, exec_base: context.dma_broker_va, capacity }
}

/// A part of the window that belongs to one copy.
pub(super) struct PacketMemory {
    owner: DmaOwner,
    window: CoherentWindowIdentity,
    reservation_id: u64,
    /// Where the driver sees it.
    pub address: u64,
}

impl PacketMemory {
    pub(super) unsafe fn take(
        driver: usize, driver_inst: DriverInstance, bytes: u64,
    ) -> Result<Self, i32> {
        let context = capture_provider_dma_call_context(driver, driver_inst)?;
        let (address, length, logical) = context.grant;
        let generation = hosted_pnp_manager_mut()
            .devnode_identity_for_pdo(context.binding.pdo_device_id)
            .ok_or(STATUS_DEVICE_NOT_READY)?
            .generation();
        let owner = context.lease.owner;
        let window = CoherentWindowIdentity::new(context.pnp_context_lease.token(), generation);
        let _durable = crate::allocator::enter_durable();
        let manager = hosted_dma_manager_mut();
        let slice = manager
            .register_coherent_window(owner, window, logical, length, context.dma_broker_va)
            .and_then(|()| manager.reserve_coherent_slice(owner, window, bytes, FRAME_ALIGNMENT))
            .map_err(|error| hosted_dma_status(error).raw())?;
        Ok(Self {
            owner,
            window,
            reservation_id: slice.reservation_id,
            address: address + (slice.logical_base - logical),
        })
    }

    /// The card is done with it. A device that is gone has already lost its window.
    pub(super) unsafe fn release(self) {
        let _ = hosted_dma_manager_mut().release_coherent_reservation(
            self.owner, self.window, self.reservation_id,
        );
    }
}
