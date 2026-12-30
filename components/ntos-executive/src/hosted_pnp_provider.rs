//! A driver that registered itself with a port or class library, such as a miniport of
//! `ndis.sys`, takes its AddDevice and its PnP requests through that library: in the library's
//! domain, on the library's only lane for such requests (#1164).
use super::*;

/// Whether the driver can be given a device. A library that a driver registered itself with
/// holds the driver object the registration filled in, so the AddDevice is there and not in the
/// driver's own object.
pub(super) unsafe fn accepts_devices(index: usize, inst: &DriverInstance) -> bool {
    match hosted_provider_dispatch_route_for_instance(index) {
        Some(route) => route.add_device_ready(),
        None => inst.add_device != 0 || hosted_instance_video_port_initialized(*inst),
    }
}

/// Whether an earlier call holds the driver's primary lane, or its dispatch page still holds one.
pub(super) unsafe fn lane_held(index: usize) -> bool {
    driver_primary_busy(index)
        || instance(index)
            .is_some_and(|inst| retained_hosted_irp_bank_owner(inst.exec_shared_va).is_some())
}

/// Whether a PnP request for this device would find the library that takes it inside an earlier
/// call, for example the START of another card. The request would be refused, and a refused START
/// is final, so nothing is prepared for it until the lane is free. A driver that takes its own
/// requests can serve them from other lanes; a stack that cannot be read is not busy, so the
/// request reports what is wrong.
pub(crate) unsafe fn pnp_library_busy(device_id: u64) -> bool {
    let Some(binding) = hosted_device_binding_by_device_id(device_id) else { return false };
    let manager = io_manager_mut();
    manager
        .top_of_device_stack(nt_io_manager::DeviceId(binding.pdo_device_id))
        .ok()
        .and_then(|top| manager.device(top))
        .and_then(|top| instance_by_driver_id(top.driver_id.raw()))
        .and_then(|(index, _)| hosted_provider_dispatch_route_for_instance(index))
        .is_some_and(|route| lane_held(route.provider_instance))
}
