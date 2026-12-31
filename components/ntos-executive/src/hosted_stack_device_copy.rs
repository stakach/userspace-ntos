//! A device of a stack that a driver's device is in, as a pointer that driver can use. The device
//! may belong to another driver, for example the PDO under a miniport's device: then the driver
//! makes its own copy of it and root binds that copy to the device (#1164).

use super::hosted_foreign_device::ForeignDevice;
use super::*;
use nt_status::NtStatus;

// --- in the driver ---

unsafe fn call(operation: u64, device: u64, copy: u64) -> i32 {
    let (words, status, reserved0, reserved1, reserved2) = call_on4_raw(
        (FSD_SERVICE_DEVICE_LABEL << 12) | 4, operation, device, copy, 0);
    if words != 4 || reserved0 != 0 || reserved1 != 0 || reserved2 != 0 {
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_DEVICE_LABEL, operation, device, status]);
    }
    status as u32 as i32
}

unsafe fn describe(device: u64) -> Option<ForeignDevice> {
    let _guard = component_device_reply_lock();
    (call(HOSTED_DEVICE_OP_DESCRIBE_STACK_DEVICE, device, 0) == STATUS_SUCCESS)
        .then(|| read_volatile(hosted_lane_window::component_arg() as *const ForeignDevice))
}

/// This driver's pointer to the device root named `device`; zero when it may not have one.
pub(super) unsafe fn own_pointer(device: u64) -> u64 {
    if device == 0 {
        return 0;
    }
    let Some(description) = describe(device) else { return 0 };
    let bind = |copy| call(HOSTED_DEVICE_OP_BIND_STACK_DEVICE, device, copy) == STATUS_SUCCESS;
    match description.address_or_copy(bind) {
        // Another thread of the driver may have made its copy first.
        0 => describe(device).map_or(0, |description| description.address),
        address => address,
    }
}

// --- in the executive ---

const _: () = assert!(core::mem::size_of::<ForeignDevice>() as u64 <= FSD_ARG_BYTES);

/// A driver may name the devices of a stack in which it has a device, or whose device it drives
/// through a library that holds that device for it, and a device that it reported.
unsafe fn is_in_a_stack_of(
    index: usize,
    domain: HostedDomainIdentity,
    device: nt_io_manager::DeviceId,
) -> bool {
    let io = io_manager_mut();
    hosted_reported_device::is_reported_by(domain, device) || io.any_device_in_stack(device, |member| {
        io.hosted_device_address_by_identity(domain, member).is_some()
            || hosted_device_binding_by_device_id(member.raw())
                .is_some_and(|binding| binding.instance == index)
    })
}

pub(super) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    operation: u64,
    device: u64,
    copy: u64,
    reserved: u64,
    reply_cap: u64,
) -> i32 {
    serve(channel, operation, device, copy, reserved, reply_cap)
        .err()
        .map_or(STATUS_SUCCESS, NtStatus::raw)
}

unsafe fn serve(
    channel: &crate::spawn_hosts::PumpChannel,
    operation: u64,
    device: u64,
    copy: u64,
    reserved: u64,
    reply_cap: u64,
) -> Result<(), NtStatus> {
    let (index, inst) =
        instance_for_pump_channel(channel, reply_cap).ok_or(NtStatus::ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(NtStatus::ACCESS_DENIED)?;
    let device = nt_io_manager::DeviceId(device);
    if reserved != 0 || !is_in_a_stack_of(index, domain, device) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    match (operation, copy) {
        (HOSTED_DEVICE_OP_DESCRIBE_STACK_DEVICE, 0) => {
            let page = hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va);
            if page == 0 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            write_volatile(page as *mut ForeignDevice, ForeignDevice::describe(domain, device)?);
            Ok(())
        }
        (HOSTED_DEVICE_OP_BIND_STACK_DEVICE, 1..)
            if io_manager_mut().hosted_device_address_by_identity(domain, device).is_none() =>
        {
            hosted_device_publication::register_foreign_hosted_device_projection(
                inst, domain, copy, device,
            )
            .map(|_| ())
            .map_err(|error| error.status)
        }
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}
