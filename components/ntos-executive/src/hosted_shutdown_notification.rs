//! `IoRegisterShutdownNotification` and its companions for a hosted driver.

use super::*;
use nt_io_manager::shutdown_notification::ShutdownStage;
use nt_kernel_abi::device_flags::DO_SHUTDOWN_REGISTERED;

// --- in the driver ---

unsafe fn call(op: u64, device: u64, last_chance: bool) -> i32 {
    let (words, status, unused0, unused1, unused2) = call_on4_raw(
        (FSD_SERVICE_DEVICE_LABEL << 12) | 4,
        op,
        device,
        u64::from(last_chance),
        0,
    );
    if words != 4 || status >> 32 != 0 || (unused0, unused1, unused2) != (0, 0, 0) {
        crate::provider_bugcheck::report(0xc4, [FSD_SERVICE_DEVICE_LABEL, op, device, status]);
    }
    status as u32 as i32
}

unsafe fn device_flags(device: u64) -> &'static AtomicU32 {
    &*((device + 0x30) as *const AtomicU32)
}

unsafe fn register(device: u64, last_chance: bool) -> i32 {
    let status = call(HOSTED_DEVICE_OP_REGISTER_SHUTDOWN, device, last_chance);
    if status == STATUS_SUCCESS {
        device_flags(device).fetch_or(DO_SHUTDOWN_REGISTERED, Ordering::AcqRel);
    }
    status
}

/// `NTSTATUS IoRegisterShutdownNotification(PDEVICE_OBJECT)`.
extern "win64" fn io_register_shutdown_notification(device: u64) -> i32 {
    unsafe { register(device, false) }
}

/// `NTSTATUS IoRegisterLastChanceShutdownNotification(PDEVICE_OBJECT)`.
extern "win64" fn io_register_last_chance_shutdown_notification(device: u64) -> i32 {
    unsafe { register(device, true) }
}

/// `VOID IoUnregisterShutdownNotification(PDEVICE_OBJECT)`.
extern "win64" fn io_unregister_shutdown_notification(device: u64) {
    unsafe {
        let status = call(HOSTED_DEVICE_OP_UNREGISTER_SHUTDOWN, device, false);
        // There is no result to report a refusal with, and one means that this is not a device.
        if status != STATUS_SUCCESS {
            crate::provider_bugcheck::report(0xc4,
                [HOSTED_DEVICE_OP_UNREGISTER_SHUTDOWN, device, status as u32 as u64, 0]);
        }
        device_flags(device).fetch_and(!DO_SHUTDOWN_REGISTERED, Ordering::AcqRel);
    }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind(
        "IoRegisterShutdownNotification",
        io_register_shutdown_notification as *const () as usize as u64,
    );
    reg.bind(
        "IoRegisterLastChanceShutdownNotification",
        io_register_last_chance_shutdown_notification as *const () as usize as u64,
    );
    reg.bind(
        "IoUnregisterShutdownNotification",
        io_unregister_shutdown_notification as *const () as usize as u64,
    );
}

// --- in the executive ---

pub(super) fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    register: bool,
    device_object: u64,
    last_chance: u64,
    reserved: u64,
    active_reply_cap: u64,
) -> (i32, u64, u64, u64) {
    let stage = match (register, last_chance) {
        (_, 0) => ShutdownStage::FirstChance,
        (true, 1) => ShutdownStage::LastChance,
        _ => return (STATUS_INVALID_PARAMETER, 0, 0, 0),
    };
    if reserved != 0 {
        return (STATUS_INVALID_PARAMETER, 0, 0, 0);
    }
    let device = match authenticated_hosted_device(ch, device_object, active_reply_cap) {
        Ok((_, _, device)) => device,
        Err(status) => return (status.raw(), 0, 0, 0),
    };
    if !register {
        io_manager_mut().unregister_shutdown_notifications(device);
        return (STATUS_SUCCESS, 0, 0, 0);
    }
    let status = match io_manager_mut().register_shutdown_notification(device, stage) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status.raw(),
    };
    print_str(b"[shutdown-notify] registered device=");
    print_u64(device.raw());
    print_str(b" last-chance=");
    print_u64(last_chance);
    print_str(b" status=0x");
    print_hex64(status as u32 as u64);
    print_str(b"\n");
    (status, 0, 0, 0)
}
