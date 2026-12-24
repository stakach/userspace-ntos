//! `ExUuidCreate` for hosted drivers, served by the kernel's one UUID allocator.

use super::*;
use crate::uuid_allocator::with_uuid_allocator;

/// `NTSTATUS ExUuidCreate(UUID*)`. The UUID pointer never crosses the service boundary.
pub(super) extern "win64" fn s_ex_uuid_create(uuid_out: u64) -> i32 {
    if uuid_out == 0 || uuid_out.checked_add(16).is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    let (label, status, low, high, _) = unsafe {
        call_on4(FSD_SERVICE_UUID_CREATE_LABEL << 12, 0, 0, 0, 0)
    };
    let status = status as u32 as i32;
    if label != 0 || status < 0 {
        return if label == 0 { status } else { STATUS_INVALID_DEVICE_REQUEST };
    }
    unsafe {
        write_unaligned(uuid_out as *mut u64, low);
        write_unaligned((uuid_out + 8) as *mut u64, high);
    }
    status
}

pub(crate) fn service_hosted_driver_uuid_create(
    channel: &crate::spawn_hosts::PumpChannel,
    caller_badge: u64,
    reply_cap: u64,
) -> (i32, u64, u64) {
    let Some((instance, inst)) = instance_for_pump_channel(channel, reply_cap) else {
        return (STATUS_ACCESS_DENIED, 0, 0);
    };
    if hosted_driver_caller(instance, inst, caller_badge).is_none() {
        return (STATUS_ACCESS_DENIED, 0, 0);
    }
    let (bytes, status) = match with_uuid_allocator(|allocator, now| allocator.create(now)) {
        Ok(created) => created,
        Err(status) => return (status, 0, 0),
    };
    let low = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let high = u64::from_le_bytes(bytes[8..].try_into().unwrap());
    (status, low, high)
}
