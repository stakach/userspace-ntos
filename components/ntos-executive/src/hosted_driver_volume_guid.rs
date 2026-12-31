//! `IoVolumeDeviceToGuid` and `IoVolumeDeviceToGuidPath`: the name that the mount manager gave the
//! volume on a device. The root knows it from the link; `nt_io_manager::volume_names` says why the
//! mount manager is not asked.

use super::*;
use nt_compat_exports::rtl::classpnp::format_guid_utf16;
use nt_compat_exports::rtl::guid::guid_from_string;
use nt_ntdll_layout::UnicodeString;
use nt_status::NtStatus;

// ---- Driver side ----

fn guid_of(volume: u64) -> Result<[u8; 16], i32> {
    let (words, status, low, high, reserved) = unsafe {
        call_on4_raw((FSD_SERVICE_DEVICE_LABEL << 12) | 4, HOSTED_DEVICE_OP_VOLUME_GUID, volume, 0, 0)
    };
    if words != 4 || reserved != 0 {
        unsafe {
            crate::provider_bugcheck::report(
                0xc4, [FSD_SERVICE_DEVICE_LABEL, HOSTED_DEVICE_OP_VOLUME_GUID, words, status]);
        }
    }
    match status as u32 as i32 {
        STATUS_SUCCESS => Ok((u128::from(low) | u128::from(high) << 64).to_le_bytes()),
        status => Err(status),
    }
}

/// `NTSTATUS IoVolumeDeviceToGuid(PVOID VolumeDeviceObject, GUID *Guid)`.
unsafe extern "win64" fn to_guid(volume: u64, guid: *mut [u8; 16]) -> i32 {
    match guid_of(volume) {
        Ok(value) => {
            guid.write_unaligned(value);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `NTSTATUS IoVolumeDeviceToGuidPath(PVOID VolumeDeviceObject, PUNICODE_STRING GuidPath)`. The
/// caller frees the name, which ends with a null.
unsafe extern "win64" fn to_guid_path(volume: u64, path: *mut UnicodeString) -> i32 {
    const PREFIX: &[u8] = br"\??\Volume";
    let guid = match guid_of(volume) {
        Ok(guid) => format_guid_utf16(&guid),
        Err(status) => return status,
    };
    // The GUID's text brings the null.
    let units = PREFIX.len() + guid.len();
    let buffer = pool_alloc(units as u64 * 2);
    if buffer == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let name = core::slice::from_raw_parts_mut(buffer as *mut u16, units);
    let (prefix, text) = name.split_at_mut(PREFIX.len());
    for (unit, byte) in prefix.iter_mut().zip(PREFIX) {
        *unit = u16::from(*byte);
    }
    text.copy_from_slice(&guid);
    let mut value = UnicodeString::default();
    (value.length, value.maximum_length) = (units as u16 * 2 - 2, units as u16 * 2);
    value.buffer = buffer;
    path.write_unaligned(value);
    STATUS_SUCCESS
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoVolumeDeviceToGuid", to_guid as *const () as usize as u64);
    reg.bind("IoVolumeDeviceToGuidPath", to_guid_path as *const () as usize as u64);
}

// ---- Root side ----

pub(super) fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    volume: u64,
    active_reply_cap: u64,
) -> (i32, u64, u64, u64) {
    let guid = authenticated_hosted_device(channel, volume, active_reply_cap)
        .and_then(|(_, _, device)| {
            let io = io_manager_mut();
            io.device(device)
                .and_then(|device| io.volume_guid(device.name.as_ref()?))
                .and_then(|text| guid_from_string(&text))
                .ok_or(NtStatus::NOT_FOUND)
        });
    match guid {
        Ok(guid) => {
            let value = u128::from_le_bytes(guid);
            (STATUS_SUCCESS, value as u64, (value >> 64) as u64, 0)
        }
        Err(status) => (status.raw(), 0, 0, 0),
    }
}
