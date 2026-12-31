//! `IoVolumeDeviceToGuid` and `IoVolumeDeviceToGuidPath`: ask the volume for its device name and
//! the mount manager for the volume name that it gave this device.

use super::*;
use nt_io_manager::mount_points::{
    answer_size, links_of_device, volume_name, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME,
    IOCTL_MOUNTMGR_QUERY_POINTS, VOLUME_NAME_GUID,
};
use nt_ntdll_layout::UnicodeString;
use nt_status::NtStatus;

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
/// A device name, or the links of a volume with a few drive letters and folders.
const USUAL_ANSWER: usize = 1024;
/// More than any volume can need. The mount manager is not trusted with the driver's pool.
const LONGEST_ANSWER: usize = 0x1_0000;

/// The answer of a device to a control request. The pool holds it, because a driver's stack is
/// for the driver.
unsafe fn ask(device: u64, code: u32, request: &[u8]) -> Result<Vec<u8>, i32> {
    let mut size = USUAL_ANSWER;
    loop {
        let mut answer = Vec::new();
        answer.try_reserve_exact(size).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        answer.resize(size, 0u8);
        let status = hosted_driver_removable_media::control_device(
            device, code, request, answer.as_mut_ptr() as u64, size as u32);
        if status == STATUS_SUCCESS {
            return Ok(answer);
        }
        let whole = answer_size(&answer).map_or(0, |whole| whole as usize);
        if status != STATUS_BUFFER_OVERFLOW || whole <= size || whole > LONGEST_ANSWER {
            return Err(status);
        }
        size = whole;
    }
}

unsafe fn name_of(volume: u64) -> Result<Vec<u16>, i32> {
    let device_name = ask(volume, IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, &[])?;
    let request = links_of_device(&device_name).ok_or(NtStatus::OBJECT_NAME_INVALID.raw())?;
    let mut manager_name = UnicodeString::default();
    let units = MOUNT_MANAGER.as_ptr() as u64;
    manager_name.length = (MOUNT_MANAGER.len() * 2) as u16;
    manager_name.maximum_length = manager_name.length;
    manager_name.buffer = units;
    let (mut file, mut manager) = (0u64, 0u64);
    let status = hosted_device_object_pointer::s_io_get_device_object_pointer(
        &raw const manager_name as u64, FILE_READ_ATTRIBUTES,
        &raw mut file as u64, &raw mut manager as u64,
    );
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let links = ask(manager, IOCTL_MOUNTMGR_QUERY_POINTS, &request);
    s_obf_dereference_object(file);
    // The mount manager may not know the volume yet.
    volume_name(&links?).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND.raw())
}

const MOUNT_MANAGER: [u16; nt_io_manager::mount_points::MOUNT_MANAGER_DEVICE.len()] = {
    let name = nt_io_manager::mount_points::MOUNT_MANAGER_DEVICE.as_bytes();
    let mut units = [0; nt_io_manager::mount_points::MOUNT_MANAGER_DEVICE.len()];
    let mut at = 0;
    while at < units.len() {
        units[at] = name[at] as u16;
        at += 1;
    }
    units
};

/// `NTSTATUS IoVolumeDeviceToGuidPath(PVOID VolumeDeviceObject, PUNICODE_STRING GuidPath)`. The
/// caller frees the name, which ends with a null.
unsafe extern "win64" fn to_guid_path(volume: u64, path: *mut UnicodeString) -> i32 {
    let name = match name_of(volume) {
        Ok(name) => name,
        Err(status) => return status,
    };
    let length = name.len() * 2;
    let buffer = pool_alloc(length as u64 + 2);
    if buffer == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    core::ptr::copy_nonoverlapping(name.as_ptr(), buffer as *mut u16, name.len());
    (buffer as *mut u16).add(name.len()).write(0);
    let mut value = UnicodeString::default();
    (value.length, value.maximum_length) = (length as u16, length as u16 + 2);
    value.buffer = buffer;
    path.write_unaligned(value);
    STATUS_SUCCESS
}

/// `NTSTATUS IoVolumeDeviceToGuid(PVOID VolumeDeviceObject, GUID *Guid)`.
unsafe extern "win64" fn to_guid(volume: u64, guid: *mut [u8; 16]) -> i32 {
    match name_of(volume) {
        Ok(name) => match nt_compat_exports::rtl::guid::guid_from_string(&name[VOLUME_NAME_GUID..]) {
            Some(value) => {
                guid.write_unaligned(value);
                STATUS_SUCCESS
            }
            None => NtStatus::OBJECT_NAME_INVALID.raw(),
        },
        Err(status) => status,
    }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoVolumeDeviceToGuid", to_guid as *const () as usize as u64);
    reg.bind("IoVolumeDeviceToGuidPath", to_guid_path as *const () as usize as u64);
}
