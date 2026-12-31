//! Other devices of the stack a driver's device is in, and the devices behind a mounted volume.

use super::*;
use nt_io_manager::HostedStackPosition;

const FILE_OBJECT_DEVICE_OBJECT: u64 = 0x08;
const FILE_OBJECT_VPB: u64 = 0x10;
const FILE_OBJECT_FLAGS: u64 = 0x50;
const FO_DIRECT_DEVICE_OPEN: u32 = 0x0000_0800;
const DEVICE_OBJECT_VPB: u64 = 0x38;
const DEVICE_OBJECT_EXTENSION: u64 = 0x138;
const DEVOBJ_EXTENSION_VPB: u64 = 0x48;
const VPB_FLAGS: u64 = 0x04;
const VPB_MOUNTED: u16 = 0x0001;
const VPB_DEVICE_OBJECT: u64 = 0x08;
const VPB_REAL_DEVICE: u64 = 0x10;
const VPB_REFERENCE_COUNT: u64 = 0x1C;
const STATUS_VOLUME_DISMOUNTED: i32 = 0xC000_026E_u32 as i32;

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoGetAttachedDevice", attached as *const () as usize as u64);
    reg.bind("IoAttachDeviceByPointer", attach_by_pointer as *const () as usize as u64);
    reg.bind("IoGetLowerDeviceObject", lower as *const () as usize as u64);
    reg.bind("IoGetDeviceAttachmentBaseRef", base as *const () as usize as u64);
    reg.bind("IoGetBaseFileSystemDeviceObject", base_file_system as *const () as usize as u64);
    reg.bind("IoGetDiskDeviceObject", disk as *const () as usize as u64);
    reg.bind("FsRtlNotifyVolumeEvent", notify_volume_event as *const () as usize as u64);
}

/// The device at `position`, with a reference for the caller; zero when there is none or root
/// refused the lookup.
fn reference(device: u64, position: HostedStackPosition) -> u64 {
    if device == 0 {
        return 0;
    }
    match find(device, position) {
        (0, 0) => 0,
        // Another driver's device: this driver needs its own copy of it first.
        (0, foreign) => match unsafe { hosted_stack_device_copy::own_pointer(foreign) } {
            0 => 0,
            _ => find(device, position).0,
        },
        (found, _) => found,
    }
}

/// The device at `position` with a reference, or the identity of one this driver has no pointer to.
fn find(device: u64, position: HostedStackPosition) -> (u64, u64) {
    let refuse = |detail| unsafe {
        crate::provider_bugcheck::report(0xc4, [
            FSD_SERVICE_DEVICE_LABEL, HOSTED_DEVICE_OP_REFERENCE_STACK_DEVICE, device, detail,
        ])
    };
    let (words, status, found, foreign, reserved) = unsafe { call_on4_raw(
        (FSD_SERVICE_DEVICE_LABEL << 12) | 4,
        HOSTED_DEVICE_OP_REFERENCE_STACK_DEVICE,
        device,
        position as u64,
        0,
    ) };
    let refused = status as u32 as i32 != STATUS_SUCCESS;
    if words != 4 || reserved != 0 || (foreign != 0 && !refused) {
        refuse(status);
    }
    if refused {
        return (0, foreign);
    }
    // Only a device at the bottom of its stack has no answer.
    let none = found == 0 && position == HostedStackPosition::Lower;
    if !none && !unsafe { consumer_device_object_in_local_pool(found) } {
        refuse(found);
    }
    (found, 0)
}

/// `PDEVICE_OBJECT IoGetAttachedDeviceReference(PDEVICE_OBJECT)`.
pub(super) extern "win64" fn s_io_get_attached_device_reference(device: u64) -> u64 {
    reference(device, HostedStackPosition::Top)
}

/// `PDEVICE_OBJECT IoGetAttachedDevice(PDEVICE_OBJECT)`: takes no reference. The caller keeps the
/// stack as it is, for one by holding a volume mounted.
extern "win64" fn attached(device: u64) -> u64 {
    let top = reference(device, HostedStackPosition::Top);
    if top != 0 {
        s_obf_dereference_object(top);
    }
    top
}

/// `NTSTATUS IoAttachDeviceByPointer(PDEVICE_OBJECT SourceDevice, PDEVICE_OBJECT TargetDevice)`.
extern "win64" fn attach_by_pointer(source: u64, target: u64) -> i32 {
    match s_io_attach_device_to_device_stack(source, target) {
        0 => nt_status::NtStatus::NO_SUCH_DEVICE.raw(),
        _ => STATUS_SUCCESS,
    }
}

/// `PDEVICE_OBJECT IoGetLowerDeviceObject(PDEVICE_OBJECT)`.
extern "win64" fn lower(device: u64) -> u64 {
    reference(device, HostedStackPosition::Lower)
}

/// `PDEVICE_OBJECT IoGetDeviceAttachmentBaseRef(PDEVICE_OBJECT)`.
extern "win64" fn base(device: u64) -> u64 {
    reference(device, HostedStackPosition::Base)
}

unsafe fn pointer(address: u64) -> u64 {
    read_unaligned(address as *const u64)
}

/// The file system's device of the volume behind a volume block, if one is mounted.
unsafe fn mounted_device(vpb: u64) -> Option<u64> {
    if vpb == 0 {
        return None;
    }
    let device = pointer(vpb + VPB_DEVICE_OBJECT);
    (device != 0).then_some(device)
}

/// `PDEVICE_OBJECT IoGetBaseFileSystemDeviceObject(PFILE_OBJECT)`: takes no reference.
pub(super) unsafe extern "win64" fn base_file_system(file: u64) -> u64 {
    let device = pointer(file + FILE_OBJECT_DEVICE_OBJECT);
    if let Some(mounted) = mounted_device(pointer(file + FILE_OBJECT_VPB)) {
        return mounted;
    }
    if read_unaligned((file + FILE_OBJECT_FLAGS) as *const u32) & FO_DIRECT_DEVICE_OPEN == 0 {
        if let Some(mounted) = mounted_device(pointer(device + DEVICE_OBJECT_VPB)) {
            return mounted;
        }
    }
    device
}

/// `NTSTATUS IoGetDiskDeviceObject(PDEVICE_OBJECT FileSystemDevice, PDEVICE_OBJECT *Disk)`.
/// A mounted volume's device has its volume block only in the device object extension.
unsafe extern "win64" fn disk(file_system_device: u64, out: u64) -> i32 {
    if pointer(file_system_device + DEVICE_OBJECT_VPB) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let extension = pointer(file_system_device + DEVICE_OBJECT_EXTENSION);
    let vpb = if extension == 0 { 0 } else { pointer(extension + DEVOBJ_EXTENSION_VPB) };
    if vpb == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if read_unaligned((vpb + VPB_REFERENCE_COUNT) as *const u32) == 0
        || read_unaligned((vpb + VPB_FLAGS) as *const u16) & VPB_MOUNTED == 0
    {
        return STATUS_VOLUME_DISMOUNTED;
    }
    let real = pointer(vpb + VPB_REAL_DEVICE);
    s_obf_reference_object(real);
    write_unaligned(out as *mut u64, real);
    STATUS_SUCCESS
}

/// `NTSTATUS FsRtlNotifyVolumeEvent(PFILE_OBJECT, ULONG)`: tell the drivers that watch the device
/// a volume is on. They hear of it after this returned, also where NT waits for them.
unsafe extern "win64" fn notify_volume_event(file: u64, code: u32) -> i32 {
    use nt_fsrtl::volume_event::{event_guid, CustomNotification};
    let Some(event) = event_guid(code) else { return STATUS_INVALID_PARAMETER; };
    let vpb = pointer(file + FILE_OBJECT_VPB);
    let volume = if vpb == 0 { 0 } else { pointer(vpb + VPB_REAL_DEVICE) };
    let target = base(if volume != 0 { volume } else { pointer(file + FILE_OBJECT_DEVICE_OBJECT) });
    if target == 0 { return STATUS_INVALID_DEVICE_REQUEST; }
    let size = core::mem::size_of::<CustomNotification>() as u64;
    let notification = pool_alloc(size) as *mut CustomNotification;
    let status = if notification.is_null() {
        STATUS_INSUFFICIENT_RESOURCES
    } else {
        notification.write(CustomNotification::new(event));
        let status =
            hosted_driver_pnp_notification::report_target_async(target, notification as u64, 0, 0);
        s_ex_free_pool(notification as u64);
        status
    };
    s_obf_dereference_object(target);
    status
}
