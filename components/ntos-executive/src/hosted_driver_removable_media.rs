//! What a file system asks when its medium may have changed, and what it tells about that.

use super::*;
use nt_fsrtl::sector_size::{AlignmentDescriptor, SectorSizeInformation, ALIGNMENT_QUERY};
use nt_io_abi::file_system_minor::IRP_MN_VERIFY_VOLUME;
use nt_status::NtStatus;

const DEVICE_VPB: u64 = 0x38;
const DEVICE_LOCK: u64 = 0x118;
const DEVICE_SECTOR_SIZE: u64 = 0x130;
const VPB_FLAGS: u64 = 0x04;
const VPB_MOUNTED: u16 = 1;
const VPB_FILE_SYSTEM: u64 = 0x08;
const SL_ALLOW_RAW_MOUNT: u8 = 1;
const IO_DISK_INCREMENT: u64 = 1;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
const FT_BALANCED_READ_MODE: u32 = 0x0066_001b;

unsafe fn source_service(operation: u64, thread: u64, device: u64) -> u64 {
    let (label, status, value, _, _) =
        call_on4((FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4, operation, thread, device, 0);
    if label != 0 || status as u32 as i32 != STATUS_SUCCESS {
        crate::provider_bugcheck::report(
            0xc4, [FSD_SERVICE_SOURCE_IRP_LABEL, operation, thread, status]);
    }
    value
}

/// `PDEVICE_OBJECT IoGetDeviceToVerify(PETHREAD)`. The device can be another driver's; the
/// answer is this driver's pointer to it, or null if it has none.
unsafe extern "win64" fn device_to_verify(thread: u64) -> u64 {
    source_service(hosted_source_irp_ledger::GET_DEVICE_TO_VERIFY, thread, 0)
}

/// `VOID IoSetDeviceToVerify(PETHREAD, PDEVICE_OBJECT)`.
unsafe extern "win64" fn set_device_to_verify(thread: u64, device: u64) {
    source_service(hosted_source_irp_ledger::SET_DEVICE_TO_VERIFY, thread, device);
}

/// `VOID IoRaiseHardError(PIRP, PVPB, PDEVICE_OBJECT)`. NT shows a message and sends the request
/// again if the user wants that. Here the request ends with its error, as in a thread that has
/// hard error messages switched off.
unsafe extern "win64" fn raise_hard_error(irp: u64, _vpb: u64, _device: u64) {
    write_unaligned((irp + WDM_X64_IRP_IO_STATUS_INFORMATION_OFFSET) as *mut u64, 0);
    s_io_complete_request(irp, IO_DISK_INCREMENT);
}

/// `NTSTATUS IoVerifyVolume(PDEVICE_OBJECT, BOOLEAN AllowRawMount)`: let the file system see
/// whether its volume is still there. NT mounts another one at once; here the next open does.
unsafe extern "win64" fn verify_volume(device: u64, allow_raw: u8) -> i32 {
    let lock = device + DEVICE_LOCK;
    let status = s_ke_wait_for_single_object(lock, 0, 0, 0, 0);
    if status != STATUS_SUCCESS {
        return status;
    }
    let status = verify_locked(device, if allow_raw != 0 { SL_ALLOW_RAW_MOUNT } else { 0 });
    s_ke_set_event(lock, 0, 0);
    status
}

unsafe fn verify_locked(device: u64, flags: u8) -> i32 {
    let vpb = read_unaligned((device + DEVICE_VPB) as *const u64);
    if vpb == 0 || read_unaligned((vpb + VPB_FLAGS) as *const u16) & VPB_MOUNTED == 0 {
        return STATUS_SUCCESS;
    }
    let file_system = read_unaligned((vpb + VPB_FILE_SYSTEM) as *const u64);
    let status = hosted_volume_mount_request::send(
        file_system, IRP_MN_VERIFY_VOLUME, Some((vpb, file_system)), flags);
    if status != NtStatus::WRONG_VOLUME.raw() {
        return status;
    }
    // The file system still owns the old block, and frees it with the volume.
    let fresh = pool_alloc(nt_io_manager::WDM_X64_VPB_SIZE as u64);
    if fresh == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let bytes = core::slice::from_raw_parts_mut(fresh as *mut u8, nt_io_manager::WDM_X64_VPB_SIZE);
    nt_io_manager::write_wdm_vpb(bytes, device).expect("the block has its size");
    write_unaligned((device + DEVICE_VPB) as *mut u64, fresh);
    let forgotten = hosted_volume_mount_request::forget(device, file_system);
    if forgotten == STATUS_SUCCESS { status } else { forgotten }
}

/// Send a device control request and wait for its end.
pub(super) unsafe fn control_device<T>(
    device: u64, code: u32, input: &[T], output: u64, output_bytes: u32,
) -> i32 {
    let mut event = [0u64; 3];
    let mut iosb = [0u64; 2];
    let event = event.as_mut_ptr() as u64;
    s_ke_initialize_event(event, 0, 0);
    let input_va = if input.is_empty() { 0 } else { input.as_ptr() as u64 };
    let irp = s_io_build_device_io_control_request(
        code, device, input_va, core::mem::size_of_val(input) as u32, output, output_bytes,
        0, event, iosb.as_mut_ptr() as u64,
    );
    if irp == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let status = s_iof_call_driver(device, irp);
    if status != NtStatus::PENDING.raw() {
        return status;
    }
    s_ke_wait_for_single_object(event, 0, 0, 0, 0);
    core::ptr::read_volatile(iosb.as_ptr() as *const i32)
}

/// `NTSTATUS FsRtlBalanceReads(PDEVICE_OBJECT)`: a mirrored volume may read from either copy now.
/// Any other volume refuses the request.
unsafe extern "win64" fn balance_reads(device: u64) -> i32 {
    control_device(device, FT_BALANCED_READ_MODE, &[0u8; 0], 0, 0)
}

/// `BOOLEAN IoRaiseInformationalHardError(NTSTATUS, PUNICODE_STRING, PKTHREAD)`. False: no
/// message is shown, as in a thread that has hard error messages switched off.
extern "win64" fn raise_informational_hard_error(_status: i32, _text: u64, _thread: u64) -> u8 {
    0
}

/// `NTSTATUS FsRtlGetSectorSizeInformation(PDEVICE_OBJECT, PFILE_FS_SECTOR_SIZE_INFORMATION)`.
unsafe extern "win64" fn sector_size(device: u64, out: *mut SectorSizeInformation) -> i32 {
    let mut answer = AlignmentDescriptor::default();
    let status = control_device(
        device, IOCTL_STORAGE_QUERY_PROPERTY, &ALIGNMENT_QUERY,
        &raw mut answer as u64, core::mem::size_of::<AlignmentDescriptor>() as u32,
    );
    let answer = (status == STATUS_SUCCESS).then(|| core::ptr::read_volatile(&raw const answer));
    let sector = u32::from(read_unaligned((device + DEVICE_SECTOR_SIZE) as *const u16));
    if answer.is_none() && sector == 0 {
        return status;
    }
    out.write_unaligned(SectorSizeInformation::new(answer, sector));
    STATUS_SUCCESS
}

/// `VOID FsRtlDismountComplete(PDEVICE_OBJECT, NTSTATUS)`: a notice for the kernel, which has
/// nothing that waits for the end of a dismount.
extern "win64" fn dismount_complete(_device: u64, _status: i32) {}

/// `VOID IoRequestDeviceEject(PDEVICE_OBJECT)`: asks for a device to be ejected. The PnP manager
/// may decline, and does: it cannot take a device out of a running system yet.
unsafe extern "win64" fn io_request_device_eject(device: u64) {
    print_str(b"[eject] declined device=0x");
    print_hex_u64(device);
    print_str(b"\n");
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoRequestDeviceEject", io_request_device_eject as *const () as usize as u64);
    reg.bind("IoGetDeviceToVerify", device_to_verify as *const () as usize as u64);
    reg.bind("IoSetDeviceToVerify", set_device_to_verify as *const () as usize as u64);
    reg.bind("IoRaiseHardError", raise_hard_error as *const () as usize as u64);
    reg.bind("IoRaiseInformationalHardError", raise_informational_hard_error as *const () as usize as u64);
    reg.bind("FsRtlBalanceReads", balance_reads as *const () as usize as u64);
    reg.bind("IoVerifyVolume", verify_volume as *const () as usize as u64);
    reg.bind("FsRtlGetSectorSizeInformation", sector_size as *const () as usize as u64);
    reg.bind("FsRtlDismountComplete", dismount_complete as *const () as usize as u64);
}
