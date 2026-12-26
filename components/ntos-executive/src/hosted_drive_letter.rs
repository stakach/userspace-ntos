//! Tell the mount manager the boot volume's drive letter, as NT's drive letter assignment does.
//!
//! The executive makes the drive link before the mount manager runs. The mount manager accepts a
//! link that already leads to the volume, records it, and can then name the volume by its letter.

use super::*;
use super::component_scheduler::service_continuation::RootRow;
use super::root_device_control::{Progress, RootDeviceControl};
use nt_io_manager::mount_points::{
    drive_letter_request, IOCTL_MOUNTMGR_CREATE_POINT, MOUNT_MANAGER_DEVICE,
};
use nt_io_manager::DeviceId;

struct Assignment {
    volume: DeviceId,
    input: alloc::vec::Vec<u8>,
    control: Option<RootDeviceControl<0>>,
}

/// Root only. The one boot volume's letter that the mount manager has not taken yet.
static mut PENDING: Option<Assignment> = None;

/// `volume` holds the mounted boot file system, and the boot links lead to it.
pub(super) unsafe fn assign(volume: DeviceId) {
    let letter = crate::img_spawn::boot_paths().drive()[0];
    let input = io_manager_mut().device(volume)
        .and_then(|device| drive_letter_request(letter, device.name.as_ref()?));
    match input {
        Some(input) => *core::ptr::addr_of_mut!(PENDING) =
            Some(Assignment { volume, input, control: None }),
        None => report(volume, nt_status::NtStatus::OBJECT_NAME_INVALID),
    }
}

/// Root boundary only. Returns whether the request moved on.
pub(super) unsafe fn redrive() -> usize {
    if (*core::ptr::addr_of!(PENDING)).is_none() || RootRow::current().is_none() { return 0; }
    // The mount manager must have met the volume before it can record a letter for it.
    if hosted_driver_pnp_notification::arrival_undelivered(hosted_volume_mount::VOLUME_INTERFACE) {
        return 0;
    }
    // The dispatch may reenter this root pass, which then finds nothing to send.
    let Some(mut assignment) = (*core::ptr::addr_of_mut!(PENDING)).take() else { return 0; };
    let control = match &mut assignment.control {
        Some(control) => control,
        none => {
            let manager = parse_nt_path(MOUNT_MANAGER_DEVICE)
                .and_then(|name| io_manager_mut().device_id_by_name(&name));
            let Some(manager) = manager else {
                report(assignment.volume, nt_status::NtStatus::OBJECT_NAME_NOT_FOUND);
                return 1;
            };
            none.insert(RootDeviceControl::new(manager, IOCTL_MOUNTMGR_CREATE_POINT))
        }
    };
    let moved = match control.advance(&assignment.input) {
        Progress::Answered(answer) => { report(assignment.volume, answer.status); return 1; }
        Progress::Refused(status) => { report(assignment.volume, status); return 1; }
        Progress::Moved => 1,
        Progress::Waiting => 0,
    };
    *core::ptr::addr_of_mut!(PENDING) = Some(assignment);
    moved
}

/// A test starts with no request left over from another one.
#[cfg(test)]
pub(super) unsafe fn forget() {
    *core::ptr::addr_of_mut!(PENDING) = None;
}

unsafe fn report(volume: DeviceId, status: nt_status::NtStatus) {
    print_str(b"[drive-letter] volume=");
    print_u64(volume.raw());
    print_str(b" letter=");
    print_str(crate::img_spawn::boot_paths().drive());
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
}
