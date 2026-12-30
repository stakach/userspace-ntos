//! NT's drive letter assignment: tell the mount manager the boot volume's letter, then let it
//! give letters to the other volumes, now and as they arrive.
//!
//! The executive makes the drive link before the mount manager runs. The mount manager accepts a
//! link that already leads to the volume, records it, and can then name the volume by its letter.
//! The order matters: automatic assignment would give a boot volume without a recorded letter a
//! second one.

use super::*;
use super::component_scheduler::service_continuation::RootRow;
use super::root_device_control::{Progress, RootDeviceControl};
use nt_io_manager::mount_points::{
    drive_letter_request, IOCTL_MOUNTMGR_AUTO_DL_ASSIGNMENTS, IOCTL_MOUNTMGR_CREATE_POINT,
    MOUNT_MANAGER_DEVICE,
};
use nt_io_manager::DeviceId;

enum Step {
    /// The boot volume gets the letter it was booted with.
    BootVolume(alloc::vec::Vec<u8>),
    OtherVolumes,
}

struct Assignment {
    volume: DeviceId,
    step: Step,
    control: Option<RootDeviceControl<0>>,
}

impl Assignment {
    fn request(&self) -> (u32, &[u8]) {
        match &self.step {
            Step::BootVolume(input) => (IOCTL_MOUNTMGR_CREATE_POINT, input),
            Step::OtherVolumes => (IOCTL_MOUNTMGR_AUTO_DL_ASSIGNMENTS, &[]),
        }
    }

    unsafe fn answered(self, status: nt_status::NtStatus) {
        match self.step {
            Step::BootVolume(_) => {
                report(self.volume, status);
                // NT enables automatic letters whatever became of the boot volume's own.
                *core::ptr::addr_of_mut!(PENDING) =
                    Some(Assignment { step: Step::OtherVolumes, control: None, ..self });
            }
            Step::OtherVolumes => {
                *core::ptr::addr_of_mut!(ASSIGNED) = true;
                print_str(b"[drive-letter] automatic status=0x");
                print_hex(status.raw() as u32);
                print_str(b"\n");
            }
        }
    }
}

/// Root only. The assignment that the mount manager has not finished yet.
static mut PENDING: Option<Assignment> = None;

/// Root only. The assignment came to its end, with or without a letter.
static mut ASSIGNED: bool = false;

pub(super) unsafe fn assigned() -> bool { *core::ptr::addr_of!(ASSIGNED) }
pub(super) unsafe fn pending() -> bool { (*core::ptr::addr_of!(PENDING)).is_some() }

/// `volume` holds the mounted boot file system, and the boot links lead to it.
pub(super) unsafe fn assign(volume: DeviceId) {
    let letter = crate::img_spawn::boot_paths().drive()[0];
    let input = io_manager_mut().device(volume)
        .and_then(|device| drive_letter_request(letter, device.name.as_ref()?));
    match input {
        Some(input) => *core::ptr::addr_of_mut!(PENDING) =
            Some(Assignment { volume, step: Step::BootVolume(input), control: None }),
        None => {
            *core::ptr::addr_of_mut!(ASSIGNED) = true;
            report(volume, nt_status::NtStatus::OBJECT_NAME_INVALID);
        }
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
    let (code, _) = assignment.request();
    let mut control = match assignment.control.take() {
        Some(control) => control,
        None => {
            let manager = parse_nt_path(MOUNT_MANAGER_DEVICE)
                .and_then(|name| io_manager_mut().device_id_by_name(&name));
            let Some(manager) = manager else {
                *core::ptr::addr_of_mut!(ASSIGNED) = true;
                report(assignment.volume, nt_status::NtStatus::OBJECT_NAME_NOT_FOUND);
                return 1;
            };
            RootDeviceControl::new(manager, code)
        }
    };
    let moved = match control.advance(assignment.request().1) {
        Progress::Answered(answer) => { assignment.answered(answer.status); return 1; }
        Progress::Refused(status) => { assignment.answered(status); return 1; }
        Progress::Moved => 1,
        Progress::Waiting => 0,
    };
    assignment.control = Some(control);
    *core::ptr::addr_of_mut!(PENDING) = Some(assignment);
    moved
}

/// A test starts with no request left over from another one.
#[cfg(test)]
pub(super) unsafe fn forget() {
    *core::ptr::addr_of_mut!(PENDING) = None;
    *core::ptr::addr_of_mut!(ASSIGNED) = false;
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
