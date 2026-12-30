//! Bind the executive's mounted boot volume to the partition device its driver creates.
//!
//! The executive mounts the volume before any storage driver runs, so its file system device
//! exists first. When a volume device arrives it is asked which partition it is, and the one
//! that is the mounted partition becomes the volume of that file system: files take their name
//! from it, names below it reach the file system, and the boot links lead to it.

use super::*;
use super::component_scheduler::service_continuation::RootRow;
use super::root_device_control::{Progress, RootDeviceControl};
use nt_io_manager::volume_mount::{
    PartitionIdentity, IOCTL_MOUNTDEV_QUERY_UNIQUE_ID, MOUNTDEV_UNIQUE_ID_QUERY_LEN,
};
use nt_io_manager::DeviceId;

/// `GUID_DEVINTERFACE_VOLUME`, {53f5630d-b6bf-11d0-94f2-00a0c91efb8b}, as its two words.
pub(super) const VOLUME_INTERFACE: [u64; 2] = [0x11d0_b6bf_53f5_630d, 0x8bfb_1ec9_a000_f294];

type IdentityQuery = RootDeviceControl<MOUNTDEV_UNIQUE_ID_QUERY_LEN>;

/// Root only. Volumes that arrived and have not said yet which partition they are.
static mut ARRIVALS: alloc::vec::Vec<IdentityQuery> = alloc::vec::Vec::new();

/// An interface of `class_guid` is being enabled for `device`.
pub(super) unsafe fn interface_enabled(
    class_guid: [u64; 2], device: DeviceId,
) -> Result<(), nt_status::NtStatus> {
    let arrivals = &mut *core::ptr::addr_of_mut!(ARRIVALS);
    if class_guid != VOLUME_INTERFACE || arrivals.iter().any(|query| query.device() == device)
        || io_manager_mut().mounted_file_system(device).is_some()
    { return Ok(()); }
    arrivals.try_reserve(1).map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    arrivals.push(RootDeviceControl::new(device, IOCTL_MOUNTDEV_QUERY_UNIQUE_ID));
    Ok(())
}

/// Whether NT's drive letter assignment is over, which it is before the first user process runs.
/// A boot volume that no boot driver brought gets no letter, and nobody waits for it.
pub(super) unsafe fn letters_assigned(boot_drivers_settled: bool) -> bool {
    hosted_drive_letter::assigned()
        || (boot_drivers_settled && !hosted_drive_letter::pending()
            && (*core::ptr::addr_of!(ARRIVALS)).is_empty())
}

/// Root boundary only. Returns how many arrivals moved on.
pub(super) unsafe fn redrive() -> usize {
    if (*core::ptr::addr_of!(ARRIVALS)).is_empty() || RootRow::current().is_none() { return 0; }
    // A dispatch may bring another arrival, so none of the list is borrowed across it.
    let mut waiting = core::mem::take(&mut *core::ptr::addr_of_mut!(ARRIVALS));
    let mut moved = 0;
    waiting.retain_mut(|query| {
        if !query.entered() && io_manager_mut().device(query.device()).is_none() {
            moved += 1;
            return false;
        }
        match query.advance(&[]) {
            Progress::Waiting => true,
            Progress::Moved => { moved += 1; true }
            Progress::Answered(answer) => {
                let is_boot = answer.status.is_success() && boot_partition().is_some_and(|partition|
                    partition.is_named_by(&answer.output, answer.information));
                settle(query.device(), is_boot, answer.status);
                moved += 1;
                false
            }
            Progress::Refused(status) => {
                settle(query.device(), false, status);
                moved += 1;
                false
            }
        }
    });
    let arrivals = &mut *core::ptr::addr_of_mut!(ARRIVALS);
    waiting.append(arrivals);
    *arrivals = waiting;
    moved
}

/// The partition that the executive mounted its file system from.
unsafe fn boot_partition() -> Option<PartitionIdentity> {
    let fs = crate::exec_fs()?;
    Some(PartitionIdentity {
        gpt_partition: fs.partition_guid,
        mbr_signature: fs.disk_signature,
        starting_offset: fs.volume_start_lba.checked_mul(nt_fs::DISK_SECTOR_BYTES as u64)?,
    })
}

unsafe fn settle(volume: DeviceId, is_boot: bool, answered: nt_status::NtStatus) {
    let boot = crate::mounted_volume::exec_volume_device().map(DeviceId);
    let outcome = match boot {
        Some(file_system) if is_boot => mount(volume, file_system)
            .inspect(|()| hosted_drive_letter::assign(volume)),
        _ => Ok(()),
    };
    print_str(b"[volume-mount] volume=");
    print_u64(volume.raw());
    print_str(b" boot-volume=");
    print_u64(u64::from(is_boot));
    print_str(b" query-status=0x");
    print_hex(answered.raw() as u32);
    print_str(b" mount-status=0x");
    print_hex(outcome.err().map_or(0, |status| status.raw() as u32));
    print_str(b"\n");
}

unsafe fn mount(volume: DeviceId, file_system: DeviceId) -> Result<(), nt_status::NtStatus> {
    io_manager_mut().mount_file_system(volume, file_system)?;
    crate::boot_namespace::follow_volume(file_system.raw())
}
