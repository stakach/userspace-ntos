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
    gpt_partition_of_unique_id, IOCTL_MOUNTDEV_QUERY_UNIQUE_ID, MOUNTDEV_UNIQUE_ID_QUERY_LEN,
};
use nt_io_manager::DeviceId;

/// `GUID_DEVINTERFACE_VOLUME`, {53f5630d-b6bf-11d0-94f2-00a0c91efb8b}, as its two words.
const VOLUME_INTERFACE: [u64; 2] = [0x11d0_b6bf_53f5_630d, 0x8bfb_1ec9_a000_f294];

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
                let partition = answer.status.is_success()
                    .then(|| gpt_partition_of_unique_id(&answer.output, answer.information))
                    .flatten();
                settle(query.device(), partition, answer.status);
                moved += 1;
                false
            }
            Progress::Refused(status) => {
                settle(query.device(), None, status);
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

unsafe fn settle(volume: DeviceId, partition: Option<[u8; 16]>, answered: nt_status::NtStatus) {
    let boot = crate::mounted_volume::exec_volume_device().map(DeviceId);
    let is_boot = partition.is_some()
        && partition == crate::exec_fs().map(|fs| fs.partition_guid);
    let outcome = match boot {
        Some(file_system) if is_boot => mount(volume, file_system),
        _ => Ok(()),
    };
    print_str(b"[volume-mount] volume=");
    print_u64(volume.raw());
    print_str(b" partition-known=");
    print_u64(u64::from(partition.is_some()));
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
