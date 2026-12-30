//! Files opened directly on a device (`FO_DIRECT_DEVICE_OPEN`), and the volume queries the I/O
//! manager answers without the driver.

use crate::hosted_file_system_registry::FileSystemClass;
use crate::volume_mount::only_looks_at_device;
use crate::{DeviceCharacteristics, DeviceId, DeviceType, FileId, FileRecord, IoManager};
use nt_status::NtStatus;

/// `FILE_OBJECT.Flags` bit of a File opened directly on its device.
pub const FO_DIRECT_DEVICE_OPEN: u32 = 0x0000_0800;
/// Bytes of a `FILE_FS_DEVICE_INFORMATION`.
pub const FILE_FS_DEVICE_INFORMATION_LEN: usize = 8;

/// Whether an open with no name below the device, no parent File, and this access is a direct
/// one (`IopParseDevice`).
pub fn is_direct_device_open(has_name: bool, has_parent: bool, desired_access: u32) -> bool {
    !has_name && !has_parent && only_looks_at_device(desired_access)
}

/// Who answers a volume query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VolumeQueryRoute {
    /// The I/O manager, from this device: the one the File was opened on, never the file system
    /// mounted there.
    Device { device: DeviceId, mounted: bool },
    /// The driver the File's requests go to.
    Driver,
}

/// The answer to `FileFsDeviceInformation` for a device of this type.
pub fn encode_device_information(
    device_type: DeviceType,
    characteristics: DeviceCharacteristics,
    mounted: bool,
) -> [u8; FILE_FS_DEVICE_INFORMATION_LEN] {
    let mounted = if mounted {
        nt_fs::FILE_DEVICE_IS_MOUNTED
    } else {
        0
    };
    let mut bytes = [0; FILE_FS_DEVICE_INFORMATION_LEN];
    bytes[..4].copy_from_slice(&device_type.0.to_le_bytes());
    bytes[4..].copy_from_slice(&(characteristics.bits() | mounted).to_le_bytes());
    bytes
}

impl FileRecord {
    /// The File was opened directly on its device.
    pub fn direct_device_open(&self) -> bool {
        self.direct_device_open
    }
}

impl<P> IoManager<P> {
    /// Who answers `information_class` for `file` (`NtQueryVolumeInformationFile`). The caller
    /// holds a reference to the File.
    pub fn volume_query_route(
        &self,
        file: FileId,
        information_class: u32,
    ) -> Result<VolumeQueryRoute, NtStatus> {
        let record = self.file(file).ok_or(NtStatus::INVALID_HANDLE)?;
        let direct = record.direct_device_open();
        if information_class != nt_fs::FILE_FS_DEVICE_INFORMATION {
            return if direct {
                Err(NtStatus::INVALID_DEVICE_REQUEST)
            } else {
                Ok(VolumeQueryRoute::Driver)
            };
        }
        let device = self
            .mounted_volume(record.device_id)
            .unwrap_or(record.device_id);
        let device_type = self
            .device(device)
            .ok_or(NtStatus::INVALID_HANDLE)?
            .device_type;
        // A network file system has no volume below it, and one whose volume is not known yet
        // is the only one that can answer.
        if !direct && FileSystemClass::for_device_type(device_type) != FileSystemClass::Other {
            return Ok(VolumeQueryRoute::Driver);
        }
        Ok(VolumeQueryRoute::Device {
            device,
            mounted: self.mounted_file_system(device).is_some(),
        })
    }
}

#[cfg(test)]
#[path = "direct_device_open_tests.rs"]
mod tests;
