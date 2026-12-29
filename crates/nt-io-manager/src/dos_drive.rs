//! The kind of drive that a drive letter names (`DOSDEVICE_DRIVE_*`, the same values that
//! `GetDriveType` returns).

use crate::device::{DeviceCharacteristics, DeviceType};

pub const UNKNOWN: u8 = 0;
pub const REMOVABLE: u8 = 2;
pub const FIXED: u8 = 3;
pub const REMOTE: u8 = 4;
pub const CD_ROM: u8 = 5;
pub const RAM_DISK: u8 = 6;

/// The kind of drive for a letter whose target is a device of this type.
pub fn drive_type(device: DeviceType, characteristics: DeviceCharacteristics) -> u8 {
    match device {
        DeviceType::VIRTUAL_DISK => RAM_DISK,
        DeviceType::CD_ROM | DeviceType::CD_ROM_FILE_SYSTEM => CD_ROM,
        DeviceType::DISK | DeviceType::DISK_FILE_SYSTEM | DeviceType::FILE_SYSTEM => {
            if characteristics.contains(DeviceCharacteristics::REMOVABLE_MEDIA) {
                REMOVABLE
            } else {
                FIXED
            }
        }
        DeviceType::NETWORK | DeviceType::NETWORK_FILE_SYSTEM => REMOTE,
        _ => UNKNOWN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_decides_what_kind_of_drive_it_is() {
        let fixed = DeviceCharacteristics::empty();
        let removable = DeviceCharacteristics::REMOVABLE_MEDIA;
        for (device, characteristics, expected) in [
            (DeviceType::DISK, fixed, FIXED),
            (DeviceType::DISK_FILE_SYSTEM, removable, REMOVABLE),
            // A disc is removable too, but it is a CD drive first.
            (DeviceType::CD_ROM, removable, CD_ROM),
            (DeviceType::CD_ROM_FILE_SYSTEM, fixed, CD_ROM),
            (DeviceType::VIRTUAL_DISK, fixed, RAM_DISK),
            (DeviceType::NETWORK_FILE_SYSTEM, fixed, REMOTE),
            (DeviceType::KEYBOARD, fixed, UNKNOWN),
        ] {
            assert_eq!(drive_type(device, characteristics), expected, "{device:?}");
        }
    }
}
