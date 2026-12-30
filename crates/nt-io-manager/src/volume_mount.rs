//! Which file system device is mounted on which volume device: what a VPB records.
//!
//! A file opened on a volume keeps the volume as its device while its requests go to the file
//! system mounted there (`IopParseDevice`). File records here hold the device their requests go
//! to, so this record leads from that device back to the volume that names the file.

use crate::volume_mount_search::file_system_class;
use crate::{device_type_needs_vpb, DeviceId, FileSystemClass, IoManager};
use nt_status::NtStatus;
use nt_types::NtPath;

/// `CTL_CODE(MOUNTDEVCONTROLTYPE, 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`.
pub const IOCTL_MOUNTDEV_QUERY_UNIQUE_ID: u32 = 0x004D_0000;
/// Room for any fixed-size identity. A longer one names an interface and no partition.
pub const MOUNTDEV_UNIQUE_ID_QUERY_LEN: usize = 64;

/// SYNCHRONIZE, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC, WRITE_OWNER and
/// ACCESS_SYSTEM_SECURITY: an open that asks for nothing else looks at the device alone.
const DEVICE_ONLY_ACCESS: u32 = 0x0010_0000 | 0x80 | 0x000E_0000 | 0x0100_0000;

/// What a name is resolved for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceNameUse {
    /// A file is opened with this access.
    Open { desired_access: u32 },
    /// Attributes are read without a file. The file system answers, also for a bare volume.
    QueryAttributes,
}

/// How a partition is named to the mount manager. A disk whose MBR holds more than the one
/// protective entry is an MBR disk to NT, also when it carries a GPT, so both names count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartitionIdentity {
    pub gpt_partition: [u8; 16],
    pub mbr_signature: u32,
    /// Bytes from the start of the disk.
    pub starting_offset: u64,
}

impl PartitionIdentity {
    /// Whether a `MOUNTDEV_UNIQUE_ID` answer names this partition: `DMIO:ID:` and the GUID on a
    /// GPT disk, the disk's signature and the starting offset on an MBR disk. An answer that
    /// does not fit its own length names nothing, and neither does a disk with no signature.
    pub fn is_named_by(&self, answer: &[u8], information: u64) -> bool {
        let Some(id) = unique_id(answer, information) else {
            return false;
        };
        let Self {
            gpt_partition,
            mbr_signature,
            starting_offset,
        } = *self;
        if let Some(guid) = id.strip_prefix(b"DMIO:ID:") {
            return guid == gpt_partition;
        }
        mbr_signature != 0
            && id.len() == 12
            && id[..4] == mbr_signature.to_le_bytes()
            && id[4..] == starting_offset.to_le_bytes()
    }
}

/// Whether the name is opened without a file system, mounted or not.
pub(crate) fn names_device_itself(remaining: &[u16], name_use: DeviceNameUse) -> bool {
    remaining.is_empty()
        && matches!(name_use, DeviceNameUse::Open { desired_access }
            if only_looks_at_device(desired_access))
}

/// Whether this access asks for nothing a file system would have to answer.
pub(crate) fn only_looks_at_device(desired_access: u32) -> bool {
    desired_access & !DEVICE_ONLY_ACCESS == 0
}

fn unique_id(answer: &[u8], information: u64) -> Option<&[u8]> {
    let answer = answer.get(..usize::try_from(information).ok()?)?;
    let length = u16::from_le_bytes(answer.get(..2)?.try_into().ok()?) as usize;
    answer.get(2..2 + length)
}

impl<P> IoManager<P> {
    /// Record that `file_system` is mounted on `volume`. Each has one partner at most.
    pub fn mount_file_system(
        &mut self,
        volume: DeviceId,
        file_system: DeviceId,
    ) -> Result<(), NtStatus> {
        let target = self.device(volume).ok_or(NtStatus::INVALID_PARAMETER)?;
        let mounted = self
            .device(file_system)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        if target.delete_pending || mounted.delete_pending {
            return Err(NtStatus::DELETE_PENDING);
        }
        if !device_type_needs_vpb(target.device_type.0)
            || FileSystemClass::for_device_type(mounted.device_type)
                != file_system_class(target.device_type)
        {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        if self.mounted_file_system(volume).is_some() || self.mounted_volume(file_system).is_some()
        {
            return Err(NtStatus::DEVICE_BUSY);
        }
        self.device_mut(volume)
            .expect("validated volume remains live")
            .mounted_file_system = Some(file_system);
        Ok(())
    }

    /// The volume behind `volume` is no longer the one `file_system` mounted, so the next open of
    /// a name there looks for a file system again.
    pub fn forget_file_system(
        &mut self,
        volume: DeviceId,
        file_system: DeviceId,
    ) -> Result<(), NtStatus> {
        let record = self
            .device_mut(volume)
            .filter(|record| record.mounted_file_system == Some(file_system))
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        record.mounted_file_system = None;
        Ok(())
    }

    /// The live file system device mounted on `volume`.
    pub fn mounted_file_system(&self, volume: DeviceId) -> Option<DeviceId> {
        self.device(volume)?
            .mounted_file_system
            .filter(|mounted| self.device(*mounted).is_some())
    }

    /// The volume `file_system` is mounted on.
    pub fn mounted_volume(&self, file_system: DeviceId) -> Option<DeviceId> {
        self.devices
            .iter()
            .find(|(_, record)| record.mounted_file_system == Some(file_system))
            .map(|(id, _)| id)
    }

    /// The name of the device a file on `device` is opened on: the volume's, where `device` is
    /// the file system mounted there. `None` for an unnamed device.
    pub fn file_device_name(&self, device: DeviceId) -> Option<&NtPath> {
        self.device(self.mounted_volume(device).unwrap_or(device))?
            .name
            .as_ref()
    }

    /// The device that answers a name which led to `device` and left `remaining`.
    pub fn named_device_target(
        &self,
        device: DeviceId,
        remaining: &[u16],
        name_use: DeviceNameUse,
    ) -> DeviceId {
        if names_device_itself(remaining, name_use) {
            return device;
        }
        self.mounted_file_system(device).unwrap_or(device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceCharacteristics, DeviceFlags, DeviceType, MockDriverBackend, MockObjectPort};
    use alloc::{boxed::Box, string::String, vec, vec::Vec};

    const FILE_READ_DATA: u32 = 1;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;

    fn fixture() -> (IoManager<MockObjectPort>, [DeviceId; 4]) {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io
            .create_driver(
                &NtPath::parse_str(r"\Driver\Test").unwrap(),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let mut device = |name: &str, device_type| {
            io.create_device(
                driver,
                Some(&NtPath::parse_str(name).unwrap()),
                device_type,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap()
        };
        let devices = [
            device(r"\Device\HarddiskVolume1", DeviceType::DISK),
            device(r"\Device\Volume{1}", DeviceType::DISK_FILE_SYSTEM),
            device(r"\Device\HarddiskVolume2", DeviceType::DISK),
            device(r"\Device\Null", DeviceType::UNKNOWN),
        ];
        (io, devices)
    }

    fn name(io: &IoManager<MockObjectPort>, device: DeviceId) -> String {
        String::from_utf16(&io.file_device_name(device).unwrap().to_units()).unwrap()
    }

    #[test]
    fn a_mounted_file_system_names_its_files_after_the_volume() {
        let (mut io, [volume, fs, other, _]) = fixture();
        assert_eq!(name(&io, fs), r"\Device\Volume{1}");
        io.mount_file_system(volume, fs).unwrap();
        assert_eq!(name(&io, fs), r"\Device\HarddiskVolume1");
        assert_eq!(name(&io, volume), r"\Device\HarddiskVolume1");
        assert_eq!(name(&io, other), r"\Device\HarddiskVolume2");
    }

    #[test]
    fn a_name_below_the_volume_reaches_the_file_system() {
        let (mut io, [volume, fs, other, _]) = fixture();
        let file: Vec<u16> = r"\a.txt".encode_utf16().collect();
        let attributes = DeviceNameUse::Open {
            desired_access: FILE_READ_ATTRIBUTES,
        };
        assert_eq!(
            io.named_device_target(volume, &file, attributes),
            volume,
            "nothing mounted"
        );
        io.mount_file_system(volume, fs).unwrap();
        assert_eq!(io.named_device_target(volume, &file, attributes), fs);
        assert_eq!(
            io.named_device_target(volume, &file, DeviceNameUse::QueryAttributes),
            fs
        );
        assert_eq!(io.named_device_target(fs, &file, attributes), fs);
        assert_eq!(io.named_device_target(other, &file, attributes), other);
    }

    #[test]
    fn only_an_open_that_looks_at_the_device_alone_stays_on_the_volume() {
        let (mut io, [volume, fs, ..]) = fixture();
        io.mount_file_system(volume, fs).unwrap();
        let open = |desired_access| {
            io.named_device_target(volume, &[], DeviceNameUse::Open { desired_access })
        };
        assert_eq!(open(FILE_READ_ATTRIBUTES), volume);
        assert_eq!(open(DEVICE_ONLY_ACCESS), volume);
        for access in [
            FILE_READ_DATA,
            FILE_READ_ATTRIBUTES | FILE_READ_DATA,
            GENERIC_READ,
        ] {
            assert_eq!(open(access), fs, "{access:#x}");
        }
        assert_eq!(
            io.named_device_target(volume, &[], DeviceNameUse::QueryAttributes),
            fs
        );
    }

    #[test]
    fn a_disc_takes_a_file_system_for_discs() {
        let (mut io, [disk, disk_fs, ..]) = fixture();
        let driver = io.device(disk).unwrap().driver_id;
        let mut device = |device_type| {
            let (characteristics, flags) = (DeviceCharacteristics::empty(), DeviceFlags::empty());
            io.create_device(driver, None, device_type, characteristics, flags, 0)
                .unwrap()
        };
        let disc = device(DeviceType::CD_ROM);
        let disc_fs = device(DeviceType::CD_ROM_FILE_SYSTEM);
        let refused = Err(NtStatus::INVALID_DEVICE_REQUEST);
        assert_eq!(io.mount_file_system(disc, disk_fs), refused);
        assert_eq!(io.mount_file_system(disk, disc_fs), refused);
        assert_eq!(io.mount_file_system(disc, disc_fs), Ok(()));
    }

    #[test]
    fn a_volume_that_was_exchanged_is_mounted_again() {
        let (mut io, [volume, fs, ..]) = fixture();
        let refused = Err(NtStatus::INVALID_PARAMETER);
        assert_eq!(io.forget_file_system(volume, fs), refused);
        io.mount_file_system(volume, fs).unwrap();
        assert_eq!(io.forget_file_system(volume, volume), refused);
        assert_eq!(io.forget_file_system(volume, fs), Ok(()));
        assert_eq!(io.mounted_file_system(volume), None);
        assert_eq!(io.mount_file_system(volume, fs), Ok(()));
    }

    #[test]
    fn a_mount_has_one_volume_and_one_file_system() {
        let (mut io, [volume, fs, other, null]) = fixture();
        assert_eq!(
            io.mount_file_system(null, fs),
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        );
        assert_eq!(
            io.mount_file_system(volume, other),
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        );
        io.mount_file_system(volume, fs).unwrap();
        assert_eq!(io.mount_file_system(other, fs), Err(NtStatus::DEVICE_BUSY));
        assert_eq!(io.mount_file_system(volume, fs), Err(NtStatus::DEVICE_BUSY));
    }

    #[test]
    fn a_removed_partner_ends_the_mount() {
        let (mut io, [volume, fs, other, _]) = fixture();
        io.mount_file_system(volume, fs).unwrap();
        io.delete_device(volume).unwrap();
        assert_eq!(name(&io, fs), r"\Device\Volume{1}");
        io.mount_file_system(other, fs).unwrap();
        io.delete_device(fs).unwrap();
        assert_eq!(io.mounted_file_system(other), None);
        let read = DeviceNameUse::Open {
            desired_access: FILE_READ_DATA,
        };
        assert_eq!(io.named_device_target(other, &[], read), other);
    }

    #[test]
    fn only_a_whole_gpt_identity_names_a_partition() {
        let partition = PartitionIdentity {
            gpt_partition: core::array::from_fn(|index| index as u8),
            mbr_signature: 0x3578_160f,
            starting_offset: 0x10_0000,
        };
        let mut gpt = vec![24, 0];
        gpt.extend_from_slice(b"DMIO:ID:");
        gpt.extend_from_slice(&partition.gpt_partition);
        // Disk signature and starting offset, without padding.
        let mut mbr = vec![12, 0, 0x0f, 0x16, 0x78, 0x35];
        mbr.extend_from_slice(&[0, 0, 0x10, 0, 0, 0, 0, 0]);
        for id in [gpt, mbr.clone()] {
            let whole = id.len() as u64;
            let mut answer = id.clone();
            answer.resize(MOUNTDEV_UNIQUE_ID_QUERY_LEN, 0xcc);
            assert!(partition.is_named_by(&answer, whole));
            for information in [0, 1, 2, whole - 1, 65, u64::MAX] {
                assert!(
                    !partition.is_named_by(&answer, information),
                    "{information}"
                );
            }
            for byte in 2..id.len() {
                let mut other = answer.clone();
                other[byte] ^= 1;
                assert!(!partition.is_named_by(&other, whole), "{byte}");
            }
            answer[0] -= 1;
            assert!(!partition.is_named_by(&answer, whole));
        }
        mbr[2..6].fill(0);
        let unsigned = PartitionIdentity {
            mbr_signature: 0,
            ..partition
        };
        assert!(
            !unsigned.is_named_by(&mbr, 14),
            "two disks may have no signature"
        );
    }
}
