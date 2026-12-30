use super::*;
use crate::{
    ClientId, CreateOptions, DeviceFlags, MockDriverBackend, MockObjectPort, ShareAccess,
};
use alloc::boxed::Box;
use nt_types::{AccessMask, NtPath, UnicodeString};

const READ_ATTRIBUTES: u32 = 0x80;
const READ_DATA: u32 = 1;
const DEVICE: u32 = nt_fs::FILE_FS_DEVICE_INFORMATION;
const VOLUME: u32 = 1;

struct Fixture {
    io: IoManager<MockObjectPort>,
    client: ClientId,
    driver: crate::DriverId,
}

impl Fixture {
    fn new() -> Self {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let path = NtPath::parse_str(r"\Driver\Direct").unwrap();
        let driver = io
            .create_driver(&path, Box::new(MockDriverBackend::new()))
            .unwrap();
        Self { io, client, driver }
    }

    fn device(&mut self, device_type: DeviceType) -> DeviceId {
        let (characteristics, flags) = (DeviceCharacteristics::empty(), DeviceFlags::empty());
        self.io
            .create_device(self.driver, None, device_type, characteristics, flags, 0)
            .unwrap()
    }

    fn file(&mut self, device: DeviceId, name: &str, access: u32) -> FileId {
        self.io
            .allocate_external_file(
                self.client,
                device,
                AccessMask::from_bits_retain(access),
                ShareAccess::empty(),
                CreateOptions::empty(),
                UnicodeString::from_units(&name.encode_utf16().collect::<alloc::vec::Vec<_>>()),
            )
            .unwrap()
    }
}

#[test]
fn only_a_bare_open_that_looks_at_the_device_is_direct() {
    assert!(is_direct_device_open(false, false, READ_ATTRIBUTES));
    assert!(is_direct_device_open(false, false, 0));
    assert!(!is_direct_device_open(true, false, READ_ATTRIBUTES));
    assert!(!is_direct_device_open(false, true, READ_ATTRIBUTES));
    assert!(!is_direct_device_open(false, false, READ_DATA));
    // DELETE is no part of the list.
    assert!(!is_direct_device_open(false, false, 0x0001_0000));
}

#[test]
fn a_file_remembers_how_it_was_opened() {
    let mut f = Fixture::new();
    let disk = f.device(DeviceType::DISK);
    for (name, access, direct) in [
        ("", READ_ATTRIBUTES, true),
        ("", READ_DATA, false),
        (r"\", READ_ATTRIBUTES, false),
    ] {
        let file = f.file(disk, name, access);
        let record = f.io.file(file).unwrap();
        assert_eq!(record.direct_device_open(), direct, "{name} {access:#x}");
    }
}

#[test]
fn a_file_opened_from_another_one_is_never_direct() {
    let mut f = Fixture::new();
    let disk = f.device(DeviceType::DISK);
    let parent = f.file(disk, "", READ_ATTRIBUTES);
    let child = FileRecord::new(
        crate::ObjectId::NULL,
        f.client,
        disk,
        AccessMask::from_bits_retain(READ_ATTRIBUTES),
        ShareAccess::empty(),
        CreateOptions::empty(),
        UnicodeString::new(),
    )
    .relative_to(parent, UnicodeString::new());
    assert!(!child.direct_device_open());
}

#[test]
fn a_direct_open_answers_for_its_device_only() {
    let mut f = Fixture::new();
    let disk = f.device(DeviceType::DISK);
    let file = f.file(disk, "", READ_ATTRIBUTES);
    assert_eq!(
        f.io.volume_query_route(file, VOLUME),
        Err(NtStatus::INVALID_DEVICE_REQUEST)
    );
    let route = |mounted| {
        Ok(VolumeQueryRoute::Device {
            device: disk,
            mounted,
        })
    };
    assert_eq!(f.io.volume_query_route(file, DEVICE), route(false));
    let fs = f.device(DeviceType::DISK_FILE_SYSTEM);
    f.io.mount_file_system(disk, fs).unwrap();
    assert_eq!(f.io.volume_query_route(file, DEVICE), route(true));
}

#[test]
fn a_file_on_a_mounted_volume_answers_with_the_volume_s_device() {
    let mut f = Fixture::new();
    let disk = f.device(DeviceType::DISK);
    let fs = f.device(DeviceType::DISK_FILE_SYSTEM);
    f.io.mount_file_system(disk, fs).unwrap();
    let file = f.file(fs, r"\a", READ_DATA);
    assert_eq!(
        f.io.volume_query_route(file, DEVICE),
        Ok(VolumeQueryRoute::Device {
            device: disk,
            mounted: true
        })
    );
    assert_eq!(
        f.io.volume_query_route(file, VOLUME),
        Ok(VolumeQueryRoute::Driver)
    );
}

#[test]
fn a_file_system_answers_until_its_volume_is_known() {
    let mut f = Fixture::new();
    let disk = f.device(DeviceType::DISK);
    let fs = f.device(DeviceType::DISK_FILE_SYSTEM);
    let file = f.file(fs, r"\a", READ_DATA);
    let driver = Ok(VolumeQueryRoute::Driver);
    assert_eq!(f.io.volume_query_route(file, DEVICE), driver);
    f.io.mount_file_system(disk, fs).unwrap();
    assert_ne!(f.io.volume_query_route(file, DEVICE), driver);
}

#[test]
fn a_network_file_system_answers_for_its_files_itself() {
    let mut f = Fixture::new();
    let network = f.device(DeviceType::NETWORK_FILE_SYSTEM);
    let named = f.file(network, r"\server\share", READ_ATTRIBUTES);
    assert_eq!(
        f.io.volume_query_route(named, DEVICE),
        Ok(VolumeQueryRoute::Driver)
    );
    let direct = f.file(network, "", READ_ATTRIBUTES);
    assert_eq!(
        f.io.volume_query_route(direct, DEVICE),
        Ok(VolumeQueryRoute::Device {
            device: network,
            mounted: false
        })
    );
}

#[test]
fn device_information_is_type_then_characteristics() {
    let removable = DeviceCharacteristics::REMOVABLE_MEDIA;
    assert_eq!(
        encode_device_information(DeviceType::DISK, removable, true),
        [7, 0, 0, 0, 0x21, 0, 0, 0]
    );
    assert_eq!(
        encode_device_information(DeviceType::DISK, removable, false),
        [7, 0, 0, 0, 1, 0, 0, 0]
    );
}
