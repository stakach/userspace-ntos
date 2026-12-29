use super::*;
use crate::volume_mount::DeviceNameUse;
use crate::{
    DeviceCharacteristics, DeviceFlags, HostedDomainIdentity, MockDriverBackend, MockObjectPort,
};
use alloc::boxed::Box;
use nt_types::NtPath;

struct Fixture {
    io: IoManager<MockObjectPort>,
    driver: crate::DriverId,
    domain: HostedDomainIdentity,
    mounts: VolumeMounts,
}

impl Fixture {
    fn new() -> Self {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io
            .create_driver(
                &NtPath::parse_str(r"\Driver\Test").unwrap(),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let domain = io.register_hosted_domain();
        Self {
            io,
            driver,
            domain,
            mounts: VolumeMounts::default(),
        }
    }

    fn device(&mut self, device_type: DeviceType) -> DeviceId {
        self.io
            .create_device(
                self.driver,
                None,
                device_type,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap()
    }

    fn file_system(&mut self, address: u64, device_type: DeviceType) -> DeviceId {
        let device = self.device(device_type);
        self.io
            .bind_hosted_device_pointer(self.domain, address, device)
            .unwrap();
        self.io
            .register_hosted_file_system(self.domain, address, false)
            .unwrap();
        device
    }

    fn ask(&mut self) -> Option<MountQuestion> {
        let question = self.mounts.next_question(&self.io, |_| true)?;
        self.mounts.asked(&question);
        Some(question)
    }
}

const REFUSED: NtStatus = NtStatus::UNRECOGNIZED_VOLUME;

#[test]
fn each_file_system_of_the_kind_is_asked_once_until_one_knows_the_volume() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    f.file_system(0x1000, DeviceType::CD_ROM_FILE_SYSTEM);
    let order = [0x2000, 0x3000, 0x4000].map(|at| f.file_system(at, DeviceType::DISK_FILE_SYSTEM));
    let mut order = order.to_vec();
    let listed: Vec<_> =
        f.io.registered_file_systems(FileSystemClass::Disk)
            .map(|(device, _)| device)
            .collect();
    order.sort_by_key(|device| listed.iter().position(|at| at == device));

    let waiter = f.mounts.join(volume).unwrap();
    for file_system in &order[..2] {
        let question = f.ask().unwrap();
        assert_eq!(
            (question.volume, question.file_system.device_id()),
            (volume, *file_system)
        );
        assert_eq!(f.ask(), None, "one question at a time");
        assert_eq!(f.mounts.answer(&waiter), None);
        f.mounts.answered(&question, REFUSED);
    }
    let question = f.ask().unwrap();
    assert_eq!(question.file_system.device_id(), order[2]);
    f.mounts.answered(&question, NtStatus::SUCCESS);
    assert_eq!(f.mounts.answer(&waiter), Some(Ok(())));
    assert_eq!(f.ask(), None);
    f.mounts.leave(waiter);
    assert!(f.mounts.searches.is_empty());
}

#[test]
fn a_volume_nobody_knows_is_unrecognized_also_without_file_systems() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    let waiter = f.mounts.join(volume).unwrap();
    assert_eq!(f.ask(), None);
    assert_eq!(f.mounts.answer(&waiter), Some(Err(REFUSED)));
    f.mounts.leave(waiter);

    f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiter = f.mounts.join(volume).unwrap();
    let question = f.ask().expect("a later open asks again");
    f.mounts.answered(&question, REFUSED);
    assert_eq!(f.ask(), None);
    assert_eq!(f.mounts.answer(&waiter), Some(Err(REFUSED)));
    f.mounts.leave(waiter);
}

#[test]
fn a_failed_device_ends_the_search_and_a_failed_block_does_not() {
    for (status, ends) in [
        (NtStatus::DEVICE_NOT_CONNECTED, true),
        (NtStatus::INVALID_PARAMETER, true),
        (NtStatus::CRC_ERROR, false),
        (NtStatus::DEVICE_DATA_ERROR, false),
        (NtStatus::FS_DRIVER_REQUIRED, false),
    ] {
        let mut f = Fixture::new();
        let volume = f.device(DeviceType::DISK);
        f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
        f.file_system(0x2000, DeviceType::DISK_FILE_SYSTEM);
        let waiter = f.mounts.join(volume).unwrap();
        let question = f.ask().unwrap();
        f.mounts.answered(&question, status);
        assert_eq!(f.ask().is_none(), ends, "{status:?}");
        assert_eq!(f.mounts.answer(&waiter), ends.then_some(Err(status)));
    }
}

#[test]
fn a_recognizer_loads_its_driver_which_then_mounts_the_volume() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    let recognizer = f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiter = f.mounts.join(volume).unwrap();
    let question = f.ask().unwrap();
    assert_eq!(question.request, MountRequest::Mount);
    f.mounts.answered(&question, NtStatus::FS_DRIVER_REQUIRED);

    let load = f.ask().unwrap();
    assert_eq!(load.request, MountRequest::LoadFileSystem);
    assert_eq!(load.file_system.device_id(), recognizer);
    assert_eq!(f.ask(), None, "nobody is asked while the driver loads");
    let driver = f.file_system(0x2000, DeviceType::DISK_FILE_SYSTEM);
    f.io.unregister_hosted_file_system(f.domain, 0x1000).unwrap();
    f.mounts.answered(&load, NtStatus::SUCCESS);

    let question = f.ask().unwrap();
    assert_eq!(question.request, MountRequest::Mount);
    assert_eq!(question.file_system.device_id(), driver);
    f.mounts.answered(&question, NtStatus::SUCCESS);
    assert_eq!(f.mounts.answer(&waiter), Some(Ok(())));
}

#[test]
fn a_recognizer_that_cannot_load_its_driver_leaves_the_volume_unrecognized() {
    for status in [NtStatus::SUCCESS, NtStatus::NO_SUCH_DEVICE] {
        let mut f = Fixture::new();
        let volume = f.device(DeviceType::DISK);
        f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
        let waiter = f.mounts.join(volume).unwrap();
        let question = f.ask().unwrap();
        f.mounts.answered(&question, NtStatus::FS_DRIVER_REQUIRED);
        let load = f.ask().unwrap();
        f.mounts.answered(&load, status);
        assert_eq!(f.ask(), None, "the same recognizer is not asked twice");
        assert_eq!(f.mounts.answer(&waiter), Some(Err(REFUSED)));
    }
}

#[test]
fn a_recognizer_that_went_away_loads_nothing() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiter = f.mounts.join(volume).unwrap();
    let question = f.ask().unwrap();
    f.mounts.answered(&question, NtStatus::FS_DRIVER_REQUIRED);
    f.io.unregister_hosted_file_system(f.domain, 0x1000).unwrap();
    assert_eq!(f.ask(), None);
    assert_eq!(f.mounts.answer(&waiter), Some(Err(REFUSED)));
}

#[test]
fn opens_during_a_search_share_its_answer_and_later_ones_do_not() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let first = f.mounts.join(volume).unwrap();
    let question = f.ask().unwrap();
    let second = f.mounts.join(volume).unwrap();
    f.mounts.answered(&question, REFUSED);
    assert_eq!(f.ask(), None);
    let third = f.mounts.join(volume).unwrap();
    assert_eq!(f.mounts.answer(&first), Some(Err(REFUSED)));
    f.mounts.leave(first);
    assert_eq!(f.mounts.answer(&second), Some(Err(REFUSED)));
    f.mounts.leave(second);
    assert_eq!(f.mounts.answer(&third), None);
    assert_eq!(f.ask().unwrap().volume, volume);
}

#[test]
fn a_question_outlives_the_opens_that_waited_for_it() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiter = f.mounts.join(volume).unwrap();
    let question = f.ask().unwrap();
    f.mounts.leave(waiter);
    let later = f.mounts.join(volume).unwrap();
    assert_eq!(f.ask(), None, "the volume is still being mounted");
    f.mounts.answered(&question, NtStatus::SUCCESS);
    assert_eq!(f.mounts.answer(&later), Some(Ok(())));
    f.mounts.leave(later);

    let waiter = f.mounts.join(volume).unwrap();
    f.mounts.leave(waiter);
    assert_eq!(f.ask(), None, "nobody waits for a mount");
}

#[test]
fn a_new_file_system_makes_the_search_start_over() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    let old = f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiter = f.mounts.join(volume).unwrap();
    let question = f.ask().unwrap();
    let new = f.file_system(0x2000, DeviceType::DISK_FILE_SYSTEM);
    f.mounts.answered(&question, REFUSED);
    let mut asked = Vec::new();
    while let Some(question) = f.ask() {
        asked.push(question.file_system.device_id());
        f.mounts.answered(&question, REFUSED);
    }
    asked.sort_by_key(|device| device.raw());
    assert_eq!(asked, [old, new]);
    assert_eq!(f.mounts.answer(&waiter), Some(Err(REFUSED)));
}

#[test]
fn a_file_system_that_cannot_be_asked_now_is_not_passed_over() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiter = f.mounts.join(volume).unwrap();
    assert_eq!(f.mounts.next_question(&f.io, |_| false), None);
    assert_eq!(f.mounts.answer(&waiter), None);
    assert!(f.ask().is_some());
}

#[test]
fn a_mount_made_elsewhere_or_a_lost_volume_ends_the_search() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    let lost = f.device(DeviceType::DISK);
    let mounted = f.device(DeviceType::DISK_FILE_SYSTEM);
    f.file_system(0x1000, DeviceType::DISK_FILE_SYSTEM);
    let waiters = [volume, lost].map(|volume| f.mounts.join(volume).unwrap());
    f.io.mount_file_system(volume, mounted).unwrap();
    f.io.delete_device(lost).unwrap();
    assert_eq!(f.ask(), None);
    assert_eq!(f.mounts.answer(&waiters[0]), Some(Ok(())));
    assert_eq!(
        f.mounts.answer(&waiters[1]),
        Some(Err(NtStatus::NO_SUCH_DEVICE))
    );
}

#[test]
fn only_a_name_on_an_unmounted_volume_needs_a_mount() {
    let mut f = Fixture::new();
    let volume = f.device(DeviceType::DISK);
    let pipe = f.device(DeviceType::NAMED_PIPE);
    let fs = f.device(DeviceType::DISK_FILE_SYSTEM);
    let file = [b'\\' as u16, b'a' as u16];
    let attributes = DeviceNameUse::Open {
        desired_access: 0x80,
    };
    let read = DeviceNameUse::Open { desired_access: 1 };
    assert!(f.io.needs_mount(volume, &file, attributes));
    assert!(f.io.needs_mount(volume, &[], read));
    assert!(f
        .io
        .needs_mount(volume, &[], DeviceNameUse::QueryAttributes));
    assert!(!f.io.needs_mount(volume, &[], attributes));
    assert!(!f.io.needs_mount(pipe, &file, read));
    assert!(!f.io.needs_mount(fs, &file, read));
    f.io.mount_file_system(volume, fs).unwrap();
    assert!(!f.io.needs_mount(volume, &file, read));
}
