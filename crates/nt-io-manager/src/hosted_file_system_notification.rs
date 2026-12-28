//! Drivers that want to know of every file system (`IoRegisterFsRegistrationChange`), and what
//! each of them has yet to be told.
//!
//! NT calls the routines while it holds the I/O database lock. Here a routine runs in its own
//! driver's domain, so the changes wait in one queue in the order they happened. A domain is told
//! of one change at a time, and the event keeps its device until the routine has returned.

use crate::hosted_file_system_registry::FileSystemClass;
use crate::{DeviceId, DeviceReference, HostedDomainIdentity, IoManager};
use alloc::vec::Vec;
use nt_status::NtStatus;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Subscriber {
    domain: HostedDomainIdentity,
    routine: u64,
}

struct Event {
    ticket: u64,
    subscriber: Subscriber,
    device: DeviceReference,
    active: bool,
    running: bool,
}

/// One change that a driver is being told of. It ends with
/// [`IoManager::finish_file_system_notification`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileSystemNotification {
    pub ticket: u64,
    pub routine: u64,
    pub device: DeviceId,
    /// Whether the file system came or went.
    pub active: bool,
}

#[derive(Default)]
pub(crate) struct HostedFileSystemNotifications {
    subscribers: Vec<Subscriber>,
    events: Vec<Event>,
    last_ticket: u64,
}

impl HostedFileSystemNotifications {
    pub(crate) fn retains_domain(&self, domain: HostedDomainIdentity) -> bool {
        self.subscribers.iter().any(|row| row.domain == domain)
            || self
                .events
                .iter()
                .any(|event| event.subscriber.domain == domain)
    }
}

impl<P> IoManager<P> {
    /// Subscribe one routine and queue every file system that is already registered: network,
    /// CD-ROM, disk and tape, each in the order in which NT asks them to mount. The same driver
    /// and routine twice in a row are refused, as in NT.
    pub fn subscribe_file_system_changes(
        &mut self,
        domain: HostedDomainIdentity,
        routine: u64,
    ) -> Result<(), NtStatus> {
        if routine == 0 || self.hosted_domain_identity(domain.domain_id) != Some(domain) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let subscriber = Subscriber { domain, routine };
        if self.hosted_file_system_notifications.subscribers.last() == Some(&subscriber) {
            return Err(NtStatus::DEVICE_ALREADY_ATTACHED);
        }
        self.hosted_file_system_notifications
            .subscribers
            .try_reserve(1)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        let mut present = Vec::new();
        for class in [
            FileSystemClass::Network,
            FileSystemClass::CdRom,
            FileSystemClass::Disk,
            FileSystemClass::Tape,
        ] {
            for (device, _) in self.registered_file_systems(class) {
                present
                    .try_reserve(1)
                    .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
                present.push((subscriber, device));
            }
        }
        self.queue_file_system_events(&present, true)?;
        self.hosted_file_system_notifications
            .subscribers
            .push(subscriber);
        Ok(())
    }

    /// Remove the first subscription of this routine, with what it was not told yet. A routine
    /// that runs now stays the owner of its event.
    pub fn unsubscribe_file_system_changes(&mut self, domain: HostedDomainIdentity, routine: u64) {
        let subscriber = Subscriber { domain, routine };
        let rows = &mut self.hosted_file_system_notifications.subscribers;
        let Some(index) = rows.iter().position(|row| *row == subscriber) else {
            return;
        };
        rows.remove(index);
        if !rows.contains(&subscriber) {
            self.drop_file_system_events(|event| event.subscriber == subscriber && !event.running);
        }
    }

    /// Queue one change for every subscriber. Nothing is queued when this fails.
    pub(crate) fn announce_file_system(
        &mut self,
        device: DeviceId,
        active: bool,
    ) -> Result<(), NtStatus> {
        let mut rows = Vec::new();
        let subscribers = &self.hosted_file_system_notifications.subscribers;
        rows.try_reserve_exact(subscribers.len())
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        rows.extend(subscribers.iter().map(|row| (*row, device)));
        self.queue_file_system_events(&rows, active)
    }

    fn queue_file_system_events(
        &mut self,
        rows: &[(Subscriber, DeviceId)],
        active: bool,
    ) -> Result<(), NtStatus> {
        let first = self.hosted_file_system_notifications.last_ticket;
        let last = first
            .checked_add(rows.len() as u64)
            .ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
        self.hosted_file_system_notifications
            .events
            .try_reserve(rows.len())
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        for (index, (subscriber, device)) in rows.iter().enumerate() {
            match self.retain_device_reference(*device) {
                Ok(device) => self.hosted_file_system_notifications.events.push(Event {
                    ticket: first + 1 + index as u64,
                    subscriber: *subscriber,
                    device,
                    active,
                    running: false,
                }),
                Err(status) => {
                    self.drop_file_system_events(|event| event.ticket > first);
                    return Err(status);
                }
            }
        }
        self.hosted_file_system_notifications.last_ticket = last;
        Ok(())
    }

    fn drop_file_system_events(&mut self, dropped: impl Fn(&Event) -> bool) {
        let mut index = 0;
        while index < self.hosted_file_system_notifications.events.len() {
            if !dropped(&self.hosted_file_system_notifications.events[index]) {
                index += 1;
                continue;
            }
            let mut event = self.hosted_file_system_notifications.events.remove(index);
            self.release_device_reference(&mut event.device)
                .expect("a queued file system change owns its device reference");
        }
    }

    /// The oldest change that `domain` was not told yet. `None` while one of its routines runs:
    /// whoever runs that one asks again afterwards.
    pub fn begin_file_system_notification(
        &mut self,
        domain: HostedDomainIdentity,
    ) -> Option<FileSystemNotification> {
        let events = &mut self.hosted_file_system_notifications.events;
        if events
            .iter()
            .any(|event| event.running && event.subscriber.domain == domain)
        {
            return None;
        }
        let event = events
            .iter_mut()
            .find(|event| event.subscriber.domain == domain)?;
        event.running = true;
        Some(FileSystemNotification {
            ticket: event.ticket,
            routine: event.subscriber.routine,
            device: event.device.device_id(),
            active: event.active,
        })
    }

    /// The change that `domain` is being told of now.
    pub fn running_file_system_notification(
        &self,
        domain: HostedDomainIdentity,
    ) -> Option<FileSystemNotification> {
        self.hosted_file_system_notifications
            .events
            .iter()
            .find(|event| event.running && event.subscriber.domain == domain)
            .map(|event| FileSystemNotification {
                ticket: event.ticket,
                routine: event.subscriber.routine,
                device: event.device.device_id(),
                active: event.active,
            })
    }

    /// The routine returned, or was never entered. Only the exact running change ends.
    pub fn finish_file_system_notification(
        &mut self,
        domain: HostedDomainIdentity,
        ticket: u64,
    ) -> Result<(), NtStatus> {
        if self
            .running_file_system_notification(domain)
            .is_none_or(|running| running.ticket != ticket)
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.drop_file_system_events(|event| event.ticket == ticket);
        Ok(())
    }

    /// The domains that have something to be told and run no routine now, oldest change first.
    pub fn domains_with_file_system_notifications(
        &self,
    ) -> impl Iterator<Item = (HostedDomainIdentity, u64)> + '_ {
        let events = &self.hosted_file_system_notifications.events;
        events.iter().enumerate().filter_map(move |(index, event)| {
            let domain = event.subscriber.domain;
            let first = events[..index]
                .iter()
                .all(|earlier| earlier.subscriber.domain != domain);
            let running = events
                .iter()
                .any(|other| other.running && other.subscriber.domain == domain);
            (first && !running).then_some((domain, event.ticket))
        })
    }

    /// The driver is gone: it is told nothing more.
    pub fn retire_file_system_notifications(&mut self, domain: HostedDomainIdentity) {
        self.hosted_file_system_notifications
            .subscribers
            .retain(|row| row.domain != domain);
        self.drop_file_system_events(|event| event.subscriber.domain == domain);
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        DeviceCharacteristics, DeviceFlags, DeviceId, DeviceRecord, DeviceType, DriverBackendId,
        DriverId, DriverRecord, HostedDomainIdentity, IoManager, MajorFunctionTable,
        MockObjectPort,
    };
    use alloc::vec::Vec;
    use nt_status::NtStatus;
    use nt_types::{NtPath, ObjectId};

    struct Fixture {
        io: IoManager<MockObjectPort>,
        driver: DriverId,
        file_systems: HostedDomainIdentity,
        filter: HostedDomainIdentity,
    }

    impl Fixture {
        fn new() -> Self {
            let mut io = IoManager::new(MockObjectPort::new());
            let driver = io.register_driver(DriverRecord::new(
                ObjectId::NULL,
                NtPath::parse_str("\\FileSystem\\Announced").unwrap(),
                DriverBackendId(1),
                MajorFunctionTable::new(),
            ));
            let file_systems = io.register_hosted_domain();
            let filter = io.register_hosted_domain();
            Self {
                io,
                driver,
                file_systems,
                filter,
            }
        }

        fn add(&mut self, address: u64, device_type: DeviceType) -> DeviceId {
            let device = self.io.add_device(DeviceRecord::new(
                ObjectId::NULL,
                self.driver,
                None,
                device_type,
                DeviceCharacteristics::empty(),
                DeviceFlags::DEVICE_INITIALIZING,
                0,
            ));
            self.io
                .bind_hosted_device_pointer(self.file_systems, address, device)
                .unwrap();
            device
        }

        fn drain(&mut self, domain: HostedDomainIdentity) -> Vec<(u64, DeviceId, bool)> {
            let mut told = Vec::new();
            while let Some(event) = self.io.begin_file_system_notification(domain) {
                told.push((event.routine, event.device, event.active));
                self.io
                    .finish_file_system_notification(domain, event.ticket)
                    .unwrap();
            }
            told
        }
    }

    #[test]
    fn a_new_subscriber_is_told_of_the_present_file_systems_in_nt_order() {
        let mut f = Fixture::new();
        let disk = f.add(0x1000, DeviceType::DISK_FILE_SYSTEM);
        let cd = f.add(0x2000, DeviceType::CD_ROM_FILE_SYSTEM);
        let network = f.add(0x3000, DeviceType::NETWORK_FILE_SYSTEM);
        for address in [0x1000, 0x2000, 0x3000] {
            f.io.register_hosted_file_system(f.file_systems, address, false)
                .unwrap();
        }
        f.io.subscribe_file_system_changes(f.filter, 0x5000)
            .unwrap();
        assert_eq!(
            f.drain(f.filter),
            [
                (0x5000, network, true),
                (0x5000, cd, true),
                (0x5000, disk, true)
            ]
        );
        assert_eq!(
            f.io.device_reference_count(disk),
            2,
            "the delivered events let go"
        );
    }

    #[test]
    fn later_changes_reach_every_subscriber_in_order() {
        let mut f = Fixture::new();
        f.io.subscribe_file_system_changes(f.filter, 0x5000)
            .unwrap();
        assert_eq!(
            f.io.subscribe_file_system_changes(f.filter, 0x5000),
            Err(NtStatus::DEVICE_ALREADY_ATTACHED)
        );
        f.io.subscribe_file_system_changes(f.filter, 0x6000)
            .unwrap();
        let disk = f.add(0x1000, DeviceType::DISK_FILE_SYSTEM);
        f.io.register_hosted_file_system(f.file_systems, 0x1000, false)
            .unwrap();
        f.io.unregister_hosted_file_system(f.file_systems, 0x1000)
            .unwrap();
        assert_eq!(
            f.io.domains_with_file_system_notifications()
                .map(|row| row.0)
                .collect::<Vec<_>>(),
            [f.filter]
        );
        assert_eq!(
            f.drain(f.filter),
            [
                (0x5000, disk, true),
                (0x6000, disk, true),
                (0x5000, disk, false),
                (0x6000, disk, false)
            ]
        );
        assert_eq!(f.io.device_reference_count(disk), 1);
    }

    #[test]
    fn a_domain_is_told_of_one_change_at_a_time() {
        let mut f = Fixture::new();
        f.io.subscribe_file_system_changes(f.filter, 0x5000)
            .unwrap();
        f.add(0x1000, DeviceType::DISK_FILE_SYSTEM);
        f.add(0x2000, DeviceType::DISK_FILE_SYSTEM);
        f.io.register_hosted_file_system(f.file_systems, 0x1000, false)
            .unwrap();
        f.io.register_hosted_file_system(f.file_systems, 0x2000, false)
            .unwrap();
        let first = f.io.begin_file_system_notification(f.filter).unwrap();
        assert_eq!(f.io.begin_file_system_notification(f.filter), None);
        assert_eq!(f.io.running_file_system_notification(f.filter), Some(first));
        assert_eq!(f.io.domains_with_file_system_notifications().count(), 0);
        assert_eq!(
            f.io.finish_file_system_notification(f.filter, first.ticket + 1),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            f.io.finish_file_system_notification(f.file_systems, first.ticket),
            Err(NtStatus::INVALID_PARAMETER),
            "another domain does not end it"
        );
        f.io.finish_file_system_notification(f.filter, first.ticket)
            .unwrap();
        assert_eq!(f.drain(f.filter).len(), 1);
    }

    #[test]
    fn an_unsubscribed_or_dead_driver_is_told_nothing_more() {
        let mut f = Fixture::new();
        f.io.subscribe_file_system_changes(f.filter, 0x5000)
            .unwrap();
        let disk = f.add(0x1000, DeviceType::DISK_FILE_SYSTEM);
        f.io.register_hosted_file_system(f.file_systems, 0x1000, false)
            .unwrap();
        assert_eq!(f.io.device_reference_count(disk), 3);
        f.io.unsubscribe_file_system_changes(f.filter, 0x5000);
        assert_eq!(f.drain(f.filter), []);
        assert_eq!(f.io.device_reference_count(disk), 2);

        f.io.subscribe_file_system_changes(f.filter, 0x5000)
            .unwrap();
        f.io.begin_file_system_notification(f.filter).unwrap();
        f.io.retire_file_system_notifications(f.filter);
        assert_eq!(f.io.running_file_system_notification(f.filter), None);
        assert_eq!(
            f.io.device_reference_count(disk),
            2,
            "a dead driver holds no device"
        );
    }
}
