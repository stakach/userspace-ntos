//! Devices that asked to be told before the system goes down.

use alloc::vec::Vec;

use nt_status::NtStatus;

use crate::{DeviceId, IoManager};

/// When a registered device gets its `IRP_MJ_SHUTDOWN`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownStage {
    /// Before the file systems are flushed: `IoRegisterShutdownNotification`.
    FirstChance,
    /// After that: `IoRegisterLastChanceShutdownNotification`.
    LastChance,
}

/// Registrations in the order they were made. A device can be in here more than once.
#[derive(Default)]
pub(crate) struct ShutdownNotifications {
    rows: Vec<(ShutdownStage, DeviceId)>,
}

impl<P> IoManager<P> {
    pub fn register_shutdown_notification(
        &mut self,
        device: DeviceId,
        stage: ShutdownStage,
    ) -> Result<(), NtStatus> {
        if !self.is_present(device) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut rows = core::mem::take(&mut self.shutdown_notifications.rows);
        // Deleting a device ends its registrations.
        rows.retain(|&(_, registered)| self.is_present(registered));
        let reserved = rows.try_reserve(1);
        if reserved.is_ok() {
            rows.push((stage, device));
        }
        self.shutdown_notifications.rows = rows;
        reserved.map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)
    }

    /// Forget every registration of a device, of both stages.
    pub fn unregister_shutdown_notifications(&mut self, device: DeviceId) {
        self.shutdown_notifications.rows.retain(|&(_, registered)| registered != device);
    }

    /// Take the next device to tell at this stage. The last one registered is told first.
    pub fn take_shutdown_notification(&mut self, stage: ShutdownStage) -> Option<DeviceId> {
        loop {
            let rows = &mut self.shutdown_notifications.rows;
            let index = rows.iter().rposition(|&(registered, _)| registered == stage)?;
            let (_, device) = rows.remove(index);
            if self.is_present(device) {
                return Some(device);
            }
        }
    }

    fn is_present(&self, device: DeviceId) -> bool {
        self.device(device).is_some_and(|record| !record.delete_pending)
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;
    use crate::{
        DeviceCharacteristics, DeviceFlags, DeviceType, MockDriverBackend, MockObjectPort,
    };
    use ShutdownStage::{FirstChance, LastChance};

    fn devices() -> (IoManager<MockObjectPort>, [DeviceId; 3]) {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io
            .create_driver(
                &nt_types::NtPath::parse_str("\\Driver\\Shutdown").unwrap(),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let devices = core::array::from_fn(|_| {
            io.create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap()
        });
        (io, devices)
    }

    #[test]
    fn the_last_device_registered_is_told_first_and_each_registration_once() {
        let (mut io, [a, b, c]) = devices();
        for (device, stage) in
            [(a, FirstChance), (c, LastChance), (b, FirstChance), (a, FirstChance)]
        {
            io.register_shutdown_notification(device, stage).unwrap();
        }
        for expected in [Some(a), Some(b), Some(a), None] {
            assert_eq!(io.take_shutdown_notification(FirstChance), expected);
        }
        assert_eq!(io.take_shutdown_notification(LastChance), Some(c));
        assert_eq!(io.take_shutdown_notification(LastChance), None);
    }

    #[test]
    fn unregistering_forgets_every_registration_of_the_device() {
        let (mut io, [a, b, _]) = devices();
        for stage in [FirstChance, LastChance] {
            io.register_shutdown_notification(a, stage).unwrap();
            io.register_shutdown_notification(b, stage).unwrap();
            io.register_shutdown_notification(a, stage).unwrap();
        }
        io.unregister_shutdown_notifications(a);
        for stage in [FirstChance, LastChance] {
            assert_eq!(io.take_shutdown_notification(stage), Some(b));
            assert_eq!(io.take_shutdown_notification(stage), None);
        }
    }

    #[test]
    fn a_deleted_device_is_not_told() {
        let (mut io, [a, b, c]) = devices();
        for device in [a, b, c] {
            io.register_shutdown_notification(device, FirstChance).unwrap();
        }
        io.delete_device(c).unwrap();
        // This one is still referenced, so its record outlives the call.
        io.device_mut(b).unwrap().delete_pending = true;
        assert_eq!(
            io.register_shutdown_notification(b, FirstChance),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(io.take_shutdown_notification(FirstChance), Some(a));
        assert_eq!(io.take_shutdown_notification(FirstChance), None);
    }
}
