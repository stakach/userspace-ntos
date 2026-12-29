//! What stands in for a driver's backend once the driver is gone.
//!
//! A backend may find its driver's completions through a place that the next driver can be given,
//! such as an instance slot. If it were still asked for completions after its own driver was
//! removed, it would take those of its successor, and nobody would get them. So a backend goes
//! with its driver. Its registry index is never given to another one.

use alloc::boxed::Box;

use crate::dispatch::{DispatchContext, DispatchOutcome, DriverDispatchBackend, IrpProjection};
use crate::driver::DriverBackendId;
use crate::{IoManager, IrpId};
use nt_status::NtStatus;

struct RetiredBackend;

impl DriverDispatchBackend for RetiredBackend {
    fn dispatch_irp(
        &mut self,
        _ctx: DispatchContext<'_>,
        _irp: &IrpProjection,
    ) -> Result<DispatchOutcome, NtStatus> {
        Err(NtStatus::INVALID_DEVICE_REQUEST)
    }

    fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
        Err(NtStatus::INVALID_DEVICE_REQUEST)
    }
}

impl<P> IoManager<P> {
    /// Drop the backend of a driver that was just removed, unless another driver has it too.
    pub(crate) fn retire_backend(&mut self, backend: DriverBackendId) {
        if self.drivers.iter().any(|(_, driver)| driver.backend == backend) {
            return;
        }
        if let Some(slot) = self.backends.get_mut(backend.0 as usize) {
            *slot = Box::new(RetiredBackend);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{rc::Rc, vec::Vec};
    use core::cell::RefCell;
    use crate::{
        DeviceCharacteristics, DeviceFlags, DeviceId, DeviceType, DriverCompletion, DriverId,
        MockObjectPort,
    };
    use nt_types::NtPath;

    /// Finds completions by the place its driver runs in, not by who its driver is.
    struct PlaceBackend(Rc<RefCell<Vec<IrpId>>>);

    impl DriverDispatchBackend for PlaceBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            self.0.borrow_mut().push(irp.irp_id);
            Ok(DispatchOutcome::Pending)
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            self.0.borrow_mut().pop().map(|irp_id| DriverCompletion {
                irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            })
        }
    }

    fn driver(
        io: &mut IoManager<MockObjectPort>,
        name: &str,
        place: &Rc<RefCell<Vec<IrpId>>>,
    ) -> (DriverId, DeviceId) {
        let driver = io
            .create_driver(
                &NtPath::parse_str(name).unwrap(),
                Box::new(PlaceBackend(place.clone())),
            )
            .unwrap();
        let device = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        (driver, device)
    }

    fn pended(io: &mut IoManager<MockObjectPort>, device: DeviceId) -> IrpId {
        let client = io.register_client();
        match io.device_control_exact_device(client, device, 0x22_0000, &[], &mut []) {
            Ok(crate::ExternalDispatchResult::Pending { irp_id }) => irp_id,
            other => panic!("not pending: {other:?}"),
        }
    }

    #[test]
    fn the_next_driver_in_a_place_gets_its_own_completions() {
        let mut io = IoManager::new(MockObjectPort::new());
        let place = Rc::new(RefCell::new(Vec::new()));
        let (failed, _) = driver(&mut io, "\\Driver\\Failed", &place);
        io.destroy_driver(failed).unwrap();

        let (_, device) = driver(&mut io, "\\Driver\\Next", &place);
        let irp = pended(&mut io, device);
        io.pump();
        assert_eq!(
            io.completed_irp(irp).map(|completed| completed.status),
            Some(NtStatus::SUCCESS)
        );
    }

    #[test]
    fn a_backend_that_another_driver_still_has_stays() {
        let mut io = IoManager::new(MockObjectPort::new());
        let place = Rc::new(RefCell::new(Vec::new()));
        let (first, device) = driver(&mut io, "\\Driver\\First", &place);
        let backend = io.driver(first).unwrap().backend;
        let (second, _) = driver(&mut io, "\\Driver\\Second", &place);
        io.driver_mut(second).unwrap().backend = backend;
        io.destroy_driver(second).unwrap();

        let irp = pended(&mut io, device);
        io.pump();
        assert!(io.completed_irp(irp).is_some());
    }
}
