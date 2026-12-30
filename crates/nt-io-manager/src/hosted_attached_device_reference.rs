//! Referenced lookup of another device in the stack of an admitted hosted DEVICE_OBJECT.
//!
//! The I/O database lock in NT protects both the attachment walk and the object reference.
//! `IoManager`'s exclusive borrow provides the equivalent transaction for canonical records.

use crate::{DeviceId, HostedDomainIdentity, IoManager};
use nt_status::NtStatus;

/// Which device of an attachment stack a driver asks for.
#[repr(u64)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedStackPosition {
    /// `IoGetAttachedDeviceReference`.
    Top = 0,
    /// `IoGetLowerDeviceObject`: the device directly below, if there is one.
    Lower = 1,
    /// `IoGetDeviceAttachmentBaseRef`.
    Base = 2,
}

impl HostedStackPosition {
    pub const fn from_raw(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Top),
            1 => Some(Self::Lower),
            2 => Some(Self::Base),
            _ => None,
        }
    }
}

impl<P> IoManager<P> {
    /// Resolve one device of `device_object`'s live stack and retain its exact projection in the
    /// caller's domain. The caller must release the returned pointer through
    /// `dereference_hosted_device_pointer`, including when the topology changes afterward.
    /// `None` means that no device is below this one.
    ///
    /// A foreign device without a projection in this domain cannot be returned: a raw address
    /// from the foreign driver would not denote a valid object in the caller's address space.
    pub fn reference_hosted_stack_device(
        &mut self,
        domain: HostedDomainIdentity,
        device_object: u64,
        position: HostedStackPosition,
    ) -> Result<Option<u64>, NtStatus> {
        let input = self
            .hosted_device_pointer_registration(domain, device_object)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .device_id();
        let Some(found) = self.stack_device(input, position)? else { return Ok(None) };
        let address = self
            .hosted_device_address_by_identity(domain, found)
            .ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        let registration = self
            .hosted_device_pointer_registration(domain, address)
            .filter(|registration| registration.device_id() == found)
            .ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        self.reference_hosted_device_pointer(registration)?;
        Ok(Some(address))
    }

    /// The device at `position` in the stack `device` is in; none below the lowest.
    pub fn stack_device(
        &self,
        device: DeviceId,
        position: HostedStackPosition,
    ) -> Result<Option<DeviceId>, NtStatus> {
        Ok(match position {
            HostedStackPosition::Top => Some(self.top_of_device_stack(device)?),
            HostedStackPosition::Lower => self.lower_device(device),
            HostedStackPosition::Base => {
                let mut base = device;
                while let Some(lower) = self.lower_device(base) {
                    base = lower;
                }
                Some(base)
            }
        })
    }

    /// Whether `accepts` holds for a device of the stack `device` is in.
    pub fn any_device_in_stack(
        &self,
        device: DeviceId,
        accepts: impl Fn(DeviceId) -> bool,
    ) -> bool {
        let mut next = self.top_of_device_stack(device).ok();
        while let Some(current) = next {
            if accepts(current) {
                return true;
            }
            next = self.lower_device(current);
        }
        false
    }

    fn lower_device(&self, device: DeviceId) -> Option<DeviceId> {
        self.device(device)?.attached_to
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        DeviceCharacteristics, DeviceFlags, DeviceId, DeviceRecord, DeviceType, DriverBackendId,
        DriverId, DriverRecord, IoManager, MajorFunctionTable, MockObjectPort,
    };
    use super::HostedStackPosition::{self, Base, Lower, Top};
    use crate::HostedDomainIdentity;
    use nt_status::NtStatus;
    use nt_types::{NtPath, ObjectId};

    fn add_device(io: &mut IoManager<MockObjectPort>, driver: DriverId) -> DeviceId {
        io.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::empty(),
            0,
        ))
    }

    fn find(
        io: &mut IoManager<MockObjectPort>,
        domain: HostedDomainIdentity,
        address: u64,
        position: HostedStackPosition,
    ) -> Result<Option<u64>, NtStatus> {
        io.reference_hosted_stack_device(domain, address, position)
    }

    fn top(
        io: &mut IoManager<MockObjectPort>,
        domain: HostedDomainIdentity,
        address: u64,
    ) -> Result<u64, NtStatus> {
        find(io, domain, address, Top).map(|top| top.expect("a stack has a top"))
    }

    #[test]
    fn finds_the_device_below_and_the_base_of_the_stack() {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io.register_driver(DriverRecord::new(
            ObjectId::NULL,
            NtPath::parse_str("\\Driver\\StackPositions").unwrap(),
            DriverBackendId(1),
            MajorFunctionTable::new(),
        ));
        let devices = [(); 3].map(|()| add_device(&mut io, driver));
        let domain = io.register_hosted_domain();
        let pointers = [0, 1, 2].map(|index| {
            let address = 0x1000 * (index as u64 + 1);
            io.bind_hosted_device_pointer(domain, address, devices[index]).unwrap()
        });
        assert_eq!(find(&mut io, domain, 0x1000, Lower), Ok(None), "nothing is below");
        assert_eq!(find(&mut io, domain, 0x1000, Base), Ok(Some(0x1000)));
        assert!(!io.any_device_in_stack(devices[0], |device| device == devices[1]));
        io.attach_device_to_stack(devices[1], devices[0]).unwrap();
        for member in [devices[0], devices[1]] {
            assert!(io.any_device_in_stack(member, |device| device == devices[0]));
            assert!(io.any_device_in_stack(member, |device| device == devices[1]));
            assert!(!io.any_device_in_stack(member, |device| device == devices[2]));
        }
        io.attach_device_to_stack(devices[2], devices[1]).unwrap();
        assert_eq!(find(&mut io, domain, 0x3000, Lower), Ok(Some(0x2000)));
        assert_eq!(find(&mut io, domain, 0x3000, Base), Ok(Some(0x1000)));
        assert_eq!(find(&mut io, domain, 0x1000, Lower), Ok(None));
        let counts = pointers.map(|pointer| io.hosted_device_pointer_count(pointer).unwrap());
        assert_eq!(counts, [2, 1, 0], "each answer is one reference, and no answer is none");
        for raw in 0..3 {
            assert_eq!(HostedStackPosition::from_raw(raw).map(|found| found as u64), Some(raw));
        }
        assert_eq!(HostedStackPosition::from_raw(3), None);
    }

    #[test]
    fn selects_current_top_and_retains_exact_returned_projection() {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io.register_driver(DriverRecord::new(
            ObjectId::NULL,
            NtPath::parse_str("\\Driver\\AttachedReference").unwrap(),
            DriverBackendId(1),
            MajorFunctionTable::new(),
        ));
        let lower = add_device(&mut io, driver);
        let first = add_device(&mut io, driver);
        let second = add_device(&mut io, driver);
        let domain = io.register_hosted_domain();
        let lower_ptr = io.bind_hosted_device_pointer(domain, 0x1000, lower).unwrap();
        let first_ptr = io.bind_hosted_device_pointer(domain, 0x2000, first).unwrap();
        let second_ptr = io.bind_hosted_device_pointer(domain, 0x3000, second).unwrap();

        assert_eq!(top(&mut io, domain, 0x1000), Ok(0x1000));
        assert_eq!(io.hosted_device_pointer_count(lower_ptr), Ok(1));
        io.dereference_hosted_device_pointer(lower_ptr).unwrap();

        io.attach_device_to_stack(first, lower).unwrap();
        assert_eq!(top(&mut io, domain, 0x1000), Ok(0x2000));
        assert_eq!(io.hosted_device_pointer_count(first_ptr), Ok(1));
        io.attach_device_to_stack(second, lower).unwrap();
        assert_eq!(top(&mut io, domain, 0x1000), Ok(0x3000));
        assert_eq!(io.hosted_device_pointer_count(second_ptr), Ok(1));

        io.detach_device_from_stack(second).unwrap();
        assert_eq!(top(&mut io, domain, 0x1000), Ok(0x2000));
        assert_eq!(io.hosted_device_pointer_count(first_ptr), Ok(2));
        assert_eq!(io.retire_hosted_device_pointer(first_ptr), Err(NtStatus::DEVICE_BUSY));
        io.dereference_hosted_device_pointer(second_ptr).unwrap();
        io.dereference_hosted_device_pointer(first_ptr).unwrap();
        io.dereference_hosted_device_pointer(first_ptr).unwrap();
        assert_eq!(io.hosted_device_pointer_count(first_ptr), Ok(0));
        io.detach_device_from_stack(first).unwrap();
        io.retire_hosted_device_pointer(first_ptr).unwrap();
    }

    #[test]
    fn refuses_foreign_or_unregistered_top_without_retaining_anything() {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io.register_driver(DriverRecord::new(
            ObjectId::NULL,
            NtPath::parse_str("\\Driver\\AttachedForeign").unwrap(),
            DriverBackendId(1),
            MajorFunctionTable::new(),
        ));
        let lower = add_device(&mut io, driver);
        let upper = add_device(&mut io, driver);
        let caller = io.register_hosted_domain();
        let foreign = io.register_hosted_domain();
        let lower_ptr = io.bind_hosted_device_pointer(caller, 0x1000, lower).unwrap();
        let upper_ptr = io.bind_hosted_device_pointer(foreign, 0x2000, upper).unwrap();
        io.attach_device_to_stack(upper, lower).unwrap();

        assert_eq!(
            top(&mut io, caller, 0x1000),
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        );
        assert_eq!(io.hosted_device_pointer_count(lower_ptr), Ok(0));
        assert_eq!(io.hosted_device_pointer_count(upper_ptr), Ok(0));
        assert_eq!(
            top(&mut io, foreign, 0x1000),
            Err(NtStatus::INVALID_PARAMETER)
        );

        let caller_upper = io.bind_hosted_device_pointer(caller, 0x3000, upper).unwrap();
        assert_eq!(top(&mut io, caller, 0x1000), Ok(0x3000));
        assert_eq!(io.hosted_device_pointer_count(caller_upper), Ok(1));
        io.dereference_hosted_device_pointer(caller_upper).unwrap();
    }
}
