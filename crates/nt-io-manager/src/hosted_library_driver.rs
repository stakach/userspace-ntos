//! Driver objects of framework libraries that run inside their client's address space.
//!
//! A framework library is a driver of its own, with its own driver object, but it is called
//! directly and so has to be where its client is. The client's domain has one canonical driver.
//! The library's driver object is another address for it: what the library creates belongs to the
//! client, and goes away with it.

use nt_status::NtStatus;

use crate::{DriverId, HostedDomainIdentity, IoManager};

impl<P> IoManager<P> {
    /// Let the driver object at `address` stand for `driver`, whose domain this is.
    pub fn bind_hosted_library_driver(
        &mut self,
        identity: HostedDomainIdentity,
        address: u64,
        driver: DriverId,
    ) -> Result<(), NtStatus> {
        if address == 0 || self.driver(driver).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if self.hosted_driver_by_identity(identity, address).is_some() {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }
        let libraries = self
            .hosted_domain_libraries(identity)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        libraries.try_reserve(1).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        libraries.push((address, driver));
        Ok(())
    }

    /// The library's driver object at `address` is gone. False if it was not bound to `driver`.
    pub fn unbind_hosted_library_driver(
        &mut self,
        identity: HostedDomainIdentity,
        address: u64,
        driver: DriverId,
    ) -> bool {
        let Some(libraries) = self.hosted_domain_libraries(identity) else {
            return false;
        };
        let bound = libraries.iter().position(|library| *library == (address, driver));
        bound.map(|index| libraries.swap_remove(index)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MockDriverBackend, MockObjectPort};
    use alloc::boxed::Box;
    use nt_types::NtPath;

    const CLIENT: u64 = 0x1000;
    const LIBRARY: u64 = 0x2000;

    fn setup() -> (IoManager<MockObjectPort>, HostedDomainIdentity, DriverId) {
        let mut io = IoManager::new(MockObjectPort::new());
        let name = NtPath::parse_str("\\Driver\\Client").unwrap();
        let driver = io.create_driver(&name, Box::new(MockDriverBackend::new())).unwrap();
        let domain = io.register_hosted_domain();
        (io, domain, driver)
    }

    #[test]
    fn a_library_stands_for_its_client_until_it_is_unloaded() {
        let (mut io, domain, driver) = setup();
        // The client's own object may be bound before or after it.
        io.bind_hosted_library_driver(domain, LIBRARY, driver).unwrap();
        io.bind_hosted_driver_identity(domain, CLIENT, driver).unwrap();
        for address in [CLIENT, LIBRARY] {
            assert_eq!(io.hosted_driver_by_identity(domain, address), Some(driver));
        }
        assert!(!io.unbind_hosted_library_driver(domain, CLIENT, driver));
        assert!(io.unbind_hosted_library_driver(domain, LIBRARY, driver));
        assert!(!io.unbind_hosted_library_driver(domain, LIBRARY, driver));
        assert_eq!(io.hosted_driver_by_identity(domain, LIBRARY), None);
        assert_eq!(io.hosted_driver_by_identity(domain, CLIENT), Some(driver));
    }

    #[test]
    fn an_address_has_one_meaning() {
        let (mut io, domain, driver) = setup();
        io.bind_hosted_driver_identity(domain, CLIENT, driver).unwrap();
        io.bind_hosted_library_driver(domain, LIBRARY, driver).unwrap();
        for address in [CLIENT, LIBRARY] {
            assert_eq!(
                io.bind_hosted_library_driver(domain, address, driver),
                Err(NtStatus::OBJECT_NAME_COLLISION)
            );
        }
        let stale = HostedDomainIdentity { cookie: domain.cookie + 1, ..domain };
        for (identity, address, driver) in
            [(stale, 0x3000, driver), (domain, 0, driver), (domain, 0x3000, DriverId::NULL)]
        {
            assert_eq!(
                io.bind_hosted_library_driver(identity, address, driver),
                Err(NtStatus::INVALID_PARAMETER)
            );
        }
    }

    #[test]
    fn a_failed_client_takes_its_library_with_it() {
        let (mut io, domain, driver) = setup();
        io.bind_hosted_driver_identity(domain, CLIENT, driver).unwrap();
        io.bind_hosted_library_driver(domain, LIBRARY, driver).unwrap();
        assert!(io.unbind_hosted_driver_identity(domain, CLIENT, driver));
        io.destroy_driver(driver).unwrap();
        assert_eq!(io.hosted_driver_by_identity(domain, LIBRARY), None);
        assert_eq!(io.unregister_hosted_domain(domain), Ok(()));
    }
}
