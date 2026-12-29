//! The driver and device objects of one Object Manager directory.
//!
//! Drivers and devices are named in the same namespace as every other object, but the I/O
//! manager keeps their records. A directory query has to list them with the rest.

use crate::{IoManager, ObjectManagerPort};
use alloc::vec::Vec;
use nt_status::NtStatus;
use nt_types::{NtPath, UnicodeString};

impl<P: ObjectManagerPort> IoManager<P> {
    /// Every driver and device object directly in `directory`, as its name and object type.
    pub fn directory_objects(
        &self,
        directory: &NtPath,
    ) -> Result<Vec<(UnicodeString, &'static str)>, NtStatus> {
        let drivers = self.drivers.iter().map(|(_, driver)| (&driver.name, "Driver"));
        let devices = self
            .devices
            .iter()
            .filter(|(_, device)| !device.delete_pending)
            .filter_map(|(_, device)| Some((device.name.as_ref()?, "Device")));
        let mut objects = Vec::new();
        for (path, object_type) in drivers.chain(devices) {
            if let Some(name) = leaf_in(directory, path) {
                objects
                    .try_reserve(1)
                    .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
                objects.push((name.clone(), object_type));
            }
        }
        Ok(objects)
    }
}

/// The last component of `path` if `directory` directly holds it.
fn leaf_in<'a>(directory: &NtPath, path: &'a NtPath) -> Option<&'a UnicodeString> {
    let (leaf, parents) = path.components().split_last()?;
    let held = parents.len() == directory.components().len()
        && parents
            .iter()
            .zip(directory.components())
            .all(|(parent, component)| parent.eq_ignore_ascii_case(component));
    held.then_some(leaf)
}
