//! Which device instances are devices now, rather than registry entries of a device that once was.
//!
//! `Enum` keeps the key of every device ever installed. One that no bus reports has no device
//! node, and every plug and play control answers "no such device" for it.

use alloc::string::String;

use crate::DeviceState;

/// The enumerators whose devices exist because their key does: no bus reports them.
const ROOT_ENUMERATORS: [&str; 2] = ["HTREE", "ROOT"];

/// `registered` says that the instance has a key, `state` is the state of its device node.
pub fn device_is_present(instance: &str, registered: bool, state: Option<DeviceState>) -> bool {
    let enumerator = instance.split('\\').next().unwrap_or("");
    registered
        && (ROOT_ENUMERATORS.iter().any(|root| root.eq_ignore_ascii_case(enumerator))
            || state.is_some_and(|state| state != DeviceState::Removed))
}

/// The nearest present device in the direction of `relation`. The key order names the relatives,
/// so those that are not present are passed over through their own siblings.
pub fn present_relative<E>(
    instance: &str,
    relation: u32,
    sibling: u32,
    mut relative: impl FnMut(u32, &str) -> Result<String, E>,
    mut present: impl FnMut(&str) -> Result<bool, E>,
) -> Result<String, E> {
    let mut found = relative(relation, instance)?;
    while !present(&found)? {
        found = relative(sibling, &found)?;
    }
    Ok(found)
}
