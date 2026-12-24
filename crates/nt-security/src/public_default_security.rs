//! ReactOS `SePublicDefaultSd` (`se/sd.c`, `se/acl.c`): the descriptor the kernel names for the
//! objects it creates for every process to wait on.

use super::bootstrap_directory_security::{directory_template, ADMIN, SYSTEM, WORLD};
use alloc::vec::Vec;

/// An explicit creator descriptor with no owner, for `SeAssignSecurity`. Its generic rights are
/// mapped by the type it is assigned to.
pub fn public_default_security_descriptor() -> Result<Vec<u8>, u32> {
    directory_template(&[
        (WORLD.as_slice(), crate::GENERIC_EXECUTE, 0),
        (SYSTEM.as_slice(), crate::GENERIC_ALL, 0),
        (ADMIN.as_slice(), crate::GENERIC_ALL, 0),
    ])
}
