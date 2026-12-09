//! NtDuplicateObject access policy: the new handle's access and the check a widened request
//! needs (ReactOS `ob/obhandle.c` `ObDuplicateObject`, :2386-2441). Handle-table effects stay
//! native-owned.

use crate::{AccessCheckResult, CapturedSubjectTokens, GenericMapping, ProcessorMode};
use alloc::vec::Vec;

/// ReactOS `IopFileMapping` (`io/iomgr/iomgr.c`): FILE_GENERIC_READ/WRITE/EXECUTE and
/// FILE_ALL_ACCESS.
pub const FILE_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: 0x0012_0089,
    generic_write: 0x0012_0116,
    generic_execute: 0x0012_00a0,
    generic_all: 0x001f_01ff,
};

/// How the source object's type decides a duplicate that asks for more than its source handle.
#[derive(Clone, Copy, Debug)]
pub enum DuplicateSecurity<'a> {
    /// `SeDefaultObjectMethod` objects with a stored descriptor: `ObCheckObjectAccess` decides.
    Process(&'a [u8]),
    Thread(&'a [u8]),
    Directory(&'a [u8]),
    Section(&'a [u8]),
    /// Types with their own security procedure (`IopGetSetSecurityObject`): widening is refused.
    File,
    /// `CmpSecurityMethod`: widening is refused.
    Key,
    /// No descriptor is stored for this object yet (#753); the request is not checked.
    Unassessed,
}

/// The access a duplicate asks for and whether it exceeds the source handle's access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DuplicateAccess {
    /// The access to store in the new handle once any widening check has passed.
    pub target: u32,
    pub widened: bool,
}

impl DuplicateSecurity<'_> {
    fn mapping(&self) -> Option<&'static GenericMapping> {
        match self {
            Self::Process(_) => Some(&crate::PROCESS_GENERIC_MAPPING),
            Self::Thread(_) => Some(&crate::THREAD_GENERIC_MAPPING),
            Self::Directory(_) => Some(&crate::DIRECTORY_GENERIC_MAPPING),
            Self::Section(_) => Some(&crate::SECTION_GENERIC_MAPPING),
            Self::File => Some(&FILE_GENERIC_MAPPING),
            Self::Key => Some(&crate::KEY_GENERIC_MAPPING),
            Self::Unassessed => None,
        }
    }
}

/// RtlMapGenericMask, then the type's ValidAccessMask; ACCESS_SYSTEM_SECURITY always propagates.
fn valid_mapped(mapping: &GenericMapping, access: u32) -> u32 {
    mapping.map(access) & (mapping.generic_all | crate::ACCESS_SYSTEM_SECURITY)
}

/// Compute the new handle's access. `None` is `DUPLICATE_SAME_ACCESS`.
///
/// Types with a stored descriptor store the mapped, valid access as ReactOS does. File and Key
/// handles may hold raw generic bits, so their stored access is the request unchanged and only
/// the widening comparison is mapped. Unassessed types compare raw masks.
pub fn duplicate_access(
    security: &DuplicateSecurity<'_>,
    source: u32,
    desired: Option<u32>,
) -> DuplicateAccess {
    let Some(requested) = desired else {
        return DuplicateAccess {
            target: source,
            widened: false,
        };
    };
    match (security, security.mapping()) {
        (DuplicateSecurity::File | DuplicateSecurity::Key, Some(mapping)) => DuplicateAccess {
            target: requested,
            widened: valid_mapped(mapping, requested) & !valid_mapped(mapping, source) != 0,
        },
        (_, Some(mapping)) => {
            let target = valid_mapped(mapping, requested);
            DuplicateAccess {
                target,
                widened: target & !source != 0,
            }
        }
        (_, None) => DuplicateAccess {
            target: requested,
            widened: requested & !source != 0,
        },
    }
}

/// Decide a widened duplicate against the caller's subject, as `ObpIncrementHandleCount`'s
/// `ObCheckObjectAccess` does: a plain `SeAccessCheck` of the whole target access, with no
/// SeDebugPrivilege bypass. Only call this when [`DuplicateAccess::widened`] is set.
pub fn authorize_duplicate_widening(
    subject: &CapturedSubjectTokens<'_>,
    security: &DuplicateSecurity<'_>,
    target: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    match *security {
        DuplicateSecurity::Process(descriptor) => crate::object_security::authorize(
            subject,
            descriptor,
            target,
            mode,
            &crate::PROCESS_GENERIC_MAPPING,
        ),
        DuplicateSecurity::Thread(descriptor) => crate::object_security::authorize(
            subject,
            descriptor,
            target,
            mode,
            &crate::THREAD_GENERIC_MAPPING,
        ),
        DuplicateSecurity::Section(descriptor) => {
            crate::authorize_section_open(subject, descriptor, target, mode)
        }
        DuplicateSecurity::Directory(descriptor) => {
            crate::authorize_directory_open(subject, descriptor, target, mode)
        }
        DuplicateSecurity::File | DuplicateSecurity::Key => Ok(AccessCheckResult {
            status: crate::STATUS_ACCESS_DENIED,
            granted_access: 0,
            privileges_used: Vec::new(),
        }),
        DuplicateSecurity::Unassessed => Ok(AccessCheckResult {
            status: crate::STATUS_SUCCESS,
            granted_access: target,
            privileges_used: Vec::new(),
        }),
    }
}

#[cfg(test)]
#[path = "duplicate_access_tests.rs"]
mod tests;
