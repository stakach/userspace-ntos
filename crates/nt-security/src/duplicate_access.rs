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
/// `D` holds the stored descriptor, borrowed or owned.
#[derive(Clone, Copy, Debug)]
pub enum DuplicateSecurity<D> {
    /// `SeDefaultObjectMethod` objects with a stored descriptor: `ObCheckObjectAccess` decides.
    Process(D),
    Thread(D),
    Directory(D),
    Section(D),
    Job(D),
    DebugObject(D),
    KeyedEvent(D),
    /// Types that are not `SecurityRequired`: an unnamed object has no descriptor (`None`), which
    /// `ObCheckObjectAccess` grants.
    Named(crate::NamedObjectType, Option<D>),
    /// A token's own descriptor; `None` for a token that was never inserted, which
    /// `ObCheckObjectAccess` grants.
    Token(Option<D>),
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

impl<D, E> DuplicateSecurity<Result<D, E>> {
    /// A descriptor lookup that failed surfaces only when the descriptor is needed.
    pub fn transpose(self) -> Result<DuplicateSecurity<D>, E> {
        Ok(match self {
            Self::Process(descriptor) => DuplicateSecurity::Process(descriptor?),
            Self::Thread(descriptor) => DuplicateSecurity::Thread(descriptor?),
            Self::Directory(descriptor) => DuplicateSecurity::Directory(descriptor?),
            Self::Section(descriptor) => DuplicateSecurity::Section(descriptor?),
            Self::Job(descriptor) => DuplicateSecurity::Job(descriptor?),
            Self::DebugObject(descriptor) => DuplicateSecurity::DebugObject(descriptor?),
            Self::KeyedEvent(descriptor) => DuplicateSecurity::KeyedEvent(descriptor?),
            Self::Named(object, descriptor) => {
                DuplicateSecurity::Named(object, descriptor.transpose()?)
            },
            Self::Token(descriptor) => DuplicateSecurity::Token(descriptor.transpose()?),
            Self::File => DuplicateSecurity::File,
            Self::Key => DuplicateSecurity::Key,
            Self::Unassessed => DuplicateSecurity::Unassessed,
        })
    }
}

impl<D> DuplicateSecurity<D> {
    /// The same type over a converted descriptor, e.g. an owned copy of a borrowed one.
    pub fn map<E>(self, convert: impl FnOnce(D) -> E) -> DuplicateSecurity<E> {
        match self {
            Self::Process(descriptor) => DuplicateSecurity::Process(convert(descriptor)),
            Self::Thread(descriptor) => DuplicateSecurity::Thread(convert(descriptor)),
            Self::Directory(descriptor) => DuplicateSecurity::Directory(convert(descriptor)),
            Self::Section(descriptor) => DuplicateSecurity::Section(convert(descriptor)),
            Self::Job(descriptor) => DuplicateSecurity::Job(convert(descriptor)),
            Self::DebugObject(descriptor) => DuplicateSecurity::DebugObject(convert(descriptor)),
            Self::KeyedEvent(descriptor) => DuplicateSecurity::KeyedEvent(convert(descriptor)),
            Self::Named(object, descriptor) => {
                DuplicateSecurity::Named(object, descriptor.map(convert))
            },
            Self::Token(descriptor) => DuplicateSecurity::Token(descriptor.map(convert)),
            Self::File => DuplicateSecurity::File,
            Self::Key => DuplicateSecurity::Key,
            Self::Unassessed => DuplicateSecurity::Unassessed,
        }
    }

    /// The object's own descriptor, `Some(None)` for an object that has none. `None` for a type
    /// whose security another component owns or that is not assessed yet.
    pub fn stored_descriptor(self) -> Option<Option<D>> {
        match self {
            Self::Process(descriptor)
            | Self::Thread(descriptor)
            | Self::Directory(descriptor)
            | Self::Section(descriptor)
            | Self::Job(descriptor)
            | Self::DebugObject(descriptor)
            | Self::KeyedEvent(descriptor) => Some(Some(descriptor)),
            Self::Named(_, descriptor) | Self::Token(descriptor) => Some(descriptor),
            Self::File | Self::Key | Self::Unassessed => None,
        }
    }

    fn mapping(&self) -> Option<&'static GenericMapping> {
        match self {
            Self::Process(_) => Some(&crate::PROCESS_GENERIC_MAPPING),
            Self::Thread(_) => Some(&crate::THREAD_GENERIC_MAPPING),
            Self::Directory(_) => Some(&crate::DIRECTORY_GENERIC_MAPPING),
            Self::Section(_) => Some(&crate::SECTION_GENERIC_MAPPING),
            Self::File => Some(&FILE_GENERIC_MAPPING),
            Self::Key => Some(&crate::KEY_GENERIC_MAPPING),
            Self::Job(_) => Some(&crate::JOB_GENERIC_MAPPING),
            Self::DebugObject(_) => Some(&crate::DEBUG_OBJECT_GENERIC_MAPPING),
            Self::KeyedEvent(_) => Some(&crate::KEYED_EVENT_GENERIC_MAPPING),
            Self::Named(object, _) => Some(object.mapping()),
            Self::Token(_) => Some(&crate::TOKEN_GENERIC_MAPPING),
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
pub fn duplicate_access<D>(
    security: &DuplicateSecurity<D>,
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
pub fn authorize_duplicate_widening<D: AsRef<[u8]>>(
    subject: &CapturedSubjectTokens<'_>,
    security: &DuplicateSecurity<D>,
    target: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    match security {
        DuplicateSecurity::Process(descriptor) => crate::object_security::authorize(
            subject,
            descriptor.as_ref(),
            target,
            mode,
            &crate::PROCESS_GENERIC_MAPPING,
        ),
        DuplicateSecurity::Thread(descriptor) => crate::object_security::authorize(
            subject,
            descriptor.as_ref(),
            target,
            mode,
            &crate::THREAD_GENERIC_MAPPING,
        ),
        DuplicateSecurity::Section(descriptor) => {
            crate::authorize_section_open(subject, descriptor.as_ref(), target, mode)
        }
        DuplicateSecurity::Directory(descriptor) => {
            crate::authorize_directory_open(subject, descriptor.as_ref(), target, mode)
        }
        DuplicateSecurity::Job(descriptor) => {
            crate::authorize_job_open(subject, descriptor.as_ref(), target, mode)
        }
        DuplicateSecurity::DebugObject(descriptor) => {
            crate::authorize_debug_object_open(subject, descriptor.as_ref(), target, mode)
        }
        DuplicateSecurity::KeyedEvent(descriptor) => {
            crate::authorize_keyed_event_open(subject, descriptor.as_ref(), target, mode)
        }
        DuplicateSecurity::Named(object, Some(descriptor)) => {
            crate::authorize_named_object_open(*object, subject, descriptor.as_ref(), target, mode)
        }
        DuplicateSecurity::Token(Some(descriptor)) => crate::object_security::authorize(
            subject,
            descriptor.as_ref(),
            target,
            mode,
            &crate::TOKEN_GENERIC_MAPPING,
        ),
        DuplicateSecurity::File
        | DuplicateSecurity::Key
        | DuplicateSecurity::Token(None)
        | DuplicateSecurity::Named(_, None)
        | DuplicateSecurity::Unassessed => Ok(fixed_widening(security, target)),
    }
}

/// The decision for objects whose widening needs no subject: File and Key are refused, and an
/// uninserted token, an unnamed object or an Unassessed type is not checked. `None` means the stored descriptor must be checked.
pub fn duplicate_widening_without_subject<D>(
    security: &DuplicateSecurity<D>,
    target: u32,
) -> Option<AccessCheckResult> {
    matches!(
        security,
        DuplicateSecurity::File
            | DuplicateSecurity::Key
            | DuplicateSecurity::Token(None)
            | DuplicateSecurity::Named(_, None)
            | DuplicateSecurity::Unassessed
    )
    .then(|| fixed_widening(security, target))
}

fn fixed_widening<D>(security: &DuplicateSecurity<D>, target: u32) -> AccessCheckResult {
    let unchecked = matches!(
        security,
        DuplicateSecurity::Token(_) | DuplicateSecurity::Named(..) | DuplicateSecurity::Unassessed
    );
    AccessCheckResult {
        status: if unchecked {
            crate::STATUS_SUCCESS
        } else {
            crate::STATUS_ACCESS_DENIED
        },
        granted_access: if unchecked { target } else { 0 },
        privileges_used: Vec::new(),
    }
}

#[cfg(test)]
#[path = "duplicate_access_tests.rs"]
mod tests;
