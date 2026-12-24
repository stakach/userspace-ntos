//! Security of the named object types that are not `SecurityRequired`: Event, Timer, Semaphore,
//! Mutant, IoCompletion, Port, SymbolicLink and Section. ReactOS `ObInsertObject` assigns a descriptor only to a named one,
//! from the caller's ObjectAttributes descriptor, the parent directory and the caller's defaults.
//! The type's open service and an OPENIF create of an existing object run `ObCheckObjectAccess`
//! against it.

use crate::{
    AccessCheckResult, CapturedSubjectTokens, GenericMapping, ProcessorMode,
    SecurityAssignmentAudit, ACCESS_SYSTEM_SECURITY, GENERIC_ALL, MAXIMUM_ALLOWED,
};
use alloc::vec::Vec;

const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const STANDARD_RIGHTS_ALL: u32 = 0x001f_0000;
const QUERY_STATE: u32 = 0x0001;
const MODIFY_STATE: u32 = 0x0002;

/// ReactOS `ExpEventMapping`, `ExpTimerMapping`, `ExSemaphoreMapping` and `IopCompletionMapping`
/// define the same rights.
const STATE_MAPPING: GenericMapping = GenericMapping {
    generic_read: READ_CONTROL | QUERY_STATE,
    generic_write: READ_CONTROL | MODIFY_STATE,
    generic_execute: READ_CONTROL | SYNCHRONIZE,
    generic_all: STANDARD_RIGHTS_ALL | QUERY_STATE | MODIFY_STATE,
};

/// ReactOS `ExpMutantMapping` (`ex/mutant.c:20`): a mutant has no modify right.
const MUTANT_MAPPING: GenericMapping = GenericMapping {
    generic_read: READ_CONTROL | QUERY_STATE,
    generic_write: READ_CONTROL,
    generic_execute: READ_CONTROL | SYNCHRONIZE,
    generic_all: STANDARD_RIGHTS_ALL | QUERY_STATE,
};

/// ReactOS `ObpSymbolicLinkMapping` (`ob/obinit.c:38`). The type removes SYNCHRONIZE.
const SYMBOLIC_LINK_MAPPING: GenericMapping = GenericMapping {
    generic_read: READ_CONTROL | QUERY_STATE,
    generic_write: READ_CONTROL,
    generic_execute: READ_CONTROL | QUERY_STATE,
    generic_all: 0x000f_0000 | QUERY_STATE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedObjectType {
    Event,
    Timer,
    Semaphore,
    Mutant,
    IoCompletion,
    Port,
    SymbolicLink,
    Section,
}

impl NamedObjectType {
    pub const fn mapping(self) -> &'static GenericMapping {
        match self {
            Self::Mutant => &MUTANT_MAPPING,
            Self::Port => &crate::port::PORT_GENERIC_MAPPING,
            Self::SymbolicLink => &SYMBOLIC_LINK_MAPPING,
            Self::Section => &crate::SECTION_GENERIC_MAPPING,
            Self::Event | Self::Timer | Self::Semaphore | Self::IoCompletion => &STATE_MAPPING,
        }
    }

    /// The access a creator's new handle holds: the mapped request without an access check, where
    /// MAXIMUM_ALLOWED means every right of the type.
    pub fn creator_access(self, desired: u32) -> u32 {
        let mapping = self.mapping();
        let desired = match desired & MAXIMUM_ALLOWED {
            0 => desired,
            _ => desired | GENERIC_ALL,
        };
        mapping.map(desired) & (mapping.generic_all | ACCESS_SYSTEM_SECURITY)
    }
}

/// `ObInsertObject`'s `SeAssignSecurity` for a new named object.
pub fn assign_named_object_security(
    object: NamedObjectType,
    subject: &CapturedSubjectTokens<'_>,
    creator: Option<&[u8]>,
    parent: Option<&[u8]>,
    mode: ProcessorMode,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    crate::object_security::assign(
        subject,
        creator,
        parent,
        mode,
        object.mapping(),
        false,
        audit,
    )
}

/// `ObCheckObjectAccess` of an object with stored `descriptor`; on success `granted_access` is
/// the handle's access.
pub fn authorize_named_object_open(
    object: NamedObjectType,
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    crate::object_security::authorize(subject, descriptor, desired_access, mode, object.mapping())
}

#[cfg(test)]
#[path = "named_object_security_tests.rs"]
mod tests;
