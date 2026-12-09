//! Debug object security. DebugObject is a `SecurityRequired` type (ReactOS
//! `dbgk/dbgkobj.c:1515`): `NtCreateDebugObject`'s `ObInsertObject` assigns the descriptor from
//! the caller's ObjectAttributes descriptor, the parent directory of a named object, and the
//! caller's defaults. An OPENIF create of an existing named object and
//! `DbgkOpenProcessDebugPort`'s `ObOpenObjectByPointer` run `ObCheckObjectAccess` against it.

use crate::{
    AccessCheckResult, CapturedSubjectTokens, GenericMapping, ProcessorMode,
    SecurityAssignmentAudit,
};
use alloc::vec::Vec;

/// ReactOS `DbgkDebugObjectMapping` (`dbgk/dbgkobj.c:19`).
pub const DEBUG_OBJECT_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: READ_CONTROL | DEBUG_OBJECT_WAIT_STATE_CHANGE,
    generic_write: READ_CONTROL | DEBUG_OBJECT_ADD_REMOVE_PROCESS,
    generic_execute: READ_CONTROL | SYNCHRONIZE,
    generic_all: DEBUG_OBJECT_ALL_ACCESS,
};

const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const DEBUG_OBJECT_WAIT_STATE_CHANGE: u32 = 0x0001;
const DEBUG_OBJECT_ADD_REMOVE_PROCESS: u32 = 0x0002;
const DEBUG_OBJECT_ALL_ACCESS: u32 = 0x001f_000f;

/// `ObInsertObject`'s `SeAssignSecurity` for a new debug object: the explicit creator
/// descriptor, the parent directory's inheritable ACEs for a named object, and the subject's
/// defaults.
pub fn assign_debug_object_security(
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
        &DEBUG_OBJECT_GENERIC_MAPPING,
        false,
        audit,
    )
}

/// `ObCheckObjectAccess` of a debug object with stored `descriptor`; on success
/// `granted_access` is the handle's access.
pub fn authorize_debug_object_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    crate::object_security::authorize(
        subject,
        descriptor,
        desired_access,
        mode,
        &DEBUG_OBJECT_GENERIC_MAPPING,
    )
}

#[cfg(test)]
#[path = "debug_object_security_tests.rs"]
mod tests;
