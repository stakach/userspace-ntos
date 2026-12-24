//! Event object security. Event is not a `SecurityRequired` type (ReactOS `ex/event.c:45-55`):
//! `ObInsertObject` assigns a descriptor only to a named Event, from the caller's ObjectAttributes
//! descriptor, the parent directory and the caller's defaults. `NtOpenEvent` and an OPENIF create
//! of an existing Event run `ObCheckObjectAccess` against it.

use crate::{
    AccessCheckResult, CapturedSubjectTokens, GenericMapping, ProcessorMode,
    SecurityAssignmentAudit,
};
use alloc::vec::Vec;

/// ReactOS `ExpEventMapping` (`ex/event.c:20`).
pub const EVENT_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: READ_CONTROL | EVENT_QUERY_STATE,
    generic_write: READ_CONTROL | EVENT_MODIFY_STATE,
    generic_execute: READ_CONTROL | SYNCHRONIZE,
    generic_all: EVENT_ALL_ACCESS,
};

const EVENT_QUERY_STATE: u32 = 0x0001;
const EVENT_MODIFY_STATE: u32 = 0x0002;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const EVENT_ALL_ACCESS: u32 = 0x001f_0003;

/// `ObInsertObject`'s `SeAssignSecurity` for a new named Event.
pub fn assign_event_security(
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
        &EVENT_GENERIC_MAPPING,
        false,
        audit,
    )
}

/// `ObCheckObjectAccess` of an Event with stored `descriptor`; on success `granted_access` is the
/// handle's access.
pub fn authorize_event_open(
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
        &EVENT_GENERIC_MAPPING,
    )
}

#[cfg(test)]
#[path = "event_object_security_tests.rs"]
mod tests;
