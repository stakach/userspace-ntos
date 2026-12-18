//! ReactOS keyed-event Object Manager mapping and descriptor admission.

use crate::{AccessCheckResult, CapturedSubjectTokens, GenericMapping, ProcessorMode,
    SecurityAssignmentAudit};
use alloc::vec::Vec;

pub const KEYED_EVENT_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: 0x0002_0001,
    generic_write: 0x0002_0002,
    generic_execute: 0x0002_0000,
    generic_all: 0x001f_0003,
};

pub fn assign_keyed_event_security(
    subject: &CapturedSubjectTokens<'_>, creator: Option<&[u8]>, parent: Option<&[u8]>,
    mode: ProcessorMode, audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    crate::object_security::assign(subject, creator, parent, mode,
        &KEYED_EVENT_GENERIC_MAPPING, false, audit)
}

pub fn authorize_keyed_event_open(
    subject: &CapturedSubjectTokens<'_>, descriptor: &[u8], desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    crate::object_security::authorize(subject, descriptor, desired_access, mode,
        &KEYED_EVENT_GENERIC_MAPPING)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessToken, MAXIMUM_ALLOWED, STATUS_ACCESS_DENIED};

    fn subject(token: &AccessToken) -> CapturedSubjectTokens<'_> {
        CapturedSubjectTokens { primary: token, client: None, process_audit_id: 4 }
    }

    #[test]
    fn keyed_event_access_maps_exact_reactos_rights_and_checks_the_stored_descriptor() {
        assert_eq!([
            KEYED_EVENT_GENERIC_MAPPING.generic_read,
            KEYED_EVENT_GENERIC_MAPPING.generic_write,
            KEYED_EVENT_GENERIC_MAPPING.generic_execute,
            KEYED_EVENT_GENERIC_MAPPING.generic_all,
        ], [0x0002_0001, 0x0002_0002, 0x0002_0000, 0x001f_0003]);
        let creator = AccessToken::system();
        let descriptor = assign_keyed_event_security(&subject(&creator), None, None,
            ProcessorMode::UserMode, &mut SecurityAssignmentAudit::default()).unwrap();
        let system = authorize_keyed_event_open(&subject(&creator), &descriptor,
            MAXIMUM_ALLOWED, ProcessorMode::UserMode).unwrap();
        assert_eq!((system.status, system.granted_access), (0, 0x001f_0003));
        let other = AccessToken::user(3);
        let denied = authorize_keyed_event_open(&subject(&other), &descriptor,
            0x1, ProcessorMode::UserMode).unwrap();
        assert_eq!((denied.status, denied.granted_access), (STATUS_ACCESS_DENIED, 0));
        let typed = crate::DuplicateSecurity::KeyedEvent(descriptor.as_slice());
        let widened = crate::duplicate_access(&typed, 0x1, Some(0x2));
        assert_eq!((widened.target, widened.widened), (0x2, true));
        let denied_duplicate = crate::authorize_duplicate_widening(
            &subject(&other), &typed, widened.target, ProcessorMode::UserMode).unwrap();
        assert_eq!((denied_duplicate.status, denied_duplicate.granted_access),
            (STATUS_ACCESS_DENIED, 0));
    }
}
