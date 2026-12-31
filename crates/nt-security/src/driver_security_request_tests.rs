use super::*;
use crate::FILE_GENERIC_MAPPING;

/// Every byte differs, so a shifted or swapped word shows.
const SUBJECT: [u8; 32] = *b"0123456789abcdefghijklmnopqrstuv";

fn check<'a>(object: Option<&'a [u8]>) -> DriverSecurityRequest<'a> {
    DriverSecurityRequest {
        operation: DriverSecurityOperation::AccessCheck,
        mode: ProcessorMode::UserMode,
        desired_access: 0x12_0089,
        previously_granted: 4,
        mapping: FILE_GENERIC_MAPPING,
        subject: SUBJECT,
        object,
        creator: None,
    }
}

#[test]
fn a_request_survives_the_page_with_every_field() {
    let mut page = [0xa5u8; 160];
    for (operation, mode, object, creator) in [
        (DriverSecurityOperation::AccessCheck, ProcessorMode::UserMode, Some(&[1u8, 2, 3][..]), None),
        (DriverSecurityOperation::AccessCheck, ProcessorMode::KernelMode, None, None),
        (
            DriverSecurityOperation::Assign {
                is_container: true,
                inheritance: SecurityAssignmentInheritance::Extended { flags: 0x23 },
                object_type: Some(*b"0123456789abcdef"),
            },
            ProcessorMode::KernelMode,
            Some(&[9u8; 7][..]),
            Some(&[8u8; 5][..]),
        ),
        (
            DriverSecurityOperation::AuditOpen { granted: true },
            ProcessorMode::UserMode,
            Some(&[9u8; 7][..]),
            Some(&[b'p', 0][..]),
        ),
        (
            DriverSecurityOperation::AuditOpen { granted: false },
            ProcessorMode::UserMode,
            Some(&[9u8; 7][..]),
            None,
        ),
        (
            DriverSecurityOperation::Assign {
                is_container: false,
                inheritance: SecurityAssignmentInheritance::Legacy,
                object_type: None,
            },
            ProcessorMode::KernelMode,
            None,
            Some(&[8u8; 5][..]),
        ),
        (
            DriverSecurityOperation::SetDevice,
            ProcessorMode::KernelMode,
            None,
            Some(&[8u8; 5][..]),
        ),
    ] {
        let request = DriverSecurityRequest { operation, mode, creator, ..check(object) };
        let length = request.encode(&mut page).unwrap();
        let read = DriverSecurityRequest::decode(&page[..length]).unwrap();
        assert_eq!(
            (read.operation, read.mode, read.object, read.creator),
            (operation, mode, object, creator)
        );
        assert_eq!((read.desired_access, read.previously_granted), (0x12_0089, 4));
        assert_eq!(read.subject, SUBJECT);
        assert_eq!(read.mapping.generic_all, FILE_GENERIC_MAPPING.generic_all);
        assert_eq!(read.mapping.generic_execute, FILE_GENERIC_MAPPING.generic_execute);
    }
}

#[test]
fn a_malformed_or_oversized_request_is_refused() {
    let mut page = [0u8; 128];
    assert!(check(Some(&[0; 33])).encode(&mut page).is_none());
    assert!(check(Some(&[])).encode(&mut page).is_none());
    let creator_on_check = DriverSecurityRequest { creator: Some(&[1]), ..check(None) };
    assert!(creator_on_check.encode(&mut page).is_none());
    let audit = DriverSecurityOperation::AuditOpen { granted: true };
    let audit_of_nothing = DriverSecurityRequest { operation: audit, ..check(None) };
    assert!(audit_of_nothing.encode(&mut page).is_none());

    let length = check(Some(&[7; 4])).encode(&mut page).unwrap();
    assert!(DriverSecurityRequest::decode(&page[..length]).is_some());
    assert!(DriverSecurityRequest::decode(&page[..length - 1]).is_none());
    assert!(DriverSecurityRequest::decode(&page[..length + 1]).is_none());
    assert!(DriverSecurityRequest::decode(&page[..12]).is_none());
    for (offset, value) in [(0, 0u8), (0, 6), (4, 2), (35, 0xff)] {
        let mut broken = page;
        broken[offset] = value;
        assert!(DriverSecurityRequest::decode(&broken[..length]).is_none(), "{offset}");
    }
}

#[test]
fn the_privilege_set_names_each_privilege_the_check_used() {
    let mut result = AccessCheckResult {
        status: 0,
        granted_access: 0x0108_0000,
        privileges_used: Vec::new(),
    };
    assert_eq!(used_privilege_set(&result), Ok(None));
    result.privileges_used = alloc::vec![crate::SE_SECURITY, crate::SE_TAKE_OWNERSHIP];
    let set = used_privilege_set(&result).unwrap().unwrap();
    let words: Vec<u32> =
        set.chunks_exact(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
    assert_eq!(words, [2, 1, 8, 0, 0x8000_0000, 9, 0, 0x8000_0000]);
}

#[test]
fn setting_a_device_needs_the_new_descriptor() {
    let request = DriverSecurityRequest {
        operation: DriverSecurityOperation::SetDevice,
        ..check(None)
    };
    assert_eq!(request.encode(&mut [0; 160]), None);
    let mut page = [0; 160];
    let length = DriverSecurityRequest { creator: Some(&[1]), ..request }.encode(&mut page).unwrap();
    page[36] = 0;
    assert!(DriverSecurityRequest::decode(&page[..length - 1]).is_none());
}
