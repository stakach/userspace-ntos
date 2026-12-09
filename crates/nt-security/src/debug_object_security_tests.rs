use super::*;
use crate::{
    security_descriptor_bytes_for_access, AccessToken, Sid, MAXIMUM_ALLOWED, STATUS_ACCESS_DENIED,
};
use alloc::{vec, vec::Vec};

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const DEBUG_OBJECT_WAIT_STATE_CHANGE: u32 = 0x0001;
const DEBUG_OBJECT_ADD_REMOVE_PROCESS: u32 = 0x0002;
const DEBUG_OBJECT_ALL_ACCESS: u32 = 0x001f_000f;
const OBJECT_INHERIT_ACE: u8 = 0x01;
const INHERIT_ONLY_ACE: u8 = 0x08;

fn primary(token: &AccessToken) -> CapturedSubjectTokens<'_> {
    CapturedSubjectTokens {
        primary: token,
        client: None,
        process_audit_id: 4,
    }
}

fn assigned(subject: &AccessToken, creator: Option<&[u8]>, parent: Option<&[u8]>) -> Vec<u8> {
    let mut audit = SecurityAssignmentAudit::default();
    assign_debug_object_security(
        &primary(subject),
        creator,
        parent,
        ProcessorMode::UserMode,
        &mut audit,
    )
    .unwrap()
}

fn open(descriptor: &[u8], opener: &AccessToken, desired: u32) -> (u32, u32) {
    let result = authorize_debug_object_open(
        &primary(opener),
        descriptor,
        desired,
        ProcessorMode::UserMode,
    )
    .unwrap();
    (result.status, result.granted_access)
}

/// A DACL-only descriptor of (SID bytes, mask, ACE flags) allow ACEs.
fn dacl_descriptor(aces: &[(&[u8], u32, u8)]) -> Vec<u8> {
    let mut acl = vec![2, 0, 0, 0, aces.len() as u8, 0, 0, 0];
    for &(sid, mask, flags) in aces {
        acl.extend_from_slice(&[0, flags, (8 + sid.len()) as u8, 0]);
        acl.extend_from_slice(&mask.to_le_bytes());
        acl.extend_from_slice(sid);
    }
    let size = acl.len() as u16;
    acl[2..4].copy_from_slice(&size.to_le_bytes());
    // SECURITY_DESCRIPTOR_RELATIVE: SE_DACL_PRESENT | SE_SELF_RELATIVE, DACL at offset 20.
    let mut descriptor = vec![
        1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
    ];
    descriptor.extend_from_slice(&acl);
    descriptor
}

const WORLD: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

#[test]
fn debug_object_mapping_matches_reactos_dbgk_debug_object_mapping() {
    assert_eq!(
        [
            DEBUG_OBJECT_GENERIC_MAPPING.generic_read,
            DEBUG_OBJECT_GENERIC_MAPPING.generic_write,
            DEBUG_OBJECT_GENERIC_MAPPING.generic_execute,
            DEBUG_OBJECT_GENERIC_MAPPING.generic_all,
        ],
        [
            0x0002_0001,
            0x0002_0002,
            0x0012_0000,
            DEBUG_OBJECT_ALL_ACCESS
        ]
    );
}

#[test]
fn a_debug_object_without_explicit_or_parent_security_gets_the_creator_defaults() {
    let descriptor = assigned(&AccessToken::system(), None, None);
    assert_eq!(
        open(&descriptor, &AccessToken::system(), MAXIMUM_ALLOWED),
        (0, DEBUG_OBJECT_ALL_ACCESS)
    );
    assert_eq!(
        open(
            &descriptor,
            &AccessToken::user(3),
            DEBUG_OBJECT_WAIT_STATE_CHANGE
        ),
        (STATUS_ACCESS_DENIED, 0)
    );
    // Generic rights are mapped through DbgkDebugObjectMapping before the check.
    assert_eq!(
        open(&descriptor, &AccessToken::admin(7), GENERIC_READ),
        (0, 0x0002_0001)
    );
}

#[test]
fn an_explicit_creator_descriptor_decides_the_debug_object_dacl() {
    let creator = dacl_descriptor(&[(&WORLD, GENERIC_ALL, 0)]);
    let descriptor = assigned(&AccessToken::system(), Some(&creator), None);
    assert_eq!(
        open(
            &descriptor,
            &AccessToken::user(3),
            DEBUG_OBJECT_ADD_REMOVE_PROCESS
        ),
        (0, DEBUG_OBJECT_ADD_REMOVE_PROCESS)
    );
}

#[test]
fn a_named_debug_object_inherits_its_parent_directory_object_aces() {
    let parent = dacl_descriptor(&[(
        &WORLD,
        DEBUG_OBJECT_WAIT_STATE_CHANGE,
        OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
    )]);
    let descriptor = assigned(&AccessToken::system(), None, Some(&parent));
    let dacl = security_descriptor_bytes_for_access(&descriptor)
        .unwrap()
        .dacl
        .unwrap();
    assert_eq!(dacl.aces.len(), 1);
    assert_eq!(dacl.aces[0].sid, Sid::everyone());
    assert_eq!(
        open(
            &descriptor,
            &AccessToken::user(3),
            DEBUG_OBJECT_WAIT_STATE_CHANGE
        ),
        (0, DEBUG_OBJECT_WAIT_STATE_CHANGE)
    );
}
