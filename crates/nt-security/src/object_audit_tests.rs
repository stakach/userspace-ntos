use super::*;
use crate::{Ace, Acl, Sid, TokenAuditPolicy};
use alloc::vec;

const READ: AccessMask = 1;
const WRITE: AccessMask = 2;

fn audit(sid: Sid, mask: AccessMask, successes: bool, failures: bool) -> Ace {
    Ace { ace_type: AceType::SystemAudit { successes, failures }, ..Ace::allow(sid, mask) }
}

fn object(aces: vec::Vec<Ace>) -> SecurityDescriptor {
    SecurityDescriptor { sacl: Some(Acl::new(aces)), ..Default::default() }
}

#[test]
fn a_sacl_audits_the_accesses_its_entries_name() {
    let token = AccessToken::system();
    let descriptor = object(vec![
        audit(Sid::everyone(), READ, true, false),
        audit(Sid::everyone(), WRITE, false, true),
    ]);
    assert!(sacl_audits_access(&descriptor, &token, READ, true));
    assert!(!sacl_audits_access(&descriptor, &token, READ, false));
    assert!(!sacl_audits_access(&descriptor, &token, WRITE, true));
    assert!(sacl_audits_access(&descriptor, &token, READ | WRITE, false));
}

#[test]
fn only_a_descriptor_with_a_sacl_can_audit() {
    // Self-relative descriptors: an empty SACL, then an empty DACL.
    let mut descriptor = [0u8; 28];
    (descriptor[0], descriptor[3], descriptor[20], descriptor[22]) = (1, 0x80, 2, 8);
    (descriptor[2], descriptor[12]) = (0x10, 20);
    assert!(crate::security_descriptor_bytes_for_access(&descriptor).unwrap().sacl.is_some());
    assert!(has_sacl(&descriptor));
    (descriptor[2], descriptor[12], descriptor[16]) = (0x04, 0, 20);
    assert!(crate::security_descriptor_bytes_for_access(&descriptor).unwrap().sacl.is_none());
    assert!(!has_sacl(&descriptor));
    assert!(!has_sacl(&[]));
}

#[test]
fn an_entry_for_others_or_for_children_audits_nothing() {
    let token = AccessToken::system();
    let mut inherited = audit(Sid::everyone(), READ, true, true);
    inherited.inherit_only = true;
    let stranger = audit(Sid::anonymous_logon(), READ, true, true);
    let descriptor = object(vec![inherited, stranger, Ace::allow(Sid::everyone(), READ)]);
    assert!(!sacl_audits_access(&descriptor, &token, READ, true));
    assert!(!sacl_audits_access(&SecurityDescriptor::default(), &token, READ, true));
}

#[test]
fn the_system_policy_selects_successes_and_failures_by_category() {
    let token = AccessToken::system();
    let mut events = [0; AUDIT_CATEGORY_COUNT];
    events[AuditCategory::ObjectAccess as usize] = POLICY_AUDIT_EVENT_FAILURE;
    let policy = SystemAuditPolicy::new(true, events);
    assert!(policy.audits(&token, AuditCategory::ObjectAccess, false));
    assert!(!policy.audits(&token, AuditCategory::ObjectAccess, true));
    assert!(!policy.audits(&token, AuditCategory::PrivilegeUse, false));
    let off = SystemAuditPolicy::new(false, [3; AUDIT_CATEGORY_COUNT]);
    assert!(!off.audits(&token, AuditCategory::ObjectAccess, false));
    assert_eq!(SystemAuditPolicy::default(), SystemAuditPolicy::DISABLED);
}

#[test]
fn a_tokens_own_policy_adds_and_removes_audits() {
    let category = AuditCategory::ObjectAccess;
    let mut token = AccessToken::system();
    token.audit_policy = TokenAuditPolicy::from_entries(&[(
        category as u32,
        TOKEN_AUDIT_SUCCESS_INCLUDE | TOKEN_AUDIT_FAILURE_EXCLUDE,
    )])
    .unwrap();
    let policy = SystemAuditPolicy::new(true, [POLICY_AUDIT_EVENT_FAILURE; AUDIT_CATEGORY_COUNT]);
    assert!(policy.audits(&token, category, true));
    assert!(!policy.audits(&token, category, false));
    assert!(!SystemAuditPolicy::DISABLED.audits(&token, category, true));
}
