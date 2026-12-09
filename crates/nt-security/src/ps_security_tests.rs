use super::*;
use crate::{
    security_descriptor_bytes_for_access, AccessToken, AceType, CapturedClientToken, NativeAcl,
    SecurityAssignmentAudit, SecurityImpersonationLevel, Sid, TokenType, GENERIC_ALL, GENERIC_READ,
    READ_CONTROL,
};
use alloc::vec;
use alloc::vec::Vec;

const SE_DACL_PRESENT: u16 = 0x0004;

fn sid_bytes(sid: &Sid) -> Vec<u8> {
    let mut bytes = vec![0; sid.native_len().unwrap()];
    sid.write_native(&mut bytes).unwrap();
    bytes
}

fn allow(mask: u32, sid: &Sid) -> Vec<u8> {
    let mut ace = vec![0, 0, 0, 0];
    ace.extend_from_slice(&mask.to_le_bytes());
    ace.extend_from_slice(&sid_bytes(sid));
    let size = ace.len() as u16;
    ace[2..4].copy_from_slice(&size.to_le_bytes());
    ace
}

fn acl(aces: &[Vec<u8>]) -> NativeAcl {
    let mut bytes = vec![2, 0, 0, 0, 0, 0, 0, 0];
    for ace in aces {
        bytes.extend_from_slice(ace);
    }
    let size = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&size.to_le_bytes());
    bytes[4..6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
    NativeAcl::from_bytes(&bytes).unwrap()
}

fn primary(token: &AccessToken) -> CapturedSubjectTokens<'_> {
    CapturedSubjectTokens {
        primary: token,
        client: None,
        process_audit_id: 4,
    }
}

/// (owner, group, DACL present, [(allow, mask, trustee)]).
type Shape = (Sid, Sid, bool, Vec<(bool, u32, Sid)>);

fn shape(descriptor: &[u8]) -> Shape {
    let control = u16::from_le_bytes([descriptor[2], descriptor[3]]);
    let parsed = security_descriptor_bytes_for_access(descriptor).unwrap();
    let aces = parsed.dacl.map_or_else(Vec::new, |acl| {
        acl.aces
            .into_iter()
            .map(|ace| (ace.ace_type == AceType::AccessAllowed, ace.mask, ace.sid))
            .collect()
    });
    (
        parsed.owner.unwrap(),
        parsed.group.unwrap(),
        control & SE_DACL_PRESENT != 0,
        aces,
    )
}

fn fields(mapping: &GenericMapping) -> [u32; 4] {
    [
        mapping.generic_read,
        mapping.generic_write,
        mapping.generic_execute,
        mapping.generic_all,
    ]
}

#[test]
fn generic_mappings_match_reactos_psp_mappings() {
    assert_eq!(
        fields(&PROCESS_GENERIC_MAPPING),
        [0x0002_0410, 0x0002_0beb, 0x0012_0000, 0x001f_ffff]
    );
    // THREAD_SET_LIMITED_INFORMATION is write; THREAD_QUERY_LIMITED_INFORMATION is execute.
    assert_eq!(
        fields(&THREAD_GENERIC_MAPPING),
        [0x0002_0048, 0x0002_0437, 0x0012_0800, 0x001f_ffff]
    );
}

#[test]
fn system_creator_assigns_token_defaults_with_mapped_default_dacl() {
    let system = AccessToken::system();
    let mut audit = SecurityAssignmentAudit::default();
    let process = assign_process_security(&primary(&system), &mut audit).unwrap();
    assert_eq!(audit, SecurityAssignmentAudit::default());
    assert_eq!(
        shape(&process),
        (
            Sid::administrators(),
            Sid::local_system(),
            true,
            vec![
                (true, 0x001f_ffff, Sid::local_system()),
                // GENERIC_READ | GENERIC_EXECUTE | READ_CONTROL through PspProcessMapping.
                (true, 0x0012_0410, Sid::administrators()),
            ],
        )
    );
    let thread = assign_thread_security(&primary(&system), &mut audit).unwrap();
    assert_eq!(audit, SecurityAssignmentAudit::default());
    assert_eq!(
        shape(&thread),
        (
            Sid::administrators(),
            Sid::local_system(),
            true,
            vec![
                (true, 0x001f_ffff, Sid::local_system()),
                (true, 0x0012_0848, Sid::administrators()),
            ],
        )
    );
}

#[test]
fn lsa_style_default_dacl_grants_owner_and_system_all_access() {
    let mut user = AccessToken::user(7);
    user.default_dacl = Some(acl(&[
        allow(GENERIC_ALL, &user.owner),
        allow(GENERIC_ALL, &Sid::local_system()),
    ]));
    let owner = user.owner.clone();
    let mut audit = SecurityAssignmentAudit::default();
    let process = assign_process_security(&primary(&user), &mut audit).unwrap();
    assert_eq!(
        shape(&process),
        (
            owner.clone(),
            Sid::users(),
            true,
            vec![
                (true, 0x001f_ffff, owner.clone()),
                (true, 0x001f_ffff, Sid::local_system()),
            ],
        )
    );
    let thread = assign_thread_security(&primary(&user), &mut audit).unwrap();
    assert_eq!(shape(&thread), shape(&process));
}

#[test]
fn impersonating_creator_uses_client_token_defaults() {
    let system = AccessToken::system();
    let mut client = AccessToken::user(9);
    client.token_type = TokenType::Impersonation;
    client.impersonation_level = SecurityImpersonationLevel::Impersonation;
    client.default_dacl = Some(acl(&[allow(GENERIC_READ | READ_CONTROL, &Sid::everyone())]));
    let subject = CapturedSubjectTokens {
        primary: &system,
        client: Some(CapturedClientToken {
            token: &client,
            level: SecurityImpersonationLevel::Impersonation,
        }),
        process_audit_id: 4,
    };
    let mut audit = SecurityAssignmentAudit::default();
    let thread = assign_thread_security(&subject, &mut audit).unwrap();
    assert_eq!(audit, SecurityAssignmentAudit::default());
    assert_eq!(
        shape(&thread),
        (
            client.owner.clone(),
            Sid::users(),
            true,
            vec![(true, 0x0002_0048, Sid::everyone())],
        )
    );
}

#[test]
fn creator_without_default_dacl_assigns_no_dacl() {
    let user = AccessToken::user(3);
    assert!(user.default_dacl.is_none());
    let mut audit = SecurityAssignmentAudit::default();
    for descriptor in [
        assign_process_security(&primary(&user), &mut audit).unwrap(),
        assign_thread_security(&primary(&user), &mut audit).unwrap(),
    ] {
        assert_eq!(
            shape(&descriptor),
            (user.owner.clone(), Sid::users(), false, Vec::new())
        );
    }
}
