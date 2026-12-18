use super::*;
use crate::{
    security_descriptor_bytes_for_access, AceType, Sid, TokenStore, TokenType, MAXIMUM_ALLOWED,
    STATUS_ACCESS_DENIED, TOKEN_QUERY,
};
use alloc::vec;

const GENERIC_ALL: u32 = 0x1000_0000;

fn primary(token: &AccessToken) -> CapturedSubjectTokens<'_> {
    CapturedSubjectTokens {
        primary: token,
        client: None,
        process_audit_id: 4,
    }
}

fn assigned(subject: &AccessToken, creator: Option<&[u8]>) -> Vec<u8> {
    let mut audit = SecurityAssignmentAudit::default();
    assign_token_security(
        &primary(subject),
        creator,
        ProcessorMode::UserMode,
        &mut audit,
    )
    .unwrap()
}

fn open(descriptor: &[u8], opener: &AccessToken, desired: u32) -> (u32, u32) {
    let result = crate::object_security::authorize(
        &primary(opener),
        descriptor,
        desired,
        ProcessorMode::UserMode,
        &TOKEN_GENERIC_MAPPING,
    )
    .unwrap();
    (result.status, result.granted_access)
}

/// (allow, mask, trustee) of each DACL ACE.
fn dacl(descriptor: &[u8]) -> Vec<(bool, u32, Sid)> {
    security_descriptor_bytes_for_access(descriptor)
        .unwrap()
        .dacl
        .unwrap()
        .aces
        .into_iter()
        .map(|ace| (ace.ace_type == AceType::AccessAllowed, ace.mask, ace.sid))
        .collect()
}

#[test]
fn token_mapping_matches_reactos_sep_token_mapping() {
    assert_eq!(
        [
            TOKEN_GENERIC_MAPPING.generic_read,
            TOKEN_GENERIC_MAPPING.generic_write,
            TOKEN_GENERIC_MAPPING.generic_execute,
            TOKEN_GENERIC_MAPPING.generic_all,
        ],
        [0x0002_0008, 0x0002_00e0, 0x0002_0000, 0x000f_01ff]
    );
}

#[test]
fn a_creator_without_an_explicit_descriptor_assigns_its_token_defaults() {
    // SYSTEM's default DACL: SYSTEM GENERIC_ALL; Administrators GENERIC_READ|EXECUTE|READ_CONTROL.
    // Administrators is also SYSTEM's default owner, so it holds WRITE_DAC implicitly.
    let descriptor = assigned(&AccessToken::system(), None);
    assert_eq!(
        open(&descriptor, &AccessToken::system(), MAXIMUM_ALLOWED),
        (0, TOKEN_ALL_ACCESS)
    );
    assert_eq!(
        open(&descriptor, &AccessToken::admin(7), MAXIMUM_ALLOWED).1,
        TOKEN_READ | TOKEN_EXECUTE | crate::WRITE_DAC
    );
    assert_eq!(
        open(&descriptor, &AccessToken::user(3), TOKEN_QUERY),
        (STATUS_ACCESS_DENIED, 0)
    );
}

#[test]
fn an_explicit_creator_descriptor_replaces_the_defaults() {
    let user = AccessToken::user(3);
    let creator = impersonation_token_descriptor(&user, &user).unwrap();
    let descriptor = assigned(&AccessToken::system(), Some(&creator));
    // The impersonation DACL grants the token's user, which SYSTEM's defaults would not.
    assert_eq!(open(&descriptor, &user, TOKEN_QUERY), (0, TOKEN_QUERY));
}

#[test]
fn named_token_inherits_parent_object_ace_but_explicit_creator_dacl_wins() {
    use crate::native_sd::bootstrap_directory_security::{directory_template, SYSTEM, WORLD};

    const OBJECT_INHERIT_ONLY: u8 = 0x01 | 0x08;
    let parent = directory_template(&[(&WORLD, TOKEN_QUERY, OBJECT_INHERIT_ONLY)]).unwrap();
    let subject = AccessToken::system();
    let mut audit = SecurityAssignmentAudit::default();
    let inherited = assign_token_security_with_parent(
        &primary(&subject), None, Some(&parent), ProcessorMode::UserMode, &mut audit,
    ).unwrap();
    assert_eq!(open(&inherited, &AccessToken::user(3), TOKEN_QUERY), (0, TOKEN_QUERY));

    let creator = directory_template(&[(&SYSTEM, TOKEN_QUERY, 0)]).unwrap();
    let explicit = assign_token_security_with_parent(
        &primary(&subject), Some(&creator), Some(&parent), ProcessorMode::UserMode,
        &mut SecurityAssignmentAudit::default(),
    ).unwrap();
    assert_eq!(
        open(&explicit, &AccessToken::user(3), TOKEN_QUERY),
        (STATUS_ACCESS_DENIED, 0),
    );
    // Anonymous token assignment keeps the original no-parent contract.
    assert_eq!(assigned(&subject, None), assign_token_security_with_parent(
        &primary(&subject), None, None, ProcessorMode::UserMode,
        &mut SecurityAssignmentAudit::default(),
    ).unwrap());
}

#[test]
fn directory_traverse_and_create_object_are_distinct_named_token_admissions() {
    use crate::native_sd::bootstrap_directory_security::{directory_template, WORLD};

    const TRAVERSE: u32 = 0x0002;
    const CREATE_OBJECT: u32 = 0x0004;
    let mut user = AccessToken::user(3);
    user.privileges.clear(); // No SeChangeNotifyPrivilege traverse bypass.
    let traversable = directory_template(&[(&WORLD, TRAVERSE, 0)]).unwrap();
    let creatable = directory_template(&[(&WORLD, CREATE_OBJECT, 0)]).unwrap();
    let check = |descriptor: &[u8], access| {
        crate::authorize_directory_open(
            &primary(&user), descriptor, access, ProcessorMode::UserMode,
        ).unwrap().status
    };
    assert_eq!(check(&traversable, TRAVERSE), 0);
    assert_eq!(check(&traversable, CREATE_OBJECT), STATUS_ACCESS_DENIED);
    assert_eq!(check(&creatable, TRAVERSE), STATUS_ACCESS_DENIED);
    assert_eq!(check(&creatable, CREATE_OBJECT), 0);
}

#[test]
fn the_impersonation_dacl_matches_sep_create_impersonation_token_dacl() {
    let client = AccessToken::user(3);
    let server = AccessToken::user(4);
    let all = |sid: Sid| (true, GENERIC_ALL, sid);
    assert_eq!(
        dacl(&impersonation_token_descriptor(&client, &server).unwrap()),
        vec![
            all(client.user.clone()),
            all(server.user.clone()),
            all(Sid::administrators()),
            all(Sid::local_system()),
        ]
    );
    // Either token being restricted adds RESTRICTED (S-1-5-12).
    let mut restricted = client.clone();
    restricted.restricted_sids = server.groups.clone();
    let aces = dacl(&impersonation_token_descriptor(&restricted, &server).unwrap());
    assert_eq!(aces.len(), 5);
    assert_eq!(aces[4], (true, GENERIC_ALL, Sid::new(5, &[12])));
}

#[test]
fn a_token_object_carries_its_own_descriptor_which_copies_never_inherit() {
    let mut tokens = TokenStore::new();
    let token = tokens.insert(AccessToken::user(3));
    assert_eq!(
        tokens.object_security(token),
        None,
        "an uninserted token has none"
    );
    let descriptor = assigned(&AccessToken::system(), None);
    tokens
        .insert_object_security(token, descriptor.clone())
        .unwrap();
    assert_eq!(tokens.object_security(token), Some(descriptor.as_slice()));

    let level = crate::SecurityImpersonationLevel::Impersonation;
    let copy = tokens
        .duplicate(token, TokenType::Impersonation, level, false)
        .unwrap();
    assert_eq!(tokens.object_security(copy), None);
    let missing = crate::TokenId::from_raw(0xffff).unwrap();
    assert!(tokens.insert_object_security(missing, descriptor).is_err());
}

#[test]
fn maximum_length_user_sids_still_fit_the_impersonation_dacl() {
    let mut client = AccessToken::user(3);
    client.user = Sid::new(5, &[21; 15]);
    let mut server = client.clone();
    server.user = Sid::new(5, &[32; 15]);
    let aces = dacl(&impersonation_token_descriptor(&client, &server).unwrap());
    assert_eq!(aces[0].2, client.user);
    assert_eq!(aces[1].2, server.user);
}

fn token_open(descriptor: Option<&[u8]>, opener: &AccessToken, desired: u32) -> (u32, u32) {
    let result = authorize_token_open(
        &primary(opener),
        descriptor,
        desired,
        ProcessorMode::UserMode,
    )
    .unwrap();
    (result.status, result.granted_access)
}

#[test]
fn a_token_open_is_checked_against_its_descriptor() {
    let descriptor = assigned(&AccessToken::system(), None);
    let user = AccessToken::user(3);
    assert_eq!(
        token_open(Some(&descriptor), &user, TOKEN_QUERY),
        (STATUS_ACCESS_DENIED, 0)
    );
    assert_eq!(
        token_open(
            Some(&descriptor),
            &AccessToken::system(),
            crate::GENERIC_READ
        ),
        (0, TOKEN_READ)
    );
    // MAXIMUM_ALLOWED grants what the DACL allows: Administrators' read/execute plus owner rights.
    assert_eq!(
        token_open(Some(&descriptor), &AccessToken::admin(7), MAXIMUM_ALLOWED),
        (0, TOKEN_READ | TOKEN_EXECUTE | crate::WRITE_DAC)
    );
}

#[test]
fn a_kernel_mode_token_open_is_not_access_checked() {
    let descriptor = assigned(&AccessToken::system(), None);
    let result = authorize_token_open(
        &primary(&AccessToken::user(3)),
        Some(&descriptor),
        TOKEN_QUERY,
        ProcessorMode::KernelMode,
    )
    .unwrap();
    assert_eq!((result.status, result.granted_access), (0, TOKEN_QUERY));
}

#[test]
fn an_uninserted_token_grants_the_mapped_request() {
    let user = AccessToken::user(3);
    assert_eq!(token_open(None, &user, TOKEN_QUERY), (0, TOKEN_QUERY));
    assert_eq!(
        token_open(None, &user, crate::GENERIC_READ),
        (0, TOKEN_READ)
    );
}
