use super::*;
use nt_process::ImpersonationContext;
use nt_security::{
    security_descriptor_bytes_for_access, AccessToken, SecurityImpersonationLevel, Sid, TokenId,
    TokenType,
};

fn system_with_user_process() -> (ProcessManager, TokenStore, ThreadId, ThreadId, TokenId) {
    let mut pm = ProcessManager::new();
    let mut tokens = TokenStore::new();
    let system = pm.create_process("System", None, None);
    let system_token = tokens.insert(AccessToken::system());
    pm.replace_process_primary_token(system, Some(system_token))
        .unwrap();
    let system_thread = pm.create_thread(system, 0x1000, 0, true).unwrap();
    let user = pm.create_process("user.exe", Some(system), None);
    let user_token = tokens.insert(AccessToken::user(5));
    pm.replace_process_primary_token(user, Some(user_token))
        .unwrap();
    let user_thread = pm.create_thread(user, 0x2000, 0, false).unwrap();
    (pm, tokens, system_thread, user_thread, user_token)
}

fn owner_and_group(descriptor: &[u8]) -> (Sid, Sid, bool) {
    let parsed = security_descriptor_bytes_for_access(descriptor).unwrap();
    let dacl_present = u16::from_le_bytes([descriptor[2], descriptor[3]]) & 0x0004 != 0;
    (parsed.owner.unwrap(), parsed.group.unwrap(), dacl_present)
}

fn references(tokens: &TokenStore, ids: &[TokenId]) -> alloc::vec::Vec<Option<u32>> {
    ids.iter().map(|id| tokens.reference_count(*id)).collect()
}

#[test]
fn system_creator_assigns_system_defaults_and_releases_its_subject() {
    let (pm, mut tokens, system_thread, _, _) = system_with_user_process();
    let system_token = pm
        .process_primary_token(pm.thread(system_thread).unwrap().process_id)
        .unwrap();
    let before = references(&tokens, &[system_token]);
    let process = assign_process_object_security(&pm, &mut tokens, system_thread).unwrap();
    let thread = assign_thread_object_security(&pm, &mut tokens, system_thread).unwrap();
    assert_eq!(references(&tokens, &[system_token]), before);
    for descriptor in [&process, &thread] {
        assert_eq!(
            owner_and_group(descriptor),
            (Sid::administrators(), Sid::local_system(), true)
        );
    }
    assert_eq!(
        process,
        nt_security::assign_process_security(
            &nt_security::CapturedSubjectTokens {
                primary: tokens.get(system_token).unwrap(),
                client: None,
                process_audit_id: 0,
            },
            &mut Default::default(),
        )
        .unwrap()
    );
}

#[test]
fn creator_process_primary_token_supplies_user_defaults() {
    let (pm, mut tokens, _, user_thread, user_token) = system_with_user_process();
    let owner = tokens.get(user_token).unwrap().owner.clone();
    let process = assign_process_object_security(&pm, &mut tokens, user_thread).unwrap();
    // AccessToken::user has no default DACL: NT assigns no DACL rather than a synthetic one.
    assert_eq!(owner_and_group(&process), (owner, Sid::users(), false));
}

#[test]
fn impersonating_creator_uses_its_client_token_and_releases_both_references() {
    let (mut pm, mut tokens, system_thread, _, _) = system_with_user_process();
    let mut client = AccessToken::user(6);
    client.token_type = TokenType::Impersonation;
    client.impersonation_level = SecurityImpersonationLevel::Impersonation;
    let owner = client.owner.clone();
    let client = tokens.insert(client);
    pm.replace_thread_impersonation(
        system_thread,
        Some(ImpersonationContext {
            token: client,
            copy_on_open: false,
            effective_only: false,
            level: SecurityImpersonationLevel::Impersonation,
        }),
    )
    .unwrap();
    let system_token = pm
        .process_primary_token(pm.thread(system_thread).unwrap().process_id)
        .unwrap();
    let before = references(&tokens, &[system_token, client]);
    let thread = assign_thread_object_security(&pm, &mut tokens, system_thread).unwrap();
    assert_eq!(references(&tokens, &[system_token, client]), before);
    assert_eq!(owner_and_group(&thread), (owner, Sid::users(), false));
}

#[test]
fn missing_creator_or_primary_token_assigns_nothing() {
    let (mut pm, mut tokens, _, user_thread, user_token) = system_with_user_process();
    assert_eq!(
        assign_thread_object_security(&pm, &mut tokens, 0xdead),
        Err(nt_process::STATUS_INVALID_HANDLE)
    );
    let user = pm.thread(user_thread).unwrap().process_id;
    pm.replace_process_primary_token(user, None).unwrap();
    let before = references(&tokens, &[user_token]);
    assert_eq!(
        assign_process_object_security(&pm, &mut tokens, user_thread),
        Err(STATUS_NO_TOKEN)
    );
    assert_eq!(references(&tokens, &[user_token]), before);
}
