use super::*;
use nt_process::ImpersonationContext;
use nt_security::{
    security_descriptor_bytes_for_access, AccessToken, SecurityImpersonationLevel, Sid, TokenId,
    TokenType,
};

struct Fixture {
    pm: ProcessManager,
    tokens: TokenStore,
    system: ProcessId,
    system_thread: ThreadId,
    user: ProcessId,
    user_thread: ThreadId,
    user_token: TokenId,
}

fn fixture() -> Fixture {
    let mut pm = ProcessManager::new();
    let mut tokens = TokenStore::new();
    let system = pm.create_process("System", None, None);
    let system_token = tokens.insert(AccessToken::system());
    pm.replace_process_primary_token(system, Some(system_token))
        .unwrap();
    let system_thread = pm.create_thread(system, 0x1000, 0, true).unwrap();
    pm.designate_initial_system(system, system_thread).unwrap();
    let user = pm.create_process("user.exe", Some(system), None);
    let user_token = tokens.insert(AccessToken::user(5));
    pm.replace_process_primary_token(user, Some(user_token))
        .unwrap();
    let user_thread = pm.create_thread(user, 0x2000, 0, false).unwrap();
    Fixture {
        pm,
        tokens,
        system,
        system_thread,
        user,
        user_thread,
        user_token,
    }
}

/// Impersonate a client with no default DACL and return (client token, its owner).
fn impersonate(f: &mut Fixture, thread: ThreadId) -> (TokenId, Sid) {
    let mut client = AccessToken::user(6);
    client.token_type = TokenType::Impersonation;
    client.impersonation_level = SecurityImpersonationLevel::Impersonation;
    let owner = client.owner.clone();
    let client = f.tokens.insert(client);
    f.pm.replace_thread_impersonation(
        thread,
        Some(ImpersonationContext {
            token: client,
            copy_on_open: false,
            effective_only: false,
            level: SecurityImpersonationLevel::Impersonation,
        }),
    )
    .unwrap();
    (client, owner)
}

fn shape(descriptor: &[u8]) -> (Sid, Sid, bool) {
    let parsed = security_descriptor_bytes_for_access(descriptor).unwrap();
    let dacl_present = u16::from_le_bytes([descriptor[2], descriptor[3]]) & 0x0004 != 0;
    (parsed.owner.unwrap(), parsed.group.unwrap(), dacl_present)
}

fn references(tokens: &TokenStore, ids: &[TokenId]) -> alloc::vec::Vec<Option<u32>> {
    ids.iter().map(|id| tokens.reference_count(*id)).collect()
}

fn system_defaults() -> (Sid, Sid, bool) {
    (Sid::administrators(), Sid::local_system(), true)
}

#[test]
fn system_subject_assigns_system_defaults_and_releases_its_references() {
    let mut f = fixture();
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token]);
    let process =
        assign_process_object_security(&f.pm, &mut f.tokens, f.system_thread, None).unwrap();
    let thread = assign_thread_object_security(&f.pm, &mut f.tokens, f.system).unwrap();
    assert_eq!(references(&f.tokens, &[system_token]), before);
    assert_eq!(shape(&process), system_defaults());
    assert_eq!(shape(&thread), system_defaults());
    let subject = nt_security::CapturedSubjectTokens {
        primary: f.tokens.get(system_token).unwrap(),
        client: None,
        process_audit_id: 0,
    };
    assert_eq!(
        process,
        nt_security::assign_process_security(&subject, &mut Default::default()).unwrap()
    );
    assert_eq!(
        thread,
        nt_security::assign_thread_security(&subject, &mut Default::default()).unwrap()
    );
}

#[test]
fn user_creator_process_supplies_its_primary_token_defaults() {
    let mut f = fixture();
    let owner = f.tokens.get(f.user_token).unwrap().owner.clone();
    // AccessToken::user has no default DACL: NT assigns no DACL rather than a synthetic one.
    let expected = (owner, Sid::users(), false);
    let process =
        assign_process_object_security(&f.pm, &mut f.tokens, f.user_thread, Some(f.user)).unwrap();
    assert_eq!(shape(&process), expected);
    let thread = assign_thread_object_security(&f.pm, &mut f.tokens, f.user).unwrap();
    assert_eq!(shape(&thread), expected);
}

#[test]
fn process_parented_by_system_takes_the_system_primary_token() {
    let mut f = fixture();
    let process =
        assign_process_object_security(&f.pm, &mut f.tokens, f.user_thread, Some(f.system))
            .unwrap();
    assert_eq!(shape(&process), system_defaults());
}

#[test]
fn impersonating_creator_supplies_process_defaults_but_not_thread_defaults() {
    let mut f = fixture();
    let system_thread = f.system_thread;
    let (client, owner) = impersonate(&mut f, system_thread);
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, client]);
    let process =
        assign_process_object_security(&f.pm, &mut f.tokens, f.system_thread, Some(f.system))
            .unwrap();
    assert_eq!(shape(&process), (owner, Sid::users(), false));
    // PspCreateThread captures its subject without a thread: impersonation does not apply.
    let thread = assign_thread_object_security(&f.pm, &mut f.tokens, f.system).unwrap();
    assert_eq!(shape(&thread), system_defaults());
    assert_eq!(references(&f.tokens, &[system_token, client]), before);
}

#[test]
fn missing_subject_or_primary_token_assigns_nothing() {
    let mut f = fixture();
    assert_eq!(
        assign_process_object_security(&f.pm, &mut f.tokens, 0xdead, None),
        Err(nt_process::STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        assign_thread_object_security(&f.pm, &mut f.tokens, 0xdead),
        Err(nt_process::STATUS_INVALID_HANDLE)
    );
    f.pm.replace_process_primary_token(f.user, None).unwrap();
    let before = references(&f.tokens, &[f.user_token]);
    assert_eq!(
        assign_process_object_security(&f.pm, &mut f.tokens, f.user_thread, Some(f.user)),
        Err(STATUS_NO_TOKEN)
    );
    assert_eq!(
        assign_thread_object_security(&f.pm, &mut f.tokens, f.user),
        Err(STATUS_NO_TOKEN)
    );
    assert_eq!(references(&f.tokens, &[f.user_token]), before);
}
