use super::*;
use nt_process::ProcessId;
use nt_security::{
    security_descriptor_bytes_for_access, AccessToken, SecurityImpersonationLevel, Sid, TokenType,
};
use nt_types::AccessMode;

struct Fixture {
    pm: ProcessManager,
    tokens: TokenStore,
    thread: ThreadId,
    primary: TokenId,
}

fn fixture() -> Fixture {
    fixture_with(AccessToken::user(5))
}

fn fixture_with(caller_token: AccessToken) -> Fixture {
    let mut pm = ProcessManager::new();
    let mut tokens = TokenStore::new();
    let system: ProcessId = pm.create_process("System", None, None);
    let system_token = tokens.insert(AccessToken::system());
    pm.replace_process_primary_token(system, Some(system_token))
        .unwrap();
    let system_thread = pm.create_thread(system, 0x1000, 0, true).unwrap();
    pm.designate_initial_system(system, system_thread).unwrap();
    let process = pm.create_process("user.exe", Some(system), None);
    let primary = tokens.insert(caller_token);
    pm.replace_process_primary_token(process, Some(primary))
        .unwrap();
    let thread = pm.create_thread(process, 0x2000, 0, false).unwrap();
    Fixture {
        pm,
        tokens,
        thread,
        primary,
    }
}

fn caller(f: &Fixture, mode: AccessMode) -> NativeHandleCaller {
    let lifetime = f.pm.thread_lifetime(f.thread).unwrap();
    f.pm.capture_native_handle_caller(lifetime, mode).unwrap()
}

fn new_token(f: &mut Fixture) -> TokenId {
    f.tokens
        .duplicate(
            f.primary,
            TokenType::Primary,
            SecurityImpersonationLevel::Anonymous,
            false,
        )
        .unwrap()
}

fn owner(descriptor: &[u8]) -> Sid {
    security_descriptor_bytes_for_access(descriptor)
        .unwrap()
        .owner
        .unwrap()
}

#[test]
fn token_create_handle_security_privilege_uses_check_mode_not_handle_scope() {
    let mut f = fixture();
    let kernel_caller = caller(&f, AccessMode::KernelMode);
    let desired = nt_security::ACCESS_SYSTEM_SECURITY | nt_security::TOKEN_QUERY;
    assert_eq!(
        prepare_token_creation_handle_grant(
            &f.pm, &mut f.tokens, kernel_caller, desired, true,
        ),
        Err(nt_security::STATUS_PRIVILEGE_NOT_HELD),
    );
    assert_eq!(
        prepare_token_creation_handle_grant(
            &f.pm, &mut f.tokens, kernel_caller, desired, false,
        ),
        Ok(desired),
    );
    let user_caller = caller(&f, AccessMode::UserMode);
    assert_eq!(
        prepare_token_creation_handle_grant(
            &f.pm, &mut f.tokens, user_caller, desired, false,
        ),
        Err(nt_security::STATUS_PRIVILEGE_NOT_HELD),
    );

    let mut privileged = AccessToken::user(5);
    privileged.privileges.push(nt_security::TokenPrivilege {
        name: nt_security::SE_SECURITY,
        luid: nt_security::Luid::new(8),
        enabled: true,
        enabled_by_default: true,
    });
    let mut p = fixture_with(privileged);
    let caller = caller(&p, AccessMode::UserMode);
    assert_eq!(
        prepare_token_creation_handle_grant(
            &p.pm, &mut p.tokens, caller, desired, false,
        ),
        Ok(desired),
    );
}

#[test]
fn a_new_process_token_gets_the_creating_subject_defaults_and_references_are_released() {
    let mut f = fixture();
    let token = new_token(&mut f);
    let before = f.tokens.reference_count(f.primary);
    assign_sub_process_token_security(&f.pm, &mut f.tokens, f.thread, token).unwrap();
    let descriptor = f.tokens.object_security(token).expect("assigned");
    assert_eq!(owner(descriptor), AccessToken::user(5).owner);
    assert_eq!(f.tokens.reference_count(f.primary), before);
}

#[test]
fn a_token_service_assigns_the_explicit_creator_descriptor_as_the_caller() {
    let mut f = fixture();
    let token = new_token(&mut f);
    let user = f.tokens.get(f.primary).unwrap().clone();
    let creator = nt_security::impersonation_token_descriptor(&user, &user).unwrap();
    let before = f.tokens.reference_count(f.primary);
    let caller = caller(&f, AccessMode::UserMode);
    assign_inserted_token_security(&f.pm, &mut f.tokens, caller, false, token, Some(&creator))
        .unwrap();
    let descriptor = f.tokens.object_security(token).unwrap();
    assert_eq!(owner(descriptor), user.owner);
    let dacl = security_descriptor_bytes_for_access(descriptor)
        .unwrap()
        .dacl
        .unwrap();
    assert_eq!(dacl.aces.len(), 4);
    assert_eq!(dacl.aces[0].sid, user.user);
    assert_eq!(f.tokens.reference_count(f.primary), before);
}

#[test]
fn a_user_caller_cannot_assign_an_owner_it_does_not_hold() {
    let mut f = fixture();
    let token = new_token(&mut f);
    let foreign_owner = {
        let mut audit = SecurityAssignmentAudit::default();
        let system = AccessToken::system();
        let subject = nt_security::CapturedSubjectTokens {
            primary: &system,
            client: None,
            process_audit_id: 4,
        };
        nt_security::assign_token_security(&subject, None, ProcessorMode::KernelMode, &mut audit)
            .unwrap()
    };
    let caller = caller(&f, AccessMode::UserMode);
    assert!(assign_inserted_token_security(
        &f.pm,
        &mut f.tokens,
        caller,
        false,
        token,
        Some(&foreign_owner)
    )
    .is_err());
    assert_eq!(f.tokens.object_security(token), None);
}

#[test]
fn a_missing_token_or_creator_fails_without_a_descriptor() {
    let mut f = fixture();
    let token = new_token(&mut f);
    let missing = TokenId::from_raw(0xffff).unwrap();
    assert!(assign_sub_process_token_security(&f.pm, &mut f.tokens, f.thread, missing).is_err());
    assert!(assign_sub_process_token_security(&f.pm, &mut f.tokens, 0xffff, token).is_err());
    let caller = caller(&f, AccessMode::KernelMode);
    assert!(
        assign_inserted_token_security(&f.pm, &mut f.tokens, caller, false, missing, None).is_err()
    );
    assert_eq!(f.tokens.object_security(token), None);
}

/// Impersonate a client whose default owner differs from the caller's primary token.
fn impersonate(f: &mut Fixture) -> Sid {
    let mut client = AccessToken::user(6);
    client.token_type = TokenType::Impersonation;
    client.impersonation_level = SecurityImpersonationLevel::Impersonation;
    let owner = client.owner.clone();
    let client = f.tokens.insert(client);
    f.pm.replace_thread_impersonation(
        f.thread,
        Some(nt_process::ImpersonationContext {
            token: client,
            copy_on_open: false,
            effective_only: false,
            level: SecurityImpersonationLevel::Impersonation,
        }),
    )
    .unwrap();
    owner
}

#[test]
fn open_as_self_inserts_as_the_primary_token_not_the_impersonated_client() {
    let mut f = fixture();
    let client_owner = impersonate(&mut f);
    let primary_owner = f.tokens.get(f.primary).unwrap().owner.clone();
    assert_ne!(client_owner, primary_owner);
    let caller = caller(&f, AccessMode::UserMode);

    let impersonating = new_token(&mut f);
    assign_inserted_token_security(&f.pm, &mut f.tokens, caller, false, impersonating, None)
        .unwrap();
    assert_eq!(
        owner(f.tokens.object_security(impersonating).unwrap()),
        client_owner
    );

    let as_self = new_token(&mut f);
    let before = f.tokens.reference_count(f.primary);
    assign_inserted_token_security(&f.pm, &mut f.tokens, caller, true, as_self, None).unwrap();
    assert_eq!(
        owner(f.tokens.object_security(as_self).unwrap()),
        primary_owner
    );
    assert_eq!(f.tokens.reference_count(f.primary), before);
}

#[test]
fn a_granted_assignment_privilege_is_used_not_refused() {
    // SeRestorePrivilege lets a user caller assign SYSTEM's Administrators owner, as a named
    // section or directory creator may.
    let mut restorer = AccessToken::user(5);
    restorer.privileges.push(nt_security::TokenPrivilege {
        name: nt_security::SE_RESTORE,
        luid: nt_security::Luid::new(18),
        enabled: true,
        enabled_by_default: true,
    });
    let mut f = fixture_with(restorer);
    let token = new_token(&mut f);
    let creator = {
        let mut audit = SecurityAssignmentAudit::default();
        let system = AccessToken::system();
        let subject = nt_security::CapturedSubjectTokens {
            primary: &system,
            client: None,
            process_audit_id: 4,
        };
        nt_security::assign_token_security(&subject, None, ProcessorMode::KernelMode, &mut audit)
            .unwrap()
    };
    let caller = caller(&f, AccessMode::UserMode);
    assign_inserted_token_security(&f.pm, &mut f.tokens, caller, false, token, Some(&creator))
        .unwrap();
    assert_eq!(
        owner(f.tokens.object_security(token).unwrap()),
        Sid::administrators()
    );
}

const TOKEN_QUERY: u32 = 0x0008;

/// A token the SYSTEM-created defaults protect: only SYSTEM and Administrators may open it.
fn system_protected_token(f: &mut Fixture) -> TokenId {
    let token = new_token(f);
    let mut audit = SecurityAssignmentAudit::default();
    let system = AccessToken::system();
    let descriptor = nt_security::assign_token_security(
        &nt_security::CapturedSubjectTokens {
            primary: &system,
            client: None,
            process_audit_id: 4,
        },
        None,
        ProcessorMode::KernelMode,
        &mut audit,
    )
    .unwrap();
    f.tokens.insert_object_security(token, descriptor).unwrap();
    token
}

fn open(f: &mut Fixture, mode: AccessMode, as_self: bool, token: TokenId) -> (u32, u32) {
    let caller = caller(f, mode);
    let result =
        authorize_token_object_open(&f.pm, &mut f.tokens, caller, as_self, token, TOKEN_QUERY)
            .unwrap();
    (result.status, result.granted_access)
}

#[test]
fn a_token_open_is_checked_as_the_caller_at_its_previous_mode() {
    let mut f = fixture();
    let token = system_protected_token(&mut f);
    let before = f.tokens.reference_count(f.primary);
    assert_eq!(
        open(&mut f, AccessMode::UserMode, false, token),
        (0xC000_0022, 0)
    );
    assert_eq!(
        open(&mut f, AccessMode::KernelMode, false, token),
        (0, TOKEN_QUERY)
    );
    assert_eq!(f.tokens.reference_count(f.primary), before);

    let uninserted = new_token(&mut f);
    assert_eq!(
        open(&mut f, AccessMode::UserMode, false, uninserted),
        (0, TOKEN_QUERY)
    );
}

#[test]
fn open_as_self_checks_the_primary_token_instead_of_the_client() {
    // The caller impersonates SYSTEM, so only OpenAsSelf leaves it with its own user identity.
    let mut f = fixture();
    let token = system_protected_token(&mut f);
    let mut system = AccessToken::system();
    system.token_type = TokenType::Impersonation;
    system.impersonation_level = SecurityImpersonationLevel::Impersonation;
    let client = f.tokens.insert(system);
    f.pm.replace_thread_impersonation(
        f.thread,
        Some(nt_process::ImpersonationContext {
            token: client,
            copy_on_open: false,
            effective_only: false,
            level: SecurityImpersonationLevel::Impersonation,
        }),
    )
    .unwrap();
    assert_eq!(
        open(&mut f, AccessMode::UserMode, false, token),
        (0, TOKEN_QUERY)
    );
    assert_eq!(
        open(&mut f, AccessMode::UserMode, true, token),
        (0xC000_0022, 0)
    );
}

#[test]
fn opening_a_missing_token_fails() {
    let mut f = fixture();
    let caller = caller(&f, AccessMode::UserMode);
    let missing = TokenId::from_raw(0xffff).unwrap();
    assert!(
        authorize_token_object_open(&f.pm, &mut f.tokens, caller, false, missing, TOKEN_QUERY)
            .is_err()
    );
}
