use super::*;
use nt_process::{native_handle::NativeHandleCaller, ImpersonationContext};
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

const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const ALL_ACCESS: u32 = 0x001f_ffff;

fn caller(f: &Fixture, thread: ThreadId, mode: nt_types::AccessMode) -> NativeHandleCaller {
    let lifetime = f.pm.thread_lifetime(thread).unwrap();
    f.pm.capture_native_handle_caller(lifetime, mode).unwrap()
}

/// Give the user process and its thread the descriptors the initial System thread assigns.
fn system_created_target(f: &mut Fixture) {
    let process =
        assign_process_object_security(&f.pm, &mut f.tokens, f.system_thread, Some(f.system))
            .unwrap();
    let thread = assign_thread_object_security(&f.pm, &mut f.tokens, f.system).unwrap();
    f.pm.insert_process_security(f.user, process).unwrap();
    f.pm.insert_thread_security(f.user_thread, thread).unwrap();
}

fn outcome(result: Result<nt_security::AccessCheckResult, u32>) -> (u32, u32) {
    let result = result.unwrap();
    (result.status, result.granted_access)
}

#[test]
fn open_checks_the_callers_subject_against_the_targets_descriptor() {
    let mut f = fixture();
    system_created_target(&mut f);
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, f.user_token]);
    let user_mode = nt_types::AccessMode::UserMode;
    let (target, target_thread) = (f.user, f.user_thread);

    // SYSTEM holds SeDebugPrivilege enabled.
    let system = caller(&f, f.system_thread, user_mode);
    let opened =
        authorize_process_object_open(&f.pm, &mut f.tokens, system, target, MAXIMUM_ALLOWED);
    assert_eq!(outcome(opened), (0, ALL_ACCESS));
    let opened =
        authorize_thread_object_open(&f.pm, &mut f.tokens, system, target_thread, MAXIMUM_ALLOWED);
    assert_eq!(outcome(opened), (0, ALL_ACCESS));

    // The user's own process now carries a SYSTEM-created DACL the user is not in.
    let user = caller(&f, f.user_thread, user_mode);
    let opened = authorize_process_object_open(
        &f.pm,
        &mut f.tokens,
        user,
        target,
        PROCESS_QUERY_INFORMATION,
    );
    assert_eq!(outcome(opened), (nt_security::STATUS_ACCESS_DENIED, 0));
    let opened = authorize_thread_object_open(
        &f.pm,
        &mut f.tokens,
        user,
        target_thread,
        THREAD_QUERY_INFORMATION,
    );
    assert_eq!(outcome(opened), (nt_security::STATUS_ACCESS_DENIED, 0));

    // The caller's PreviousMode selects SeAccessCheck's KernelMode grant.
    let kernel = caller(&f, f.user_thread, nt_types::AccessMode::KernelMode);
    let opened = authorize_process_object_open(
        &f.pm,
        &mut f.tokens,
        kernel,
        target,
        PROCESS_QUERY_INFORMATION,
    );
    assert_eq!(outcome(opened), (0, PROCESS_QUERY_INFORMATION));
    assert_eq!(references(&f.tokens, &[system_token, f.user_token]), before);
}

#[test]
fn an_impersonating_caller_opens_as_its_client() {
    let mut f = fixture();
    system_created_target(&mut f);
    let system_thread = f.system_thread;
    let (client, _) = impersonate(&mut f, system_thread);
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, client]);
    let system = caller(&f, system_thread, nt_types::AccessMode::UserMode);
    let opened = authorize_process_object_open(
        &f.pm,
        &mut f.tokens,
        system,
        f.user,
        PROCESS_QUERY_INFORMATION,
    );
    assert_eq!(outcome(opened), (nt_security::STATUS_ACCESS_DENIED, 0));
    assert_eq!(references(&f.tokens, &[system_token, client]), before);
}

#[test]
fn a_missing_target_is_not_authorized() {
    let mut f = fixture();
    let before = references(&f.tokens, &[f.user_token]);
    let user = caller(&f, f.user_thread, nt_types::AccessMode::UserMode);
    assert_eq!(
        authorize_process_object_open(&f.pm, &mut f.tokens, user, 0xdead, MAXIMUM_ALLOWED),
        Err(nt_process::STATUS_INVALID_HANDLE)
    );
    assert_eq!(
        authorize_thread_object_open(&f.pm, &mut f.tokens, user, 0xdead, MAXIMUM_ALLOWED),
        Err(nt_process::STATUS_INVALID_HANDLE)
    );
    assert_eq!(references(&f.tokens, &[f.user_token]), before);
}

const DEBUG_OBJECT_WAIT_STATE_CHANGE: u32 = 0x0001;
const DEBUG_OBJECT_ALL_ACCESS: u32 = 0x001f_000f;

#[test]
fn a_debug_object_is_assigned_as_its_creator_and_opened_against_that_descriptor() {
    let mut f = fixture();
    let user_mode = nt_types::AccessMode::UserMode;
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, f.user_token]);
    let system = caller(&f, f.system_thread, user_mode);
    let descriptor =
        assign_debug_object_security(&f.pm, &mut f.tokens, system, None, None).unwrap();
    assert_eq!(shape(&descriptor), system_defaults());
    let object = f.pm.create_debug_object(0).unwrap();
    f.pm.insert_debug_object_security(object, descriptor)
        .unwrap();

    let opened = authorize_debug_object_open(&f.pm, &mut f.tokens, system, object, MAXIMUM_ALLOWED);
    assert_eq!(outcome(opened), (0, DEBUG_OBJECT_ALL_ACCESS));
    let user = caller(&f, f.user_thread, user_mode);
    let opened = authorize_debug_object_open(
        &f.pm,
        &mut f.tokens,
        user,
        object,
        DEBUG_OBJECT_WAIT_STATE_CHANGE,
    );
    assert_eq!(outcome(opened), (0xC000_0022, 0));
    // A kernel-mode caller is not access checked.
    let kernel = caller(&f, f.user_thread, nt_types::AccessMode::KernelMode);
    let opened = authorize_debug_object_open(
        &f.pm,
        &mut f.tokens,
        kernel,
        object,
        DEBUG_OBJECT_WAIT_STATE_CHANGE,
    );
    assert_eq!(outcome(opened), (0, DEBUG_OBJECT_WAIT_STATE_CHANGE));
    assert_eq!(references(&f.tokens, &[system_token, f.user_token]), before);
}

#[test]
fn a_debug_object_without_a_descriptor_cannot_be_opened() {
    let mut f = fixture();
    let object = f.pm.create_debug_object(0).unwrap();
    let user = caller(&f, f.user_thread, nt_types::AccessMode::UserMode);
    assert!(authorize_debug_object_open(
        &f.pm,
        &mut f.tokens,
        user,
        object,
        DEBUG_OBJECT_WAIT_STATE_CHANGE
    )
    .is_err());
}

#[test]
fn a_widened_duplicate_is_checked_as_the_calling_subject() {
    let mut f = fixture();
    system_created_target(&mut f);
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, f.user_token]);
    let descriptor = f.pm.process_security(f.user).unwrap().to_vec();
    let process = nt_security::DuplicateSecurity::Process(descriptor.as_slice());
    let user_mode = nt_types::AccessMode::UserMode;

    // SYSTEM is granted by the descriptor's SYSTEM ACE.
    let system = caller(&f, f.system_thread, user_mode);
    let widened = authorize_duplicate_object_widening(
        &f.pm,
        &mut f.tokens,
        system,
        &process,
        PROCESS_QUERY_INFORMATION,
    );
    assert_eq!(outcome(widened), (0, PROCESS_QUERY_INFORMATION));

    // The user is not in the SYSTEM-created DACL.
    let user = caller(&f, f.user_thread, user_mode);
    let widened = authorize_duplicate_object_widening(
        &f.pm,
        &mut f.tokens,
        user,
        &process,
        PROCESS_QUERY_INFORMATION,
    );
    assert_eq!(outcome(widened), (nt_security::STATUS_ACCESS_DENIED, 0));

    let kernel = caller(&f, f.user_thread, nt_types::AccessMode::KernelMode);
    let widened = authorize_duplicate_object_widening(
        &f.pm,
        &mut f.tokens,
        kernel,
        &process,
        PROCESS_QUERY_INFORMATION,
    );
    assert_eq!(outcome(widened), (0, PROCESS_QUERY_INFORMATION));
    assert_eq!(references(&f.tokens, &[system_token, f.user_token]), before);
}

const JOB_OBJECT_QUERY: u32 = 0x0004;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001f_001f;

#[test]
fn a_job_is_assigned_as_its_creator_and_opened_against_that_descriptor() {
    let mut f = fixture();
    let user_mode = nt_types::AccessMode::UserMode;
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, f.user_token]);
    let system = caller(&f, f.system_thread, user_mode);
    let descriptor = assign_job_object_security(&f.pm, &mut f.tokens, system, None, None).unwrap();
    assert_eq!(shape(&descriptor), system_defaults());
    let job = f.pm.create_job(0).unwrap();
    f.pm.insert_job_security(job, descriptor).unwrap();

    let opened = authorize_job_object_open(&f.pm, &mut f.tokens, system, job, MAXIMUM_ALLOWED);
    assert_eq!(outcome(opened), (0, JOB_OBJECT_ALL_ACCESS));
    let user = caller(&f, f.user_thread, user_mode);
    let opened = authorize_job_object_open(&f.pm, &mut f.tokens, user, job, JOB_OBJECT_QUERY);
    assert_eq!(outcome(opened), (0xC000_0022, 0));
    // A kernel-mode caller is not access checked.
    let kernel = caller(&f, f.user_thread, nt_types::AccessMode::KernelMode);
    let opened = authorize_job_object_open(&f.pm, &mut f.tokens, kernel, job, JOB_OBJECT_QUERY);
    assert_eq!(outcome(opened), (0, JOB_OBJECT_QUERY));
    assert_eq!(references(&f.tokens, &[system_token, f.user_token]), before);
}

#[test]
fn a_job_without_a_descriptor_cannot_be_opened() {
    let mut f = fixture();
    let job = f.pm.create_job(0).unwrap();
    let user = caller(&f, f.user_thread, nt_types::AccessMode::UserMode);
    assert!(authorize_job_object_open(&f.pm, &mut f.tokens, user, job, JOB_OBJECT_QUERY).is_err());
}

#[test]
fn new_thread_grant_maps_and_masks_the_request_without_reopening_the_object() {
    let mut f = fixture();
    let creator = caller(&f, f.user_thread, nt_types::AccessMode::KernelMode);
    let before = references(&f.tokens, &[f.user_token]);
    for (desired, expected) in [
        (0, 0),
        (THREAD_QUERY_INFORMATION, THREAD_QUERY_INFORMATION),
        (nt_security::GENERIC_READ, nt_security::THREAD_GENERIC_MAPPING.generic_read),
        (nt_security::GENERIC_EXECUTE, nt_security::THREAD_GENERIC_MAPPING.generic_execute),
        (MAXIMUM_ALLOWED, ALL_ACCESS),
        (0x0800_0000, 0),
        (0x0800_0000 | THREAD_QUERY_INFORMATION, THREAD_QUERY_INFORMATION),
        (nt_security::ACCESS_SYSTEM_SECURITY | THREAD_QUERY_INFORMATION,
            nt_security::ACCESS_SYSTEM_SECURITY | THREAD_QUERY_INFORMATION),
    ] {
        assert_eq!(prepare_thread_creation_handle_grant(&f.pm, &mut f.tokens, creator, desired), Ok(expected));
        assert_eq!(references(&f.tokens, &[f.user_token]), before);
    }
}

#[test]
fn new_thread_grant_checks_security_privilege_in_exact_creator_mode() {
    let mut f = fixture();
    let creator = caller(&f, f.user_thread, nt_types::AccessMode::UserMode);
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[f.user_token, system_token]);
    // The target System token cannot supply the current creator's privilege.
    assert_eq!(prepare_thread_creation_handle_grant(&f.pm, &mut f.tokens, creator,
        nt_security::ACCESS_SYSTEM_SECURITY), Err(nt_security::STATUS_PRIVILEGE_NOT_HELD));
    assert_eq!(prepare_thread_creation_handle_grant(&f.pm, &mut f.tokens, creator,
        THREAD_QUERY_INFORMATION), Ok(THREAD_QUERY_INFORMATION));
    assert_eq!(references(&f.tokens, &[f.user_token, system_token]), before);
}

const NAMED_EVENT: nt_security::NamedObjectType = nt_security::NamedObjectType::Event;

#[test]
fn a_named_event_is_assigned_from_its_caller_and_parent_and_opened_against_that_descriptor() {
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const EVENT_ALL_ACCESS: u32 = 0x001f_0003;
    let mut f = fixture();
    let user_mode = nt_types::AccessMode::UserMode;
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let before = references(&f.tokens, &[system_token, f.user_token]);
    let system = caller(&f, f.system_thread, user_mode);
    let parent = {
        let subject = nt_security::CapturedSubjectTokens {
            primary: f.tokens.get(system_token).unwrap(),
            client: None,
            process_audit_id: 0,
        };
        nt_security::assign_directory_security(
            &subject,
            None,
            None,
            nt_security::ProcessorMode::KernelMode,
            &mut Default::default(),
        )
        .unwrap()
    };
    let descriptor =
        assign_named_object_security(NAMED_EVENT, &f.pm, &mut f.tokens, system, None, &parent).unwrap();
    assert_eq!(shape(&descriptor), system_defaults());
    assert_eq!(
        assign_system_named_object_security(NAMED_EVENT, &f.pm, &mut f.tokens, None, &parent).unwrap(),
        descriptor
    );

    let opened =
        authorize_named_object_open(NAMED_EVENT, &f.pm, &mut f.tokens, system, &descriptor, MAXIMUM_ALLOWED);
    assert_eq!(outcome(opened), (0, EVENT_ALL_ACCESS));
    let user = caller(&f, f.user_thread, user_mode);
    let opened =
        authorize_named_object_open(NAMED_EVENT, &f.pm, &mut f.tokens, user, &descriptor, EVENT_MODIFY_STATE);
    assert_eq!(outcome(opened), (0xC000_0022, 0));
    let kernel = caller(&f, f.user_thread, nt_types::AccessMode::KernelMode);
    let opened =
        authorize_named_object_open(NAMED_EVENT, &f.pm, &mut f.tokens, kernel, &descriptor, EVENT_MODIFY_STATE);
    assert_eq!(outcome(opened), (0, EVENT_MODIFY_STATE));
    let public = nt_security::public_default_security_descriptor().unwrap();
    let waitable =
        assign_system_named_object_security(NAMED_EVENT, &f.pm, &mut f.tokens, Some(&public), &parent).unwrap();
    let opened = authorize_named_object_open(NAMED_EVENT, &f.pm, &mut f.tokens, user, &waitable, 0x0010_0000);
    assert_eq!(outcome(opened), (0, 0x0010_0000));
    // An explicit creator descriptor replaces the defaults: the user is the owner it names.
    let own = assign_named_object_security(NAMED_EVENT, &f.pm, &mut f.tokens, user, None, &parent).unwrap();
    let explicit =
        assign_named_object_security(NAMED_EVENT, &f.pm, &mut f.tokens, user, Some(&own), &parent).unwrap();
    assert_eq!(shape(&explicit).0, shape(&own).0);
    assert_eq!(references(&f.tokens, &[system_token, f.user_token]), before);
}

#[test]
fn a_device_open_is_checked_as_the_effective_caller_and_releases_the_subject() {
    let mut f = fixture();
    let descriptor = nt_security::assign_device_security(
        &CapturedSubjectTokens {
            primary: &AccessToken::system(),
            client: None,
            process_audit_id: 0,
        },
        &nt_security::default_device_security_descriptor(0x07, 0, true).unwrap(), // FILE_DEVICE_DISK
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap();
    let target = nt_security::DeviceOpenTarget {
        device_type: 0x07,
        characteristics: 0,
        device_itself: true,
    };
    let system_token = f.pm.process_primary_token(f.system).unwrap();
    let ids = [system_token, f.user_token];
    let before = references(&f.tokens, &ids);
    let mut open = |thread: ThreadId, mode| {
        let caller = f
            .pm
            .capture_native_handle_caller(f.pm.thread_lifetime(thread).unwrap(), mode)
            .unwrap();
        authorize_device_open(&f.pm, &mut f.tokens, caller, &descriptor, target, 0x8000_0000)
    };
    assert_eq!(open(f.system_thread, nt_types::AccessMode::UserMode), Ok(0x0012_0089));
    assert_eq!(open(f.user_thread, nt_types::AccessMode::UserMode), Err(0xC000_0022));
    assert_eq!(open(f.user_thread, nt_types::AccessMode::KernelMode), Ok(0x8000_0000));
    assert_eq!(references(&f.tokens, &ids), before);
}
