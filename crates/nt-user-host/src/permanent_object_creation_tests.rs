use crate::native_caller_subject::admit_permanent_object_creation;
use crate::ps_bootstrap::{PsBootstrapParts, PsBootstrapState};
use nt_kernel_exec::{EventObjectOwner, EventObjectRegistry};
use nt_process::{native_handle::NativeHandleCaller, ImpersonationContext};
use nt_security::{AccessToken, SecurityImpersonationLevel, TokenType, STATUS_PRIVILEGE_NOT_HELD};
use nt_types::AccessMode;

const OBJ_PERMANENT: u32 = 0x10;

fn fixture(mode: AccessMode, primary: AccessToken) -> (PsBootstrapParts, NativeHandleCaller) {
    let mut parts = PsBootstrapState::try_new(0x1000, 0).unwrap().into_parts();
    let pid = parts.pm.create_process("event-client", None, None);
    let token = parts.token_store.insert(primary);
    parts
        .pm
        .replace_process_primary_token(pid, Some(token))
        .unwrap();
    let tid = parts.pm.create_thread(pid, 0x2000, 0, false).unwrap();
    let caller = parts
        .pm
        .capture_native_handle_caller(parts.pm.thread_lifetime(tid).unwrap(), mode)
        .unwrap();
    (parts, caller)
}

#[test]
fn denied_native_event_create_does_not_publish_an_anonymous_event() {
    let (mut parts, caller) = fixture(AccessMode::UserMode, AccessToken::user(7));
    let primary = parts
        .pm
        .process_primary_token(caller.original_thread().process_id())
        .unwrap();
    let mut events = EventObjectRegistry::new();
    let status =
        admit_permanent_object_creation(&parts.pm, &mut parts.token_store, caller, OBJ_PERMANENT);
    if status.is_ok() {
        events
            .create(
                EventObjectOwner::new(u64::from(caller.original_thread().process_id()), 1),
                41,
            )
            .unwrap();
    }
    assert_eq!(status, Err(STATUS_PRIVILEGE_NOT_HELD));
    assert_eq!(events.id_for_native(41), None);
    assert_eq!(parts.token_store.reference_count(primary), Some(1));
}

#[test]
fn effective_subject_and_caller_mode_govern_permanent_create() {
    for (mode, token, expected) in [
        (
            AccessMode::UserMode,
            AccessToken::user(7),
            Err(STATUS_PRIVILEGE_NOT_HELD),
        ),
        (AccessMode::UserMode, AccessToken::system(), Ok(())),
        (AccessMode::KernelMode, AccessToken::user(7), Ok(())),
    ] {
        let (mut parts, caller) = fixture(mode, token);
        let primary = parts
            .pm
            .process_primary_token(caller.original_thread().process_id())
            .unwrap();
        assert_eq!(
            admit_permanent_object_creation(
                &parts.pm,
                &mut parts.token_store,
                caller,
                OBJ_PERMANENT,
            ),
            expected
        );
        assert_eq!(parts.token_store.reference_count(primary), Some(1));
    }

    let (mut parts, caller) = fixture(AccessMode::UserMode, AccessToken::user(7));
    let primary = parts
        .pm
        .process_primary_token(caller.original_thread().process_id())
        .unwrap();
    assert_eq!(
        admit_permanent_object_creation(&parts.pm, &mut parts.token_store, caller, 0,),
        Ok(())
    );
    assert_eq!(parts.token_store.reference_count(primary), Some(1));

    let (mut parts, caller) = fixture(AccessMode::UserMode, AccessToken::system());
    let primary = parts
        .pm
        .process_primary_token(caller.original_thread().process_id())
        .unwrap();
    let client = parts.token_store.insert(
        AccessToken::user(7)
            .duplicate(
                TokenType::Impersonation,
                SecurityImpersonationLevel::Impersonation,
                false,
            )
            .unwrap(),
    );
    parts
        .pm
        .replace_thread_impersonation(
            caller.original_thread().thread_id(),
            Some(ImpersonationContext {
                token: client,
                copy_on_open: false,
                effective_only: false,
                level: SecurityImpersonationLevel::Impersonation,
            }),
        )
        .unwrap();
    assert_eq!(
        admit_permanent_object_creation(&parts.pm, &mut parts.token_store, caller, OBJ_PERMANENT,),
        Err(STATUS_PRIVILEGE_NOT_HELD)
    );
    assert_eq!(parts.token_store.reference_count(primary), Some(1));
    assert_eq!(parts.token_store.reference_count(client), Some(1));
}
