use super::*;
use crate::{AccessToken, GENERIC_READ, GENERIC_WRITE, STATUS_ACCESS_DENIED};
use NamedObjectType::*;

const EVENT_QUERY_STATE: u32 = QUERY_STATE;
const EVENT_MODIFY_STATE: u32 = MODIFY_STATE;
const EVENT_ALL_ACCESS: u32 = 0x001f_0003;

const USER: ProcessorMode = ProcessorMode::UserMode;
const DENIED: (u32, u32) = (STATUS_ACCESS_DENIED, 0);

fn primary(token: &AccessToken) -> CapturedSubjectTokens<'_> {
    CapturedSubjectTokens {
        primary: token,
        client: None,
        process_audit_id: 4,
    }
}

fn open(token: &AccessToken, descriptor: &[u8], desired: u32, mode: ProcessorMode) -> (u32, u32) {
    let result = authorize_named_object_open(Event, &primary(token), descriptor, desired, mode).unwrap();
    (result.status, result.granted_access)
}

#[test]
fn the_mappings_are_the_reactos_type_mappings() {
    let rights = |object: NamedObjectType| {
        let mapping = object.mapping();
        [
            mapping.generic_read,
            mapping.generic_write,
            mapping.generic_execute,
            mapping.generic_all,
        ]
    };
    for object in [Event, Timer, Semaphore, IoCompletion] {
        assert_eq!(
            rights(object),
            [0x0002_0001, 0x0002_0002, 0x0012_0000, 0x001f_0003]
        );
    }
    assert_eq!(
        rights(Mutant),
        [0x0002_0001, 0x0002_0000, 0x0012_0000, 0x001f_0001]
    );
    // `LpcpPortMapping` (`lpc/port.c:24`).
    assert_eq!(rights(Port), [0x0002_0001, 0x0001_0001, 0, 0x001f_0001]);
    // `ObpSymbolicLinkMapping` (`ob/obinit.c:38`): a link cannot be waited on.
    assert_eq!(
        rights(SymbolicLink),
        [0x0002_0001, 0x0002_0000, 0x0002_0001, 0x000f_0001]
    );
    // `MmpSectionMapping` (`mm/section.c`): a Section cannot be waited on.
    assert_eq!(
        rights(Section),
        [0x0002_0005, 0x0002_0002, 0x0002_0008, 0x000f_001f]
    );
}

#[test]
fn a_dos_devices_link_is_readable_by_every_user_and_owned_by_the_system() {
    // `ObpCreateDosDevicesDirectory` names one descriptor for \GLOBAL?? and \DosDevices.
    let system = AccessToken::system();
    let user = AccessToken::user(1001);
    const QUERY: u32 = 0x0001;
    const WRITE_DAC: u32 = 0x0004_0000;
    for protection_mode in [0, 1] {
        let creator = crate::dos_devices_security_descriptor(protection_mode).unwrap();
        let descriptor = assign_named_object_security(
            SymbolicLink,
            &primary(&system),
            Some(&creator),
            None,
            ProcessorMode::KernelMode,
            &mut SecurityAssignmentAudit::default(),
        )
        .unwrap();
        let open = |token, desired| {
            let result = authorize_named_object_open(
                SymbolicLink, &primary(token), &descriptor, desired, USER,
            )
            .unwrap();
            (result.status, result.granted_access)
        };
        assert_eq!(open(&user, GENERIC_READ), (0, 0x0002_0001));
        assert_eq!(open(&user, QUERY), (0, QUERY));
        assert_eq!(open(&user, WRITE_DAC), DENIED);
        assert_eq!(open(&system, MAXIMUM_ALLOWED), (0, 0x000f_0001));
    }
}

#[test]
fn a_creator_holds_its_mapped_request_and_maximum_allowed_is_every_right() {
    assert_eq!(IoCompletion.creator_access(GENERIC_WRITE), 0x0002_0002);
    assert_eq!(IoCompletion.creator_access(MAXIMUM_ALLOWED), 0x001f_0003);
    assert_eq!(Mutant.creator_access(GENERIC_ALL), 0x001f_0001);
    // Rights the type does not define are dropped.
    assert_eq!(Mutant.creator_access(0x0000_0003), 0x0001);
}

#[test]
fn a_system_created_event_grants_administrators_read_but_not_modify() {
    // SeSystemDefaultDacl: SYSTEM GENERIC_ALL; Administrators GENERIC_READ | GENERIC_EXECUTE.
    let system = AccessToken::system();
    let descriptor = assign_named_object_security(
        Event,
        &primary(&system),
        None,
        None,
        USER,
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap();
    assert_eq!(
        open(&system, &descriptor, MAXIMUM_ALLOWED, USER),
        (0, EVENT_ALL_ACCESS)
    );
    assert_eq!(
        open(&system, &descriptor, GENERIC_WRITE, USER),
        (0, 0x0002_0002)
    );

    let admin = AccessToken::admin(7);
    assert_eq!(
        open(&admin, &descriptor, GENERIC_READ, USER),
        (0, 0x0002_0001)
    );
    assert_eq!(
        open(&admin, &descriptor, EVENT_MODIFY_STATE, USER),
        DENIED
    );
    // Administrators own a SYSTEM-created object, which adds the implicit WRITE_DAC.
    assert_eq!(
        open(&admin, &descriptor, MAXIMUM_ALLOWED, USER),
        (0, 0x0016_0001)
    );

    let user = AccessToken::user(3);
    assert_eq!(open(&user, &descriptor, EVENT_QUERY_STATE, USER), DENIED);
    // A kernel-mode caller is not access checked.
    assert_eq!(
        open(&user, &descriptor, EVENT_MODIFY_STATE, ProcessorMode::KernelMode),
        (0, EVENT_MODIFY_STATE)
    );
}

#[test]
fn a_public_default_event_lets_every_user_wait_but_only_the_system_signal_it() {
    // `SepInitializationPhase1` gives `\Security\LSA_AUTHENTICATION_INITIALIZED` SePublicDefaultSd:
    // a service account waits on it before it registers with LSA, and LSASS sets it.
    let system = AccessToken::system();
    let public = crate::public_default_security_descriptor().unwrap();
    let descriptor = assign_named_object_security(
        Event,
        &primary(&system),
        Some(&public),
        None,
        ProcessorMode::KernelMode,
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap();
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let user = AccessToken::user(1001);
    assert_eq!(open(&user, &descriptor, SYNCHRONIZE, USER), (0, SYNCHRONIZE));
    assert_eq!(open(&user, &descriptor, EVENT_MODIFY_STATE, USER), DENIED);
    assert_eq!(
        open(&system, &descriptor, EVENT_MODIFY_STATE, USER),
        (0, EVENT_MODIFY_STATE)
    );
}
