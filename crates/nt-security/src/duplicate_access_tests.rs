use super::*;
use crate::{
    assign_directory_security, assign_process_security, assign_section_security,
    assign_thread_security, AccessToken, SecurityAssignmentAudit, ACCESS_SYSTEM_SECURITY,
    GENERIC_READ, KEY_GENERIC_MAPPING, MAXIMUM_ALLOWED, PROCESS_GENERIC_MAPPING,
    STATUS_ACCESS_DENIED,
};
use alloc::vec::Vec;

const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const THREAD_TERMINATE: u32 = 0x0001;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const SYNCHRONIZE: u32 = 0x0010_0000;
const DENIED: (u32, u32) = (STATUS_ACCESS_DENIED, 0);

fn primary(token: &AccessToken) -> CapturedSubjectTokens<'_> {
    CapturedSubjectTokens {
        primary: token,
        client: None,
        process_audit_id: 4,
    }
}

fn with_debug(mut token: AccessToken) -> AccessToken {
    for privilege in &mut token.privileges {
        if privilege.name == crate::SE_DEBUG {
            privilege.enabled = true;
        }
    }
    token
}

type Assign = fn(&CapturedSubjectTokens<'_>, &mut SecurityAssignmentAudit) -> Result<Vec<u8>, u32>;

/// A descriptor SYSTEM assigned: SYSTEM GA; Administrators GR|GX|RC (ReactOS SeSystemDefaultDacl).
fn system_created(assign: Assign) -> Vec<u8> {
    assign(
        &primary(&AccessToken::system()),
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap()
}

fn system_created_named(
    assign: fn(
        &CapturedSubjectTokens<'_>,
        Option<&[u8]>,
        Option<&[u8]>,
        ProcessorMode,
        &mut SecurityAssignmentAudit,
    ) -> Result<Vec<u8>, u32>,
) -> Vec<u8> {
    let mut audit = SecurityAssignmentAudit::default();
    let system = AccessToken::system();
    assign(
        &primary(&system),
        None,
        None,
        ProcessorMode::UserMode,
        &mut audit,
    )
    .unwrap()
}

fn widen(
    token: &AccessToken,
    security: DuplicateSecurity<&[u8]>,
    target: u32,
    mode: ProcessorMode,
) -> (u32, u32) {
    let result = authorize_duplicate_widening(&primary(token), &security, target, mode).unwrap();
    (result.status, result.granted_access)
}

#[test]
fn process_target_access_is_generic_mapped_and_limited_to_the_valid_mask() {
    let descriptor = system_created(assign_process_security);
    let process = DuplicateSecurity::Process(descriptor.as_slice());
    let query = PROCESS_QUERY_INFORMATION;
    // RtlMapGenericMask through the type mapping, then ValidAccessMask | ACCESS_SYSTEM_SECURITY.
    let read = PROCESS_GENERIC_MAPPING.generic_read;
    assert_eq!(
        duplicate_access(&process, query, Some(GENERIC_READ)),
        DuplicateAccess {
            target: read,
            widened: read & !query != 0,
        }
    );
    // MAXIMUM_ALLOWED is not a valid process right, so asking for it alongside a held right
    // does not widen.
    assert_eq!(
        duplicate_access(&process, query, Some(MAXIMUM_ALLOWED | query)),
        DuplicateAccess {
            target: query,
            widened: false,
        }
    );
    assert_eq!(
        duplicate_access(&process, query, Some(ACCESS_SYSTEM_SECURITY | query)),
        DuplicateAccess {
            target: ACCESS_SYSTEM_SECURITY | query,
            widened: true,
        }
    );
    assert_eq!(
        duplicate_access(&process, query, Some(PROCESS_TERMINATE)),
        DuplicateAccess {
            target: PROCESS_TERMINATE,
            widened: true,
        }
    );
}

#[test]
fn same_access_keeps_the_source_access_and_never_widens() {
    let descriptor = system_created(assign_thread_security);
    for security in [
        DuplicateSecurity::Thread(descriptor.as_slice()),
        DuplicateSecurity::File,
        DuplicateSecurity::Key,
        DuplicateSecurity::Unassessed,
    ] {
        assert_eq!(
            duplicate_access(&security, THREAD_QUERY_INFORMATION, None),
            DuplicateAccess {
                target: THREAD_QUERY_INFORMATION,
                widened: false,
            }
        );
    }
}

#[test]
fn file_and_key_widening_compares_mapped_rights_but_stores_the_request() {
    let file = DuplicateSecurity::<&[u8]>::File;
    // A File handle may hold raw generic bits; FILE_READ_DATA is inside GENERIC_READ.
    let source = GENERIC_READ | SYNCHRONIZE;
    assert_eq!(
        duplicate_access(&file, source, Some(FILE_READ_DATA)),
        DuplicateAccess {
            target: FILE_READ_DATA,
            widened: false,
        }
    );
    assert_eq!(
        duplicate_access(&file, source, Some(FILE_WRITE_DATA)),
        DuplicateAccess {
            target: FILE_WRITE_DATA,
            widened: true,
        }
    );
    assert_eq!(
        duplicate_access(&file, FILE_GENERIC_MAPPING.generic_read, Some(GENERIC_READ)),
        DuplicateAccess {
            target: GENERIC_READ,
            widened: false,
        }
    );
    let key_read = KEY_GENERIC_MAPPING.generic_read;
    assert_eq!(
        duplicate_access(
            &DuplicateSecurity::<&[u8]>::Key,
            key_read,
            Some(GENERIC_READ)
        ),
        DuplicateAccess {
            target: GENERIC_READ,
            widened: false,
        }
    );
}

#[test]
fn unassessed_types_keep_the_raw_request_and_report_widening() {
    let unassessed = DuplicateSecurity::<&[u8]>::Unassessed;
    assert_eq!(
        duplicate_access(&unassessed, 1, Some(3)),
        DuplicateAccess {
            target: 3,
            widened: true,
        }
    );
    assert_eq!(
        duplicate_access(&unassessed, 3, Some(1)),
        DuplicateAccess {
            target: 1,
            widened: false,
        }
    );
}

#[test]
fn widened_process_and_thread_duplicates_check_the_descriptor_without_a_debug_bypass() {
    // ObCheckObjectAccess is a plain SeAccessCheck: SeDebugPrivilege is a PsOpen* bypass only.
    let admin = with_debug(AccessToken::admin(7));
    let process = system_created(assign_process_security);
    let process = DuplicateSecurity::Process(process.as_slice());
    let mode = ProcessorMode::UserMode;
    let read = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
    assert_eq!(widen(&admin, process, read, mode), (0, read));
    assert_eq!(widen(&admin, process, PROCESS_TERMINATE, mode), DENIED);
    assert_eq!(
        widen(&AccessToken::system(), process, PROCESS_TERMINATE, mode),
        (0, PROCESS_TERMINATE)
    );
    assert_eq!(
        widen(
            &admin,
            process,
            PROCESS_TERMINATE,
            ProcessorMode::KernelMode
        ),
        (0, PROCESS_TERMINATE)
    );

    let thread = system_created(assign_thread_security);
    let thread = DuplicateSecurity::Thread(thread.as_slice());
    assert_eq!(
        widen(&admin, thread, THREAD_QUERY_INFORMATION, mode),
        (0, THREAD_QUERY_INFORMATION)
    );
    assert_eq!(widen(&admin, thread, THREAD_TERMINATE, mode), DENIED);
}

#[test]
fn widened_section_and_directory_duplicates_check_their_stored_descriptors() {
    let admin = AccessToken::admin(7);
    let mode = ProcessorMode::UserMode;
    let section = system_created_named(assign_section_security);
    let section = DuplicateSecurity::Section(section.as_slice());
    // SECTION_QUERY | SECTION_MAP_READ are in GENERIC_READ; SECTION_EXTEND_SIZE is not.
    assert_eq!(widen(&admin, section, 0x0005, mode), (0, 0x0005));
    assert_eq!(widen(&admin, section, 0x0010, mode), DENIED);

    let directory = system_created_named(assign_directory_security);
    let directory = DuplicateSecurity::Directory(directory.as_slice());
    // DIRECTORY_QUERY is read; DIRECTORY_CREATE_OBJECT is write.
    assert_eq!(widen(&admin, directory, 0x0001, mode), (0, 0x0001));
    assert_eq!(widen(&admin, directory, 0x0004, mode), DENIED);
}

#[test]
fn widened_file_and_key_duplicates_are_refused_in_either_mode() {
    // A private SecurityProcedure gets no access state, so even kernel callers are refused.
    let system = AccessToken::system();
    for security in [DuplicateSecurity::File, DuplicateSecurity::Key] {
        for mode in [ProcessorMode::UserMode, ProcessorMode::KernelMode] {
            assert_eq!(widen(&system, security, FILE_WRITE_DATA, mode), DENIED);
        }
    }
}

#[test]
fn widened_unassessed_duplicates_are_not_checked() {
    let user = AccessToken::user(3);
    assert_eq!(
        widen(
            &user,
            DuplicateSecurity::Unassessed,
            0x001f_0003,
            ProcessorMode::UserMode
        ),
        (0, 0x001f_0003)
    );
}

#[test]
fn an_owned_copy_of_the_descriptor_decides_the_same_way() {
    let admin = AccessToken::admin(7);
    let descriptor = system_created(assign_process_security);
    let borrowed = DuplicateSecurity::Process(descriptor.as_slice());
    let owned = borrowed.map(<[u8]>::to_vec);
    for target in [PROCESS_QUERY_INFORMATION, PROCESS_TERMINATE] {
        let check = |security: &DuplicateSecurity<_>| {
            let result = authorize_duplicate_widening(
                &primary(&admin),
                security,
                target,
                ProcessorMode::UserMode,
            )
            .unwrap();
            (result.status, result.granted_access)
        };
        assert_eq!(check(&owned), check(&borrowed.map(<[u8]>::to_vec)));
        assert_eq!(
            check(&owned),
            widen(&admin, borrowed, target, ProcessorMode::UserMode)
        );
    }
}

#[test]
fn only_descriptor_types_need_the_callers_subject() {
    let descriptor = system_created(assign_process_security);
    let process = DuplicateSecurity::Process(descriptor.as_slice());
    assert!(duplicate_widening_without_subject(&process, PROCESS_TERMINATE).is_none());
    let outcome = |security: DuplicateSecurity<&[u8]>| {
        let result = duplicate_widening_without_subject(&security, FILE_WRITE_DATA).unwrap();
        (result.status, result.granted_access)
    };
    assert_eq!(outcome(DuplicateSecurity::File), DENIED);
    assert_eq!(outcome(DuplicateSecurity::Key), DENIED);
    assert_eq!(outcome(DuplicateSecurity::Unassessed), (0, FILE_WRITE_DATA));
}

#[test]
fn a_missing_descriptor_fails_only_when_it_is_needed() {
    let missing: DuplicateSecurity<Result<&[u8], u32>> =
        DuplicateSecurity::Thread(Err(0xC000_0008));
    // An unwidened duplicate never consults the descriptor.
    assert!(!duplicate_access(&missing, THREAD_QUERY_INFORMATION, None).widened);
    assert_eq!(missing.transpose().unwrap_err(), 0xC000_0008);
    let file: DuplicateSecurity<Result<&[u8], u32>> = DuplicateSecurity::File;
    assert!(matches!(file.transpose(), Ok(DuplicateSecurity::File)));
}

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;

fn system_token_descriptor() -> Vec<u8> {
    crate::assign_token_security(
        &primary(&AccessToken::system()),
        None,
        ProcessorMode::KernelMode,
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap()
}

#[test]
fn token_target_access_is_token_mapped_whether_or_not_it_was_inserted() {
    let descriptor = system_token_descriptor();
    for security in [
        DuplicateSecurity::Token(Some(descriptor.as_slice())),
        DuplicateSecurity::Token(None),
    ] {
        assert_eq!(
            duplicate_access(&security, TOKEN_QUERY, Some(GENERIC_READ)),
            DuplicateAccess {
                target: crate::TOKEN_READ,
                widened: true,
            }
        );
        // MAXIMUM_ALLOWED is outside the valid mask, as for every SeDefaultObjectMethod type.
        assert_eq!(
            duplicate_access(&security, TOKEN_QUERY, Some(MAXIMUM_ALLOWED | TOKEN_QUERY)),
            DuplicateAccess {
                target: TOKEN_QUERY,
                widened: false,
            }
        );
    }
}

#[test]
fn a_widened_token_duplicate_checks_its_descriptor_and_an_uninserted_token_is_granted() {
    let descriptor = system_token_descriptor();
    let inserted = DuplicateSecurity::Token(Some(descriptor.as_slice()));
    assert!(duplicate_widening_without_subject(&inserted, TOKEN_ADJUST_DEFAULT).is_none());
    let user = with_debug(AccessToken::user(3));
    assert_eq!(
        widen(
            &user,
            inserted,
            TOKEN_ADJUST_DEFAULT,
            ProcessorMode::UserMode
        ),
        DENIED
    );
    assert_eq!(
        widen(
            &AccessToken::system(),
            inserted,
            TOKEN_ADJUST_DEFAULT,
            ProcessorMode::UserMode
        ),
        (0, TOKEN_ADJUST_DEFAULT)
    );

    let uninserted = DuplicateSecurity::<&[u8]>::Token(None);
    let result = duplicate_widening_without_subject(&uninserted, TOKEN_ADJUST_DEFAULT).unwrap();
    assert_eq!(
        (result.status, result.granted_access),
        (0, TOKEN_ADJUST_DEFAULT)
    );
}

#[test]
fn a_failed_token_lookup_fails_only_when_needed_and_no_descriptor_is_not_a_failure() {
    let missing: DuplicateSecurity<Result<&[u8], u32>> =
        DuplicateSecurity::Token(Some(Err(0xC000_0008)));
    assert_eq!(missing.transpose().unwrap_err(), 0xC000_0008);
    let uninserted: DuplicateSecurity<Result<&[u8], u32>> = DuplicateSecurity::Token(None);
    assert!(matches!(
        uninserted.transpose(),
        Ok(DuplicateSecurity::Token(None))
    ));
}

const JOB_OBJECT_QUERY: u32 = 0x0004;
const JOB_OBJECT_TERMINATE: u32 = 0x0008;

fn system_job_descriptor() -> Vec<u8> {
    crate::assign_job_security(
        &primary(&AccessToken::system()),
        None,
        None,
        ProcessorMode::KernelMode,
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap()
}

#[test]
fn job_target_access_is_job_mapped_and_a_widened_job_duplicate_checks_its_descriptor() {
    let descriptor = system_job_descriptor();
    let job = DuplicateSecurity::Job(descriptor.as_slice());
    assert_eq!(
        duplicate_access(&job, JOB_OBJECT_QUERY, Some(GENERIC_READ)),
        DuplicateAccess {
            target: crate::JOB_GENERIC_MAPPING.generic_read,
            widened: true,
        }
    );
    assert!(duplicate_widening_without_subject(&job, JOB_OBJECT_TERMINATE).is_none());
    let user = with_debug(AccessToken::user(3));
    assert_eq!(
        widen(&user, job, JOB_OBJECT_TERMINATE, ProcessorMode::UserMode),
        DENIED
    );
    assert_eq!(
        widen(
            &AccessToken::system(),
            job,
            JOB_OBJECT_TERMINATE,
            ProcessorMode::UserMode
        ),
        (0, JOB_OBJECT_TERMINATE)
    );
    let missing: DuplicateSecurity<Result<&[u8], u32>> = DuplicateSecurity::Job(Err(0xC000_0008));
    assert_eq!(missing.transpose().unwrap_err(), 0xC000_0008);
}

const DEBUG_OBJECT_WAIT_STATE_CHANGE: u32 = 0x0001;
const DEBUG_OBJECT_ADD_REMOVE_PROCESS: u32 = 0x0002;

#[test]
fn debug_object_target_access_is_mapped_and_a_widened_duplicate_checks_its_descriptor() {
    let descriptor = crate::assign_debug_object_security(
        &primary(&AccessToken::system()),
        None,
        None,
        ProcessorMode::KernelMode,
        &mut SecurityAssignmentAudit::default(),
    )
    .unwrap();
    let debug = DuplicateSecurity::DebugObject(descriptor.as_slice());
    assert_eq!(
        duplicate_access(&debug, DEBUG_OBJECT_WAIT_STATE_CHANGE, Some(GENERIC_READ)),
        DuplicateAccess {
            target: crate::DEBUG_OBJECT_GENERIC_MAPPING.generic_read,
            widened: true,
        }
    );
    assert!(duplicate_widening_without_subject(&debug, DEBUG_OBJECT_ADD_REMOVE_PROCESS).is_none());
    let user = with_debug(AccessToken::user(3));
    assert_eq!(
        widen(
            &user,
            debug,
            DEBUG_OBJECT_ADD_REMOVE_PROCESS,
            ProcessorMode::UserMode
        ),
        DENIED
    );
    assert_eq!(
        widen(
            &AccessToken::system(),
            debug,
            DEBUG_OBJECT_ADD_REMOVE_PROCESS,
            ProcessorMode::UserMode
        ),
        (0, DEBUG_OBJECT_ADD_REMOVE_PROCESS)
    );
    let missing: DuplicateSecurity<Result<&[u8], u32>> =
        DuplicateSecurity::DebugObject(Err(0xC000_0008));
    assert_eq!(missing.transpose().unwrap_err(), 0xC000_0008);
}

#[test]
fn widened_event_duplicates_check_a_named_descriptor_and_grant_an_unnamed_event() {
    const EVENT_QUERY_STATE: u32 = 0x0001;
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    let admin = AccessToken::admin(7);
    let mode = ProcessorMode::UserMode;
    let descriptor = system_created_named(|subject, creator, parent, mode, audit| {
        crate::assign_named_object_security(
            crate::NamedObjectType::Event,
            subject,
            creator,
            parent,
            mode,
            audit,
        )
    });
    let named = DuplicateSecurity::Named(crate::NamedObjectType::Event, Some(descriptor.as_slice()));
    assert_eq!(
        duplicate_access(&named, EVENT_QUERY_STATE, Some(crate::GENERIC_WRITE)),
        DuplicateAccess {
            target: 0x0002_0002,
            widened: true,
        }
    );
    assert_eq!(widen(&admin, named, EVENT_QUERY_STATE, mode), (0, EVENT_QUERY_STATE));
    assert_eq!(widen(&admin, named, EVENT_MODIFY_STATE, mode), DENIED);
    assert!(duplicate_widening_without_subject(&named, EVENT_MODIFY_STATE).is_none());

    let unnamed = DuplicateSecurity::<&[u8]>::Named(crate::NamedObjectType::Event, None);
    assert_eq!(
        widen(&AccessToken::user(3), unnamed, EVENT_MODIFY_STATE, mode),
        (0, EVENT_MODIFY_STATE)
    );
    // A named Event whose descriptor cannot be found is an error, not an unnamed Event.
    let missing = DuplicateSecurity::<Result<&[u8], u32>>::Named(crate::NamedObjectType::Event, Some(Err(7)));
    assert_eq!(missing.transpose().unwrap_err(), 7);
}
