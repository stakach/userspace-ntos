use super::*;
use crate::{
    security_descriptor_bytes_for_access, AccessCheckResult, AccessToken, AceType,
    CapturedClientToken, NativeAcl, SecurityAssignmentAudit, SecurityImpersonationLevel, Sid,
    TokenType, ACCESS_SYSTEM_SECURITY, GENERIC_ALL, GENERIC_READ, MAXIMUM_ALLOWED, READ_CONTROL,
    STATUS_ACCESS_DENIED, STATUS_PRIVILEGE_NOT_HELD,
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

// NtOpenProcess/NtOpenThread: SeCreateAccessState, the SeDebugPrivilege bypass, then
// ObCheckObjectAccess -> SeAccessCheck and ObpIncrementHandleCount's ValidAccessMask.

const PROCESS_TERMINATE: u32 = 0x0001;
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const THREAD_TERMINATE: u32 = 0x0001;
const THREAD_GET_CONTEXT: u32 = 0x0008;
const THREAD_QUERY_INFORMATION: u32 = 0x0040;
const ALL_ACCESS: u32 = 0x001f_ffff;
const WRITE_DAC: u32 = 0x0004_0000;

fn with_debug(mut token: AccessToken, enabled: bool) -> AccessToken {
    for privilege in &mut token.privileges {
        if privilege.name == crate::SE_DEBUG {
            privilege.enabled = enabled;
        }
    }
    token
}

fn system_created(assign: Assign) -> Vec<u8> {
    let mut audit = SecurityAssignmentAudit::default();
    assign(&primary(&AccessToken::system()), &mut audit).unwrap()
}

type Assign = fn(&CapturedSubjectTokens<'_>, &mut SecurityAssignmentAudit) -> Result<Vec<u8>, u32>;
type Open =
    fn(&CapturedSubjectTokens<'_>, &[u8], u32, ProcessorMode) -> Result<AccessCheckResult, u32>;

fn open(open: Open, token: &AccessToken, descriptor: &[u8], desired: u32) -> (u32, u32) {
    let result = open(
        &primary(token),
        descriptor,
        desired,
        ProcessorMode::UserMode,
    )
    .unwrap();
    (result.status, result.granted_access)
}

const DENIED: (u32, u32) = (STATUS_ACCESS_DENIED, 0);

fn granted(access: u32) -> (u32, u32) {
    (0, access)
}

#[test]
fn enabled_debug_privilege_bypasses_the_dacl_but_not_a_zero_request() {
    // A DACL that grants nobody anything: only the SeDebugPrivilege bypass can open it.
    let mut locked = AccessToken::user(9);
    locked.default_dacl = Some(acl(&[]));
    let mut audit = SecurityAssignmentAudit::default();
    let descriptor = assign_process_security(&primary(&locked), &mut audit).unwrap();
    let system = AccessToken::system();
    let p = authorize_process_open;
    assert_eq!(
        open(p, &system, &descriptor, MAXIMUM_ALLOWED),
        granted(ALL_ACCESS)
    );
    assert_eq!(
        open(p, &system, &descriptor, PROCESS_TERMINATE | PROCESS_VM_READ),
        granted(PROCESS_TERMINATE | PROCESS_VM_READ)
    );
    // SeCreateAccessState maps generic rights before the bypass copies them.
    assert_eq!(
        open(p, &system, &descriptor, GENERIC_READ),
        granted(0x0002_0410)
    );
    // RemainingDesiredAccess 0 with nothing previously granted: SeAccessCheck denies.
    assert_eq!(open(p, &system, &descriptor, 0), DENIED);
    // Without the bypass the empty DACL denies even a SYSTEM-owned request.
    let disabled = with_debug(AccessToken::system(), false);
    assert_eq!(
        open(p, &disabled, &descriptor, PROCESS_QUERY_INFORMATION),
        DENIED
    );
}

#[test]
fn debug_bypass_keeps_system_security_and_drops_invalid_rights() {
    let descriptor = system_created(assign_process_security);
    let system = AccessToken::system();
    assert!(!system.has_privilege(crate::SE_SECURITY));
    let p = authorize_process_open;
    // PreviouslyGrantedAccess takes the request verbatim; ObpIncrementHandleCount keeps
    // ValidAccessMask | ACCESS_SYSTEM_SECURITY.
    assert_eq!(
        open(
            p,
            &system,
            &descriptor,
            ACCESS_SYSTEM_SECURITY | PROCESS_QUERY_INFORMATION
        ),
        granted(ACCESS_SYSTEM_SECURITY | PROCESS_QUERY_INFORMATION)
    );
    assert_eq!(
        open(
            p,
            &system,
            &descriptor,
            0x0040_0000 | PROCESS_QUERY_INFORMATION
        ),
        granted(PROCESS_QUERY_INFORMATION)
    );
    // MAXIMUM_ALLOWED takes PROCESS_ALL_ACCESS in place of the rest of the request.
    assert_eq!(
        open(
            p,
            &system,
            &descriptor,
            MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY
        ),
        granted(ALL_ACCESS)
    );
}

#[test]
fn administrator_with_disabled_debug_privilege_gets_dacl_and_owner_rights() {
    let descriptor = system_created(assign_process_security);
    let admin = with_debug(AccessToken::admin(7), false);
    assert!(admin.privileges.iter().any(|p| p.name == crate::SE_DEBUG));
    let p = authorize_process_open;
    assert_eq!(
        open(
            p,
            &admin,
            &descriptor,
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        ),
        granted(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
    );
    assert_eq!(open(p, &admin, &descriptor, PROCESS_TERMINATE), DENIED);
    // Admins ACE 0x120410 plus the owner's (Administrators) READ_CONTROL | WRITE_DAC.
    assert_eq!(
        open(p, &admin, &descriptor, MAXIMUM_ALLOWED),
        granted(0x0012_0410 | READ_CONTROL | WRITE_DAC)
    );
    assert_eq!(open(p, &admin, &descriptor, WRITE_DAC), granted(WRITE_DAC));
    assert_eq!(open(p, &admin, &descriptor, 0), DENIED);
    // SePrivilegePolicyCheck: ACCESS_SYSTEM_SECURITY needs SeSecurityPrivilege off the bypass.
    assert_eq!(
        open(p, &admin, &descriptor, ACCESS_SYSTEM_SECURITY),
        (STATUS_PRIVILEGE_NOT_HELD, 0)
    );
}

#[test]
fn administrator_with_enabled_debug_privilege_gets_all_access() {
    let descriptor = system_created(assign_process_security);
    let admin = with_debug(AccessToken::admin(7), true);
    let p = authorize_process_open;
    assert_eq!(
        open(p, &admin, &descriptor, MAXIMUM_ALLOWED),
        granted(ALL_ACCESS)
    );
    assert_eq!(
        open(p, &admin, &descriptor, PROCESS_TERMINATE),
        granted(PROCESS_TERMINATE)
    );
}

#[test]
fn plain_user_is_denied_a_system_process() {
    let descriptor = system_created(assign_process_security);
    let user = AccessToken::user(7);
    let p = authorize_process_open;
    assert_eq!(
        open(p, &user, &descriptor, PROCESS_QUERY_INFORMATION),
        DENIED
    );
    assert_eq!(open(p, &user, &descriptor, MAXIMUM_ALLOWED), DENIED);
}

#[test]
fn descriptor_without_dacl_grants_everything() {
    let user = AccessToken::user(3);
    let mut audit = SecurityAssignmentAudit::default();
    let process = assign_process_security(&primary(&user), &mut audit).unwrap();
    let thread = assign_thread_security(&primary(&user), &mut audit).unwrap();
    let other = AccessToken::user(4);
    for (open_fn, descriptor) in [
        (authorize_process_open as Open, &process),
        (authorize_thread_open as Open, &thread),
    ] {
        assert_eq!(
            open(open_fn, &other, descriptor, MAXIMUM_ALLOWED),
            granted(ALL_ACCESS)
        );
        assert_eq!(open(open_fn, &other, descriptor, 1), granted(1));
        assert_eq!(open(open_fn, &other, descriptor, 0), DENIED);
    }
}

#[test]
fn kernel_mode_is_granted_without_a_check() {
    let user = AccessToken::user(7);
    let system = AccessToken::system();
    for (open_fn, descriptor) in [
        (
            authorize_process_open as Open,
            system_created(assign_process_security),
        ),
        (
            authorize_thread_open as Open,
            system_created(assign_thread_security),
        ),
    ] {
        let kernel = |token, desired| {
            let result = open_fn(
                &primary(token),
                &descriptor,
                desired,
                ProcessorMode::KernelMode,
            )
            .unwrap();
            (result.status, result.granted_access)
        };
        assert_eq!(kernel(&user, 1), granted(1));
        assert_eq!(kernel(&user, MAXIMUM_ALLOWED), granted(ALL_ACCESS));
        // SeAccessCheck's KernelMode branch precedes its zero-access denial.
        assert_eq!(kernel(&user, 0), granted(0));
        assert_eq!(kernel(&system, 0), granted(0));
    }
}

#[test]
fn an_impersonating_caller_is_checked_as_its_client() {
    let descriptor = system_created(assign_process_security);
    let system = AccessToken::system();
    let user = AccessToken::user(7);
    let client_of = |token: &AccessToken, level| {
        let mut client = token.clone();
        client.token_type = TokenType::Impersonation;
        client.impersonation_level = level;
        client
    };
    let check = |primary: &AccessToken, client: &AccessToken, level, desired| {
        let subject = CapturedSubjectTokens {
            primary,
            client: Some(CapturedClientToken {
                token: client,
                level,
            }),
            process_audit_id: 4,
        };
        let result =
            authorize_process_open(&subject, &descriptor, desired, ProcessorMode::UserMode)
                .unwrap();
        (result.status, result.granted_access)
    };
    let level = SecurityImpersonationLevel::Impersonation;
    // A SYSTEM process impersonating a plain user has neither SeDebug nor a DACL grant.
    let user_client = client_of(&user, level);
    assert_eq!(
        check(&system, &user_client, level, PROCESS_QUERY_INFORMATION),
        DENIED
    );
    // A plain-user process impersonating SYSTEM uses the client's enabled SeDebugPrivilege.
    let system_client = client_of(&system, level);
    assert_eq!(
        check(&user, &system_client, level, MAXIMUM_ALLOWED),
        granted(ALL_ACCESS)
    );
    // An identification-level client neither holds privileges nor passes SeAccessCheck.
    let identification = SecurityImpersonationLevel::Identification;
    let identify = client_of(&system, identification);
    assert_eq!(
        check(&user, &identify, identification, PROCESS_QUERY_INFORMATION),
        (crate::STATUS_BAD_IMPERSONATION_LEVEL, 0)
    );
}

#[test]
fn thread_open_applies_the_thread_mapping_and_all_access() {
    let descriptor = system_created(assign_thread_security);
    let t = authorize_thread_open;
    let admin = with_debug(AccessToken::admin(7), false);
    assert_eq!(
        open(
            t,
            &admin,
            &descriptor,
            THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT
        ),
        granted(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT)
    );
    assert_eq!(open(t, &admin, &descriptor, THREAD_TERMINATE), DENIED);
    // Admins ACE 0x120848 plus the owner's READ_CONTROL | WRITE_DAC.
    assert_eq!(
        open(t, &admin, &descriptor, MAXIMUM_ALLOWED),
        granted(0x0012_0848 | READ_CONTROL | WRITE_DAC)
    );
    let debugger = with_debug(AccessToken::admin(7), true);
    assert_eq!(
        open(t, &debugger, &descriptor, MAXIMUM_ALLOWED),
        granted(ALL_ACCESS)
    );
    assert_eq!(
        open(t, &debugger, &descriptor, GENERIC_READ),
        granted(0x0002_0048)
    );
    assert_eq!(open(t, &debugger, &descriptor, 0), DENIED);
    let user = AccessToken::user(7);
    assert_eq!(
        open(t, &user, &descriptor, THREAD_QUERY_INFORMATION),
        DENIED
    );
}
