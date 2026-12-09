//! Process and thread object security: descriptor assignment (PspCreateProcess/PspCreateThread's
//! ObInsertObject) and the open-time access check (NtOpenProcess/NtOpenThread). Object lifetime,
//! handles and publication stay with the Process Manager.

use crate::{
    AccessCheckResult, CapturedSubjectTokens, GenericMapping, Luid, PrivilegeAdjustment,
    ProcessorMode, SecurityAssignmentAudit, ACCESS_SYSTEM_SECURITY, MAXIMUM_ALLOWED,
    STATUS_ACCESS_DENIED, STATUS_SUCCESS,
};
use alloc::vec::Vec;

/// SeDebugPrivilege's LUID.
const SE_DEBUG_PRIVILEGE: u32 = 20;

/// ReactOS PspProcessMapping.
pub const PROCESS_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: 0x0002_0410,
    generic_write: 0x0002_0beb,
    generic_execute: 0x0012_0000,
    generic_all: 0x001f_ffff,
};

/// ReactOS PspThreadMapping, including THREAD_SET_LIMITED_INFORMATION (write) and
/// THREAD_QUERY_LIMITED_INFORMATION (execute).
pub const THREAD_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: 0x0002_0048,
    generic_write: 0x0002_0437,
    generic_execute: 0x0012_0800,
    generic_all: 0x001f_ffff,
};

/// Assign a new process object's descriptor from its creator's retained subject. As in NT, there
/// is no explicit or parent descriptor: owner, group and DACL are the effective token's defaults,
/// and a token without a default DACL yields a descriptor without one. Native callers must deliver
/// the audit decisions and install the result before the process becomes visible.
pub fn assign_process_security(
    subject: &CapturedSubjectTokens<'_>,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    assign(subject, &PROCESS_GENERIC_MAPPING, audit)
}

/// Assign a new thread object's descriptor from its creator's retained subject; see
/// [`assign_process_security`].
pub fn assign_thread_security(
    subject: &CapturedSubjectTokens<'_>,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    assign(subject, &THREAD_GENERIC_MAPPING, audit)
}

fn assign(
    subject: &CapturedSubjectTokens<'_>,
    mapping: &GenericMapping,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    // SeAssignSecurity takes no processor mode; with no explicit descriptor there is no owner or
    // SACL privilege decision for a mode to select.
    crate::object_security::assign(
        subject,
        None,
        None,
        ProcessorMode::KernelMode,
        mapping,
        false,
        audit,
    )
}

/// NtOpenProcess's access decision for a resolved process with stored `descriptor`; see
/// [`authorize_thread_open`]. On success `granted_access` is the handle's access.
pub fn authorize_process_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    authorize_open(
        subject,
        descriptor,
        desired_access,
        mode,
        &PROCESS_GENERIC_MAPPING,
    )
}

/// NtOpenThread's access decision for a resolved thread with stored `descriptor`, as ReactOS
/// composes it (ps/thread.c NtOpenThread, ob/obhandle.c ObpIncrementHandleCount):
/// SeCreateAccessState maps generic rights; a caller whose effective token has SeDebugPrivilege
/// enabled (SeSinglePrivilegeCheck) is previously granted the request, or THREAD_ALL_ACCESS for
/// MAXIMUM_ALLOWED, and desires nothing more; ObCheckObjectAccess runs SeAccessCheck on the rest;
/// the handle keeps ValidAccessMask | ACCESS_SYSTEM_SECURITY of the grant.
pub fn authorize_thread_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    authorize_open(
        subject,
        descriptor,
        desired_access,
        mode,
        &THREAD_GENERIC_MAPPING,
    )
}

fn authorize_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    desired_access: u32,
    mode: ProcessorMode,
    mapping: &GenericMapping,
) -> Result<AccessCheckResult, u32> {
    // SeCreateAccessState: RemainingDesiredAccess is the generic-mapped request.
    let desired_access = mapping.map(desired_access);
    let mut debug = [PrivilegeAdjustment {
        luid: Luid::new(SE_DEBUG_PRIVILEGE),
        attributes: 0,
    }];
    let mut result = if subject.check_privileges(&mut debug, true, mode) {
        // PROCESS_ALL_ACCESS / THREAD_ALL_ACCESS are the mappings' GenericAll.
        let previously_granted = if desired_access & MAXIMUM_ALLOWED != 0 {
            mapping.generic_all
        } else {
            desired_access
        };
        // SeAccessCheck with nothing remaining: KernelMode grants first, otherwise only a
        // non-empty previous grant succeeds. Neither consults the descriptor.
        let status = if mode == ProcessorMode::KernelMode || previously_granted != 0 {
            STATUS_SUCCESS
        } else {
            STATUS_ACCESS_DENIED
        };
        AccessCheckResult {
            status,
            granted_access: if status == STATUS_SUCCESS {
                previously_granted
            } else {
                0
            },
            privileges_used: Vec::new(),
        }
    } else {
        crate::object_security::authorize(subject, descriptor, desired_access, mode, mapping)?
    };
    // ObpIncrementHandleCount: the handle's access is limited to the type's ValidAccessMask
    // (PROCESS_ALL_ACCESS / THREAD_ALL_ACCESS) plus ACCESS_SYSTEM_SECURITY.
    result.granted_access &= mapping.generic_all | ACCESS_SYSTEM_SECURITY;
    Ok(result)
}

#[cfg(test)]
#[path = "ps_security_tests.rs"]
mod tests;
