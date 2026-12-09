//! Job object security. Job is a `SecurityRequired` type (ReactOS `ps/psmgr.c:411-443`):
//! `NtCreateJobObject`'s `ObInsertObject` assigns the descriptor from the caller's ObjectAttributes
//! descriptor, the parent directory of a named job, and the caller's defaults. `NtOpenJobObject`
//! and an OPENIF create of an existing job run `ObCheckObjectAccess` against it.

use crate::{
    AccessCheckResult, CapturedSubjectTokens, GenericMapping, ProcessorMode,
    SecurityAssignmentAudit,
};
use alloc::vec::Vec;

/// ReactOS `PspJobMapping` (`ps/job.c:44`).
pub const JOB_GENERIC_MAPPING: GenericMapping = GenericMapping {
    generic_read: READ_CONTROL | JOB_OBJECT_QUERY,
    generic_write: READ_CONTROL
        | JOB_OBJECT_ASSIGN_PROCESS
        | JOB_OBJECT_SET_ATTRIBUTES
        | JOB_OBJECT_TERMINATE,
    generic_execute: READ_CONTROL | SYNCHRONIZE,
    generic_all: JOB_OBJECT_ALL_ACCESS,
};

const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const JOB_OBJECT_ASSIGN_PROCESS: u32 = 0x0001;
const JOB_OBJECT_SET_ATTRIBUTES: u32 = 0x0002;
const JOB_OBJECT_QUERY: u32 = 0x0004;
const JOB_OBJECT_TERMINATE: u32 = 0x0008;
const JOB_OBJECT_ALL_ACCESS: u32 = 0x001f_001f;

/// `ObInsertObject`'s `SeAssignSecurity` for a new job: the explicit creator descriptor, the
/// parent directory's inheritable ACEs for a named job, and the subject's defaults.
pub fn assign_job_security(
    subject: &CapturedSubjectTokens<'_>,
    creator: Option<&[u8]>,
    parent: Option<&[u8]>,
    mode: ProcessorMode,
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    crate::object_security::assign(
        subject,
        creator,
        parent,
        mode,
        &JOB_GENERIC_MAPPING,
        false,
        audit,
    )
}

/// `ObCheckObjectAccess` of a job with stored `descriptor`; on success `granted_access` is the
/// handle's access.
pub fn authorize_job_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<AccessCheckResult, u32> {
    crate::object_security::authorize(
        subject,
        descriptor,
        desired_access,
        mode,
        &JOB_GENERIC_MAPPING,
    )
}

#[cfg(test)]
#[path = "job_object_security_tests.rs"]
mod tests;
