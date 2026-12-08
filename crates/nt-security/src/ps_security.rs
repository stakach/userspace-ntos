//! Process and thread object descriptor assignment (PspCreateProcess/PspCreateThread's
//! ObInsertObject). Object lifetime, handles and publication stay with the Process Manager.

use crate::{CapturedSubjectTokens, GenericMapping, ProcessorMode, SecurityAssignmentAudit};
use alloc::vec::Vec;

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

#[cfg(test)]
#[path = "ps_security_tests.rs"]
mod tests;
