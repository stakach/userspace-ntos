//! Creator-subject descriptor assignment for new process and thread objects.
//!
//! PspCreateProcess and PspCreateThread insert their object with no explicit or parent
//! descriptor, so SeAssignSecurity builds it from the creator's subject: the creating thread's
//! impersonation token if it impersonates, else its process's primary token. The descriptor is
//! assigned before the object exists, so the native owner can insert it without a rollback step.

use alloc::vec::Vec;
use nt_process::{ProcessManager, ThreadId};
use nt_security::{
    CapturedSubjectContext, CapturedSubjectTokens, SecurityAssignmentAudit, SubjectClientIdentity,
    TokenStore,
};

/// The creator's process has no primary token to supply a subject.
pub const STATUS_NO_TOKEN: u32 = 0xC000_007C;
/// The native owner has no audit-delivery path for a privilege decision.
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

type Assign = fn(&CapturedSubjectTokens<'_>, &mut SecurityAssignmentAudit) -> Result<Vec<u8>, u32>;

/// Assign a new process object's descriptor from the subject of the `creator` thread.
pub fn assign_process_object_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    creator: ThreadId,
) -> Result<Vec<u8>, u32> {
    assign_from_creator(pm, tokens, creator, nt_security::assign_process_security)
}

/// Assign a new thread object's descriptor from the subject of the `creator` thread.
pub fn assign_thread_object_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    creator: ThreadId,
) -> Result<Vec<u8>, u32> {
    assign_from_creator(pm, tokens, creator, nt_security::assign_thread_security)
}

fn assign_from_creator(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    creator: ThreadId,
    assign: Assign,
) -> Result<Vec<u8>, u32> {
    let process = pm
        .thread(creator)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?
        .process_id;
    let primary = pm.process_primary_token(process).ok_or(STATUS_NO_TOKEN)?;
    let client = pm
        .thread_impersonation(creator)
        .map(|context| SubjectClientIdentity {
            token: context.token,
            level: context.level,
        });
    let mut subject = CapturedSubjectContext::capture(tokens, primary, client, u64::from(process))?;
    let result = subject.resolve(tokens).and_then(|subject| {
        let mut audit = SecurityAssignmentAudit::default();
        let descriptor = assign(&subject, &mut audit)?;
        if audit != SecurityAssignmentAudit::default() {
            return Err(STATUS_NOT_SUPPORTED);
        }
        Ok(descriptor)
    });
    subject.release(tokens)?;
    result
}

#[cfg(test)]
#[path = "ps_object_security_tests.rs"]
mod tests;
