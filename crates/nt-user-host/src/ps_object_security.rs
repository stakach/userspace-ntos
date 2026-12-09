//! Creator-subject descriptor assignment for new process and thread objects.
//!
//! PspCreateProcess and PspCreateThread insert their object with no explicit or parent
//! descriptor, so SeAssignSecurity builds it from the access state's subject. The descriptor is
//! assigned before the object is created, so the native owner can insert it without a rollback.

use alloc::vec::Vec;
use nt_process::{ProcessId, ProcessManager, ThreadId};
use nt_security::{
    CapturedSubjectContext, CapturedSubjectTokens, SecurityAssignmentAudit, SubjectClientIdentity,
    TokenStore,
};

/// The subject process has no primary token.
pub const STATUS_NO_TOKEN: u32 = 0xC000_007C;
/// The native owner has no audit-delivery path for a privilege decision.
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

type Assign = fn(&CapturedSubjectTokens<'_>, &mut SecurityAssignmentAudit) -> Result<Vec<u8>, u32>;

/// PspCreateProcess: the subject is the creating thread (its impersonation token, if any) with
/// the primary token of the parent when that parent is the initial System process, otherwise of
/// the creating thread's process.
pub fn assign_process_object_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    creator: ThreadId,
    parent: Option<ProcessId>,
) -> Result<Vec<u8>, u32> {
    let creator_process = pm
        .thread(creator)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?
        .process_id;
    let system = pm
        .initial_system_identity()
        .map(|identity| identity.process_id());
    let primary = match parent {
        Some(parent) if Some(parent) == system => parent,
        _ => creator_process,
    };
    assign_from_subject(
        pm,
        tokens,
        primary,
        Some(creator),
        nt_security::assign_process_security,
    )
}

/// PspCreateThread: the subject has no thread, so no impersonation token applies. It is the
/// primary token of the creating (current) process for a user thread, or of the target process
/// for a system thread.
pub fn assign_thread_object_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    subject_process: ProcessId,
) -> Result<Vec<u8>, u32> {
    assign_from_subject(
        pm,
        tokens,
        subject_process,
        None,
        nt_security::assign_thread_security,
    )
}

/// SeCaptureSubjectContextEx followed by SeAssignSecurity. The captured references are always
/// released, including when assignment fails.
fn assign_from_subject(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    process: ProcessId,
    thread: Option<ThreadId>,
    assign: Assign,
) -> Result<Vec<u8>, u32> {
    pm.process(process)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let primary = pm.process_primary_token(process).ok_or(STATUS_NO_TOKEN)?;
    let client = thread
        .and_then(|thread| pm.thread_impersonation(thread))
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
