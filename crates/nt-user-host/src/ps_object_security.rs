//! Process and thread object security subjects: creator-subject descriptor assignment for new
//! objects, and the calling thread's open-time access check of existing ones.
//!
//! PspCreateProcess and PspCreateThread insert their object with no explicit or parent
//! descriptor, so SeAssignSecurity builds it from the access state's subject. The descriptor is
//! assigned before the object is created, so the native owner can insert it without a rollback.

use crate::native_caller_subject::NativeCallerSubject;
use alloc::vec::Vec;
use nt_process::{native_handle::NativeHandleCaller, ProcessId, ProcessManager, ThreadId};
use nt_security::{
    AccessCheckResult, CapturedSubjectContext, CapturedSubjectTokens, SecurityAssignmentAudit,
    SubjectClientIdentity, TokenStore,
};

/// The subject process has no primary token.
pub const STATUS_NO_TOKEN: u32 = 0xC000_007C;
/// The native owner has no audit-delivery path for a privilege decision.
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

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

/// ObInsertObject's new Thread handle grant uses the current caller for the
/// privilege decision, independently of the target process's assigned descriptor.
pub fn prepare_thread_creation_handle_grant(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    desired_access: u32,
) -> Result<u32, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let grant = subject.resolve(tokens).and_then(|resolved| {
        nt_security::prepare_object_creation_grant(
            &resolved,
            desired_access,
            &nt_security::THREAD_GENERIC_MAPPING,
            subject.mode(),
            &mut None,
        )
    });
    subject.release(tokens)?;
    grant
}

/// SeCaptureSubjectContextEx followed by SeAssignSecurity. The captured references are always
/// released, including when assignment fails.
pub(crate) fn assign_from_subject(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    process: ProcessId,
    thread: Option<ThreadId>,
    assign: impl FnOnce(
        &CapturedSubjectTokens<'_>,
        &mut SecurityAssignmentAudit,
    ) -> Result<Vec<u8>, u32>,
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

/// NtCreateDebugObject's `ObInsertObject`: the calling thread's subject at its PreviousMode, with
/// the ObjectAttributes descriptor and, for a named object, its parent directory's descriptor.
pub fn assign_debug_object_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    creator: Option<&[u8]>,
    parent: Option<&[u8]>,
) -> Result<Vec<u8>, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let result = subject.resolve(tokens).and_then(|resolved| {
        nt_security::assign_debug_object_security(
            &resolved,
            creator,
            parent,
            subject.mode(),
            &mut SecurityAssignmentAudit::default(),
        )
    });
    subject.release(tokens)?;
    result
}

/// The `ObCheckObjectAccess` of `object` by an OPENIF create of its name or by
/// `DbgkOpenProcessDebugPort`, as the calling thread at its PreviousMode. The captured
/// references are always released.
pub fn authorize_debug_object_open(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    object: nt_process::dbgk::DebugObjectId,
    desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    let descriptor = pm
        .debug_object_security(object)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_debug_object_open(subject, descriptor, desired_access, mode)
    })
}

/// NtOpenProcess's ObCheckObjectAccess for `process`: the subject is the caller's original thread
/// (its impersonation token, if any) with its process's primary token, at the caller's
/// PreviousMode. The captured references are always released.
pub fn authorize_process_object_open(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    process: ProcessId,
    desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    let descriptor = pm
        .process_security(process)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_process_open(subject, descriptor, desired_access, mode)
    })
}

/// NtOpenThread's ObCheckObjectAccess for `thread`; see [`authorize_process_object_open`].
pub fn authorize_thread_object_open(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    thread: ThreadId,
    desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    let descriptor = pm
        .thread_security(thread)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_thread_open(subject, descriptor, desired_access, mode)
    })
}

/// NtCreateJobObject's `ObInsertObject`: the calling thread's subject at its PreviousMode, with
/// the ObjectAttributes descriptor and, for a named job, its parent directory's descriptor. A
/// privilege the assignment uses is part of its result, as for a named section.
pub fn assign_job_object_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    creator: Option<&[u8]>,
    parent: Option<&[u8]>,
) -> Result<Vec<u8>, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let result = subject.resolve(tokens).and_then(|resolved| {
        nt_security::assign_job_security(
            &resolved,
            creator,
            parent,
            subject.mode(),
            &mut SecurityAssignmentAudit::default(),
        )
    });
    subject.release(tokens)?;
    result
}

/// NtOpenJobObject's (and an OPENIF create's) `ObCheckObjectAccess` of `job` as the calling
/// thread at its PreviousMode. The captured references are always released.
pub fn authorize_job_object_open(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    job: nt_process::job::JobId,
    desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    let descriptor = pm
        .job_security(job)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_job_open(subject, descriptor, desired_access, mode)
    })
}

/// `ObInsertObject` of a new named object that is not `SecurityRequired`: the calling thread's subject at its
/// PreviousMode, with the ObjectAttributes descriptor and the parent directory's descriptor.
pub fn assign_named_object_security(
    object: nt_security::NamedObjectType,
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    creator: Option<&[u8]>,
    parent: &[u8],
) -> Result<Vec<u8>, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let result = subject.resolve(tokens).and_then(|resolved| {
        nt_security::assign_named_object_security(
            object,
            &resolved,
            creator,
            Some(parent),
            subject.mode(),
            &mut SecurityAssignmentAudit::default(),
        )
    });
    subject.release(tokens)?;
    result
}

/// The same assignment for a named object the kernel itself creates during initialization, as the
/// initial System thread, from the `creator` descriptor the kernel names for it, if any.
pub fn assign_system_named_object_security(
    object: nt_security::NamedObjectType,
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    creator: Option<&[u8]>,
    parent: &[u8],
) -> Result<Vec<u8>, u32> {
    let system = pm
        .initial_system_identity()
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    assign_from_subject(
        pm,
        tokens,
        system.process_id(),
        Some(system.thread_id()),
        |subject, audit| {
            nt_security::assign_named_object_security(
                object,
                subject,
                creator,
                Some(parent),
                nt_security::ProcessorMode::KernelMode,
                audit,
            )
        },
    )
}

/// `ObCheckObjectAccess` of an existing named object with stored `descriptor`, by its open
/// service or an OPENIF create, as the calling thread at its PreviousMode.
pub fn authorize_named_object_open(
    object: nt_security::NamedObjectType,
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    descriptor: &[u8],
    desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_named_object_open(object, subject, descriptor, desired_access, mode)
    })
}

/// A connect to a named port with stored `descriptor`: the port is referenced for `PORT_CONNECT`.
pub fn authorize_port_connect(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    descriptor: &[u8],
) -> Result<AccessCheckResult, u32> {
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_port_connect(subject, descriptor, mode)
    })
}

/// `ObDuplicateObject`'s re-check of a widened duplicate, as the calling thread's subject. The
/// subject capture is always released.
pub fn authorize_duplicate_object_widening<D: AsRef<[u8]>>(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    security: &nt_security::DuplicateSecurity<D>,
    target_access: u32,
) -> Result<AccessCheckResult, u32> {
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_duplicate_widening(subject, security, target_access, mode)
    })
}

/// `IopParseDevice`'s check of an open by absolute path, as the calling thread at its
/// PreviousMode. Returns the access the open carries on with.
pub fn authorize_device_open(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    descriptor: &[u8],
    target: nt_security::DeviceOpenTarget,
    desired_access: u32,
) -> Result<u32, u32> {
    authorize_open(pm, tokens, caller, |subject, mode| {
        nt_security::authorize_device_open(subject, descriptor, target, desired_access, mode)
    })
}

fn authorize_open<T>(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    check: impl FnOnce(&CapturedSubjectTokens<'_>, nt_security::ProcessorMode) -> Result<T, u32>,
) -> Result<T, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let result = subject
        .resolve(tokens)
        .and_then(|tokens| check(&tokens, subject.mode()));
    subject.release(tokens)?;
    result
}

#[cfg(test)]
#[path = "ps_object_security_tests.rs"]
mod tests;
