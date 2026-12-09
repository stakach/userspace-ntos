//! Token object descriptors as `ObInsertObject` assigns them: the inserting thread's subject
//! (its impersonation token, if any, over its process's primary token), or an explicit creator
//! descriptor. A token that is never inserted keeps no descriptor.

use crate::native_caller_subject::NativeCallerSubject;
use crate::ps_object_security::assign_from_subject;
use nt_process::{native_handle::NativeHandleCaller, ProcessManager, ThreadId};
use nt_security::{AccessCheckResult, ProcessorMode, SecurityAssignmentAudit, TokenId, TokenStore};

/// A token service's `ObInsertObject` (NtCreateToken, NtDuplicateToken, NtFilterToken, copied
/// thread tokens): the calling subject at the caller's PreviousMode, with `creator` from the
/// caller's ObjectAttributes or the service's own explicit descriptor. Installs the descriptor
/// before any handle publishes the token. `as_self` disables the caller's impersonation for the
/// insertion, as `NtOpenThreadTokenEx` does for `OpenAsSelf`.
pub fn assign_inserted_token_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    as_self: bool,
    token: TokenId,
    creator: Option<&[u8]>,
) -> Result<(), u32> {
    let mut subject = capture(pm, tokens, caller, as_self)?;
    // A privilege decision of the assignment (SeSecurityPrivilege for an explicit SACL,
    // SeRestorePrivilege for a foreign owner) is part of SeAssignSecurityEx's result, as for a
    // named section or directory; it is not a reason to refuse the insertion.
    let descriptor = subject.resolve(tokens).and_then(|resolved| {
        nt_security::assign_token_security(
            &resolved,
            creator,
            subject.mode(),
            &mut SecurityAssignmentAudit::default(),
        )
    });
    subject.release(tokens)?;
    tokens.insert_object_security(token, descriptor?)
}

/// `SeSubProcessToken`'s `ObInsertObject` of a new process's primary token: the creating thread's
/// subject, with no explicit descriptor and so no processor-mode decision.
pub fn assign_sub_process_token_security(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    creator: ThreadId,
    token: TokenId,
) -> Result<(), u32> {
    let process = pm
        .thread(creator)
        .ok_or(nt_process::STATUS_INVALID_HANDLE)?
        .process_id;
    let descriptor = assign_from_subject(pm, tokens, process, Some(creator), |subject, audit| {
        nt_security::assign_token_security(subject, None, ProcessorMode::KernelMode, audit)
    })?;
    tokens.insert_object_security(token, descriptor)
}

/// `ObOpenObjectByPointer`'s `ObCheckObjectAccess` of `token` as the calling thread at its
/// PreviousMode (NtOpenProcessToken, a direct NtOpenThreadToken). `as_self` disables the caller's
/// impersonation, as `OpenAsSelf` does. The subject capture is always released.
pub fn authorize_token_object_open(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    as_self: bool,
    token: TokenId,
    desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    tokens.get(token).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
    let mut subject = capture(pm, tokens, caller, as_self)?;
    let result = subject.resolve(tokens).and_then(|resolved| {
        nt_security::authorize_token_open(
            &resolved,
            tokens.object_security(token),
            desired_access,
            subject.mode(),
        )
    });
    subject.release(tokens)?;
    result
}

fn capture(
    pm: &ProcessManager,
    tokens: &mut TokenStore,
    caller: NativeHandleCaller,
    as_self: bool,
) -> Result<NativeCallerSubject, u32> {
    if as_self {
        NativeCallerSubject::capture_as_self(pm, tokens, caller)
    } else {
        NativeCallerSubject::capture(pm, tokens, caller)
    }
}

#[cfg(test)]
#[path = "token_object_security_tests.rs"]
mod tests;
