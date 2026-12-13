//! Keyed-event descriptor assignment and named-open access for an authenticated native caller.

use crate::native_caller_subject::NativeCallerSubject;
use alloc::vec::Vec;
use nt_process::{native_handle::NativeHandleCaller, ProcessManager};
use nt_security::{AccessCheckResult, SecurityAssignmentAudit, TokenStore};

pub fn assign(
    pm: &ProcessManager, tokens: &mut TokenStore, caller: NativeHandleCaller,
    creator: Option<&[u8]>, parent: Option<&[u8]>,
) -> Result<Vec<u8>, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let result = subject.resolve(tokens).and_then(|resolved| {
        let mut audit = SecurityAssignmentAudit::default();
        let descriptor = nt_security::assign_keyed_event_security(&resolved,
            creator, parent, subject.mode(), &mut audit)?;
        if audit != SecurityAssignmentAudit::default() { return Err(0xC000_00BB); }
        Ok(descriptor)
    });
    subject.release(tokens)?;
    result
}

pub fn authorize_open(
    pm: &ProcessManager, tokens: &mut TokenStore, caller: NativeHandleCaller,
    descriptor: &[u8], desired_access: u32,
) -> Result<AccessCheckResult, u32> {
    let mut subject = NativeCallerSubject::capture(pm, tokens, caller)?;
    let result = subject.resolve(tokens).and_then(|resolved| {
        nt_security::authorize_keyed_event_open(&resolved, descriptor, desired_access, subject.mode())
    });
    subject.release(tokens)?;
    result
}
