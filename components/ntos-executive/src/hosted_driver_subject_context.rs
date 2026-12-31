//! `SECURITY_SUBJECT_CONTEXT` in a driver's own domain: the calling thread's, which the driver
//! captures and releases, and that of a CREATE, which root made without its tokens. A driver that
//! reads those locks the context before, as the WDK asks, and gets them then.

use nt_kernel_abi::{security_create_x64::SecuritySubjectContext, GuestAddr};

use super::hosted_driver_client_security::{ask, SUBJECT_CLIENT, SUBJECT_PRIMARY};
use super::{s_ps_dereference_primary_token, STATUS_SUCCESS};

/// The calling thread, in place of the address of a CREATE's context.
const CALLING_THREAD: u64 = 0;

/// Both tokens of a subject, or none: without its client it would be the more powerful process.
unsafe fn tokens_of(subject: u64) -> SecuritySubjectContext {
    let mut context = SecuritySubjectContext::default();
    let (status, primary, process_id) = ask(SUBJECT_PRIMARY, subject, 0);
    if status != STATUS_SUCCESS {
        return context;
    }
    let (status, client, level) = ask(SUBJECT_CLIENT, subject, 0);
    if status != STATUS_SUCCESS {
        s_ps_dereference_primary_token(primary);
        return context;
    }
    context.client_token = GuestAddr(client);
    context.impersonation_level = level as u32;
    context.primary_token = GuestAddr(primary);
    context.process_audit_id = GuestAddr(process_id);
    context
}

/// A subject that could not be captured names no token, and every check with it is refused.
pub(super) unsafe fn capture(context: u64) {
    (context as *mut SecuritySubjectContext).write_unaligned(tokens_of(CALLING_THREAD));
}

/// Root keeps the tokens of a CREATE until it ends, however often they are asked for.
pub(super) unsafe fn fill_if_empty(context: u64) {
    let place = context as *mut SecuritySubjectContext;
    if !place.read_unaligned().names_token() {
        let subject = tokens_of(context);
        if subject.names_token() {
            place.write_unaligned(subject);
        }
    }
}

/// Give back both token references.
pub(super) unsafe fn release(context: u64) {
    let place = context as *mut SecuritySubjectContext;
    let mut subject = place.read_unaligned();
    let tokens = [subject.client_token, subject.primary_token];
    subject.client_token = GuestAddr::NULL;
    subject.primary_token = GuestAddr::NULL;
    place.write_unaligned(subject);
    for token in tokens.into_iter().filter(|token| !token.is_null()) {
        s_ps_dereference_primary_token(token.0);
    }
}
