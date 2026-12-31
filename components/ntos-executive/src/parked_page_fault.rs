//! The exception of a thread whose Call is parked: a page fault that waited for its page-in, or an
//! exception that a debugger declined.
//!
//! The fault arm raises a failure it sees at once (`executor/user_exception.rs`). A page-in
//! that fails later has no message of its own: the parked Call still holds the fault, and the
//! exception restarts the thread from it, as KiPageFault does after a failed MmAccessFault.

use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::user_exception_delivery::{deliver_user_record, trace_delivery, NotDelivered};
use crate::*;
use nt_thread_start::user_exception::{classify, ExceptionRecord, HardwareFault, PageFaultOutcome};

/// The registers of a retained page-fault Call.
#[derive(Clone, Copy)]
pub(crate) struct RetainedPageFault {
    pub(crate) ip: u64,
    pub(crate) address: u64,
    pub(crate) error_code: u32,
}

/// Whether the thread parked under `reply` can never run again: its Call was cancelled, or it
/// or its process ended.
pub(crate) unsafe fn thread_gone(
    handler: &ExecNtHandler,
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    logical: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    reply: u64,
) -> bool {
    runtime::hosted_reply_cancelled(reply)
        || handler.capture_process_identity(pi) != Some(process)
        || !handler.validate_provider_logical_caller(logical)
        || handler.pm.thread(logical.thread().thread_id())
            .is_some_and(|thread| thread.state == nt_process::ThreadState::Terminated)
        || handler.pm.process(logical.process().pid)
            .is_some_and(|process| process.state == nt_process::ProcessState::Terminated)
}

/// What raising the exception did to the parked Call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParkedFaultEnd {
    /// The thread restarted at ntdll!KiUserExceptionDispatcher and its Call is over.
    Raised,
    /// No frame could be written, so the process terminated. The Call is still the caller's.
    Terminated,
    /// Nothing happened: the Call is still the caller's.
    Refused,
}

/// Raise the exception of the page fault parked under `reply`, whose page-in failed with
/// `status`. A debugger does not see this first chance: the fault Call is no longer the root's
/// current event, which is what a debugger block parks.
pub(crate) unsafe fn raise_parked_page_fault(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    reply: u64,
    status: u32,
) -> ParkedFaultEnd {
    let Some(fault) = runtime::retained_page_fault(reply) else {
        return ParkedFaultEnd::Refused;
    };
    let exception = HardwareFault::PageFault {
        error_code: fault.error_code,
        address: fault.address,
        outcome: PageFaultOutcome::from_access_fault_status(status),
    };
    let (record, ip) = classify(exception, fault.ip);
    raise_parked_exception(handler, pi, badge, reply, &record, Some(ip))
}

/// Hand the exception `record` to the own handlers of the thread parked under `reply`.
pub(crate) unsafe fn raise_parked_exception(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    reply: u64,
    record: &ExceptionRecord,
    ip: Option<u64>,
) -> ParkedFaultEnd {
    let Some(ctx) = handler.loop_ctx.filter(|ctx| !ctx.ntdll_pe.is_null()) else {
        return ParkedFaultEnd::Refused;
    };
    let ntdll = (ctx.nt_base, &*ctx.ntdll_pe);
    match deliver_user_record(handler, pi, badge, record, ip, reply, ntdll) {
        Ok(code) => {
            if trace_delivery() {
                trace(b"delivered", pi, badge, code, record.address);
            }
            ParkedFaultEnd::Raised
        }
        Err(reason) => {
            trace(b"not delivered", pi, badge, record.code, record.address);
            match reason {
                NotDelivered::Unwritable(unwritable) => terminate(handler, pi, unwritable.code),
                _ => ParkedFaultEnd::Refused,
            }
        }
    }
}

/// End the process whose exception can never reach a handler. The maintenance pass reclaims
/// its mechanisms. A critical process's bugcheck is a turn action this caller cannot take.
pub(crate) unsafe fn terminate(
    handler: &mut ExecNtHandler,
    pi: usize,
    code: u32,
) -> ParkedFaultEnd {
    let Some(pid) = handler.pm_pid_for_pi(pi) else { return ParkedFaultEnd::Refused };
    if provider_process_termination::reserve().is_err() {
        return ParkedFaultEnd::Refused;
    }
    match handler.terminate_process_for_provider(pid, code) {
        Ok(mechanism) => {
            if let Some((process_index, identity)) = mechanism {
                provider_process_termination::record(process_index, identity);
            }
            ParkedFaultEnd::Terminated
        }
        Err(_) => ParkedFaultEnd::Refused,
    }
}

fn trace(outcome: &[u8], pi: usize, badge: u64, code: u32, ip: u64) {
    print_str(b"[user-exception] ");
    print_str(outcome);
    print_str(b" parked pi=");
    print_u64(pi as u64);
    print_str(b" badge=");
    print_u64(badge);
    print_str(b" code=0x");
    print_hex(code);
    print_str(b" ip=0x");
    print_hex_u64(ip);
    print_str(b"\n");
}
