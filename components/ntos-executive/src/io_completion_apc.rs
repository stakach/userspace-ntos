//! User APC delivery to a thread parked in an alertable NtRemoveIoCompletionEx.
//!
//! The waiter row owns the Reply and port reference throughout. Entering its reply phase keeps
//! packets and deadlines away from the row while the APC frame is copied out.

use crate::*;
use delay_apc::STATUS_USER_APC;

/// End the thread's parked alertable remove with its queued APC. An APC that cannot be installed
/// stays queued and its failure status ends the wait, as on the service's entry path.
pub(crate) unsafe fn request(handler: &mut ExecNtHandler, tid: u64) -> bool {
    let Some(waiter) =
        (&*core::ptr::addr_of!(IO_COMPLETION_WAITERS)).alertable_for_thread(tid)
    else {
        return false;
    };
    let (Some(continuation), Some(tcb)) = (waiter.user_apc, handler.hosted_thread_tcb(tid)) else {
        return false;
    };
    let pi = waiter.process_index as usize;
    if handler.capture_thread_process_identity(pi, tid) != waiter.process {
        return false;
    }
    let Some(caller) = handler.capture_provider_logical_caller(pi, tid, waiter.badge, tcb) else {
        return false;
    };
    let Ok(Some(mut apc)) = handler.pm.claim_user_apc(caller.thread().thread_id()) else {
        return false;
    };
    let entered =
        (&mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS)).begin_reply_exact(waiter);
    let installed = if entered {
        user_apc::install_claimed(handler, caller, &mut apc, continuation, STATUS_USER_APC)
    } else {
        Err(nt_io_completion::STATUS_INVALID_HANDLE)
    };
    if installed.is_err() {
        handler
            .pm
            .release_user_apc_claim(&mut apc)
            .expect("refused completion APC claim lost its manager");
    }
    // Copyout may reenter; a terminating thread's row then belongs to its cancellation.
    if !(&*core::ptr::addr_of!(IO_COMPLETION_WAITERS)).owns_reply_exact(waiter) {
        return entered;
    }
    let sent = match installed {
        Ok(()) => client_reply_on(waiter.reply_cap, 0, 0, 0, 0, 0),
        Err(status) => reply_parked_syscall(waiter.reply_cap, u64::from(status)),
    };
    finish(handler, waiter, sent);
    true
}

/// End the thread's parked alertable remove with `STATUS_ALERTED`.
pub(crate) unsafe fn alert(handler: &mut ExecNtHandler, tid: u64) -> bool {
    let waiters = &mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS);
    let Some(waiter) = waiters.alertable_for_thread(tid) else {
        return false;
    };
    if handler.capture_thread_process_identity(waiter.process_index as usize, tid) != waiter.process
        || !waiters.begin_reply_exact(waiter)
    {
        return false;
    }
    let status = u64::from(crate::exec_handler::STATUS_ALERTED);
    crate::wake_boost::apply_alert(handler, tid);
    let sent = reply_parked_syscall(waiter.reply_cap, status);
    finish(handler, waiter, sent);
    true
}

/// Release what an answered row held. An uncertain send keeps the row: the transport may have
/// completed, so it is never replayed.
unsafe fn finish(
    handler: &mut ExecNtHandler,
    waiter: nt_io_completion::CompletionWaiter,
    sent: bool,
) {
    let Some(waiter) =
        (&mut *core::ptr::addr_of_mut!(IO_COMPLETION_WAITERS)).finish_exact(waiter, sent)
    else {
        return;
    };
    release_reply_pool_cap(waiter.reply_cap);
    thread_wait_state_clear_badge_ready(handler, waiter.badge);
    handler.release_io_completion_reference(waiter.port_id);
}
