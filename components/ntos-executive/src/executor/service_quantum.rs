//! The time root spends on a thread's call counts against that thread's quantum, as in NT.
//!
//! The kernel charges a thread only with its own processor time, and puts a thread that got its
//! answer in front of the ready threads of its priority. One that calls again and again would
//! stay in front for as long as root works for it, and its peers would wait (#620).

use super::*;

/// The call that the current turn serves, from the start of the turn.
pub(super) struct ServedCall {
    tid: u64,
    tcb: u64,
    since_100ns: u64,
}

impl ServedCall {
    pub(super) fn new(runtime: &HostedThreadRuntime, since_100ns: u64) -> Self {
        Self { tid: runtime.tid, tcb: runtime.tcb, since_100ns }
    }
}

/// Charge an answered call. At the end of its quantum the thread, ready since the answer, goes
/// behind its peers: the kernel puts a thread there whose priority is set.
pub(super) unsafe fn charge(handler: &mut ExecNtHandler, call: ServedCall) {
    let Ok(tid) = nt_process::ThreadId::try_from(call.tid) else { return; };
    let elapsed = monotonic_time_100ns().saturating_sub(call.since_100ns);
    if handler.pm.charge_thread_quantum(tid, elapsed, u64::from(exec_handler::SYSTEM_TIME_INCREMENT_100NS))
        != Ok(true)
    {
        return;
    }
    // A priority change that is not settled yet owns the thread's priority.
    if handler.priority_transition_owner.is_some() { return; }
    // The thread may have ended itself with this call.
    if handler.thread_runtime.executable_by_tid(call.tid)
        .is_none_or(|runtime| runtime.tcb != call.tcb)
    { return; }
    let Ok(priority) = native_thread_priority::initial_priority(&handler.pm, call.tid) else { return; };
    // A refusal leaves the thread where it is; its next quantum ends the same way.
    let _ = tcb_set_priority_r(call.tcb, u64::from(priority));
}
