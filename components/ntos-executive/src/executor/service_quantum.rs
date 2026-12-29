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
/// behind its peers.
pub(super) unsafe fn charge(handler: &mut ExecNtHandler, call: ServedCall) {
    let elapsed = monotonic_time_100ns().saturating_sub(call.since_100ns);
    wake_boost::charge(handler, call.tid, call.tcb, elapsed);
}
