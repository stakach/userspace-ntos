//! NT's priority boost for a hosted thread whose wait ends, and the end of that boost (#1356).
//!
//! `nt-process` has the rules. This owner gives the scheduler the thread's new priority before the
//! thread gets its answer, and samples the run time of boosted threads that only compute.

use super::*;
use nt_process::{BoostWatch, ThreadId, ThreadState, WakeBoost};

/// `EVENT_INCREMENT`, `SEMAPHORE_INCREMENT` and `MUTANT_INCREMENT`.
pub(crate) const DISPATCHER_INCREMENT: u8 = 1;
/// `THREAD_ALERT_INCREMENT`.
const ALERT_INCREMENT: u8 = 2;
/// `IO_NO_INCREMENT`: timers, time-outs and ended processes and threads.
pub(crate) const NO_INCREMENT: u8 = 0;

static mut WATCH: BoostWatch = BoostWatch::new();

unsafe fn watch() -> &'static mut BoostWatch {
    &mut *core::ptr::addr_of_mut!(WATCH)
}

/// What ends a wait on `object` when the signal itself names no increment.
pub(crate) fn of_object(handler: &ExecNtHandler, object: WaitObject) -> WakeBoost {
    let dispatcher = object.kind() == WaitObject::KIND_DISPATCHER
        && handler.obj_ns.get(object.id() as usize).is_some_and(|entry|
            matches!(entry.kind, OBJ_KIND_EVENT | OBJ_KIND_SEMAPHORE | OBJ_KIND_MUTANT));
    WakeBoost::Increment(if dispatcher { DISPATCHER_INCREMENT } else { NO_INCREMENT })
}

/// The wait of `tid` ended. Call it before the thread is answered.
pub(crate) unsafe fn apply(handler: &mut ExecNtHandler, tid: u64, boost: WakeBoost) {
    // A priority change that is not settled yet owns the thread's priority.
    if handler.priority_transition_owner.is_some() { return; }
    let Ok(id) = ThreadId::try_from(tid) else { return; };
    let Some(tcb) = handler.thread_runtime.executable_by_tid(tid).map(|runtime| runtime.tcb)
    else { return; };
    let Ok(changed) = handler.pm.boost_woken_thread(id, boost) else { return; };
    if changed.is_some() {
        give_scheduler_priority(handler, tid, tcb);
    }
    if handler.pm.thread_is_boosted(id) && !watch().watches(id) {
        let _durable = allocator::enter_durable();
        watch().watch(id, monotonic_time_100ns());
    }
}

/// An alert ended the wait of `tid`.
pub(crate) unsafe fn apply_alert(handler: &mut ExecNtHandler, tid: u64) {
    apply(handler, tid, WakeBoost::Increment(ALERT_INCREMENT));
}

/// The port wait of `tid` ended. A message, reply or connection releases the port's or the
/// thread's semaphore; a time-out or failure releases nothing.
pub(crate) unsafe fn apply_lpc(handler: &mut ExecNtHandler, tid: u64, status: u32) {
    let released = status == nt_syscall::STATUS_SUCCESS;
    let increment = if released { DISPATCHER_INCREMENT } else { NO_INCREMENT };
    apply(handler, tid, WakeBoost::Increment(increment));
}

/// A request of `tid` completed with `increment`. Its APC boosts a thread that waits, for the
/// request or for anything else, and leaves one that runs alone. Returns
/// whether it waited.
pub(crate) unsafe fn apply_if_waiting(
    handler: &mut ExecNtHandler, tid: u64, increment: u8,
) -> bool {
    let waits = ThreadId::try_from(tid).ok().and_then(|id| handler.pm.thread(id))
        .is_some_and(|thread| thread.state == ThreadState::Waiting);
    if waits {
        apply(handler, tid, WakeBoost::Increment(increment));
    }
    waits
}

/// Charge time to a thread. When its quantum ends, the thread is one level lower if it was
/// boosted, and goes behind its peers: the kernel puts a thread there whose priority is set.
pub(crate) unsafe fn charge(handler: &mut ExecNtHandler, tid: u64, tcb: u64, elapsed_100ns: u64) {
    let Ok(id) = ThreadId::try_from(tid) else { return; };
    let clock = u64::from(exec_handler::SYSTEM_TIME_INCREMENT_100NS);
    if handler.pm.charge_thread_quantum(id, elapsed_100ns, clock) != Ok(true) { return; }
    if handler.priority_transition_owner.is_some() { return; }
    // The thread may have ended itself with the call that is charged.
    if handler.thread_runtime.executable_by_tid(tid).is_none_or(|runtime| runtime.tcb != tcb) {
        return;
    }
    give_scheduler_priority(handler, tid, tcb);
}

/// A refusal leaves the thread where it is; the end of its next quantum tries again.
unsafe fn give_scheduler_priority(handler: &ExecNtHandler, tid: u64, tcb: u64) {
    if let Ok(priority) = native_thread_priority::initial_priority(&handler.pm, tid) {
        let _ = tcb_set_priority_r(tcb, u64::from(priority));
    }
}

pub(crate) unsafe fn next_deadline() -> Option<u64> {
    watch().next_deadline()
}

/// Sample the boosted threads that are due.
pub(crate) unsafe fn wake_due(handler: &mut ExecNtHandler, now_100ns: u64) -> u64 {
    let mut sampled = 0;
    while let Some(id) = watch().due(now_100ns) {
        sampled += 1;
        let tid = u64::from(id);
        let runs = handler.pm.thread_is_boosted(id)
            && handler.pm.thread(id).is_some_and(|thread|
                thread.state != ThreadState::Waiting);
        let sample = handler.thread_runtime.executable_by_tid(tid)
            .filter(|_| runs)
            .and_then(|runtime| Some((runtime.tcb,
                sel4_rt::sched_context_read_runtime(runtime.mechanism.sched_context).ok()?)));
        let Some((tcb, runtime)) = sample else {
            watch().forget(id);
            continue;
        };
        let ran = watch().observe(id, runtime.bound_time_us.saturating_mul(10), now_100ns);
        if ran != 0 {
            charge(handler, tid, tcb, ran);
        }
    }
    sampled
}
