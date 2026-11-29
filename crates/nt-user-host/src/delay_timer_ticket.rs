//! Bridge a retained delay queue entry to the executor timer contract.
//!
//! A copied job identity or timestamp is not authority to park an executor.
//! The exact queue-issued instance and sequence must still select a waiting
//! entry owned by that live job and the same hosted thread activation.

use nt_component_suspension::{ExecutorTimerWait, LiveJobId};
use nt_delay_execution::{CancelClaim, DueClaim, Queue, WaitOwner};

pub fn checked_executor_timer_wait(
    queue: &Queue<LiveJobId>,
    sequence: u64,
    job: LiveJobId,
) -> Option<ExecutorTimerWait> {
    let waiter = queue.waiting_by_sequence(sequence)?;
    let queue_identity = queue.identity()?;
    if waiter.owner != WaitOwner::Executor(job) || waiter.activation.thread_generation == 0 {
        return None;
    }
    // SAFETY: The queue itself issued this nonzero sequence and still retains its
    // waiting entry. The constructor checks process, TID and badge against the
    // table-issued job origin before returning a ticket.
    unsafe {
        ExecutorTimerWait::after_checked_queue_entry(
            job,
            queue_identity.get(),
            waiter.sequence,
            waiter.activation.process,
            waiter.thread_id,
            waiter.badge,
            waiter.activation.thread_generation,
        )
    }
}

/// Admit an entered due claim only for the ticket minted from this queue's
/// Waiting row before `begin_due` changed its phase. Neither a copied ticket
/// nor an old DueClaim authorizes a wake after cancellation or slot reuse.
/// The caller keeps this claim until the exact worker terminal is acknowledged.
pub fn checked_executor_timer_due(
    queue: &Queue<LiveJobId>,
    due: DueClaim<LiveJobId>,
    parked: ExecutorTimerWait,
) -> Option<DueClaim<LiveJobId>> {
    let waiter = due.waiter();
    if !queue.due_claim_is_current(due)
        || queue.identity()?.get() != parked.queue_identity()
        || waiter.owner != WaitOwner::Executor(parked.job())
        || waiter.sequence != parked.queue_sequence()
        || waiter.activation.thread_generation != parked.thread_generation()
    {
        return None;
    }
    Some(due)
}

/// A Stop may cancel a due effect already entered. Admit only the current cancellation of the
/// same queue row that issued the parked executor ticket; an uncertain effect retains both.
pub fn checked_executor_timer_cancel(
    queue: &Queue<LiveJobId>,
    cancel: CancelClaim<LiveJobId>,
    parked: ExecutorTimerWait,
) -> Option<CancelClaim<LiveJobId>> {
    let waiter = cancel.waiter();
    if !queue.cancel_claim_is_current(cancel)
        || queue.identity()?.get() != parked.queue_identity()
        || waiter.owner != WaitOwner::Executor(parked.job())
        || waiter.sequence != parked.queue_sequence()
        || waiter.activation.thread_generation != parked.thread_generation()
    {
        return None;
    }
    Some(cancel)
}
