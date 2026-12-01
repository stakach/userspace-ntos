//! Private two-step receive loop for the supervised timer worker.
//!
//! A park request only confirms that this worker has recorded one exact ticket and reoffered
//! its private Reply. A later due request must name the same published ticket before the worker
//! may return STATUS_SUCCESS. Root still owns the hosted Reply and must prove the queue claim,
//! worker terminal, and Reply settlement; no live delay is routed here yet.

use super::{private_transport, NativeWorkerRole, WorkerEntryArgs};
use core::sync::atomic::Ordering;
use nt_component_suspension::ExecutorTimerWait;
use nt_user_host::timer_worker_protocol::{
    PublishedTimerTicket, TIMER_DONE_REPLY_INFO, TIMER_PARKED_REPLY_INFO,
};

fn load_ticket(args: &WorkerEntryArgs) -> PublishedTimerTicket {
    // Root publishes every ticket word before the nonce Release store. An Acquire load of
    // the nonce gives this worker one complete immutable request snapshot.
    let nonce = args.timer_nonce.load(Ordering::Acquire);
    PublishedTimerTicket::from_words(
        nonce,
        args.timer_queue_identity.load(Ordering::Relaxed),
        args.timer_queue_sequence.load(Ordering::Relaxed),
        args.timer_thread_generation.load(Ordering::Relaxed),
    )
}

/// Root's sole-writer publication for a queue-issued ticket retained by its native owner.
/// A second ticket cannot replace one whose due terminal has not been checked and retired.
pub(super) fn publish_ticket(args: &WorkerEntryArgs, wait: ExecutorTimerWait) -> bool {
    let ticket = PublishedTimerTicket::from_executor_wait(wait);
    if args.role != NativeWorkerRole::Timer
        || !ticket.valid()
        || args.timer_nonce.load(Ordering::Acquire) != 0
    {
        return false;
    }
    args.timer_queue_identity
        .store(ticket.queue_identity(), Ordering::Relaxed);
    args.timer_queue_sequence
        .store(ticket.queue_sequence(), Ordering::Relaxed);
    args.timer_thread_generation
        .store(ticket.thread_generation(), Ordering::Relaxed);
    args.timer_nonce.store(ticket.nonce(), Ordering::Release);
    true
}

/// Clear only after root has checked the exact due terminal and next private receive. A
/// refusal retains the publication, so a stale Call cannot be interpreted as a new ticket.
///
/// # Safety
/// Root must have positively accepted the due terminal for `wait` and checked this worker's
/// private Reply is reoffered on its original endpoint.
pub(super) unsafe fn clear_ticket_after_checked_due(
    args: &WorkerEntryArgs,
    wait: ExecutorTimerWait,
) -> bool {
    clear_matching_ticket(args, wait)
}

/// Undo a publication for which root has proved that no private Call entered the worker.
/// This is a pre-Call rollback and cannot retire a parked or due ticket.
///
/// # Safety
/// Root must prove that neither park nor due Call for `wait` entered the private endpoint,
/// including uncertain effects. The worker must still be waiting for the park request for `wait`.
pub(super) unsafe fn clear_ticket_no_effect(
    args: &WorkerEntryArgs,
    wait: ExecutorTimerWait,
) -> bool {
    clear_matching_ticket(args, wait)
}

fn clear_matching_ticket(args: &WorkerEntryArgs, wait: ExecutorTimerWait) -> bool {
    let expected = PublishedTimerTicket::from_executor_wait(wait);
    if args.role != NativeWorkerRole::Timer || !expected.valid() || load_ticket(args) != expected {
        return false;
    }
    args.timer_nonce.store(0, Ordering::Release);
    args.timer_queue_identity.store(0, Ordering::Relaxed);
    args.timer_queue_sequence.store(0, Ordering::Relaxed);
    args.timer_thread_generation.store(0, Ordering::Relaxed);
    true
}

fn fault(stage: &'static [u8]) -> ! {
    // The timer worker has a separate supervisor. A malformed private request is an uncertain
    // terminal owned by that supervisor and root, never a successful hosted Reply.
    sel4_rt::print_str(b"[executor-timer-worker] FAIL stage=");
    sel4_rt::print_str(stage);
    sel4_rt::print_str(b"\n");
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}

pub(super) fn worker_loop(args: &WorkerEntryArgs) -> ! {
    let mut request = private_transport::receive(args.endpoint, args.reply);
    let mut previous = None;
    loop {
        let parked = load_ticket(args);
        if !parked.accepts_park(request.0, request.1, previous) {
            fault(b"park-request");
        }
        // This label is a park acknowledgement, not a normal NTSTATUS terminal. ReplyRecv
        // atomically sends it and reoffers the same private Reply for the eventual due Call.
        let due = private_transport::reply_receive(
            args.endpoint,
            args.reply,
            TIMER_PARKED_REPLY_INFO,
            0,
            parked.nonce(),
        );
        if !load_ticket(args).accepts_due(due.0, due.1, parked) {
            fault(b"due-request");
        }
        previous = Some(parked);
        // STATUS_SUCCESS is only a private terminal. Root must check the exact timer claim and
        // worker reoffer before it may settle or reply to the hosted caller.
        request = private_transport::reply_receive(
            args.endpoint,
            args.reply,
            TIMER_DONE_REPLY_INFO,
            0,
            parked.nonce(),
        );
    }
}
