use super::*;

fn now(monotonic_100ns: u64) -> TimeSnapshot {
    TimeSnapshot {
        monotonic_100ns,
        system_time_100ns: 1_000,
        clock_generation: 0,
    }
}

fn waiter(thread_generation: u64) -> Waiter {
    Waiter {
        deadline: due_time(-10, 100, 1_000),
        sequence: 0,
        owner: WaitOwner::RootReply(NonZeroU64::new(300).unwrap()),
        thread_id: 7,
        badge: 200,
        activation: WaitActivation {
            process: nt_types::ProcessIdentity {
                pid: 4,
                generation: nt_types::ProcessGeneration::Hosted(1),
            },
            thread_generation,
        },
        observation: Some(WaitDiagnostic {
            process_id: 4,
            process_generation: 1,
            thread_generation,
            process_index: 2,
            parked_at_100ns: 100,
        }),
    }
}

#[test]
fn uncertain_due_reply_keeps_exact_waiter_without_rearming_its_deadline() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let due = queue.begin_due(now(110)).expect("due Reply entered");
    let selected = due.waiter();

    // Native Reply may have taken effect even when its result is uncertain. A failed
    // completion proof leaves the exact entered owner, without reentering the send.
    assert_eq!(queue.finish_due_exact(due, false), None);
    assert!(queue.has_thread_exact(selected));
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.next_deadline(now(110)), None);
    assert_eq!(queue.begin_due(now(110)), None);
}

#[test]
fn uncertain_cancel_keeps_exact_waiter_and_blocks_thread_retirement() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let due = queue.begin_due(now(110)).expect("due Reply entered");
    let selected = due.waiter();
    let cancel = queue.begin_cancel_exact(selected).expect("cancel entered");

    // Physical Stop preceded cancellation, but the transport result is uncertain.
    // The Reply and TCB/SC dependency remain, and no second cancel may be entered.
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert!(queue.has_thread_exact(selected));
    assert!(
        !queue.is_empty(),
        "retained delay owner must block retirement"
    );
    assert_eq!(queue.begin_cancel_exact(selected), None);
    assert_eq!(queue.finish_due_exact(due, true), None);
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(selected));
    assert!(queue.is_empty());
}

#[test]
fn stale_due_completion_cannot_retire_a_cancel_owned_reply() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let due = queue.begin_due(now(110)).expect("due Reply entered");
    let selected = due.waiter();
    let cancel = queue.begin_cancel_exact(selected).expect("cancel entered");

    // The due effect may report success after native Stop has transferred ownership to
    // cancellation. Its old claim cannot release the Reply or make the slot reusable.
    assert_eq!(queue.finish_due_exact(due, true), None);
    assert!(queue.has_thread_exact(selected));
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert!(queue.has_thread_exact(selected));
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(selected));
}

#[test]
fn stale_thread_activation_cannot_cancel_recycled_waiter() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let due = queue.begin_due(now(110)).expect("first activation entered");
    let stale = due.waiter();
    assert_eq!(queue.finish_due_exact(due, true), Some(stale));

    // The numeric TID, badge, and Reply slot can all be reused. An old queue ticket
    // and activation snapshot cannot complete or cancel the replacement.
    queue.insert(waiter(2)).unwrap();
    assert_eq!(queue.begin_cancel_exact(stale), None);
    assert_eq!(queue.finish_due_exact(due, true), None);
    let replacement = queue
        .begin_due(now(110))
        .expect("new activation entered")
        .waiter();
    assert_ne!(replacement.sequence, stale.sequence);
    assert_ne!(replacement.observation, stale.observation);
    assert_eq!(
        queue.len(),
        1,
        "stale cancellation must retain the new owner"
    );
}

#[test]
fn stale_cancel_completion_cannot_retire_reused_due_reply() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let original = queue.oldest_thread_exact(7, waiter(1).activation).unwrap();
    let cancel = queue
        .begin_cancel_exact(original)
        .expect("first cancel entered");
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(original));

    // The Reply capability and TID can be reused, but the issued ticket and thread
    // generation identify a different owner. The old cancel receipt cannot retire it.
    queue.insert(waiter(2)).unwrap();
    let due = queue
        .begin_due(now(110))
        .expect("replacement due Reply entered");
    let replacement = due.waiter();
    assert_eq!(replacement.owner, original.owner);
    assert_eq!(replacement.thread_id, original.thread_id);
    assert_ne!(replacement.sequence, original.sequence);
    assert_ne!(replacement.activation, original.activation);
    assert_eq!(queue.finish_cancel_exact(cancel, true), None);
    assert!(queue.has_thread_exact(replacement));
    assert_eq!(queue.finish_due_exact(due, true), Some(replacement));
}

#[test]
fn claims_from_an_identically_populated_queue_cannot_complete_this_queues_waiter() {
    let mut first = Queue::new();
    let mut second = Queue::new();
    let original = waiter(1);
    assert_eq!(first.insert(original), second.insert(original));

    let first_due = first.begin_due(now(110)).unwrap();
    let second_due = second.begin_due(now(110)).unwrap();
    let exact = second_due.waiter();
    assert_eq!(first_due.waiter(), exact);
    assert!(!second.due_claim_is_current(first_due));
    assert_eq!(second.finish_due_exact(first_due, true), None);
    assert!(second.has_thread_exact(exact));
    assert!(second.due_claim_is_current(second_due));

    let first_cancel = first.begin_cancel_exact(exact).unwrap();
    let second_cancel = second.begin_cancel_exact(exact).unwrap();
    assert_eq!(first_cancel.waiter(), second_cancel.waiter());
    assert_eq!(second.finish_cancel_exact(first_cancel, true), None);
    assert!(second.has_thread_exact(exact));
    assert_eq!(second.finish_due_exact(second_due, true), None);
    assert_eq!(second.finish_cancel_exact(second_cancel, true), Some(exact));
}

#[test]
fn exhausted_queue_identities_do_not_wrap_or_publish_a_waiter() {
    use core::sync::atomic::{AtomicU64, Ordering};

    let invalid = AtomicU64::new(0);
    let mut queue = Queue::new();
    assert_eq!(queue.identity(), None);
    assert_eq!(
        queue.insert_with_identity_source(waiter(1), &invalid),
        Err(InsertError::IdentityExhausted)
    );
    assert_eq!(invalid.load(Ordering::Relaxed), 0);
    assert!(queue.is_empty());

    let source = AtomicU64::new(u64::MAX);
    assert_eq!(
        queue.insert_with_identity_source(waiter(1), &source),
        Err(InsertError::IdentityExhausted)
    );
    assert_eq!(source.load(Ordering::Relaxed), u64::MAX);
    assert!(queue.is_empty());
    assert_eq!(queue.identity, 0);
    assert_eq!(queue.identity(), None);

    let available = AtomicU64::new(1);
    assert_eq!(
        queue.insert_with_identity_source(waiter(1), &available),
        Ok(1)
    );
    assert_eq!(queue.identity, 1);
    assert_eq!(queue.identity(), NonZeroU64::new(1));
    assert_eq!(available.load(Ordering::Relaxed), 2);
}

#[test]
fn unrelated_thread_teardown_needs_no_delay_activation() {
    let mut queue = Queue::new();
    assert!(!queue.has_thread_id(7));
    queue.insert(waiter(1)).unwrap();
    assert!(!queue.has_thread_id(8));
    let due = queue.begin_due(now(110)).unwrap();
    let selected = due.waiter();
    assert_eq!(queue.finish_due_exact(due, false), None);
    assert!(
        queue.has_thread_id(7),
        "uncertain Reply retains the owning thread"
    );
    assert_eq!(queue.finish_due_exact(due, true), Some(selected));
    assert!(!queue.has_thread_id(7));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExecutorJob(u64);

fn typed_waiter(owner: WaitOwner<ExecutorJob>, thread_generation: u64) -> Waiter<ExecutorJob> {
    Waiter {
        deadline: due_time(-10, 100, 1_000),
        sequence: 0,
        owner,
        thread_id: 7,
        badge: 200,
        activation: WaitActivation {
            process: nt_types::ProcessIdentity {
                pid: 4,
                generation: nt_types::ProcessGeneration::Hosted(1),
            },
            thread_generation,
        },
        observation: None,
    }
}

#[test]
fn root_due_skips_earlier_executor_without_entering_or_releasing_it() {
    let mut queue = Queue::<ExecutorJob>::new();
    let executor = typed_waiter(WaitOwner::Executor(ExecutorJob(41)), 1);
    let root_reply = NonZeroU64::new(300).unwrap();
    let root = typed_waiter(WaitOwner::RootReply(root_reply), 1);
    let executor_sequence = queue.insert(executor).unwrap();
    let root_sequence = queue.insert(root).unwrap();

    let due = queue
        .begin_root_due(now(110))
        .expect("later root Reply is due");
    assert_eq!(due.waiter().sequence, root_sequence);
    assert_eq!(queue.checked_root_reply_due(due), Some(root_reply));
    assert_eq!(
        queue.waiting_by_sequence(executor_sequence).unwrap().owner,
        executor.owner
    );
    assert_eq!(queue.finish_due_exact(due, true), Some(due.waiter()));
    assert_eq!(queue.begin_root_due(now(110)), None);

    let executor_due = queue
        .begin_due(now(110))
        .expect("executor row remains waiting");
    assert_eq!(executor_due.waiter().sequence, executor_sequence);
    assert_eq!(queue.checked_root_reply_due(executor_due), None);
    assert_eq!(queue.finish_due_exact(executor_due, false), None);
    assert!(queue.has_thread_exact(executor_due.waiter()));
}

#[test]
fn root_cancel_skips_earlier_executor_and_keeps_thread_retirement_pending() {
    let mut queue = Queue::<ExecutorJob>::new();
    let executor = typed_waiter(WaitOwner::Executor(ExecutorJob(41)), 1);
    let root_reply = NonZeroU64::new(300).unwrap();
    let root = typed_waiter(WaitOwner::RootReply(root_reply), 1);
    let executor_sequence = queue.insert(executor).unwrap();
    let root_sequence = queue.insert(root).unwrap();

    let selected = queue
        .oldest_root_thread_exact(root.thread_id, root.activation)
        .expect("later root Reply can be cancelled");
    assert_eq!(selected.sequence, root_sequence);
    let cancel = queue.begin_cancel_exact(selected).unwrap();
    assert_eq!(queue.checked_root_reply_cancel(cancel), Some(root_reply));
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(selected));
    assert_eq!(
        queue.oldest_root_thread_exact(root.thread_id, root.activation),
        None
    );
    assert!(queue.has_thread_activation(executor.thread_id, executor.activation));
    assert_eq!(
        queue
            .oldest_thread_exact(executor.thread_id, executor.activation)
            .unwrap()
            .sequence,
        executor_sequence,
    );
}

#[test]
fn mixed_owner_root_reply_preflight_requires_its_current_physical_claim() {
    let reply = NonZeroU64::new(300).unwrap();
    let root = typed_waiter(WaitOwner::RootReply(reply), 1);
    let executor = typed_waiter(WaitOwner::Executor(ExecutorJob(41)), 2);
    let mut queue = Queue::<ExecutorJob>::new();
    queue.insert(root).unwrap();
    queue.insert(executor).unwrap();

    let root_due = queue.begin_due(now(110)).unwrap();
    let executor_due = queue.begin_due(now(110)).unwrap();
    assert_eq!(queue.checked_root_reply_due(root_due), Some(reply));
    assert_eq!(queue.checked_root_reply_due(executor_due), None);
    assert!(queue.has_thread_exact(root_due.waiter()));
    assert!(queue.has_thread_exact(executor_due.waiter()));

    // Equal waiter fields and queue-local sequence are not physical claim authority.
    let mut foreign = Queue::<ExecutorJob>::new();
    foreign.insert(root).unwrap();
    let foreign_due = foreign.begin_due(now(110)).unwrap();
    assert_eq!(foreign_due.waiter(), root_due.waiter());
    assert_eq!(queue.checked_root_reply_due(foreign_due), None);
    let foreign_cancel = foreign.begin_cancel_exact(foreign_due.waiter()).unwrap();

    let executor_cancel = queue.begin_cancel_exact(executor_due.waiter()).unwrap();
    assert_eq!(queue.checked_root_reply_due(executor_due), None);
    assert_eq!(queue.checked_root_reply_cancel(executor_cancel), None);
    assert_eq!(queue.finish_cancel_exact(executor_cancel, false), None);
    assert!(queue.has_thread_exact(executor_cancel.waiter()));

    let root_cancel = queue.begin_cancel_exact(root_due.waiter()).unwrap();
    assert_eq!(queue.checked_root_reply_due(root_due), None);
    assert_eq!(queue.checked_root_reply_cancel(foreign_cancel), None);
    assert_eq!(queue.checked_root_reply_cancel(root_cancel), Some(reply));
    assert_eq!(queue.finish_cancel_exact(root_cancel, false), None);
    assert!(queue.has_thread_exact(root_cancel.waiter()));
    assert_eq!(
        queue.len(),
        2,
        "preflight and uncertain effects retain both owners"
    );
}

#[test]
fn due_and_cancel_preserve_executor_owner_without_exposing_a_root_reply() {
    use core::num::NonZeroU64;

    let mut queue = Queue::<ExecutorJob>::new();
    let root = typed_waiter(WaitOwner::RootReply(NonZeroU64::new(300).unwrap()), 1);
    let executor = typed_waiter(WaitOwner::Executor(ExecutorJob(41)), 2);
    let root_sequence = queue.insert(root).unwrap();
    let executor_sequence = queue.insert(executor).unwrap();
    assert_ne!(root_sequence, executor_sequence);
    assert_eq!(queue.waiting_by_sequence(0), None);
    assert_eq!(
        queue.waiting_by_sequence(executor_sequence).unwrap().owner,
        WaitOwner::Executor(ExecutorJob(41))
    );

    let root_due = queue.begin_due(now(110)).unwrap();
    assert!(matches!(root_due.waiter().owner, WaitOwner::RootReply(cap) if cap.get() == 300));
    assert_eq!(
        queue.finish_due_exact(root_due, true),
        Some(root_due.waiter())
    );

    let executor_due = queue.begin_due(now(110)).unwrap();
    let held = executor_due.waiter();
    assert_eq!(held.sequence, executor_sequence);
    assert_eq!(held.owner, WaitOwner::Executor(ExecutorJob(41)));
    assert_eq!(queue.waiting_by_sequence(executor_sequence), None);
    assert_eq!(queue.finish_due_exact(executor_due, false), None);
    assert!(queue.has_thread_exact(held));
    assert!(queue.begin_due(now(110)).is_none());

    let cancel = queue.begin_cancel_exact(held).unwrap();
    assert_eq!(cancel.waiter().owner, WaitOwner::Executor(ExecutorJob(41)));
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert_eq!(queue.finish_due_exact(executor_due, true), None);
    assert_eq!(queue.begin_cancel_exact(held), None);
    assert!(queue.has_thread_exact(held));
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(held));

    // The slot and thread identity may be reused, but neither old entered claim
    // can retire the new generation of the executor job.
    let replacement = typed_waiter(WaitOwner::Executor(ExecutorJob(42)), 3);
    let replacement_sequence = queue.insert(replacement).unwrap();
    assert_ne!(replacement_sequence, executor_sequence);
    assert_eq!(queue.waiting_by_sequence(executor_sequence), None);
    assert_eq!(
        queue
            .waiting_by_sequence(replacement_sequence)
            .unwrap()
            .owner,
        WaitOwner::Executor(ExecutorJob(42))
    );
    assert_eq!(queue.finish_due_exact(executor_due, true), None);
    assert_eq!(queue.finish_cancel_exact(cancel, true), None);
    assert!(queue.has_thread_exact(Waiter {
        sequence: replacement_sequence,
        ..replacement
    }));
}

#[test]
fn executor_cancel_rejects_a_stale_ticket_activation_or_job() {
    let mut queue = Queue::<ExecutorJob>::new();
    let original = typed_waiter(WaitOwner::Executor(ExecutorJob(41)), 2);
    let sequence = queue.insert(original).unwrap();
    let exact = Waiter {
        sequence,
        ..original
    };

    assert_eq!(
        queue.begin_cancel_exact(Waiter {
            sequence: sequence + 1,
            ..exact
        }),
        None
    );
    let mut wrong_process = exact;
    wrong_process.activation.process.generation = nt_types::ProcessGeneration::Hosted(2);
    assert_eq!(queue.begin_cancel_exact(wrong_process), None);
    let mut wrong_thread = exact;
    wrong_thread.activation.thread_generation += 1;
    assert_eq!(queue.begin_cancel_exact(wrong_thread), None);
    assert_eq!(
        queue.begin_cancel_exact(Waiter {
            owner: WaitOwner::Executor(ExecutorJob(42)),
            ..exact
        }),
        None
    );
    assert!(queue.has_thread_exact(exact));
    let cancel = queue.begin_cancel_exact(exact).unwrap();
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert!(queue.has_thread_exact(exact));
}
