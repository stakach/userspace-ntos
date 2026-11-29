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
        reply_cap: 300,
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
    assert_eq!(replacement.reply_cap, original.reply_cap);
    assert_eq!(replacement.thread_id, original.thread_id);
    assert_ne!(replacement.sequence, original.sequence);
    assert_ne!(replacement.activation, original.activation);
    assert_eq!(queue.finish_cancel_exact(cancel, true), None);
    assert!(queue.has_thread_exact(replacement));
    assert_eq!(queue.finish_due_exact(due, true), Some(replacement));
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
