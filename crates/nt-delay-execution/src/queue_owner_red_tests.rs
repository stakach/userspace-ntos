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
    let selected = queue.begin_due(now(110)).expect("due Reply entered");

    // Native Reply may have taken effect even when its result is uncertain. A failed
    // completion proof leaves the exact entered owner, without reentering the send.
    assert_eq!(queue.finish_exact(selected, false), None);
    assert!(queue.has_thread_exact(selected));
    assert_eq!(queue.len(), 1);
    assert_eq!(queue.next_deadline(now(110)), None);
    assert_eq!(queue.begin_due(now(110)), None);
}

#[test]
fn uncertain_cancel_keeps_exact_waiter_and_blocks_thread_retirement() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let selected = queue.begin_due(now(110)).expect("due Reply entered");
    assert!(queue.begin_cancel_exact(selected));

    // Physical Stop preceded cancellation, but the transport result is uncertain.
    // The Reply and TCB/SC dependency remain, and no second cancel may be entered.
    assert_eq!(queue.finish_exact(selected, false), None);
    assert!(queue.has_thread_exact(selected));
    assert!(
        !queue.is_empty(),
        "retained delay owner must block retirement"
    );
    assert!(!queue.begin_cancel_exact(selected));
    assert_eq!(queue.finish_exact(selected, true), Some(selected));
    assert!(queue.is_empty());
}

#[test]
fn stale_thread_activation_cannot_cancel_recycled_waiter() {
    let mut queue = Queue::new();
    queue.insert(waiter(1)).unwrap();
    let stale = queue.begin_due(now(110)).expect("first activation entered");
    assert_eq!(queue.finish_exact(stale, true), Some(stale));

    // The numeric TID, badge, and Reply slot can all be reused. An old queue ticket
    // and activation snapshot cannot complete or cancel the replacement.
    queue.insert(waiter(2)).unwrap();
    assert!(!queue.begin_cancel_exact(stale));
    assert_eq!(queue.finish_exact(stale, true), None);
    let replacement = queue.begin_due(now(110)).expect("new activation entered");
    assert_ne!(replacement.sequence, stale.sequence);
    assert_ne!(replacement.observation, stale.observation);
    assert_eq!(
        queue.len(),
        1,
        "stale cancellation must retain the new owner"
    );
}

#[test]
fn unrelated_thread_teardown_needs_no_delay_activation() {
    let mut queue = Queue::new();
    assert!(!queue.has_thread_id(7));
    queue.insert(waiter(1)).unwrap();
    assert!(!queue.has_thread_id(8));
    let selected = queue.begin_due(now(110)).unwrap();
    assert_eq!(queue.finish_exact(selected, false), None);
    assert!(
        queue.has_thread_id(7),
        "uncertain Reply retains the owning thread"
    );
    assert_eq!(queue.finish_exact(selected, true), Some(selected));
    assert!(!queue.has_thread_id(7));
}
