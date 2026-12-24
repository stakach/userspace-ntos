use super::*;

const NOW: TimeSnapshot = TimeSnapshot {
    monotonic_100ns: 100,
    system_time_100ns: 1_000,
    clock_generation: 0,
};

fn waiting(queue: &mut Queue<u64>, deadline: Deadline, thread_id: u64) -> Waiter<u64> {
    let mut waiter = Waiter {
        deadline,
        sequence: 0,
        owner: thread_id + 100,
        thread_id,
        badge: thread_id + 200,
        activation: WaitActivation {
            process: nt_types::ProcessIdentity {
                pid: 4,
                generation: nt_types::ProcessGeneration::Hosted(1),
            },
            thread_generation: thread_id,
        },
        observation: None,
    };
    waiter.sequence = queue.insert(waiter).unwrap();
    waiter
}

#[test]
fn an_alert_makes_only_its_exact_wait_due() {
    let mut queue = Queue::new();
    let infinite = waiting(&mut queue, Deadline::Infinite, 7);
    let finite = waiting(&mut queue, due_time(-10, 100, 1_000), 8);
    let identity = queue.identity().unwrap();
    assert!(!queue.is_due_exact(infinite, NOW));
    assert_eq!(queue.next_deadline(NOW), Some(110));

    assert!(queue.alert_executor_waiting_exact(identity, infinite));
    assert!(queue.is_due_exact(infinite, NOW));
    assert!(!queue.is_due_exact(finite, NOW));
    assert_eq!(
        queue.next_deadline(NOW),
        Some(100),
        "an alerted wait is due now"
    );

    assert_eq!(queue.begin_executor_due_exact(identity, NOW, finite), None);
    let due = queue
        .begin_executor_due_exact(identity, NOW, infinite)
        .unwrap();
    assert_eq!(due.waiter(), infinite);
    assert_eq!(queue.next_deadline(NOW), Some(110));
    assert_eq!(queue.finish_due_exact(due, true), Some(infinite));
}

#[test]
fn an_alert_is_refused_for_an_entered_cancelled_or_foreign_wait() {
    let mut queue = Queue::new();
    let entered = waiting(&mut queue, due_time(-10, 90, 990), 7);
    let cancelled = waiting(&mut queue, Deadline::Infinite, 8);
    let identity = queue.identity().unwrap();
    queue
        .begin_executor_due_exact(identity, NOW, entered)
        .unwrap();
    queue
        .begin_executor_cancel_waiting_exact(identity, cancelled)
        .unwrap();
    assert!(!queue.alert_executor_waiting_exact(identity, entered));
    assert!(!queue.alert_executor_waiting_exact(identity, cancelled));

    let waiter = waiting(&mut queue, Deadline::Infinite, 9);
    let mut foreign = Queue::new();
    waiting(&mut foreign, Deadline::Infinite, 9);
    assert!(!queue.alert_executor_waiting_exact(foreign.identity().unwrap(), waiter));
    assert!(!queue.is_due_exact(waiter, NOW));
}

#[test]
fn an_alert_survives_a_reoffered_attempt_but_not_slot_reuse() {
    let mut queue = Queue::new();
    let waiter = waiting(&mut queue, Deadline::Infinite, 7);
    let identity = queue.identity().unwrap();
    assert!(queue.alert_executor_waiting_exact(identity, waiter));
    let due = queue
        .begin_executor_due_exact(identity, NOW, waiter)
        .unwrap();
    // SAFETY: this test queue has no worker, so the claim had no native effect.
    assert!(unsafe { queue.reoffer_executor_due_no_effect(due) });
    assert!(queue.is_due_exact(waiter, NOW));
    let due = queue
        .begin_executor_due_exact(identity, NOW, waiter)
        .unwrap();
    assert!(queue.finish_due_exact(due, true).is_some());

    let next = waiting(&mut queue, Deadline::Infinite, 7);
    assert!(!queue.is_due_exact(next, NOW));
    assert_eq!(queue.next_deadline(NOW), None);
}
