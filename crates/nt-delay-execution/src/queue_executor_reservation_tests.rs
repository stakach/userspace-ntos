use super::*;

fn now() -> TimeSnapshot {
    TimeSnapshot {
        monotonic_100ns: 110,
        system_time_100ns: 1_010,
        clock_generation: 0,
    }
}

fn activation(generation: u64) -> WaitActivation {
    WaitActivation {
        process: nt_types::ProcessIdentity {
            pid: 4,
            generation: nt_types::ProcessGeneration::Hosted(3),
        },
        thread_generation: generation,
    }
}

fn executor_waiter(owner: u64, generation: u64) -> Waiter<u64> {
    Waiter {
        deadline: due_time(-10, 100, 1_000),
        sequence: 0,
        owner: WaitOwner::Executor(owner),
        thread_id: 7,
        badge: 200,
        activation: activation(generation),
        observation: None,
    }
}

#[test]
fn reserved_executor_wait_is_not_due_until_checked_park_activation() {
    let mut queue = Queue::new();
    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let reserved = queue.reserved_executor_waiter(&reservation).unwrap();
    assert_ne!(reservation.queue_identity(), 0);
    assert_ne!(reserved.sequence, 0);
    assert_eq!(reservation.sequence(), reserved.sequence);
    assert_eq!(queue.len(), 1, "the reserved row still blocks retirement");
    assert!(queue.has_thread_id(7));
    assert_eq!(queue.next_deadline(now()), None);
    assert_eq!(queue.waiting_by_sequence(reserved.sequence), None);
    assert_eq!(queue.begin_due(now()), None);
    assert_eq!(queue.begin_cancel_exact(reserved), None);

    let activated =
        unsafe { queue.activate_reserved_executor_after_park(reservation, 42, activation(11)) }
            .unwrap();
    assert_eq!(activated, reserved);
    assert_eq!(
        queue.waiting_by_sequence(activated.sequence),
        Some(activated)
    );
    assert!(queue.next_deadline(now()).is_some());
    let due = queue
        .begin_due(now())
        .expect("checked park admits the timer");
    assert_eq!(due.waiter(), activated);
    assert_eq!(queue.checked_root_reply_due(due), None);
    assert_eq!(queue.finish_due_exact(due, true), Some(activated));
}

#[test]
fn wrong_owner_activation_and_queue_cannot_activate_reserved_wait() {
    let mut first = Queue::new();
    let mut foreign = Queue::new();
    let reservation = first
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let reserved = first.reserved_executor_waiter(&reservation).unwrap();
    let _foreign_reservation = foreign
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();

    assert_eq!(foreign.reserved_executor_waiter(&reservation), None);
    let reservation =
        unsafe { foreign.activate_reserved_executor_after_park(reservation, 42, activation(11)) }
            .unwrap_err();
    let reservation =
        unsafe { first.activate_reserved_executor_after_park(reservation, 43, activation(11)) }
            .unwrap_err();
    let reservation =
        unsafe { first.activate_reserved_executor_after_park(reservation, 42, activation(12)) }
            .unwrap_err();
    assert_eq!(first.reserved_executor_waiter(&reservation), Some(reserved));
    assert_eq!(first.begin_due(now()), None);
    assert_eq!(
        unsafe { first.activate_reserved_executor_after_park(reservation, 42, activation(11)) }
            .unwrap(),
        reserved
    );
}

#[test]
fn no_effect_removal_spends_ticket_without_touching_replacement() {
    let mut queue = Queue::new();
    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let original = queue.reserved_executor_waiter(&reservation).unwrap();
    let reservation =
        unsafe { queue.remove_reserved_executor_no_effect(reservation, 42, activation(12)) }
            .unwrap_err();
    let reservation =
        unsafe { queue.remove_reserved_executor_no_effect(reservation, 43, activation(11)) }
            .unwrap_err();
    assert_eq!(queue.reserved_executor_waiter(&reservation), Some(original));
    assert_eq!(
        unsafe { queue.remove_reserved_executor_no_effect(reservation, 42, activation(11)) }
            .unwrap(),
        original
    );
    assert!(queue.is_empty());

    let replacement = queue
        .reserve_executor_wait(executor_waiter(42, 12))
        .unwrap();
    assert!(replacement.sequence() > original.sequence);
    assert_eq!(queue.waiting_by_sequence(original.sequence), None);
    let replacement =
        unsafe { queue.activate_reserved_executor_after_park(replacement, 42, activation(11)) }
            .unwrap_err();
    let mut expected = executor_waiter(42, 12);
    expected.sequence = replacement.sequence();
    assert_eq!(queue.reserved_executor_waiter(&replacement), Some(expected));
    assert_eq!(queue.begin_due(now()), None);
}

#[test]
fn root_reply_and_invalid_activation_cannot_reserve_executor_capacity() {
    let mut queue = Queue::<u64>::new();
    let mut root = executor_waiter(42, 11);
    root.owner = WaitOwner::RootReply(NonZeroU64::new(300).unwrap());
    assert!(matches!(
        queue.reserve_executor_wait(root),
        Err(ExecutorReserveError::WrongOwner)
    ));
    assert!(matches!(
        queue.reserve_executor_wait(executor_waiter(42, 0)),
        Err(ExecutorReserveError::InvalidActivation)
    ));
    assert!(queue.is_empty());
    assert_eq!(queue.identity(), None);
}

#[test]
fn executor_due_selection_leaves_root_reply_and_reserved_job_untouched() {
    let mut queue = Queue::<u64>::new();
    let mut root = executor_waiter(41, 11);
    root.owner = WaitOwner::RootReply(NonZeroU64::new(300).unwrap());
    let root_sequence = queue.insert(root).unwrap();
    let reserved = queue
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let active = queue.insert(executor_waiter(43, 11)).unwrap();

    let due = queue
        .begin_executor_due(now())
        .expect("executor row is due");
    assert_eq!(due.waiter().sequence, active);
    assert_eq!(queue.checked_root_reply_due(due), None);
    assert_eq!(queue.finish_due_exact(due, true), Some(due.waiter()));
    assert_eq!(
        queue.reserved_executor_waiter(&reserved).unwrap().sequence,
        reserved.sequence()
    );
    let root_due = queue
        .begin_root_due(now())
        .expect("root reply is still waiting");
    assert_eq!(root_due.waiter().sequence, root_sequence);
    assert_eq!(queue.checked_root_reply_due(root_due), NonZeroU64::new(300));
}

#[test]
fn no_effect_due_reoffer_preserves_ticket_and_cannot_reopen_cancel_or_foreign_queue() {
    let mut queue = Queue::<u64>::new();
    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let waiting =
        unsafe { queue.activate_reserved_executor_after_park(reservation, 42, activation(11)) }
            .unwrap();
    let due = queue.begin_executor_due(now()).unwrap();
    let mut foreign = Queue::<u64>::new();
    let foreign_reservation = foreign
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    unsafe {
        foreign.activate_reserved_executor_after_park(foreign_reservation, 42, activation(11))
    }
    .unwrap();
    assert!(!unsafe { foreign.reoffer_executor_due_no_effect(due) });
    assert!(unsafe { queue.reoffer_executor_due_no_effect(due) });
    assert!(!queue.due_claim_is_current(due));
    assert_eq!(queue.waiting_by_sequence(waiting.sequence), Some(waiting));
    let reoffered = queue.begin_executor_due(now()).unwrap();
    assert_eq!(reoffered.waiter(), waiting);
    assert_eq!(
        queue.finish_due_exact(due, true),
        None,
        "a reoffered due attempt cannot revive an earlier claim"
    );
    assert_eq!(queue.finish_due_exact(reoffered, true), Some(waiting));

    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 12))
        .unwrap();
    let waiting =
        unsafe { queue.activate_reserved_executor_after_park(reservation, 42, activation(12)) }
            .unwrap();
    let due = queue.begin_executor_due(now()).unwrap();
    let cancel = queue.begin_cancel_exact(waiting).unwrap();
    assert!(!unsafe { queue.reoffer_executor_due_no_effect(due) });
    assert!(queue.cancel_claim_is_current(cancel));
}

#[test]
fn exhausted_due_attempt_identity_retains_entered_claim() {
    let mut queue = Queue::<u64>::new();
    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    unsafe { queue.activate_reserved_executor_after_park(reservation, 42, activation(11)) }
        .unwrap();
    queue.next_due_attempt = u64::MAX - 1;
    let due = queue.begin_executor_due(now()).unwrap();
    assert!(!unsafe { queue.reoffer_executor_due_no_effect(due) });
    assert!(queue.due_claim_is_current(due));
    assert_eq!(
        queue.next_deadline(now()),
        None,
        "entered due remains retained, not spuriously scheduled with a wrapped identity"
    );
}

#[test]
fn executor_cancel_enters_only_the_exact_waiting_row() {
    let mut queue = Queue::<u64>::new();
    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let waiting =
        unsafe { queue.activate_reserved_executor_after_park(reservation, 42, activation(11)) }
            .unwrap();
    let mut foreign = Queue::<u64>::new();
    let foreign_reservation = foreign
        .reserve_executor_wait(executor_waiter(42, 11))
        .unwrap();
    let foreign_waiting = unsafe {
        foreign.activate_reserved_executor_after_park(foreign_reservation, 42, activation(11))
    }
    .unwrap();
    assert_eq!(
        queue.begin_executor_cancel_waiting_exact(foreign.identity().unwrap(), foreign_waiting),
        None
    );
    let identity = queue.identity().unwrap();
    let mut wrong = waiting;
    wrong.activation = activation(12);
    assert_eq!(
        queue.begin_executor_cancel_waiting_exact(identity, wrong),
        None
    );
    let cancel = queue
        .begin_executor_cancel_waiting_exact(identity, waiting)
        .expect("exact waiting executor row may enter cancellation");
    assert_eq!(
        queue.begin_executor_cancel_waiting_exact(identity, waiting),
        None
    );
    assert!(queue.cancel_claim_is_current(cancel));
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(waiting));

    let reservation = queue
        .reserve_executor_wait(executor_waiter(42, 12))
        .unwrap();
    let replacement =
        unsafe { queue.activate_reserved_executor_after_park(reservation, 42, activation(12)) }
            .unwrap();
    assert!(replacement.sequence > waiting.sequence);
    assert_eq!(
        queue.begin_executor_cancel_waiting_exact(identity, waiting),
        None
    );
    let due = queue.begin_executor_due(now()).unwrap();
    assert_eq!(
        queue.begin_executor_cancel_waiting_exact(identity, replacement),
        None
    );
    assert!(queue.due_claim_is_current(due));
}
