use nt_driver_start::{AddDeviceRootTurn, PendingOperationTable, RootArrival, RootTurnError};

#[test]
fn exact_parked_turn_rejects_a_reused_slot() {
    let mut table = PendingOperationTable::with_capacity(1);
    let first = table.reserve().unwrap();
    table.publish(first, ()).unwrap();
    let mut turn = AddDeviceRootTurn::new(first);

    table.take(first.slot()).unwrap();
    let reused = table.reserve().unwrap();
    table.publish(reused, ()).unwrap();
    assert_eq!(first.slot(), reused.slot());
    assert_ne!(first, reused);
    assert_eq!(turn.retry_deadline(reused), Err(RootTurnError::WrongOwner));
    assert_eq!(
        turn.observe_arrival(reused, RootArrival::Irq),
        Err(RootTurnError::WrongOwner)
    );
    let turn = turn
        .settle(reused)
        .expect_err("wrong generation retains the turn");
    assert!(turn.settle(first).is_ok());
}

#[test]
fn only_a_due_timer_consumes_the_exact_retry_deadline() {
    let mut table = PendingOperationTable::with_capacity(1);
    let owner = table.reserve().unwrap();
    table.publish(owner, ()).unwrap();
    let mut turn = AddDeviceRootTurn::new(owner);
    let deadline = turn.arm_retry(owner, 100, 1_000).unwrap();
    assert_eq!(deadline, 1_100);
    assert_eq!(turn.retry_deadline(owner), Ok(Some(deadline)));
    assert_eq!(turn.observe_arrival(owner, RootArrival::Irq), Ok(()));
    assert_eq!(
        turn.observe_arrival(owner, RootArrival::Timer { now: 1_099 }),
        Ok(())
    );
    assert_eq!(turn.retry_deadline(owner), Ok(Some(deadline)));
    assert_eq!(
        turn.observe_arrival(owner, RootArrival::Timer { now: 1_100 }),
        Ok(())
    );
    assert_eq!(turn.retry_deadline(owner), Ok(None));
    assert!(turn.settle(owner).is_ok());
}
