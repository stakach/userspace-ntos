//! A parked queued callback has the same exact root retry authority as AddDevice, while its
//! physical child receipt remains one-use and owned separately.

use nt_component_suspension::{
    RetainedChildDispatch, RetainedChildDispatchError, RootChildArrival, RootChildTurn,
    RootChildTurnError,
};

#[test]
fn queued_callback_turn_keeps_its_exact_deadline_across_stale_wakes() {
    // Route, dispatch, Reply, and generation must all match. A reused queue index
    // or numeric Reply is not enough to select the parked native callback.
    let exact = (7_u64, 11_u64, 13_u64, 17_u64);
    let recycled = (7, 11, 13, 18);
    let mut turn = RootChildTurn::new(exact);
    assert_eq!(
        turn.retry_deadline(recycled),
        Err(RootChildTurnError::WrongOwner)
    );

    let deadline = turn.arm_retry(exact, 100, 25).unwrap();
    assert_eq!(deadline, 125);
    assert_eq!(
        turn.observe_arrival(exact, RootChildArrival::Timer { now: 124 }),
        Ok(())
    );
    assert_eq!(
        turn.retry_deadline(exact),
        Ok(Some(125)),
        "a stale timer cannot consume the later exact retry deadline"
    );
    assert_eq!(
        turn.observe_arrival(recycled, RootChildArrival::Timer { now: 125 }),
        Err(RootChildTurnError::WrongOwner)
    );
    assert_eq!(turn.retry_deadline(exact), Ok(Some(125)));
    assert_eq!(
        turn.observe_arrival(exact, RootChildArrival::Timer { now: 125 }),
        Ok(())
    );
    assert_eq!(turn.retry_deadline(exact), Ok(None));

    let turn = turn.settle(recycled).unwrap_err();
    assert!(turn.settle(exact).is_ok());
}

#[test]
fn queued_callback_child_receipt_is_deposited_and_consumed_once() {
    let exact = (7_u64, 11_u64, 13_u64, 17_u64);
    let foreign_reply = (7, 11, 14, 17);
    let mut callback = RetainedChildDispatch::retain(exact, Box::new(13_u64));
    callback.park_for_child(exact).unwrap();
    let (_, receipt) = callback
        .record_child_step(foreign_reply, Box::new(31_u64))
        .unwrap_err();
    assert_eq!(*receipt, 31);
    callback.record_child_step(exact, receipt).unwrap();
    let (error, duplicate) = callback.record_child_step(exact, Box::new(32)).unwrap_err();
    assert_eq!(error, RetainedChildDispatchError::InvalidPhase);
    assert_eq!(*duplicate, 32);
    callback.begin_restore(exact).unwrap();
    assert_eq!(
        *callback.take_child_step_for_native_restore(exact).unwrap(),
        31
    );
    assert!(callback.take_child_step_for_native_restore(exact).is_err());
    callback.acknowledge_restore(exact).unwrap();
    let (owner, terminal) = callback.finish_terminal(exact, Box::new(41)).unwrap();
    assert_eq!((*owner, *terminal), (13, 41));
}

#[test]
fn nested_callback_b_waits_without_discarding_older_callback_a() {
    let older = (7_u64, 11_u64, 13_u64, 17_u64);
    let newer = (7_u64, 12_u64, 14_u64, 18_u64);
    let mut turns = Vec::new();
    let mut a = RootChildTurn::new(older);
    a.arm_retry(older, 100, 25).unwrap();
    turns.push(a);
    turns.push(RootChildTurn::new(newer));

    // The top of the physical queue stack is B. A stale A wake cannot settle B.
    assert_eq!(turns.last().unwrap().owner(), newer);
    assert_eq!(
        turns.last().unwrap().retry_deadline(older),
        Err(RootChildTurnError::WrongOwner)
    );
    let b = turns.pop().unwrap();
    let b = b.settle(older).unwrap_err();
    assert!(b.settle(newer).is_ok());
    assert_eq!(turns.last().unwrap().owner(), older);
    assert_eq!(turns.last().unwrap().retry_deadline(older), Ok(Some(125)));
    let a = turns.pop().unwrap();
    assert!(a.settle(older).is_ok());
}
