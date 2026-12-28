//! A parked provider step's child receipt is deposited once and consumed once, by the exact
//! dispatch and Reply that asked for the child.

use nt_component_suspension::{
    RetainedChildDispatch, RetainedChildDispatchError, RetainedChildDispatchPhase,
};

#[test]
fn child_receipt_is_deposited_and_consumed_once() {
    let exact = (7_u64, 11_u64, 13_u64, 17_u64);
    let foreign_reply = (7, 11, 14, 17);
    let mut step = RetainedChildDispatch::retain(exact, Box::new(13_u64));
    step.park_for_child(exact).unwrap();
    let (_, receipt) = step
        .record_child_step(foreign_reply, Box::new(31_u64))
        .unwrap_err();
    assert_eq!(*receipt, 31);
    step.record_child_step(exact, receipt).unwrap();
    let (error, duplicate) = step.record_child_step(exact, Box::new(32)).unwrap_err();
    assert_eq!(error, RetainedChildDispatchError::InvalidPhase);
    assert_eq!(*duplicate, 32);
    step.begin_restore(exact).unwrap();
    assert_eq!(
        *step.take_child_step_for_native_restore(exact).unwrap(),
        31
    );
    assert!(step.take_child_step_for_native_restore(exact).is_err());
    step.acknowledge_restore(exact).unwrap();
    let (owner, terminal) = step.finish_terminal(exact, Box::new(41)).unwrap();
    assert_eq!((*owner, *terminal), (13, 41));
}

#[test]
fn each_parked_step_keeps_a_move_only_child_receipt() {
    let older = (11_u64, 31_u64, 101_u64, 501_u64);
    let newer = (11_u64, 31_u64, 102_u64, 502_u64);
    let first_worker = (701_u64, 801_u64, 901_u64, 1001_u64, 1101_u64);
    let second_worker = (702_u64, 802_u64, 902_u64, 1002_u64, 1102_u64);
    let old_key = (older, first_worker);
    let new_key = (newer, second_worker);
    let mut old_step = RetainedChildDispatch::retain(old_key, Box::new(41_u64));
    let mut new_step = RetainedChildDispatch::retain(new_key, Box::new(42_u64));
    old_step.park_for_child(old_key).unwrap();
    new_step.park_for_child(new_key).unwrap();

    let (_, wrong_step) = old_step.record_child_step(new_key, Box::new(51_u64))
        .unwrap_err();
    assert_eq!(*wrong_step, 51);
    new_step.record_child_step(new_key, wrong_step).unwrap();
    assert!(new_step.record_child_step(new_key, Box::new(52_u64)).is_err());
    new_step.begin_restore(new_key).unwrap();
    assert_eq!(*new_step.take_child_step_for_native_restore(new_key).unwrap(), 51);
    assert!(new_step.take_child_step_for_native_restore(new_key).is_err());
    assert!(old_step.take_child_step_for_native_restore(old_key).is_err(),
        "the newer worker's receipt never authorizes the older worker");
    new_step.acknowledge_restore(new_key).unwrap();
    let (owner, terminal) = new_step.finish_terminal(new_key, Box::new(61_u64)).unwrap();
    assert_eq!((*owner, *terminal), (42, 61));
    assert_eq!(old_step.phase(),
        RetainedChildDispatchPhase::Parked);
}
