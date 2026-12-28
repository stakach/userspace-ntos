//! A parked provider step's child receipt is deposited once and consumed once, by the exact
//! dispatch and Reply that asked for the child.

use nt_component_suspension::{RetainedChildDispatch, RetainedChildDispatchError};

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
