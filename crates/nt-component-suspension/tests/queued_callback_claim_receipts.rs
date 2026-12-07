//! A parked queued callback's one-use child receipt and its claim's retirement watch. The
//! root turn itself is the claim's exact selector, held by the executive's parked-turn owner;
//! these are the claim-scoped records it consumes.

use nt_component_suspension::{
    RetainedChildDispatch, RetainedChildDispatchError, RootChildRetirementWatches,
};

/// Queue row generation: slot index, invocation ring head, and claim sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Claim {
    index: usize,
    head: u64,
    sequence: u64,
}

const CLAIM: Claim = Claim {
    index: 9,
    head: 799,
    sequence: 5,
};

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
fn a_reused_slot_or_other_key_cannot_retire_the_watched_claim() {
    let reused_slot = Claim {
        sequence: 6,
        ..CLAIM
    };
    let other_key = Claim { head: 800, ..CLAIM };
    let mut watches = RootChildRetirementWatches::new();
    watches.watch(CLAIM).unwrap();
    for foreign in [reused_slot, other_key] {
        assert!(!watches.acknowledge(foreign));
        assert!(!watches.retired(foreign));
        assert!(!watches.consume(foreign));
    }
    assert!(watches.watched(CLAIM) && !watches.retired(CLAIM));
}

#[test]
fn a_newer_claim_retires_without_sealing_the_older_receipt() {
    let newer = Claim {
        index: 4,
        head: 12,
        sequence: 6,
    };
    let mut watches = RootChildRetirementWatches::new();
    watches.watch(CLAIM).unwrap();
    watches.watch(newer).unwrap();
    assert!(watches.acknowledge(newer));
    assert!(!watches.retired(CLAIM));
    assert!(watches.consume(newer));
    assert!(watches.acknowledge(CLAIM));
    assert!(watches.consume(CLAIM));
    assert!(!watches.watched(CLAIM) && !watches.watched(newer));
}

#[test]
fn unwatched_claim_retires_without_a_receipt() {
    let mut watches = RootChildRetirementWatches::<Claim>::new();
    assert!(
        !watches.acknowledge(CLAIM),
        "a callback that never parked has no root receipt"
    );
    assert!(!watches.retired(CLAIM));
    assert!(!watches.consume(CLAIM));
    watches.watch(CLAIM).unwrap();
    assert!(!watches.retired(CLAIM));
    assert!(!watches.consume(CLAIM));
}
