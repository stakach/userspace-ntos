//! A parked AddDevice serialises only its own devnode; other drivers' Calls run (#420).
//!
//! The exclusive turn deferred every root Call. When Disk's AddDevice child targeted
//! storahci while storahci's primary was starting its second adapter, storahci's own Calls
//! were deferred too. It could never finish that start or admit the child: a livelock.

use nt_driver_start::{parked_turn_call, ParkedTurn, ParkedTurnCall};

#[test]
fn a_call_to_the_target_driver_is_admitted_during_another_drivers_add_device() {
    assert_eq!(
        parked_turn_call(ParkedTurn::AddDevice, false, false),
        ParkedTurnCall::Admit,
        "the child's target driver could not run while another driver's AddDevice was parked"
    );
}

/// A queued work-item callback parked on its own lane holds nothing an unrelated Call needs
/// (#382). Returning every Call to ingress stalled each caller behind that one callback.
#[test]
fn a_parked_queued_callback_admits_an_unrelated_call_like_add_device() {
    assert_eq!(
        parked_turn_call(ParkedTurn::QueuedCallback, false, false),
        ParkedTurnCall::Admit,
        "an unrelated Call waited for another provider's queued callback to settle"
    );
}

#[test]
fn the_turn_defers_only_what_the_root_defers_for_every_call() {
    for turn in [ParkedTurn::AddDevice, ParkedTurn::QueuedCallback] {
        assert_eq!(parked_turn_call(turn, true, false), ParkedTurnCall::Defer);
        assert_eq!(parked_turn_call(turn, false, true), ParkedTurnCall::Defer);
        assert_eq!(parked_turn_call(turn, true, true), ParkedTurnCall::Defer);
    }
}
