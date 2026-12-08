//! A parked AddDevice serialises only its own devnode; other drivers' Calls run (#420).
//!
//! The exclusive turn deferred every root Call. When Disk's AddDevice child targeted
//! storahci while storahci's primary was starting its second adapter, storahci's own Calls
//! were deferred too. It could never finish that start or admit the child: a livelock.

use nt_driver_start::{parked_turn_call, ParkedTurn, ParkedTurnCall};

const ALL: [ParkedTurn; 4] = [
    ParkedTurn::AddDevice,
    ParkedTurn::QueuedCallback,
    ParkedTurn::ConnectPump,
    ParkedTurn::FilePump,
];

#[test]
fn a_call_to_the_target_driver_is_admitted_during_another_drivers_add_device() {
    assert_eq!(
        parked_turn_call(ParkedTurn::AddDevice, false, false, false),
        ParkedTurnCall::Admit,
        "the child's target driver could not run while another driver's AddDevice was parked"
    );
}

/// A queued work-item callback parked on its own lane holds nothing an unrelated Call needs
/// (#382). Returning every Call to ingress stalled each caller behind that one callback.
#[test]
fn a_parked_queued_callback_admits_an_unrelated_call_like_add_device() {
    assert_eq!(
        parked_turn_call(ParkedTurn::QueuedCallback, false, false, false),
        ParkedTurnCall::Admit,
        "an unrelated Call waited for another provider's queued callback to settle"
    );
}

#[test]
fn the_turn_defers_only_what_the_root_defers_for_every_call() {
    for turn in ALL {
        assert_eq!(
            parked_turn_call(turn, true, false, false),
            ParkedTurnCall::Defer
        );
        assert_eq!(
            parked_turn_call(turn, false, true, false),
            ParkedTurnCall::Defer
        );
        assert_eq!(
            parked_turn_call(turn, true, true, false),
            ParkedTurnCall::Defer
        );
    }
}

/// A held CONNECT or File pump holds only its provider parent's Reply and lane (#382 S2). An
/// unrelated Call runs; one aimed at that provider is refused by its lane admission instead.
#[test]
fn a_held_connect_or_file_pump_admits_an_unrelated_call() {
    for turn in [ParkedTurn::ConnectPump, ParkedTurn::FilePump] {
        assert_eq!(
            parked_turn_call(turn, false, false, false),
            ParkedTurnCall::Admit,
            "{turn:?} held an unrelated Call behind its own settlement"
        );
    }
}

/// A held settlement returns its selected Receive child to its row as a handback, for the
/// root's next receive to re-import and its next pass to admit alone (#382 S2).
#[test]
fn a_held_settlement_returns_its_selected_receive_child_to_its_row() {
    for turn in [
        ParkedTurn::QueuedCallback,
        ParkedTurn::ConnectPump,
        ParkedTurn::FilePump,
    ] {
        assert_eq!(
            parked_turn_call(turn, false, false, true),
            ParkedTurnCall::Defer,
            "{turn:?} admitted its own selected Receive child as a fresh Call"
        );
    }
    // An AddDevice turn imports its child at the Receive-child boundary as an admitted Call.
    assert_eq!(
        parked_turn_call(ParkedTurn::AddDevice, false, false, true),
        ParkedTurnCall::Admit
    );
}

/// #382 S3d: only a File or CONNECT pump parks its own awaited child or restore as a held
/// owner. A queued callback needs its exact selector permit; an AddDevice parks as its turn.
#[test]
fn only_a_pump_parks_its_own_child_as_a_held_owner() {
    for owner in ALL {
        assert_eq!(
            owner.parks_own_child(),
            matches!(owner, ParkedTurn::FilePump | ParkedTurn::ConnectPump),
            "{owner:?}"
        );
    }
}
