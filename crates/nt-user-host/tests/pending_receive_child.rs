//! #710: a pass that starts with a selected Receive child pending admits only that child. Its
//! current arrival can be a notification or an unrelated Call when provider work selected the
//! child after the turn's event was received. Those were admitted as the child and panicked.

use nt_user_host::pending_receive_child::{pending_child_arrival, PendingChildArrival};
use nt_user_host::receive_child_pagein::ReceiveChildRootEvent;

#[test]
fn only_the_selected_child_is_admitted_while_it_is_pending() {
    assert_eq!(
        pending_child_arrival(ReceiveChildRootEvent::SelectedChild, false),
        PendingChildArrival::AdmitChild
    );
}

#[test]
fn a_notification_is_latched_as_an_executive_event_not_admitted() {
    assert_eq!(
        pending_child_arrival(ReceiveChildRootEvent::Notification, false),
        PendingChildArrival::LatchNotification,
        "a timer or IRQ was admitted as the pending Receive child"
    );
}

#[test]
fn an_unrelated_call_returns_to_its_row_not_admitted() {
    assert_eq!(
        pending_child_arrival(ReceiveChildRootEvent::Unrelated, false),
        PendingChildArrival::ReturnUnrelated,
        "an unrelated Call ran while the Receive child was pending"
    );
}

#[test]
fn a_rescan_pass_has_no_arrival_and_only_receives() {
    for event in [
        ReceiveChildRootEvent::SelectedChild,
        ReceiveChildRootEvent::Notification,
        ReceiveChildRootEvent::Unrelated,
    ] {
        assert_eq!(
            pending_child_arrival(event, true),
            PendingChildArrival::ReceiveAgain,
            "{event:?}: a consumed message was handled again"
        );
    }
}
