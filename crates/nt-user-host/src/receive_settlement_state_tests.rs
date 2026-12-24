use super::*;

#[test]
fn a_selected_child_owns_the_loop_until_its_boundary_transfers() {
    let mut state = ReceiveSettlementState::<u8>::new();
    assert!(state.is_selected() && !state.is_rejected() && !state.is_transferred());
    assert!(state.can_settle());
    assert_eq!(state.transfer(), Ok(()));
    assert!(!state.is_selected() && state.is_transferred());
    assert_eq!(
        state.transfer(),
        Err(ReceiveSettlementStateError::NotSelected)
    );
}

#[test]
fn a_rejected_settlement_is_kept_and_the_child_stays_selected() {
    let mut state = ReceiveSettlementState::new();
    state
        .selected_mut()
        .expect("a new child is selected")
        .reject(7u8);
    assert!(state.is_selected() && state.is_rejected());
    assert_eq!(state, ReceiveSettlementState::Rejected(7));
    // A refused child never transfers and cannot be refused again.
    assert_eq!(
        state.transfer(),
        Err(ReceiveSettlementStateError::NotSelected)
    );
    assert!(state.selected_mut().is_none() && !state.can_settle());
    assert_eq!(state, ReceiveSettlementState::Rejected(7));
}

#[test]
fn a_transferred_child_cannot_be_refused() {
    let mut state = ReceiveSettlementState::<u8>::new();
    state.transfer().unwrap();
    assert!(state.selected_mut().is_none() && !state.can_settle());
    assert!(state.is_transferred());
}

/// #727 7d: a child whose ACK was refused or is indeterminate is quarantined. It stops owning
/// the loop, can no longer settle, transfer or be quarantined again.
#[test]
fn a_quarantined_child_stops_owning_the_loop_and_never_settles() {
    for cause in [ReceiveQuarantineCause::AckNotSent, ReceiveQuarantineCause::AckIndeterminate] {
        let mut state = ReceiveSettlementState::<u8>::new();
        state.selected_mut().expect("a new child is selected").quarantine(cause);
        assert_eq!(state, ReceiveSettlementState::Quarantined(cause));
        assert!(state.is_quarantined());
        assert!(!state.is_selected(), "a quarantined child no longer gates the loop");
        assert!(!state.is_rejected() && !state.is_transferred() && !state.can_settle());
        assert!(state.selected_mut().is_none(), "a quarantine is recorded once");
        assert_eq!(state.transfer(), Err(ReceiveSettlementStateError::NotSelected));
        assert_eq!(state, ReceiveSettlementState::Quarantined(cause));
    }
}

/// Only a Selected, unrefused child can be quarantined: a refused receipt or a transferred
/// boundary is never replaced.
#[test]
fn only_a_selected_child_is_quarantined() {
    let mut rejected = ReceiveSettlementState::new();
    rejected.selected_mut().unwrap().reject(7u8);
    assert!(rejected.selected_mut().is_none() && !rejected.is_quarantined());
    let mut transferred = ReceiveSettlementState::<u8>::new();
    transferred.transfer().unwrap();
    assert!(transferred.selected_mut().is_none() && !transferred.is_quarantined());
}

/// #727 7e: a finished child whose parent waits for the shared page stops owning the loop. Its
/// boundary still transfers once, and nothing else can happen to its settlement.
#[test]
fn a_waiting_parent_leaves_the_loop_and_still_transfers_once() {
    let mut state = ReceiveSettlementState::<u8>::new();
    state.selected_mut().expect("a new child is selected").wait_for_page();
    assert!(state.is_waiting() && !state.is_selected(), "the loop is free");
    assert!(!state.is_transferred() && !state.is_quarantined() && !state.can_settle());
    assert!(state.selected_mut().is_none(), "it cannot be refused or quarantined");
    assert_eq!(state.transfer(), Ok(()));
    assert!(state.is_transferred() && !state.is_waiting());
    assert_eq!(state.transfer(), Err(ReceiveSettlementStateError::NotSelected));
}

/// #727 7f: when the page its parent needs is lost, a finished child is quarantined whether it
/// still owns the loop or its parent already waits. Nothing else can quarantine a boundary.
#[test]
fn a_finished_child_whose_page_is_lost_is_quarantined() {
    let lost = ReceiveQuarantineCause::PageLost;
    for waits in [false, true] {
        let mut state = ReceiveSettlementState::<u8>::new();
        if waits {
            state.selected_mut().unwrap().wait_for_page();
        }
        assert_eq!(state.quarantine_finished(lost), Ok(()));
        assert_eq!(state, ReceiveSettlementState::Quarantined(lost));
        assert!(!state.is_selected() && !state.is_waiting());
        assert_eq!(state.transfer(), Err(ReceiveSettlementStateError::NotSelected));
        assert_eq!(state.quarantine_finished(lost), Err(ReceiveSettlementStateError::NotSelected));
    }
    let mut rejected = ReceiveSettlementState::new();
    rejected.selected_mut().unwrap().reject(7u8);
    assert_eq!(rejected.quarantine_finished(lost), Err(ReceiveSettlementStateError::NotSelected));
    assert_eq!(rejected, ReceiveSettlementState::Rejected(7));
}
