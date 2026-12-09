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
