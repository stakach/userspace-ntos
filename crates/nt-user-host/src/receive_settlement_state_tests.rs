use super::*;

#[test]
fn a_selected_child_owns_the_loop_until_its_boundary_transfers() {
    let mut state = ReceiveSettlementState::<u8>::new();
    assert!(state.is_selected() && !state.is_rejected() && !state.is_transferred());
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
    assert_eq!(state.reject(7u8), Ok(()));
    assert!(state.is_selected() && state.is_rejected());
    assert_eq!(state, ReceiveSettlementState::Rejected(7));
    // A refused child never transfers, and a second refusal hands its receipt back.
    assert_eq!(
        state.transfer(),
        Err(ReceiveSettlementStateError::NotSelected)
    );
    assert_eq!(state.reject(8), Err(8));
    assert_eq!(state, ReceiveSettlementState::Rejected(7));
}

#[test]
fn a_transferred_child_cannot_be_refused() {
    let mut state = ReceiveSettlementState::new();
    state.transfer().unwrap();
    assert_eq!(state.reject(9u8), Err(9));
    assert!(state.is_transferred());
}
