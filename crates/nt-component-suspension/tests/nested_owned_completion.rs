//! Disk AddDevice must wait for its exact directory close completion (#618).
//!
//! KVM 47263747972: a directory close retained route/lane/Reply/token while
//! Object Manager request 260 was pending. Its first poll returned Pending, but
//! the nested runner classified `false` as Uncertain and failed AddDevice before
//! the same request completed and entered its Reply. A pending owned completion
//! remains owned and in flight, provided its full identity still matches the
//! selected child. It is distinct from a no-effect admission refusal.

use nt_component_suspension::{
    fold_nested_child_redrive, nested_child_redrive_for_owned_completion,
    NestedChildDecision, NestedChildRedrive, NestedOwnedCompletion,
};

type Owner = NestedOwnedCompletion<u64, (u64, u64, u64)>;

const SELECTED: Owner = Owner {
    route: 1152921504606846997,
    dispatch: (17, 1, 1637),
    reply: 80651,
    token: 134,
};

#[test]
fn exact_owned_pending_close_restores_parent_to_await_its_reply() {
    let outcome = nested_child_redrive_for_owned_completion(
        false, false, SELECTED, Some(SELECTED),
    );
    assert_eq!(outcome, NestedChildRedrive::OwnedPending);
    assert_eq!(outcome.decision(), NestedChildDecision::RestoreParent);
    assert_ne!(outcome, NestedChildRedrive::Waiting);
}

#[test]
fn missing_or_different_completion_cannot_authorize_a_wait() {
    let mismatches = [
        None,
        Some(Owner { route: SELECTED.route + 1, ..SELECTED }),
        Some(Owner { dispatch: (18, 1, 1637), ..SELECTED }),
        Some(Owner { dispatch: (17, 2, 1637), ..SELECTED }),
        Some(Owner { dispatch: (17, 1, 1638), ..SELECTED }),
        Some(Owner { reply: SELECTED.reply + 1, ..SELECTED }),
        Some(Owner { token: SELECTED.token + 1, ..SELECTED }),
    ];
    for pending in mismatches {
        let outcome = nested_child_redrive_for_owned_completion(
            false, false, SELECTED, pending,
        );
        assert_eq!(outcome, NestedChildRedrive::Uncertain);
        assert_eq!(outcome.decision(), NestedChildDecision::Quarantine);
    }
}

#[test]
fn progress_and_refusal_keep_their_existing_priority() {
    assert_eq!(nested_child_redrive_for_owned_completion(
        true, false, SELECTED, Some(SELECTED),
    ), NestedChildRedrive::Progressed);
    assert_eq!(nested_child_redrive_for_owned_completion(
        false, true, SELECTED, None,
    ), NestedChildRedrive::Waiting);
}

#[test]
fn folding_keeps_owned_effect_distinct_and_never_masks_uncertainty() {
    use NestedChildRedrive::{OwnedPending, Progressed, Uncertain, Waiting};
    assert_eq!(fold_nested_child_redrive(Some(OwnedPending), Waiting), Some(OwnedPending));
    assert_eq!(fold_nested_child_redrive(Some(Waiting), OwnedPending), Some(OwnedPending));
    assert_eq!(fold_nested_child_redrive(Some(OwnedPending), Uncertain), Some(Uncertain));
    assert_eq!(fold_nested_child_redrive(Some(Uncertain), OwnedPending), Some(Uncertain));
    assert_eq!(fold_nested_child_redrive(Some(OwnedPending), Progressed), Some(Progressed));
    assert_eq!(fold_nested_child_redrive(Some(Progressed), OwnedPending), Some(Progressed));
}
