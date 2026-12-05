//! Disk AddDevice must wait for its exact directory effect completion (#618).
//!
//! KVM 47263747972: a directory close retained route/lane/Reply/token while
//! Object Manager request 260 was pending. Its first poll returned Pending, but
//! the nested runner classified `false` as Uncertain and failed AddDevice before
//! the same request completed and entered its Reply. A pending owned completion
//! remains owned and in flight, provided its full identity still matches the
//! selected child. It is distinct from a no-effect admission refusal.

use nt_component_suspension::{
    fold_nested_child_redrive, nested_child_redrive_for_owned_effect_rows,
    NestedChildDecision, NestedChildRedrive,
    NestedOwnedCompletion, NestedOwnedEffectPhase, NestedOwnedEffectRow,
    NestedRetainedReplyPhase,
};

type Owner = NestedOwnedCompletion<u64, (u64, u64, u64)>;

const SELECTED: Owner = Owner {
    route: 1152921504606846997,
    dispatch: (17, 1, 1637),
    reply: 80651,
    token: 134,
};

// The native broker can hold independent directory effects from different devices. The
// contract takes the exact rows before and after one idle pass, an owner actually observed
// waiting in that pass, and whether a directory publication was uncertain or retryable.
// Effect phase and retained Reply phase are separate: a terminal effect may still own a
// Parked Reply. `ReplyEntered` is recorded before the native send, so only an exact ACK
// proves that an entered Reply can safely coexist with the pending close.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EffectKind { Close, MakeTemporary }

type EffectRow = NestedOwnedEffectRow<u64, (u64, u64, u64), EffectKind>;

const SECOND: Owner = Owner {
    route: 1152921504606847001,
    dispatch: (19, 4, 1642),
    reply: 80703,
    token: 139,
};

const FIRST_PENDING: EffectRow = EffectRow {
    owner: SELECTED,
    object_identity: 260,
    kind: EffectKind::Close,
    phase: NestedOwnedEffectPhase::CanonicalPending,
    reply_phase: NestedRetainedReplyPhase::Parked,
};

const SECOND_PENDING: EffectRow = EffectRow {
    owner: SECOND,
    object_identity: 271,
    kind: EffectKind::Close,
    phase: NestedOwnedEffectPhase::CanonicalPending,
    reply_phase: NestedRetainedReplyPhase::Parked,
};

// KVM 47285898123 entered op 15 (MakeTemporary) for this exact Reply while Disk
// AddDevice was parked. Object Manager request 270 was still pending at its first
// poll; that owned wait must preserve the parent just as a canonical close does.
const TEMPORARY_OWNER: Owner = Owner {
    route: 1152921504606846997,
    dispatch: (17, 1, 1728),
    reply: 80693,
    token: 145,
};

const TEMPORARY_PENDING: EffectRow = EffectRow {
    owner: TEMPORARY_OWNER,
    // Opaque fixture identity. The native log exposes request 270, not its object id.
    object_identity: 0x100,
    kind: EffectKind::MakeTemporary,
    phase: NestedOwnedEffectPhase::CanonicalPending,
    reply_phase: NestedRetainedReplyPhase::Parked,
};

fn owned_rows(before: &[EffectRow], after: &[EffectRow], uncertain_publication: bool)
    -> NestedChildRedrive
{
    nested_child_redrive_for_owned_effect_rows(
        false, false, before, after, Some(SELECTED), uncertain_publication,
    )
}

#[test]
fn exact_owned_pending_close_restores_parent_to_await_its_reply() {
    let outcome = owned_rows(&[FIRST_PENDING], &[FIRST_PENDING], false);
    assert_eq!(outcome, NestedChildRedrive::OwnedPending);
    assert_eq!(outcome.decision(), NestedChildDecision::RestoreParent);
    assert_ne!(outcome, NestedChildRedrive::Waiting);
}

#[test]
fn exact_owned_pending_make_temporary_restores_parent_to_await_its_reply() {
    let outcome = nested_child_redrive_for_owned_effect_rows(
        false, false, &[TEMPORARY_PENDING], &[TEMPORARY_PENDING],
        Some(TEMPORARY_OWNER), false,
    );
    assert_eq!(outcome, NestedChildRedrive::OwnedPending);
    assert_eq!(outcome.decision(), NestedChildDecision::RestoreParent);
    assert_ne!(outcome, NestedChildRedrive::Waiting);
}

#[test]
fn make_temporary_pending_requires_the_same_effect_and_parked_reply() {
    let row = TEMPORARY_PENDING;
    let owner = TEMPORARY_OWNER;
    for changed in [
        EffectRow { owner: Owner { route: owner.route + 1, ..owner }, ..row },
        EffectRow { owner: Owner { dispatch: (17, 2, 1728), ..owner }, ..row },
        EffectRow { owner: Owner { reply: owner.reply + 1, ..owner }, ..row },
        EffectRow { owner: Owner { token: owner.token + 1, ..owner }, ..row },
        EffectRow { object_identity: row.object_identity + 1, ..row },
        EffectRow { reply_phase: NestedRetainedReplyPhase::ReplyEntered, ..row },
        EffectRow { phase: NestedOwnedEffectPhase::Indeterminate, ..row },
    ] {
        assert_eq!(nested_child_redrive_for_owned_effect_rows(
            false, false, &[row], &[changed], Some(owner), false,
        ), NestedChildRedrive::Uncertain);
    }
    assert_eq!(nested_child_redrive_for_owned_effect_rows(
        false, false, &[row], &[row], Some(owner), true,
    ), NestedChildRedrive::Uncertain);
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
    for observed in mismatches {
        let outcome = nested_child_redrive_for_owned_effect_rows(
            false, false, &[FIRST_PENDING], &[FIRST_PENDING], observed, false,
        );
        assert_eq!(outcome, NestedChildRedrive::Uncertain);
        assert_eq!(outcome.decision(), NestedChildDecision::Quarantine);
    }
}

#[test]
fn progress_and_refusal_keep_their_existing_priority() {
    assert_eq!(nested_child_redrive_for_owned_effect_rows(
        true, false, &[FIRST_PENDING], &[FIRST_PENDING], Some(SELECTED), false,
    ), NestedChildRedrive::Progressed);
    assert_eq!(nested_child_redrive_for_owned_effect_rows(
        false, true, &[FIRST_PENDING], &[FIRST_PENDING], None, false,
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

#[test]
fn two_distinct_pending_closes_keep_the_parent_while_both_replies_are_owned() {
    let rows = [FIRST_PENDING, SECOND_PENDING];
    let outcome = owned_rows(&rows, &rows, false);
    assert_eq!(outcome, NestedChildRedrive::OwnedPending);
    assert_eq!(outcome.decision(), NestedChildDecision::RestoreParent);
    assert_eq!(nested_child_redrive_for_owned_effect_rows(
        false, false, &rows, &rows, Some(SECOND), false,
    ), NestedChildRedrive::OwnedPending);
}

#[test]
fn another_terminal_effect_with_parked_reply_does_not_invalidate_pending_close() {
    let rows = [FIRST_PENDING, EffectRow {
        phase: NestedOwnedEffectPhase::ReadyReply,
        ..SECOND_PENDING
    }];
    assert_eq!(owned_rows(&rows, &rows, false), NestedChildRedrive::OwnedPending);
}

#[test]
fn two_effect_owners_cannot_share_one_physical_reply() {
    let rows = [FIRST_PENDING, EffectRow {
        owner: Owner { reply: FIRST_PENDING.owner.reply, ..SECOND },
        ..SECOND_PENDING
    }];
    assert_eq!(owned_rows(&rows, &rows, false), NestedChildRedrive::Uncertain);
}

#[test]
fn another_reply_requires_exact_ack_before_it_can_coexist_with_pending_close() {
    let rows = [FIRST_PENDING, EffectRow {
        phase: NestedOwnedEffectPhase::ReplyEntered,
        reply_phase: NestedRetainedReplyPhase::ReplyEntered,
        ..SECOND_PENDING
    }];
    assert_eq!(owned_rows(&rows, &rows, false), NestedChildRedrive::Uncertain,
        "ReplyEntered precedes the native send and is not ACK proof");
    let acknowledged = [FIRST_PENDING, EffectRow {
        reply_phase: NestedRetainedReplyPhase::Acknowledged,
        ..rows[1]
    }];
    assert_eq!(owned_rows(&rows, &acknowledged, false), NestedChildRedrive::OwnedPending);
    assert_eq!(owned_rows(&acknowledged, &acknowledged, false), NestedChildRedrive::OwnedPending);
}

#[test]
fn every_effect_row_must_preserve_owner_object_and_phase() {
    let before = [FIRST_PENDING, SECOND_PENDING];
    for changed in [
        EffectRow { owner: Owner { route: SECOND.route + 1, ..SECOND }, ..SECOND_PENDING },
        EffectRow { owner: Owner { dispatch: (19, 5, 1642), ..SECOND }, ..SECOND_PENDING },
        EffectRow { owner: Owner { reply: SECOND.reply + 1, ..SECOND }, ..SECOND_PENDING },
        EffectRow { owner: Owner { token: SECOND.token + 1, ..SECOND }, ..SECOND_PENDING },
        EffectRow { object_identity: SECOND_PENDING.object_identity + 1, ..SECOND_PENDING },
        EffectRow { kind: EffectKind::MakeTemporary, ..SECOND_PENDING },
        EffectRow { phase: NestedOwnedEffectPhase::ReadyReply, ..SECOND_PENDING },
        EffectRow { phase: NestedOwnedEffectPhase::Indeterminate, ..SECOND_PENDING },
    ] {
        assert_eq!(owned_rows(&before, &[FIRST_PENDING, changed], false),
            NestedChildRedrive::Uncertain);
    }
}

#[test]
fn adding_or_removing_an_effect_row_cannot_borrow_anothers_proof() {
    let before = [FIRST_PENDING, SECOND_PENDING];
    assert_eq!(owned_rows(&before, &[FIRST_PENDING], false), NestedChildRedrive::Uncertain);
    assert_eq!(owned_rows(&[FIRST_PENDING], &before, false), NestedChildRedrive::Uncertain);
}

#[test]
fn an_idle_pass_needs_an_exact_observed_owned_row() {
    let rows = [FIRST_PENDING, SECOND_PENDING];
    for observed in [None, Some(Owner { token: SELECTED.token + 1, ..SELECTED })] {
        assert_eq!(nested_child_redrive_for_owned_effect_rows(
            false, false, &rows, &rows, observed, false,
        ), NestedChildRedrive::Uncertain);
    }
}

#[test]
fn a_reply_phase_mismatch_or_uncertain_publication_vetoes_owned_pending() {
    let ready = EffectRow {
        phase: NestedOwnedEffectPhase::ReadyReply,
        ..SECOND_PENDING
    };
    let entered = EffectRow {
        phase: NestedOwnedEffectPhase::ReplyEntered,
        reply_phase: NestedRetainedReplyPhase::Acknowledged,
        ..SECOND_PENDING
    };
    let ready_but_entered = EffectRow {
        reply_phase: NestedRetainedReplyPhase::ReplyEntered,
        ..ready
    };
    let entered_but_parked = EffectRow {
        reply_phase: NestedRetainedReplyPhase::Parked,
        ..entered
    };
    assert_eq!(owned_rows(&[FIRST_PENDING, ready], &[FIRST_PENDING, ready_but_entered], false),
        NestedChildRedrive::Uncertain);
    assert_eq!(owned_rows(&[FIRST_PENDING, entered], &[FIRST_PENDING, entered_but_parked], false),
        NestedChildRedrive::Uncertain);
    let before = [FIRST_PENDING, SECOND_PENDING];
    assert_eq!(owned_rows(&before, &before, true), NestedChildRedrive::Uncertain);
}
