//! A directory publication can own a pending canonical request while its parent is parked (#607).
//!
//! KVM 47453295192: token 4 remained canonical-pending during Disk AddDevice, but a nested
//! pass with no admitted dispatch classified it Uncertain and quarantined the parent. The
//! broker phase also represents a certified no-effect Busy retry; these need different results.

use nt_component_suspension::{
    nested_child_redrive_for_owned_publication_rows, NestedChildDecision, NestedChildRedrive,
    NestedOwnedCompletion, NestedOwnedEffectPhase, NestedOwnedEffectRow,
    NestedOwnedPublicationPhase, NestedOwnedPublicationRow, NestedPublicationObservation,
    NestedRetainedReplyPhase,
};

type Owner = NestedOwnedCompletion<u64, (u64, u64, u64)>;
type Reservation = (u64, u64, u64); // reserved handle, canonical client, request identity
type Publication = NestedOwnedPublicationRow<u64, (u64, u64, u64), u64, Reservation>;
type Effect = NestedOwnedEffectRow<u64, (u64, u64, u64), u8>;

const TOKEN_FOUR: Owner = Owner {
    route: 1152921504606846997,
    dispatch: (17, 1, 1728),
    reply: 80770,
    token: 147,
};
const OTHER: Owner = Owner {
    route: 1152921504606847001,
    dispatch: (19, 2, 1730),
    reply: 80803,
    token: 148,
};
const REQUEST: Reservation = (0x1000, 7, 272);
const NO_EFFECT: Publication = Publication {
    owner: TOKEN_FOUR,
    canonical_reservation: 0x1000,
    reservation: (0x1000, 0, 0),
    phase: NestedOwnedPublicationPhase::BusyNoEffect,
    reply_phase: NestedRetainedReplyPhase::Parked,
};
const PENDING: Publication = Publication {
    owner: TOKEN_FOUR,
    canonical_reservation: 0x1000,
    reservation: REQUEST,
    phase: NestedOwnedPublicationPhase::PendingEffect,
    reply_phase: NestedRetainedReplyPhase::Parked,
};
const STABLE_EFFECT: Effect = Effect {
    owner: OTHER,
    object_identity: 0x2000,
    kind: 1,
    phase: NestedOwnedEffectPhase::CanonicalPending,
    reply_phase: NestedRetainedReplyPhase::Parked,
};

fn classify(
    before: &[Publication], after: &[Publication],
    observed: Option<(Owner, NestedPublicationObservation)>,
    effects_before: &[Effect], effects_after: &[Effect],
) -> NestedChildRedrive {
    nested_child_redrive_for_owned_publication_rows(
        false, before, after, observed, effects_before, effects_after,
    )
}

#[test]
fn certified_no_effect_retry_restores_parent_without_claiming_provider_completion() {
    let outcome = classify(
        &[NO_EFFECT], &[NO_EFFECT],
        Some((TOKEN_FOUR, NestedPublicationObservation::CertifiedNoEffect)), &[], &[],
    );
    assert_eq!(outcome, NestedChildRedrive::Waiting);
    assert_eq!(outcome.decision(), NestedChildDecision::RestoreParent);
}

#[test]
fn exact_polled_canonical_request_remains_owned_while_parent_restores() {
    let outcome = classify(
        &[PENDING], &[PENDING],
        Some((TOKEN_FOUR, NestedPublicationObservation::PolledPendingEffect)),
        &[STABLE_EFFECT], &[STABLE_EFFECT],
    );
    assert_eq!(outcome, NestedChildRedrive::OwnedPending);
    assert_eq!(outcome.decision(), NestedChildDecision::RestoreParent);
}

#[test]
fn a_phase_label_without_the_matching_native_observation_is_not_authority() {
    for (row, receipt) in [
        (PENDING, None),
        (PENDING, Some((TOKEN_FOUR, NestedPublicationObservation::CertifiedNoEffect))),
        (NO_EFFECT, Some((TOKEN_FOUR, NestedPublicationObservation::PolledPendingEffect))),
        (PENDING, Some((OTHER, NestedPublicationObservation::PolledPendingEffect))),
    ] {
        assert_eq!(classify(&[row], &[row], receipt, &[], &[]),
                   NestedChildRedrive::Uncertain);
    }
}

#[test]
fn a_pending_publication_requires_exact_owner_request_and_parked_reply() {
    for changed in [
        Publication { owner: Owner { route: TOKEN_FOUR.route + 1, ..TOKEN_FOUR }, ..PENDING },
        Publication { owner: Owner { dispatch: (17, 2, 1728), ..TOKEN_FOUR }, ..PENDING },
        Publication { owner: Owner { reply: TOKEN_FOUR.reply + 1, ..TOKEN_FOUR }, ..PENDING },
        Publication { owner: Owner { token: TOKEN_FOUR.token + 1, ..TOKEN_FOUR }, ..PENDING },
        Publication { reservation: (REQUEST.0, REQUEST.1, REQUEST.2 + 1), ..PENDING },
        Publication { phase: NestedOwnedPublicationPhase::BusyNoEffect, ..PENDING },
        Publication { phase: NestedOwnedPublicationPhase::Indeterminate, ..PENDING },
        Publication { reply_phase: NestedRetainedReplyPhase::ReplyEntered, ..PENDING },
    ] {
        assert_eq!(classify(
            &[PENDING], &[changed],
            Some((TOKEN_FOUR, NestedPublicationObservation::PolledPendingEffect)), &[], &[],
        ), NestedChildRedrive::Uncertain);
    }
}

#[test]
fn duplicate_publication_owner_or_reservation_cannot_borrow_a_pending_receipt() {
    for duplicate in [
        Publication { canonical_reservation: 0x3000,
            reservation: (0x3000, 8, 273), ..PENDING },
        Publication { owner: OTHER, ..PENDING },
        Publication { owner: Owner { reply: TOKEN_FOUR.reply, ..OTHER },
            canonical_reservation: 0x3000, reservation: (0x3000, 8, 273), ..PENDING },
        Publication { owner: OTHER, reservation: (REQUEST.0, 9, 274), ..PENDING },
    ] {
        let rows = [PENDING, duplicate];
        assert_eq!(classify(
            &rows, &rows,
            Some((TOKEN_FOUR, NestedPublicationObservation::PolledPendingEffect)), &[], &[],
        ), NestedChildRedrive::Uncertain);
    }
}

#[test]
fn another_effect_cannot_hide_an_uncertain_owner_or_reply_send() {
    for changed in [
        Effect { owner: Owner { token: OTHER.token + 1, ..OTHER }, ..STABLE_EFFECT },
        Effect { phase: NestedOwnedEffectPhase::Indeterminate, ..STABLE_EFFECT },
        Effect { reply_phase: NestedRetainedReplyPhase::ReplyEntered, ..STABLE_EFFECT },
    ] {
        assert_eq!(classify(
            &[PENDING], &[PENDING],
            Some((TOKEN_FOUR, NestedPublicationObservation::PolledPendingEffect)),
            &[STABLE_EFFECT], &[changed],
        ), NestedChildRedrive::Uncertain);
    }
}
