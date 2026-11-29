use crate::deferred_completion::{decide_completed_callback, CompletedCallbackAction, CompletedEffect};
use crate::DispatchReturn;

#[test]
fn class_output_rejection_after_exact_handler_return_completes_with_zero() {
    for ssn in [0x10ad, 0x10bd, 0x107c] {
        assert_eq!(
            decide_completed_callback(
                ssn,
                4,
                Some(DispatchReturn::HandlerReturned(4)),
                CompletedEffect::ClassOutputRejectedBeforeWrite,
            ),
            CompletedCallbackAction::RestartWithZero,
        );
    }
}

#[test]
fn uncertain_effect_or_unproven_return_retains_the_bound_reply() {
    for effect in [CompletedEffect::Uncertain, CompletedEffect::ClassOutputWriteEntered] {
        assert_eq!(
            decide_completed_callback(0x107c, 4, Some(DispatchReturn::HandlerReturned(4)), effect),
            CompletedCallbackAction::Quarantine,
        );
    }
    for returned in [None, Some(DispatchReturn::Refused(4)), Some(DispatchReturn::HandlerReturned(3))] {
        assert_eq!(
            decide_completed_callback(
                0x107c, 4, returned, CompletedEffect::ClassOutputRejectedBeforeWrite,
            ),
            CompletedCallbackAction::Quarantine,
        );
    }
    assert_eq!(
        decide_completed_callback(
            0x1006, 4, Some(DispatchReturn::HandlerReturned(4)),
            CompletedEffect::ClassOutputRejectedBeforeWrite,
        ),
        CompletedCallbackAction::Quarantine,
    );
}

#[test]
fn settled_callback_restarts_without_changing_the_provider_result() {
    assert_eq!(
        decide_completed_callback(0x107c, 4, Some(DispatchReturn::HandlerReturned(4)), CompletedEffect::Settled),
        CompletedCallbackAction::RestartUnchanged,
    );
}

#[test]
fn settled_output_cannot_restart_without_authenticated_handler_return() {
    for returned in [None, Some(DispatchReturn::Refused(4)), Some(DispatchReturn::HandlerReturned(3))] {
        assert_eq!(
            decide_completed_callback(0x107c, 4, returned, CompletedEffect::Settled),
            CompletedCallbackAction::Quarantine,
        );
    }
}
