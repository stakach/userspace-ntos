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

/// #670: explorer's NtGdiGetTextExtentExW was refused by the provider before its handler ran
/// (STATUS_INVALID_PARAMETER). Nothing was written, so the caller receives that status.
#[test]
fn a_dispatch_the_provider_never_entered_completes_with_its_status() {
    const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
    assert_eq!(
        decide_completed_callback(
            0x11d9,
            u64::from(STATUS_INVALID_PARAMETER),
            Some(DispatchReturn::NotEntered(STATUS_INVALID_PARAMETER)),
            CompletedEffect::Settled,
        ),
        CompletedCallbackAction::RestartUnchanged,
    );
    // The receipt must name the delivered status, and an uncertain output still retains.
    assert_eq!(
        decide_completed_callback(0x11d9, 1, Some(DispatchReturn::NotEntered(2)), CompletedEffect::Settled),
        CompletedCallbackAction::Quarantine,
    );
    assert_eq!(
        decide_completed_callback(0x11d9, 2, Some(DispatchReturn::NotEntered(2)), CompletedEffect::Uncertain),
        CompletedCallbackAction::Quarantine,
    );
}
