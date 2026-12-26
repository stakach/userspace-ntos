//! When a nested wait should give a forwarded control request a turn (#1184).

use nt_io_manager::lower_control_cancel::LowerControlDecision;
use nt_io_manager::lower_control_turn::{turn_is_due, LowerControlPhase, LowerControlTurn};

fn turn(phase: LowerControlPhase) -> LowerControlTurn {
    LowerControlTurn {
        decision: LowerControlDecision::MayDispatch,
        phase,
        reply_entered: false,
        acknowledgement_entered: None,
    }
}

#[test]
fn a_request_that_waits_for_its_driver_is_due_only_when_the_driver_has_completed_it() {
    // The driver can take new work here, which says nothing about this request.
    assert!(!turn_is_due(turn(LowerControlPhase::AwaitingProvider), || true, || false));
    assert!(turn_is_due(turn(LowerControlPhase::AwaitingProvider), || false, || true));
}

#[test]
fn an_unsent_request_is_due_when_the_driver_can_take_it() {
    assert!(turn_is_due(turn(LowerControlPhase::Unsent), || true, || false));
    assert!(!turn_is_due(turn(LowerControlPhase::Unsent), || false, || true));
}

#[test]
fn local_work_is_always_due_until_the_source_is_answered() {
    for phase in [LowerControlPhase::Settling, LowerControlPhase::Decided] {
        assert!(turn_is_due(turn(phase), || false, || false));
        let answered = LowerControlTurn { reply_entered: true, ..turn(phase) };
        assert!(!turn_is_due(answered, || true, || true));
    }
}

#[test]
fn an_acknowledgement_is_due_until_its_reply_is_sent() {
    for (entered, due) in [(false, true), (true, false)] {
        let turn = LowerControlTurn {
            reply_entered: true,
            acknowledgement_entered: Some(entered),
            ..turn(LowerControlPhase::Decided)
        };
        assert_eq!(turn_is_due(turn, || true, || true), due);
    }
}

#[test]
fn a_stopped_source_is_cleaned_up_but_a_live_callback_is_left_alone() {
    let stopped = |decision| LowerControlTurn {
        decision, reply_entered: true, ..turn(LowerControlPhase::AwaitingProvider)
    };
    assert!(turn_is_due(stopped(LowerControlDecision::RetireStoppedSource), || false, || false));
    assert!(turn_is_due(stopped(LowerControlDecision::RetireAfterNativeCompletion), || false, || false));
    assert!(!turn_is_due(stopped(LowerControlDecision::RetainLiveCallback), || true, || true));
}
