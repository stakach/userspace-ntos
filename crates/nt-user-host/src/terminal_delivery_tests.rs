use super::*;

const TOKEN: u64 = 77;

fn callback(token: Option<u64>) -> TerminalShape {
    TerminalShape {
        external_token: token,
        callback_attached: true,
        hosted_return: false,
    }
}

fn completed(token: Option<u64>) -> TerminalShape {
    TerminalShape {
        external_token: token,
        callback_attached: false,
        hosted_return: true,
    }
}

#[test]
fn an_attached_callback_takes_every_callback_stage_and_reparks_under_its_token() {
    for output in [true, false] {
        assert_eq!(
            stage_route(callback(Some(TOKEN)), output),
            StageRoute::Callback
        );
    }
    assert_eq!(
        external_return(callback(Some(TOKEN))),
        Some(ExternalReturn::Repark(TOKEN))
    );
}

#[test]
fn a_completed_result_outside_a_callback_takes_output_then_mechanism_stages() {
    let shape = completed(None);
    assert_eq!(stage_route(shape, true), StageRoute::Output);
    assert_eq!(stage_route(shape, false), StageRoute::Mechanism);
    assert_eq!(external_return(shape), None);
}

/// The executive's callback stage takes the attached callback and fails hard without one,
/// so a completed syscall inside a callback must be delivered as a completed result.
#[test]
fn a_completed_result_inside_a_callback_is_delivered_as_a_completed_result() {
    let shape = completed(Some(TOKEN));
    assert_eq!(stage_route(shape, true), StageRoute::Output);
    assert_eq!(stage_route(shape, false), StageRoute::Mechanism);
}

/// Any syscall completed inside a callback (a nested restore or an ordinary dispatch)
/// returns its subcall before the lane reparks under the outer token.
#[test]
fn every_completed_result_inside_a_callback_continues_then_reparks() {
    assert_eq!(
        external_return(completed(Some(TOKEN))),
        Some(ExternalReturn::ContinueAndRepark(TOKEN)),
    );
}

/// A token with neither a callback nor a completed return has nothing to hand back.
#[test]
fn a_token_without_a_callback_or_result_never_retires_the_lane() {
    let shape = TerminalShape {
        external_token: Some(TOKEN),
        callback_attached: false,
        hosted_return: false,
    };
    assert_eq!(external_return(shape), None);
}
