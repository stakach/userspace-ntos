use super::*;

const TOKEN: u64 = 77;

fn callback(token: Option<u64>) -> TerminalShape {
    TerminalShape {
        external_token: token,
        callback_attached: true,
        hosted_return: false,
        nested_restore: false,
    }
}

fn completed(token: Option<u64>, nested_restore: bool) -> TerminalShape {
    TerminalShape {
        external_token: token,
        callback_attached: false,
        hosted_return: true,
        nested_restore,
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
    let shape = completed(None, false);
    assert_eq!(stage_route(shape, true), StageRoute::Output);
    assert_eq!(stage_route(shape, false), StageRoute::Mechanism);
    assert_eq!(external_return(shape), None);
}

#[test]
fn a_completed_nested_restore_inside_a_callback_returns_its_subcall_first() {
    assert_eq!(
        external_return(completed(Some(TOKEN), true)),
        Some(ExternalReturn::ContinueAndRepark(TOKEN)),
    );
}
