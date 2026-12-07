//! A parked turn leaves every state through a root event, an exact epoch or a terminal
//! transition (#382). No state waits on a generic retry shot: the only shots are the CONNECT
//! child's and a time-gated nested runner's own deadline, where no root event follows.

use nt_driver_start::{
    parked_turn_wake, ParkedReceive, ParkedTurnState, ParkedTurnWake, ParkedWait, TurnWake,
    WakeEpochs, WakeSource,
};

const WAITS: [ParkedWait; 13] = [
    ParkedWait::ChildCall,
    ParkedWait::Irq,
    ParkedWait::LaneIdle,
    ParkedWait::CallbackRetire,
    ParkedWait::CallbackQuarantine,
    ParkedWait::ProviderCompletion,
    ParkedWait::StartBudget,
    ParkedWait::ConnectChild,
    ParkedWait::BusyLaneCall,
    ParkedWait::RetainedOwner,
    ParkedWait::RestoreRetry,
    ParkedWait::ParentRetry,
    ParkedWait::NestedRunnerDeadline,
];

fn states() -> Vec<ParkedTurnState> {
    let mut states = vec![
        ParkedTurnState::Claimed,
        ParkedTurnState::Quarantined,
        ParkedTurnState::Released,
        ParkedTurnState::Uncertain,
    ];
    states.extend(WAITS.map(ParkedTurnState::Parked));
    states
}

#[test]
fn no_parked_turn_state_is_strandable() {
    for state in states() {
        let wake = parked_turn_wake(state);
        assert!(
            wake.is_some(),
            "{state:?} has no event and can strand its turn"
        );
        match state {
            ParkedTurnState::Quarantined
            | ParkedTurnState::Released
            | ParkedTurnState::Uncertain => assert_eq!(wake, Some(TurnWake::Terminal), "{state:?}"),
            ParkedTurnState::Parked(ParkedWait::ConnectChild) => {
                assert_eq!(wake, Some(TurnWake::ConnectChildRetry))
            }
            ParkedTurnState::Parked(ParkedWait::NestedRunnerDeadline) => {
                assert_eq!(wake, Some(TurnWake::NestedRunnerDeadline))
            }
            // Only those two waits, which no root event follows, keep a timer.
            _ => assert!(
                !matches!(
                    wake,
                    Some(TurnWake::ConnectChildRetry | TurnWake::NestedRunnerDeadline)
                ),
                "{state:?}"
            ),
        }
    }
}

/// KVM 47788636284: a turn parked on a refused restore retry had no wake. Its refusals are
/// released only by root event handling, so the next root event wakes it, never a shot.
#[test]
fn a_restore_retry_wakes_on_the_next_root_event() {
    assert_eq!(
        parked_turn_wake(ParkedTurnState::Parked(ParkedWait::RestoreRetry)),
        Some(TurnWake::Endpoint)
    );
}

/// KVM 47825354837 (main): a parked AddDevice refused its parent restore on every pass. Without
/// main's 100 ms shot (#382 step D), only the next root event may retry it, never a timer.
#[test]
fn an_add_device_parent_retry_wakes_on_the_next_root_event() {
    assert_eq!(
        parked_turn_wake(ParkedTurnState::Parked(ParkedWait::ParentRetry)),
        Some(TurnWake::Endpoint)
    );
}

/// KVM 47788636284 and 47829896746 (#656): a turn's child was the directory broker's poll of a
/// pending Object Manager ring request (ob-owned id=168). The ring's completion raises no root
/// event, and the broker polls again only after its own retry deadline: nothing woke the root.
#[test]
fn a_time_gated_nested_runner_wakes_at_its_own_deadline() {
    assert_eq!(
        parked_turn_wake(ParkedTurnState::Parked(ParkedWait::NestedRunnerDeadline)),
        Some(TurnWake::NestedRunnerDeadline)
    );
}

#[test]
fn each_root_made_progress_wakes_through_its_own_epoch() {
    let expected = [
        (ParkedWait::LaneIdle, WakeSource::LaneIdle),
        // A busy-lane refusal leaves the Call in its row; the lane's release is its event.
        (ParkedWait::BusyLaneCall, WakeSource::LaneIdle),
        (ParkedWait::CallbackRetire, WakeSource::CallbackRetire),
        (ParkedWait::CallbackQuarantine, WakeSource::Quarantine),
        (ParkedWait::ProviderCompletion, WakeSource::Completion),
        (ParkedWait::StartBudget, WakeSource::Budget),
    ];
    for (wait, source) in expected {
        assert_eq!(
            parked_turn_wake(ParkedTurnState::Parked(wait)),
            Some(TurnWake::Epoch(source))
        );
    }
}

fn advance(epochs: &mut WakeEpochs, source: WakeSource) {
    match source {
        WakeSource::LaneIdle => epochs.lane_idle += 1,
        WakeSource::CallbackRetire => epochs.callback_retired += 1,
        WakeSource::Quarantine => epochs.callback_quarantined += 1,
        WakeSource::Completion => epochs.completion += 1,
        WakeSource::Budget => unreachable!("the budget is not an epoch"),
    }
}

#[test]
fn an_advance_after_the_pass_polls_and_unchanged_epochs_block() {
    for source in [
        WakeSource::LaneIdle,
        WakeSource::CallbackRetire,
        WakeSource::Quarantine,
        WakeSource::Completion,
    ] {
        let mut epochs = WakeEpochs {
            lane_idle: 7,
            callback_retired: 3,
            callback_quarantined: 1,
            completion: 40,
        };
        let mut wake = ParkedTurnWake::new();
        wake.observe_park(epochs);
        assert_eq!(wake.before_receive(epochs), ParkedReceive::Block);
        // An admitted Call or a serviced IRQ made progress after the pass's last check.
        advance(&mut epochs, source);
        assert_eq!(
            wake.before_receive(epochs),
            ParkedReceive::Poll(source),
            "{source:?}"
        );
    }
}

#[test]
fn n_rescans_each_need_a_distinct_advance() {
    let mut epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    wake.observe_park(epochs);
    let sources = [
        WakeSource::LaneIdle,
        WakeSource::Completion,
        WakeSource::LaneIdle,
        WakeSource::CallbackRetire,
        WakeSource::Quarantine,
    ];
    let mut polls = 0;
    for source in sources {
        advance(&mut epochs, source);
        assert_eq!(wake.before_receive(epochs), ParkedReceive::Poll(source));
        polls += 1;
        // The poll consumed the advance: without another, the next receive blocks, whether
        // or not a rescan pass ran in between.
        assert_eq!(wake.before_receive(epochs), ParkedReceive::Block);
        wake.observe_park(epochs);
        assert_eq!(wake.before_receive(epochs), ParkedReceive::Block);
    }
    assert_eq!(polls, sources.len());
}

#[test]
fn a_spent_budget_polls_once_per_pass() {
    let epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    wake.observe_park(epochs);
    wake.note_budget_remaining();
    assert_eq!(
        wake.before_receive(epochs),
        ParkedReceive::Poll(WakeSource::Budget)
    );
    assert_eq!(wake.before_receive(epochs), ParkedReceive::Block);
}

#[test]
fn a_pass_that_parks_again_without_an_advance_blocks() {
    // The settlement-wait path: each pass drives its retained owner, which may complete a
    // dispatch, then parks the turn again. Only progress after the park wakes it.
    let mut epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    for _ in 0..1_000 {
        epochs.lane_idle += 1;
        epochs.completion += 1;
        wake.observe_park(epochs);
        assert_eq!(wake.before_receive(epochs), ParkedReceive::Block);
    }
}

#[test]
fn a_spent_budget_survives_the_park_snapshot() {
    let epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    wake.note_budget_remaining();
    wake.observe_park(epochs);
    assert_eq!(
        wake.before_receive(epochs),
        ParkedReceive::Poll(WakeSource::Budget)
    );
    assert_eq!(wake.before_receive(epochs), ParkedReceive::Block);
}

/// The root's message queue and its parked START work, modelled at turn granularity.
#[derive(Debug, Eq, PartialEq)]
enum Step {
    Slice(u32),
    Call(u32),
}

#[test]
fn a_pending_call_is_admitted_between_two_budget_slices() {
    const BUDGET: u32 = 64;
    let mut ready_steps = 150_u32;
    let mut pending_calls = std::collections::VecDeque::from([1_u32]);
    let mut wake = ParkedTurnWake::new();
    let epochs = WakeEpochs::default();
    let mut trace = Vec::new();
    let mut slice = 0;
    while ready_steps != 0 {
        // A selection pass: one finite START slice, then the turn parks.
        let ran = ready_steps.min(BUDGET);
        ready_steps -= ran;
        slice += 1;
        trace.push(Step::Slice(slice));
        if ready_steps != 0 {
            wake.note_budget_remaining();
        }
        wake.observe_park(epochs);
        // The turn's receive.
        match wake.before_receive(epochs) {
            ParkedReceive::Poll(_) => {
                if let Some(call) = pending_calls.pop_front() {
                    trace.push(Step::Call(call));
                }
                // An empty poll runs the next pass with no message.
            }
            ParkedReceive::Block => match pending_calls.pop_front() {
                Some(call) => trace.push(Step::Call(call)),
                None => {
                    assert_eq!(
                        ready_steps, 0,
                        "the turn blocked with ready START work left"
                    );
                    break;
                }
            },
        }
    }
    assert_eq!(
        trace,
        [
            Step::Slice(1),
            Step::Call(1),
            Step::Slice(2),
            Step::Slice(3)
        ],
        "the Call runs after the first slice, and the work finishes without a timer"
    );
}
