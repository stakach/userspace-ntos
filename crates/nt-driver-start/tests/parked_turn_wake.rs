//! A parked turn leaves every state through a root event, an exact epoch or a terminal
//! transition (#382). No state waits on a generic retry shot: the only shot is a root-polled
//! owner's own deadline, where no root event follows.

use nt_driver_start::{
    local_child_identity, parked_turn_wake, turn_wake_honoured, wake_record_consulted,
    DueOwnerGuard, LocalChildInputs, ParkedReceive, ParkedTurn, ParkedTurnState, ParkedTurnWake,
    ParkedWait, ReadyNow, RootHold, TurnWake, WakeEpochs, WakeSource,
};

const WAITS: [ParkedWait; 15] = [
    ParkedWait::ChildCall,
    ParkedWait::Irq,
    ParkedWait::LaneIdle,
    ParkedWait::CallbackRetire,
    ParkedWait::CallbackQuarantine,
    ParkedWait::ProviderCompletion,
    ParkedWait::StartBudget,
    ParkedWait::PumpChild,
    ParkedWait::BusyLaneCall,
    ParkedWait::RetainedOwner,
    ParkedWait::RestoreRetry,
    ParkedWait::ParentRetry,
    ParkedWait::OwnerDeadline,
    ParkedWait::DeferredChild,
    ParkedWait::PoolMember,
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
            // A CONNECT pump's empty child observation waits on its decision's inputs (#652).
            ParkedTurnState::Parked(ParkedWait::PumpChild) => {
                assert_eq!(wake, Some(TurnWake::Epoch(WakeSource::LocalChild)))
            }
            ParkedTurnState::Parked(ParkedWait::OwnerDeadline) => {
                assert_eq!(wake, Some(TurnWake::OwnerDeadline))
            }
            // Only a root-polled owner's own deadline, which no root event follows, keeps a timer.
            _ => assert!(!matches!(wake, Some(TurnWake::OwnerDeadline)), "{state:?}"),
        }
    }
}

/// Everything that can hold the root at a receive: a parked turn, or a settlement owner that
/// holds a physical parent and its Reply with no turn parked on it (#382 S2).
const HOLDS: [RootHold; 4] = [
    RootHold::Turn,
    RootHold::Owner(ParkedTurn::QueuedCallback),
    RootHold::Owner(ParkedTurn::FilePump),
    RootHold::Owner(ParkedTurn::ConnectPump),
];

/// #382 S3d: a state's wake strands it unless the root honours that wake under whatever holds
/// it. A held File or CONNECT pump whose child step found nothing waits on the identity of its
/// child decision's inputs, an epoch. The root compared epochs only for a parked turn, so with
/// no turn parked it blocked on its endpoint while the child became ready by the root's own
/// progress (a lane going idle, a nested child parking).
#[test]
fn no_parked_state_is_strandable_under_any_hold() {
    for hold in HOLDS {
        for state in states() {
            let wake = parked_turn_wake(state).expect("every state has a wake");
            assert!(
                turn_wake_honoured(hold, wake),
                "{state:?} under {hold:?}: {wake:?} is never compared, so it strands"
            );
        }
    }
}

/// #382 S3d: a START child runs only with no AddDevice and no queued-callback turn parked. A
/// File pump it leaves awaiting its own child parks the root through the retained-owner wait
/// (maintenance.rs START arms), held by that pump alone, with no turn parked.
#[test]
fn a_start_childs_file_pump_awaiting_its_child_wakes_with_no_turn_parked() {
    assert!(turn_wake_honoured(
        RootHold::Owner(ParkedTurn::FilePump),
        TurnWake::Epoch(WakeSource::LocalChild),
    ));
    assert!(wake_record_consulted(
        Some(RootHold::Owner(ParkedTurn::FilePump)),
        ReadyNow::NONE
    ));
}

/// Nothing held: the root's receive still polls for ready root-owned settlement work.
#[test]
fn with_nothing_held_root_owned_settlement_work_consults_the_record() {
    assert!(!wake_record_consulted(None, ReadyNow::NONE));
    assert!(wake_record_consulted(
        None,
        ReadyNow {
            queued_settlement: Some(1),
            ..ReadyNow::NONE
        }
    ));
    assert!(wake_record_consulted(
        None,
        ReadyNow {
            plain_file_restore: Some(2),
            ..ReadyNow::NONE
        }
    ));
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

/// #382 S2: a held parent (queued callback, CONNECT pump or File pump) returns its selected
/// Receive child to its row. No settlement runs that child: a pass with a pending Receive child
/// skips every settlement and admits only the child. So the child's one wake is the root's
/// next receive, which re-imports it ahead of any native arrival. A version that withheld it
/// until other progress moved (8493318e6) left it with no event at all: strandable.
#[test]
fn a_held_parents_deferred_child_wakes_on_the_next_receive() {
    assert_eq!(
        parked_turn_wake(ParkedTurnState::Parked(ParkedWait::DeferredChild)),
        Some(TurnWake::Endpoint),
        "a withheld Receive child depends on redelivery alone and strands its parent"
    );
}

/// KVM 47788636284 and 47829896746 (#656): a turn's child was the directory broker's poll of a
/// pending Object Manager ring request (ob-owned id=168). The ring's completion raises no root
/// event, and the broker polls again only after its own retry deadline: nothing woke the root.
#[test]
fn a_time_gated_nested_runner_wakes_at_its_own_deadline() {
    assert_eq!(
        parked_turn_wake(ParkedTurnState::Parked(ParkedWait::OwnerDeadline)),
        Some(TurnWake::OwnerDeadline)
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
        // #382 T3: a step that found no admissible pool member waits for a member's release,
        // never for a periodic re-pass.
        (ParkedWait::PoolMember, WakeSource::MemberRelease),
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
        WakeSource::FileBlock => epochs.file_blocked += 1,
        WakeSource::ConnectQuarantine => epochs.connect_quarantined += 1,
        WakeSource::LocalChild => epochs.local_child += 1,
        WakeSource::MemberRelease => epochs.member_released += 1,
        source => unreachable!("{source:?} is not an epoch"),
    }
}

#[test]
fn an_advance_after_the_pass_polls_and_unchanged_epochs_block() {
    for source in [
        WakeSource::LaneIdle,
        WakeSource::CallbackRetire,
        WakeSource::Quarantine,
        WakeSource::Completion,
        WakeSource::FileBlock,
        WakeSource::ConnectQuarantine,
        WakeSource::LocalChild,
        WakeSource::MemberRelease,
    ] {
        let mut epochs = WakeEpochs {
            lane_idle: 7,
            callback_retired: 3,
            callback_quarantined: 1,
            completion: 40,
            file_blocked: 2,
            connect_quarantined: 5,
            local_child: 0,
            member_released: 9,
        };
        let mut wake = ParkedTurnWake::new();
        wake.observe_park(epochs);
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
            ParkedReceive::Block
        );
        // An admitted Call or a serviced IRQ made progress after the pass's last check.
        advance(&mut epochs, source);
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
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
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
            ParkedReceive::Poll(source)
        );
        polls += 1;
        // The poll consumed the advance: without another, the next receive blocks, whether
        // or not a rescan pass ran in between.
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
            ParkedReceive::Block
        );
        wake.observe_park(epochs);
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
            ParkedReceive::Block
        );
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
        wake.before_receive(epochs, ReadyNow::NONE),
        ParkedReceive::Poll(WakeSource::Budget)
    );
    assert_eq!(
        wake.before_receive(epochs, ReadyNow::NONE),
        ParkedReceive::Block
    );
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
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
            ParkedReceive::Block
        );
    }
}

#[test]
fn a_spent_budget_survives_the_park_snapshot() {
    let epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    wake.note_budget_remaining();
    wake.observe_park(epochs);
    assert_eq!(
        wake.before_receive(epochs, ReadyNow::NONE),
        ParkedReceive::Poll(WakeSource::Budget)
    );
    assert_eq!(
        wake.before_receive(epochs, ReadyNow::NONE),
        ParkedReceive::Block
    );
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
        match wake.before_receive(epochs, ReadyNow::NONE) {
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

/// Every kind of work the root can run now, each alone with its identity.
fn ready_now_states() -> [(ReadyNow, WakeSource); 8] {
    [
        (
            ReadyNow {
                kept_pumps: Some(12),
                ..ReadyNow::NONE
            },
            WakeSource::KeptPump,
        ),
        (
            ReadyNow {
                nested_runner: Some(0x5eed),
                ..ReadyNow::NONE
            },
            WakeSource::NestedRunner,
        ),
        (
            ReadyNow {
                add_device_child: Some(81),
                ..ReadyNow::NONE
            },
            WakeSource::AddDeviceChild,
        ),
        (
            ReadyNow {
                deferred_start: Some(0),
                ..ReadyNow::NONE
            },
            WakeSource::DeferredStart,
        ),
        (
            ReadyNow {
                queued_settlement: Some(1),
                ..ReadyNow::NONE
            },
            WakeSource::QueuedSettlement,
        ),
        (
            ReadyNow {
                ps_exit_retry: Some(2),
                ..ReadyNow::NONE
            },
            WakeSource::PsExitRetry,
        ),
        (
            ReadyNow {
                plain_file_restore: Some(10),
                ..ReadyNow::NONE
            },
            WakeSource::PlainFileRestore,
        ),
        (
            ReadyNow {
                kept_start_receive: Some(18),
                ..ReadyNow::NONE
            },
            WakeSource::KeptStartReceive,
        ),
    ]
}

/// KVM 47836735695 and 47836742106 (#656): a pass parked its turn with work ready to run and no
/// epoch moved. Main's 100 ms queued-callback shot ran the next pass by accident; step D removed
/// it, and the root blocked forever. Ready work never lets a parked receive block.
#[test]
fn each_ready_now_state_makes_the_parked_receive_poll() {
    for (ready, source) in ready_now_states() {
        let epochs = WakeEpochs {
            lane_idle: 3,
            completion: 9,
            ..WakeEpochs::default()
        };
        let mut wake = ParkedTurnWake::new();
        wake.observe_park(epochs);
        assert_eq!(
            wake.before_receive(epochs, ready),
            ParkedReceive::Poll(source),
            "{source:?} was ready and the receive blocked"
        );
    }
}

/// No spin: with nothing ready and no epoch moved, the receive blocks.
#[test]
fn a_parked_receive_with_nothing_ready_blocks() {
    let epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    wake.observe_park(epochs);
    for _ in 0..3 {
        assert_eq!(
            wake.before_receive(epochs, ReadyNow::NONE),
            ParkedReceive::Block
        );
    }
}

/// No spin: ready work a full pass left with the same identity was refused (a kept pump's
/// no-effect retry, a CONNECT child's empty observation) and waits on its own event. Progress
/// gives it a new identity, which polls once more.
#[test]
fn ready_work_polls_once_per_identity() {
    for (ready, source) in ready_now_states() {
        let epochs = WakeEpochs::default();
        let mut wake = ParkedTurnWake::new();
        wake.observe_park(epochs);
        assert_eq!(
            wake.before_receive(epochs, ready),
            ParkedReceive::Poll(source)
        );
        wake.observe_park(epochs);
        assert_eq!(
            wake.before_receive(epochs, ready),
            ParkedReceive::Block,
            "{source:?} unchanged after its pass must not poll again"
        );
        let progressed = ReadyNow {
            kept_pumps: ready.kept_pumps.map(|identity| identity + 1),
            nested_runner: ready.nested_runner.map(|identity| identity + 1),
            add_device_child: ready.add_device_child.map(|identity| identity + 1),
            deferred_start: ready.deferred_start.map(|identity| identity + 1),
            queued_settlement: ready.queued_settlement.map(|identity| identity + 1),
            ps_exit_retry: ready.ps_exit_retry.map(|identity| identity + 1),
            plain_file_restore: ready.plain_file_restore.map(|identity| identity + 1),
            kept_start_receive: ready.kept_start_receive.map(|identity| identity + 1),
        };
        assert_eq!(
            wake.before_receive(epochs, progressed),
            ParkedReceive::Poll(source)
        );
    }
}

/// Work that stops being ready and becomes ready again with the same identity is new work.
#[test]
fn ready_work_that_was_consumed_polls_again() {
    let (ready, source) = ready_now_states()[0];
    let epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    wake.observe_park(epochs);
    assert_eq!(
        wake.before_receive(epochs, ready),
        ParkedReceive::Poll(source)
    );
    assert_eq!(
        wake.before_receive(epochs, ReadyNow::NONE),
        ParkedReceive::Block
    );
    assert_eq!(
        wake.before_receive(epochs, ready),
        ParkedReceive::Poll(source)
    );
}

#[test]
fn skipped_unheld_receive_forgets_ready_coverage_but_preserves_budget_and_epochs() {
    let epochs = WakeEpochs::default();
    let mut wake = ParkedTurnWake::new();
    let ready = ReadyNow {
        plain_file_restore: Some(10),
        ..ReadyNow::NONE
    };
    wake.observe_park(epochs);
    assert_eq!(
        wake.before_receive(epochs, ready),
        ParkedReceive::Poll(WakeSource::PlainFileRestore)
    );
    assert_eq!(wake.before_receive(epochs, ready), ParkedReceive::Block);
    wake.forget_ready();
    assert_eq!(
        wake.before_receive(epochs, ready),
        ParkedReceive::Poll(WakeSource::PlainFileRestore)
    );
    assert_eq!(wake.before_receive(epochs, ready), ParkedReceive::Block);

    wake.note_budget_remaining();
    wake.forget_ready();
    assert_eq!(
        wake.before_receive(epochs, ReadyNow::NONE),
        ParkedReceive::Poll(WakeSource::Budget)
    );
    wake.forget_ready();
    let advanced = WakeEpochs {
        lane_idle: 1,
        ..epochs
    };
    assert_eq!(
        wake.before_receive(advanced, ReadyNow::NONE),
        ParkedReceive::Poll(WakeSource::LaneIdle)
    );
}

/// Root-polled owners with outstanding work (#656), by their executive timer source: work that
/// completes with no root event, so its deadline is its only wake.
const OWNERS_WITH_WORK: [(&str, u64); 6] = [
    ("ob-ring-request", 24),
    ("wal-fold", 22),
    ("native-directory-open", 42),
    ("capture-retry", 58),
    ("connect-child", 34),
    ("queued-work-poll", 46),
];

/// KVM 47880434135 boot 2: a parked AddDevice turn's receive armed seven nested runners while
/// the idle receive armed every owner; an owner only the idle receive knew never ran. Every
/// parked wait arms from the whole registry (`arm_root_receive`), so for every wait and every
/// owner with outstanding work the receive wakes no later than that owner's deadline.
#[test]
fn every_parked_wait_wakes_for_every_owner_with_outstanding_work() {
    const NOW: u64 = 1_000;
    for wait in WAITS {
        assert!(parked_turn_wake(ParkedTurnState::Parked(wait)).is_some());
        for (name, source) in OWNERS_WITH_WORK {
            let unrelated = (Some(NOW + 900), 7);
            for deadline in [NOW + 500, NOW, NOW - 1] {
                let mut guard = DueOwnerGuard::new();
                let owners = [(None, 1), unrelated, (Some(deadline), source)];
                assert_eq!(
                    guard.select(NOW, &owners),
                    Some((deadline, source)),
                    "{wait:?}: {name} at {deadline} is stranded"
                );
            }
        }
    }
}

/// A due owner a parked pass was fenced from must not spin the root: its unchanged due set
/// arms once, and again only once its deadline or the set moved.
#[test]
fn a_due_owner_arms_once_per_identity() {
    let mut guard = DueOwnerGuard::new();
    let future = (Some(5_000), 9);
    let due = (Some(900), 42);
    assert_eq!(guard.select(1_000, &[due, future]), Some((900, 42)));
    assert_eq!(
        guard.select(1_100, &[due, future]),
        Some((5_000, 9)),
        "fruitless: no spin"
    );
    assert_eq!(guard.select(1_200, &[due, (None, 9)]), None);
    let moved = (Some(1_150), 42);
    assert_eq!(
        guard.select(1_200, &[moved]),
        Some((1_150, 42)),
        "its deadline moved"
    );
    assert_eq!(guard.select(1_300, &[moved]), None);
    let another = (Some(1_250), 24);
    assert_eq!(
        guard.select(1_300, &[moved, another]),
        Some((1_150, 42)),
        "a newly due owner changes the set"
    );
    assert_eq!(guard.select(1_400, &[(None, 42)]), None);
    assert_eq!(
        guard.select(1_500, &[moved]),
        Some((1_150, 42)),
        "a set that emptied and came back is new"
    );
}

/// #865: a new exact publication is distinct even if its due deadline stayed fixed.
#[test]
fn a_due_owner_publication_moves_only_its_due_identity() {
    let mut guard = DueOwnerGuard::new();
    let sector = (Some(900), 25);
    let future = (Some(1_200), 71);
    assert_eq!(
        guard.select_with_publication(1_000, &[sector], None),
        Some((900, 25))
    );
    assert_eq!(
        guard.select_with_publication(1_000, &[sector, future], Some((71, 1))),
        Some((1_200, 71))
    );
    assert_eq!(
        guard.select_with_publication(1_000, &[sector, future], Some((71, 2))),
        Some((1_200, 71)),
        "a new future publication does not rearm an unchanged due sector"
    );
    assert_eq!(
        guard.select_with_publication(1_200, &[sector, future], Some((71, 2))),
        Some((900, 25))
    );
    assert_eq!(
        guard.select_with_publication(1_200, &[sector, future], Some((71, 2))),
        None
    );
    assert_eq!(
        guard.select_with_publication(1_200, &[sector, future], Some((71, 3))),
        Some((900, 25))
    );
    assert_eq!(
        guard.select_with_publication(1_200, &[sector, future], Some((71, 3))),
        None
    );
    assert_eq!(
        guard.select_with_publication(1_200, &[(None, 71)], Some((71, 4))),
        None
    );
}

/// #652: a CONNECT pump yielded a child its nested step could not run (`NoReady`): no retained
/// child was ready, or every ready one was refused admission. Without a retry shot, each
/// transition that can make that child runnable must wake the parked turn exactly once, and
/// an unchanged decision must not.
#[test]
fn a_parked_connect_child_wakes_on_every_transition_that_can_run_it() {
    let refused = LocalChildInputs {
        ready: 0b1000_0000,
        nested_parked: 12,
        admission: 7,
        execution_busy: true,
        fresh_dispatch_busy: true,
    };
    let transitions: [(&str, LocalChildInputs); 5] = [
        (
            "a retained child became ready",
            LocalChildInputs {
                ready: 0b1000_0010,
                ..refused
            },
        ),
        (
            "a pump parked a nested child into an already-ready runner",
            LocalChildInputs {
                nested_parked: 13,
                ..refused
            },
        ),
        (
            "a lane went idle or a worker claim ended",
            LocalChildInputs {
                admission: 8,
                ..refused
            },
        ),
        (
            "the running lane released execution",
            LocalChildInputs {
                execution_busy: false,
                ..refused
            },
        ),
        (
            "a returning pump settled",
            LocalChildInputs {
                fresh_dispatch_busy: false,
                ..refused
            },
        ),
    ];
    let parked = WakeEpochs {
        local_child: local_child_identity(refused),
        ..WakeEpochs::default()
    };
    for (transition, inputs) in transitions {
        let mut wake = ParkedTurnWake::new();
        wake.observe_park(parked);
        let current = WakeEpochs {
            local_child: local_child_identity(inputs),
            ..parked
        };
        assert_eq!(
            wake.before_receive(current, ReadyNow::NONE),
            ParkedReceive::Poll(WakeSource::LocalChild),
            "{transition}: the parked CONNECT child stranded"
        );
        // The poll consumed it: the same inputs again are the next pass's own decision.
        assert_eq!(
            wake.before_receive(current, ReadyNow::NONE),
            ParkedReceive::Block,
            "{transition}"
        );
    }
    // An unchanged decision is no wake: no retry shot polls a child that still cannot run.
    let mut wake = ParkedTurnWake::new();
    wake.observe_park(parked);
    assert_eq!(
        wake.before_receive(parked, ReadyNow::NONE),
        ParkedReceive::Block
    );
}
