use super::*;
use crate::{IngressReceiveDisposition, IpcBufferSnapshot, ReceivedMessage};

mod shared_continue_repark;

type Lanes = ComponentSuspensionLanes<u64, u32, u64>;

fn bound(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::BoundToTarget)
}

fn message(route: peer_registry::PeerRoute, label: u64) -> ReceivedMessage {
    ReceivedMessage::new(
        route.badge(),
        label << 12,
        [0; 4],
        IpcBufferSnapshot::capture(|_| 0),
    )
}

fn setup(
    external: bool,
) -> (
    Lanes,
    peer_registry::PeerRegistry,
    peer_registry::PeerRoute,
    LaneDispatchIdentity,
    TerminalIdentity,
    IngressReceiver<ReceivedMessage>,
) {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = peer_registry::PeerRegistry::new(20, 2);
    let (lane, mut registration) = lanes
        .allocate_shared_staged(
            &mut peers,
            1,
            2,
            LaneBinding {
                executor_id: 10,
                receive_endpoint: 20,
                reply_object: 30,
            },
        )
        .unwrap();
    let route = peers.publish_lane(&mut registration, 1, 2, &lanes).unwrap();
    lanes
        .begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free))
        .unwrap();
    lanes.complete_startup(lane, 30, bound).unwrap();
    let mut receiver = IngressReceiver::new(20, 40, 2).unwrap();
    receiver.begin_receive(&lanes).unwrap();
    receiver.capture(message(route, 55)).ok().unwrap();
    receiver
        .resolve(IngressReceiveDisposition::Call)
        .ok()
        .unwrap();
    receiver
        .retain(
            &lanes,
            ComponentIngress::new(20, 41).unwrap(),
            &mut peers,
            route.badge(),
            bound,
        )
        .ok()
        .unwrap();
    let mut pool = IngressReplyPool::new(20, 1).unwrap();
    let dispatch = pool
        .admit(
            &mut receiver,
            route,
            &mut lanes,
            &peers,
            1,
            2,
            |_, reply| {
                Ok::<_, u8>(if reply == 30 {
                    ReplyBindingObservation::Free
                } else {
                    ReplyBindingObservation::BoundToTarget
                })
            },
        )
        .unwrap();
    receiver
        .reply_stored(route, dispatch, &lanes, bound, |_| {
            IngressReplyObservation::Acknowledged
        })
        .unwrap();
    receiver
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .unwrap();
    receiver.capture(message(route, 55)).ok().unwrap();
    receiver
        .resolve(IngressReceiveDisposition::Call)
        .ok()
        .unwrap();
    receiver
        .retain(
            &lanes,
            ComponentIngress::new(20, 42).unwrap(),
            &mut peers,
            route.badge(),
            bound,
        )
        .ok()
        .unwrap();
    let key = SuspensionKey::provider_wait(9);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane },
        dispatch_id: dispatch.epoch(),
    };
    lanes.admit_running(lane, 40, key, 1, owner, 123).unwrap();
    lanes.select(key, 456).unwrap();
    lanes.begin_resume(lane, 40, key).unwrap();
    let terminal = if external {
        lanes
            .retain_external_terminal_running(lane, 40, key, owner, 77, 789)
            .unwrap()
    } else {
        lanes
            .retain_terminal_running(lane, 40, key, owner, 789)
            .unwrap()
    };
    (lanes, peers, route, dispatch, terminal, receiver)
}

fn ack_all(lanes: &mut Lanes, terminal: TerminalIdentity) {
    for stage in [
        TerminalStage::Output,
        TerminalStage::Context,
        TerminalStage::Publication,
        TerminalStage::Reply,
    ] {
        let mut attempt = lanes.begin_terminal_stage(terminal, 40, stage).unwrap();
        lanes
            .record_terminal_stage(&mut attempt, 40, TerminalStageOutcome::Acknowledged)
            .unwrap();
    }
}

#[test]
fn ordinary_gui_terminal_refuses_stale_reply_and_retires_only_after_ack() {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = peer_registry::PeerRegistry::new(20, 2);
    let (lane, mut registration) = lanes.allocate_shared_staged(
        &mut peers, 1, 2,
        LaneBinding { executor_id: 10, receive_endpoint: 20, reply_object: 30 },
    ).unwrap();
    let route = peers.publish_lane(&mut registration, 1, 2, &lanes).unwrap();
    lanes.begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free)).unwrap();
    lanes.complete_startup(lane, 30, bound).unwrap();
    lanes.begin_dispatch(lane, 30).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
    let owner = SuspensionOwner { provider_domain: 1, provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane }, dispatch_id: dispatch.epoch() };

    let refused = lanes.retain_gui_copyout_terminal_owned(
        route, dispatch, 31, owner, 7, None, 1, 123, 789,
    );
    assert!(refused.is_err());
    assert_eq!(lanes.suspension_count(lane), Ok(0));
    let terminal = lanes.retain_gui_copyout_terminal_owned(
        route, dispatch, 30, owner, 7, None, 1, 123, 789,
    ).unwrap();
    assert_eq!(terminal.key(), SuspensionKey::gui_copyout(7));
    assert!(lanes.finish_shared_gui_copyout_terminal(
        route, dispatch, terminal, 30, Ok(())
    ).is_err());
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = lanes.begin_terminal_stage(terminal, 30, stage).unwrap();
        lanes.record_terminal_stage(&mut attempt, 30, TerminalStageOutcome::Acknowledged).unwrap();
    }
    let retired = lanes.finish_shared_gui_copyout_terminal(
        route, dispatch, terminal, 30, Ok(()),
    ).unwrap().unwrap();
    assert_eq!(retired.continuation, 123);
    assert_eq!(retired.payload, 789);
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Running));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
}

#[test]
fn ordinary_gui_callback_token_publishes_only_after_terminal_ack() {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = peer_registry::PeerRegistry::new(20, 2);
    let (lane, mut registration) = lanes.allocate_shared_staged(
        &mut peers, 1, 2,
        LaneBinding { executor_id: 10, receive_endpoint: 20, reply_object: 30 },
    ).unwrap();
    let route = peers.publish_lane(&mut registration, 1, 2, &lanes).unwrap();
    lanes.begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free)).unwrap();
    lanes.complete_startup(lane, 30, bound).unwrap();
    lanes.begin_dispatch(lane, 30).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
    let owner = SuspensionOwner { provider_domain: 1, provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane }, dispatch_id: dispatch.epoch() };
    let terminal = lanes.retain_gui_copyout_callback_terminal_owned(
        route, dispatch, 30, owner, 8, None, 77, 1, 123, 789,
    ).unwrap();
    assert_eq!(lanes.external_top(lane), Ok(None));
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = lanes.begin_terminal_stage(terminal, 30, stage).unwrap();
        lanes.record_terminal_stage(&mut attempt, 30, TerminalStageOutcome::Acknowledged).unwrap();
    }
    let retired = lanes.finish_shared_gui_copyout_terminal(
        route, dispatch, terminal, 30, Ok(()),
    ).unwrap().unwrap();
    assert_eq!(retired.continuation, 123);
    assert_eq!(lanes.external_top(lane), Ok(Some(77)));
}

/// A shared lane running its dispatch inside the user callback whose token is `OUTER`.
const OUTER: u64 = 77;

fn gui_lane_in_callback() -> (
    Lanes, peer_registry::PeerRoute, LaneDispatchIdentity, SuspensionOwner, LaneHandle,
) {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = peer_registry::PeerRegistry::new(20, 2);
    let (lane, mut registration) = lanes.allocate_shared_staged(
        &mut peers, 1, 2,
        LaneBinding { executor_id: 10, receive_endpoint: 20, reply_object: 30 },
    ).unwrap();
    let route = peers.publish_lane(&mut registration, 1, 2, &lanes).unwrap();
    lanes.begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free)).unwrap();
    lanes.complete_startup(lane, 30, bound).unwrap();
    lanes.begin_dispatch(lane, 30).unwrap();
    lanes.suspend_running(lane, 30, OUTER).unwrap();
    lanes.resume_external(lane, 30, OUTER).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
    let owner = SuspensionOwner { provider_domain: 1, provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane }, dispatch_id: dispatch.epoch() };
    (lanes, route, dispatch, owner, lane)
}

fn acknowledge_all_stages(lanes: &mut Lanes, terminal: TerminalIdentity) {
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = lanes.begin_terminal_stage(terminal, 30, stage).unwrap();
        lanes.record_terminal_stage(&mut attempt, 30, TerminalStageOutcome::Acknowledged).unwrap();
    }
}

/// #671: a GUI copyout completed inside a callback returns through that exact outer token,
/// which stays live for the callback after the terminal retires.
#[test]
fn ordinary_gui_terminal_inside_a_callback_keeps_its_exact_outer_token() {
    let (mut lanes, route, dispatch, owner, lane) = gui_lane_in_callback();
    for wrong in [None, Some(OUTER + 1)] {
        assert!(lanes.retain_gui_copyout_terminal_owned(
            route, dispatch, 30, owner, 7, wrong, 1, 123, 789,
        ).is_err(), "{wrong:?}");
        assert_eq!(lanes.suspension_count(lane), Ok(0));
    }
    let terminal = lanes.retain_gui_copyout_terminal_owned(
        route, dispatch, 30, owner, 7, Some(OUTER), 1, 123, 789,
    ).unwrap();
    assert_eq!(terminal.external_token(), Some(OUTER));
    acknowledge_all_stages(&mut lanes, terminal);
    let retired = lanes.finish_shared_gui_copyout_terminal(
        route, dispatch, terminal, 30, Ok(()),
    ).unwrap().unwrap();
    assert_eq!((retired.continuation, retired.payload), (123, 789));
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Running));
    assert_eq!(lanes.external_tokens(lane), Ok(&[OUTER][..]));
}

/// A callback captured inside an outer callback is published above it, never in its place.
#[test]
fn ordinary_gui_callback_inside_a_callback_publishes_above_the_outer_token() {
    let (mut lanes, route, dispatch, owner, lane) = gui_lane_in_callback();
    assert!(lanes.retain_gui_copyout_callback_terminal_owned(
        route, dispatch, 30, owner, 8, None, 88, 1, 123, 789,
    ).is_err());
    let terminal = lanes.retain_gui_copyout_callback_terminal_owned(
        route, dispatch, 30, owner, 8, Some(OUTER), 88, 1, 123, 789,
    ).unwrap();
    assert_eq!(terminal.external_token(), Some(88));
    assert_eq!(lanes.external_tokens(lane), Ok(&[OUTER][..]));
    acknowledge_all_stages(&mut lanes, terminal);
    lanes.finish_shared_gui_copyout_terminal(route, dispatch, terminal, 30, Ok(()))
        .unwrap().unwrap();
    assert_eq!(lanes.external_tokens(lane), Ok(&[OUTER, 88][..]));
}

#[test]
fn shared_root_maintenance_retires_only_after_reply_ack_and_keeps_dispatch_epoch() {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = peer_registry::PeerRegistry::new(20, 2);
    let binding = LaneBinding {
        executor_id: 10,
        receive_endpoint: 20,
        reply_object: 30,
    };
    let (lane, mut registration) = lanes
        .allocate_shared_staged(&mut peers, 1, 2, binding)
        .unwrap();
    let route = peers.publish_lane(&mut registration, 1, 2, &lanes).unwrap();
    lanes.begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free)).unwrap();
    lanes.complete_startup(lane, 30, bound).unwrap();
    lanes.begin_dispatch(lane, 30).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
    let key = SuspensionKey::root_maintenance(9);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane },
        dispatch_id: dispatch.epoch(),
    };
    lanes.admit_root_maintenance_owned(lane, 30, dispatch, key, 1, owner, 8, 123).unwrap();
    lanes.mark_root_maintenance_pass(lane, 30, dispatch, key, owner, 9).unwrap();
    lanes.begin_root_maintenance_resume(lane, 30, dispatch, key, owner).unwrap();
    let terminal = lanes
        .retain_shared_root_maintenance_terminal_running(route, dispatch, lane, 30, key, owner, 789)
        .unwrap();
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply]
    {
        let mut attempt = lanes.begin_terminal_stage(terminal, 30, stage).unwrap();
        lanes.record_terminal_stage(&mut attempt, 30, TerminalStageOutcome::Acknowledged).unwrap();
    }
    // A shared route still owns the physical provider dispatch after local Reply ACK.
    assert!(lanes.finish_root_maintenance_terminal(terminal, 30, Ok(())).is_err());
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Terminal));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.suspension_count(lane), Ok(1));
    assert!(lanes.finish_shared_root_maintenance_terminal(route, dispatch, terminal, 31, Ok(())).is_err());
    let retired = lanes
        .finish_shared_root_maintenance_terminal(route, dispatch, terminal, 30, Ok(()))
        .unwrap().unwrap();
    assert_eq!(retired.continuation, 123);
    assert_eq!(retired.payload, 789);
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Running));
    assert_eq!(lanes.running(), Some(lane));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.suspension_count(lane), Ok(0));
    assert!(lanes.finish_shared_root_maintenance_terminal(route, dispatch, terminal, 30, Ok(())).is_err());
}

#[test]
fn shared_root_maintenance_callback_retains_external_transfer_until_ack() {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = peer_registry::PeerRegistry::new(20, 2);
    let (lane, mut registration) = lanes.allocate_shared_staged(&mut peers, 1, 2,
        LaneBinding { executor_id: 10, receive_endpoint: 20, reply_object: 30 }).unwrap();
    let route = peers.publish_lane(&mut registration, 1, 2, &lanes).unwrap();
    lanes.begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free)).unwrap();
    lanes.complete_startup(lane, 30, bound).unwrap();
    lanes.begin_dispatch(lane, 30).unwrap();
    let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
    let key = SuspensionKey::root_maintenance(9);
    let owner = SuspensionOwner { provider_domain: 1, provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane }, dispatch_id: dispatch.epoch() };
    lanes.admit_root_maintenance_owned(lane, 30, dispatch, key, 1, owner, 8, 123).unwrap();
    lanes.mark_root_maintenance_pass(lane, 30, dispatch, key, owner, 9).unwrap();
    lanes.begin_root_maintenance_resume(lane, 30, dispatch, key, owner).unwrap();
    let terminal = lanes.retain_shared_root_maintenance_external_terminal_running(
        route, dispatch, lane, 30, key, owner, 77, 789,
    ).unwrap();
    assert_eq!(terminal.external_token(), Some(77));
    assert!(lanes.finish_shared_root_maintenance_terminal(route, dispatch, terminal, 30, Ok(())).is_err());
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = lanes.begin_terminal_stage(terminal, 30, stage).unwrap();
        lanes.record_terminal_stage(&mut attempt, 30, TerminalStageOutcome::Acknowledged).unwrap();
    }
    assert!(lanes.finish_shared_root_maintenance_terminal(route, dispatch, terminal, 30, Err(5))
        .unwrap().is_none());
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Terminal));
    assert_eq!(lanes.external_top(lane), Ok(None));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert!(matches!(lanes.terminal(terminal, 30).unwrap().phase,
        TerminalPhase::Acknowledged { local_error: Some(5) }));
    let retired = lanes.finish_shared_root_maintenance_terminal(route, dispatch, terminal, 30, Ok(()))
        .unwrap().unwrap();
    assert_eq!(retired.continuation, 123);
    assert_eq!(retired.payload, 789);
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Running));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.external_top(lane), Ok(Some(77)));
    lanes.repark_external(lane, 30, 77).unwrap();
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
}

#[test]
fn semantic_retirement_preserves_epoch_until_authenticated_receiver_completion() {
    let (mut lanes, mut peers, route, dispatch, terminal, mut receiver) = setup(false);
    ack_all(&mut lanes, terminal);
    let retired = lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(retired.payload, 789);
    assert_eq!(retired.suspension.continuation, 123);
    assert_eq!(retired.suspension.completion, 456);
    assert_eq!(lanes.phase(dispatch.lane()), Ok(LanePhase::Running));
    assert_eq!(lanes.running(), Some(dispatch.lane()));
    assert_eq!(
        lanes.active_dispatch_identity(dispatch.lane()),
        Ok(Some(dispatch))
    );
    assert_eq!(lanes.suspension_count(dispatch.lane()), Ok(0));
    assert_eq!(peers.state(route).unwrap().1, 2);
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .is_err());
    assert!(receiver
        .complete_from_message(
            route,
            dispatch,
            41,
            56,
            &mut lanes,
            &mut peers,
            |_, _| -> Result<_, u8> { panic!("wrong completion label") }
        )
        .is_err());
    assert_eq!(
        lanes.active_dispatch_identity(dispatch.lane()),
        Ok(Some(dispatch))
    );
    receiver
        .complete_from_message(
            route,
            dispatch,
            41,
            55,
            &mut lanes,
            &mut peers,
            |tcb, reply| {
                assert_eq!(tcb, 10);
                Ok::<_, u8>(if reply == 40 {
                    ReplyBindingObservation::Free
                } else {
                    ReplyBindingObservation::BoundToTarget
                })
            },
        )
        .unwrap();
    assert_eq!(lanes.phase(dispatch.lane()), Ok(LanePhase::Idle));
    assert_eq!(lanes.running(), None);
    assert_eq!(lanes.active_dispatch_identity(dispatch.lane()), Ok(None));
    assert_eq!(peers.state(route).unwrap().1, 1);
}

#[test]
fn stale_route_dispatch_and_reply_do_not_retire_terminal() {
    let (mut lanes, _, route, dispatch, terminal, _) = setup(false);
    let (_, _, foreign_route, foreign_dispatch, _, _) = setup(false);
    ack_all(&mut lanes, terminal);
    for (route, dispatch, reply) in [
        (foreign_route, dispatch, 40),
        (route, foreign_dispatch, 40),
        (route, dispatch, 41),
    ] {
        assert!(lanes
            .finish_shared_terminal(route, dispatch, terminal, reply, Ok(()))
            .is_err());
        assert_eq!(lanes.phase(terminal.lane()), Ok(LanePhase::Terminal));
        assert_eq!(lanes.running(), None);
        assert!(matches!(
            lanes.terminal(terminal, 40).unwrap().phase,
            TerminalPhase::Acknowledged { .. }
        ));
    }
}

#[test]
fn unacknowledged_entered_and_indeterminate_stages_cannot_retire() {
    let (mut lanes, _, route, dispatch, terminal, _) = setup(false);
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .is_err());
    let mut attempt = lanes
        .begin_terminal_stage(terminal, 40, TerminalStage::Output)
        .unwrap();
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .is_err());
    lanes
        .record_terminal_stage(&mut attempt, 40, TerminalStageOutcome::Indeterminate(9))
        .unwrap();
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .is_err());
    assert!(lanes
        .begin_terminal_stage(terminal, 40, TerminalStage::Output)
        .is_err());
    assert_eq!(lanes.phase(dispatch.lane()), Ok(LanePhase::Terminal));
    assert_eq!(lanes.suspension_count(dispatch.lane()), Ok(1));
    assert_eq!(
        lanes.active_dispatch_identity(dispatch.lane()),
        Ok(Some(dispatch))
    );
}

#[test]
fn local_failure_retains_ack_and_allows_only_local_retry() {
    let (mut lanes, _, route, dispatch, terminal, _) = setup(false);
    ack_all(&mut lanes, terminal);
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Err(5))
        .unwrap()
        .is_none());
    assert_eq!(
        lanes.terminal(terminal, 40).unwrap().phase,
        TerminalPhase::Acknowledged {
            local_error: Some(5)
        }
    );
    assert_eq!(lanes.running(), None);
    assert_eq!(lanes.suspension_count(dispatch.lane()), Ok(1));
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .unwrap()
        .is_some());
    assert_eq!(lanes.running(), Some(dispatch.lane()));
}

#[test]
fn unrelated_running_lane_prevents_execution_fence_theft() {
    let (mut lanes, _, route, dispatch, terminal, _) = setup(false);
    ack_all(&mut lanes, terminal);
    let other = lanes
        .allocate(LaneBinding {
            executor_id: 70,
            receive_endpoint: 80,
            reply_object: 90,
        })
        .unwrap();
    lanes.begin_dispatch(other, 90).unwrap();
    assert!(matches!(
        lanes.finish_shared_terminal(route, dispatch, terminal, 40, Ok(())),
        Err(LaneError::Busy)
    ));
    assert_eq!(lanes.running(), Some(other));
    assert_eq!(lanes.phase(dispatch.lane()), Ok(LanePhase::Terminal));
    lanes.finish_dispatch(other, 90).unwrap();
    assert!(lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .unwrap()
        .is_some());
}

#[test]
fn external_transfer_token_uses_existing_running_retirement() {
    let (mut lanes, mut peers, route, dispatch, terminal, mut receiver) = setup(true);
    ack_all(&mut lanes, terminal);
    lanes
        .finish_shared_terminal(route, dispatch, terminal, 40, Ok(()))
        .unwrap()
        .unwrap();
    assert_eq!(lanes.external_top(dispatch.lane()), Ok(Some(77)));
    assert_eq!(lanes.running(), Some(dispatch.lane()));
    assert!(receiver
        .complete_from_message(
            route,
            dispatch,
            41,
            55,
            &mut lanes,
            &mut peers,
            |_, reply| Ok::<_, u8>(if reply == 40 {
                ReplyBindingObservation::Free
            } else {
                ReplyBindingObservation::BoundToTarget
            })
        )
        .is_err());
    lanes
        .retire_external_running(dispatch.lane(), 40, 77)
        .unwrap();
    receiver
        .complete_from_message(
            route,
            dispatch,
            41,
            55,
            &mut lanes,
            &mut peers,
            |_, reply| {
                Ok::<_, u8>(if reply == 40 {
                    ReplyBindingObservation::Free
                } else {
                    ReplyBindingObservation::BoundToTarget
                })
            },
        )
        .unwrap();
    assert_eq!(lanes.phase(dispatch.lane()), Ok(LanePhase::Idle));
}

#[test]
fn generic_terminal_retirement_cannot_drop_an_active_shared_dispatch() {
    let (mut lanes, _, route, dispatch, terminal, receiver) = setup(false);
    ack_all(&mut lanes, terminal);
    assert!(lanes.finish_terminal(terminal, 40, Ok(())).is_err());
    assert_eq!(lanes.phase(dispatch.lane()), Ok(LanePhase::Terminal));
    assert_eq!(lanes.active_dispatch_identity(dispatch.lane()), Ok(Some(dispatch)));
    assert!(receiver.retained_reply_owner(40).unwrap().admitted);
    assert_eq!(lanes.running(), None);
    assert!(lanes.finish_shared_terminal(route, dispatch, terminal, 40, Ok(())).unwrap().is_some());
    assert_eq!(lanes.active_dispatch_identity(dispatch.lane()), Ok(Some(dispatch)));
}
