use super::*;

/// The divert rule is asked about a lane that a nested scope really stopped (#1198).
#[test]
fn a_parent_stopped_for_child_work_lets_its_driver_use_a_worker() {
    use crate::{primary_child_work_divertible, PrimaryChildWorkObservation,
        RetainedChildWorkParent};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let parent = RetainedChildWorkParent {
        route, dispatch, reply,
        retained_child_work: true, physical_held: true, canonical_pending: true,
    };
    let observe = |f: &Fixture, scope_sequence| PrimaryChildWorkObservation {
        route, dispatch: Some(dispatch), reply, scope_sequence,
        lane_phase: f.lanes.phase(dispatch.lane()).unwrap(),
        physical_primary: true, stored_admitted_reply: true,
    };
    assert!(!primary_child_work_divertible(observe(&f, 1), Some(parent)));
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let sequence = scope.identity().sequence();
    assert!(primary_child_work_divertible(observe(&f, sequence), Some(parent)));
    assert!(!primary_child_work_divertible(observe(&f, sequence + 1), Some(parent)));
}

#[test]
fn intentionally_parked_parent_waits_for_exact_child_handoff_before_restore() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, receive_owner(dispatch)).unwrap();
    let stale = NestedRestoreKey::new(scope.identity(), reply + 1, 501, receive_owner(dispatch)).unwrap();
    let mut frame = NestedRestoreFrame::prepare_child_work(key, 0xBEEF_u64);
    frame.retain(key).unwrap();
    assert_eq!(frame.begin_retry(key), Err(Error::InvalidPhase));
    assert_eq!(frame.begin_child_work(stale), Err(Error::InvalidIdentity));
    frame.begin_child_work(key).unwrap();
    assert_eq!(frame.begin_child_work(key), Err(Error::InvalidPhase));
    frame.refuse_child_work_no_effects(key).unwrap();
    assert_eq!(frame.begin_retry(key), Err(Error::InvalidPhase));
    frame.begin_child_work(key).unwrap();
    assert_eq!(frame.finish_child_work(stale), Err(Error::InvalidIdentity));
    assert_eq!(frame.begin_retry(key), Err(Error::InvalidPhase));
    frame.finish_child_work(key).unwrap();
    assert_eq!(frame.phase(), Phase::Retained);
    frame.begin_retry(key).unwrap();
    frame.acknowledge_restored(key).unwrap();
    frame.begin_receive(key).unwrap();
    assert_eq!(frame.record_receive_result(key, 0xCAFE), Ok(0xBEEF));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Ok(0xCAFE));
}

#[test]
fn uncertain_child_handoff_retains_parent_and_fences_restore_and_replay() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, receive_owner(dispatch)).unwrap();
    let mut frame = NestedRestoreFrame::prepare_child_work(key, 0xBEEF_u64);
    frame.retain(key).unwrap();
    frame.begin_child_work(key).unwrap();
    frame.quarantine_child_work(key).unwrap();
    assert_eq!(frame.phase(), Phase::Quarantined);
    assert_eq!(frame.continuation_ref(key), Ok(&0xBEEF));
    assert_eq!(frame.begin_child_work(key), Err(Error::InvalidPhase));
    assert_eq!(frame.finish_child_work(key), Err(Error::InvalidPhase));
    assert_eq!(frame.begin_retry(key), Err(Error::InvalidPhase));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
}

#[test]
fn nested_restore_frame_keeps_the_continuation_until_exact_restoration() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let parent_reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let key = NestedRestoreKey::new(scope.identity(), parent_reply, 501, owner).unwrap();
    let wrong_reply = NestedRestoreKey::new(scope.identity(), parent_reply + 1, 501, owner).unwrap();
    let wrong_root_reply = NestedRestoreKey::new(scope.identity(), parent_reply, 502, owner).unwrap();
    let wrong_owner = NestedRestoreKey::new(scope.identity(), parent_reply, 501,
        crate::SuspensionOwner { dispatch_id: owner.dispatch_id + 1, ..owner }).unwrap();
    let mut other = Fixture::new();
    let (other_route, other_dispatch) = other.parent(2);
    let other_scope = other.receiver.suspend_for_nested_execution(
        other_route, other_dispatch, &mut other.lanes, &other.peers, bound,
    ).unwrap();
    let wrong_scope = NestedRestoreKey::new(other_scope.identity(), parent_reply, 501, owner).unwrap();

    let mut frame = NestedRestoreFrame::prepare(key, 0xBEEF_u64);
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
    assert_eq!(frame.retain(wrong_scope), Err(Error::InvalidIdentity));
    assert_eq!(frame.retain(wrong_reply), Err(Error::InvalidIdentity));
    assert_eq!(frame.retain(wrong_root_reply), Err(Error::InvalidIdentity));
    assert_eq!(frame.retain(wrong_owner), Err(Error::InvalidIdentity));
    assert_eq!(frame.phase(), Phase::Prepared);
    frame.retain(key).unwrap();
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
    frame.begin_retry(key).unwrap();
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
    frame.refuse_retry_no_effects(key).unwrap();
    assert_eq!(frame.phase(), Phase::Retained);
    frame.begin_retry(key).unwrap();
    frame.acknowledge_restored(key).unwrap();
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
    frame.begin_receive(key).unwrap();
    assert_eq!(frame.begin_receive(key), Err(Error::InvalidPhase));
    frame.refuse_receive_no_effects(key).unwrap();
    frame.begin_receive(key).unwrap();
    assert_eq!(frame.record_receive_result(wrong_owner, 0xFACE),
        Err((Error::InvalidIdentity, 0xFACE)));
    assert_eq!(frame.record_receive_result(key, 0xFACE), Ok(0xBEEF));
    assert_eq!(frame.phase(), Phase::ResultRetained);
    assert_eq!(frame.transfer_result_no_effects(wrong_owner, Ok::<_, u64>),
        Err(Error::InvalidIdentity));
    assert_eq!(frame.transfer_result_no_effects(key, Err::<u64, _>),
        Err(Error::RefusedNoEffects));
    assert_eq!(frame.phase(), Phase::ResultRetained);
    assert_eq!(frame.transfer_result_no_effects(wrong_scope, Ok::<_, u64>),
        Err(Error::InvalidIdentity));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Ok(0xFACE));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>),
        Err(Error::InvalidPhase));
    assert_eq!(frame.phase(), Phase::Consumed);
}
#[test]
fn uncertain_nested_restore_never_retries_or_yields_a_completion() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, receive_owner(dispatch)).unwrap();
    let mut frame = NestedRestoreFrame::prepare(key, 0xCAFE_u64);
    frame.retain(key).unwrap();
    frame.begin_retry(key).unwrap();
    frame.quarantine(key).unwrap();
    assert_eq!(frame.phase(), Phase::Quarantined);
    assert_eq!(frame.begin_retry(key), Err(Error::InvalidPhase));
    assert_eq!(frame.refuse_retry_no_effects(key), Err(Error::InvalidPhase));
    assert_eq!(frame.acknowledge_restored(key), Err(Error::InvalidPhase));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
}

#[test]
fn uncertain_receive_setup_quarantines_the_restored_parent_and_keeps_its_snapshot() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, receive_owner(dispatch)).unwrap();
    let mut frame = NestedRestoreFrame::prepare(key, 0xABCD_u64);
    frame.retain(key).unwrap();
    frame.begin_retry(key).unwrap();
    frame.acknowledge_restored(key).unwrap();
    frame.begin_receive(key).unwrap();
    let wrong_reply = NestedRestoreKey::new(scope.identity(), reply + 1, 501,
        receive_owner(dispatch)).unwrap();
    assert_eq!(frame.quarantine_receive(wrong_reply), Err(Error::InvalidIdentity));
    assert_eq!(frame.phase(), Phase::Receiving);
    frame.quarantine_receive(key).unwrap();
    assert_eq!(frame.phase(), Phase::Quarantined);
    assert_eq!(frame.continuation_ref(key), Ok(&0xABCD));
    assert_eq!(frame.begin_receive(key), Err(Error::InvalidPhase));
    assert_eq!(frame.refuse_receive_no_effects(key), Err(Error::InvalidPhase));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>),
        Err(Error::InvalidPhase));
}

#[test]
fn restored_nested_terminal_admission_is_exact_and_returns_both_values_on_refusal() {
    use crate::{NestedRestoreKey, SuspensionKey, SuspensionPhase, TerminalStage,
        TerminalStageOutcome};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let identity = scope.identity();
    let key = NestedRestoreKey::new(identity, reply, 501, owner).unwrap();
    let stale = NestedRestoreKey::new(identity, reply + 1, 501, owner).unwrap();
    assert!(matches!(f.lanes.retain_nested_restored_terminal_owned(key, reply, None, 1, 123, ()),
        Err((_, 123, ()))));
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    assert!(matches!(f.lanes.retain_nested_restored_terminal_owned(
        stale, stale.parent_reply(), None, 1, 123, (),
    ),
        Err((_, 123, ()))));
    assert_eq!(f.lanes.suspension_count(dispatch.lane()), Ok(0));
    let terminal = f.lanes.retain_nested_restored_terminal_owned(key, reply, None, 1, 123, ()).unwrap();
    assert_eq!(terminal.key(), SuspensionKey::nested_restore(identity.sequence()));
    assert!(matches!(f.lanes.frame(dispatch.lane(), terminal.key()).unwrap().unwrap().phase,
        SuspensionPhase::NestedTerminal));
    assert!(f.lanes.finish_shared_nested_restore_terminal(route, dispatch, terminal, reply,
        Ok(())).is_err());
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = f.lanes.begin_terminal_stage(terminal, reply, stage).unwrap();
        f.lanes.record_terminal_stage(&mut attempt, reply, TerminalStageOutcome::Acknowledged)
            .unwrap();
    }
    let retired = f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, reply, Ok(())).unwrap().unwrap();
    assert_eq!(retired.continuation, 123);
    assert_eq!(retired.payload, ());
    assert_eq!(f.lanes.active_dispatch_identity(dispatch.lane()), Ok(Some(dispatch)));
    assert_eq!(f.lanes.suspension_count(dispatch.lane()), Ok(0));
}

#[test]
fn restored_nested_terminal_uses_the_acknowledged_receive_next_reply() {
    use crate::{IngressReplyObservation, NestedRestoreFrame,
        NestedRestoreFrameError as FrameError, NestedRestoreKey, NestedRestorePhase,
        SuspensionKey, SuspensionPhase, TerminalStage, TerminalStageOutcome};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let original_reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let key = NestedRestoreKey::new(scope.identity(), original_reply, 501, owner).unwrap();
    let mut frame = NestedRestoreFrame::prepare(key, 0xBEEF_u64);
    frame.retain(key).unwrap();
    frame.begin_retry(key).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    frame.acknowledge_restored(key).unwrap();
    frame.begin_receive(key).unwrap();

    // The restored service Call has physically acknowledged Reply A. The same dispatch
    // receives a new Call with its own held Reply B and adopts it without changing epoch.
    f.receiver.reply_stored(route, dispatch, &f.lanes, bound, |_| {
        IngressReplyObservation::Acknowledged
    }).unwrap();
    let next_reply = f.receiver.reply();
    f.receiver.begin_receive_for_owner(
        &f.lanes, IngressExecutionOwner::Dispatch(dispatch),
    ).unwrap();
    f.receiver.capture(2).ok().unwrap();
    f.receiver.resolve(IngressReceiveDisposition::Call).ok().unwrap();
    f.receiver.retain(
        &f.lanes, ComponentIngress::new(20, next_reply + 1).unwrap(),
        &mut f.peers, route.badge(), bound,
    ).ok().unwrap();
    let mut displaced = None;
    f.receiver.adopt_interim_call(
        route, dispatch, next_reply, &mut f.lanes, &mut f.peers, &mut displaced,
        |_, reply| Ok::<_, u8>(if reply == original_reply {
            ReplyBindingObservation::Free
        } else {
            ReplyBindingObservation::BoundToTarget
        }),
    ).unwrap();
    assert_eq!(displaced.as_ref().unwrap().reply(), original_reply);
    assert_eq!(f.lanes.binding(dispatch.lane()).unwrap().reply_object, next_reply);
    assert_eq!(key.parent_reply(), original_reply);
    assert_eq!(f.lanes.active_dispatch_identity(dispatch.lane()), Ok(Some(dispatch)));
    assert_eq!(frame.record_receive_result(key, 123), Ok(0xBEEF));

    // The immutable nested key still identifies the original parent and root Replies;
    // admission must bind the terminal to the physically current Reply B.
    for wrong_reply in [original_reply, next_reply + 1] {
        assert!(matches!(f.lanes.retain_nested_restored_terminal_owned(
            key, wrong_reply, None, 1, 123, (),
        ), Err((crate::LaneError::WrongBinding, 123, ()))));
    }
    let stale_key = NestedRestoreKey::new(
        scope.identity(), original_reply, key.root_reply(),
        crate::SuspensionOwner { dispatch_id: owner.dispatch_id + 1, ..owner },
    ).unwrap();
    assert!(matches!(f.lanes.retain_nested_restored_terminal_owned(
        stale_key, next_reply, None, 1, 123, (),
    ), Err((_, 123, ()))));
    let stale_parent = NestedRestoreKey::new(
        scope.identity(), original_reply + 1, key.root_reply(), owner,
    ).unwrap();
    assert_eq!(frame.transfer_result_no_effects(stale_parent, Ok::<_, u64>),
        Err(FrameError::InvalidIdentity));
    let stale_root = NestedRestoreKey::new(
        scope.identity(), original_reply, key.root_reply() + 1, owner,
    ).unwrap();
    assert_eq!(frame.transfer_result_no_effects(stale_root, Ok::<_, u64>),
        Err(FrameError::InvalidIdentity));
    assert_eq!(frame.phase(), NestedRestorePhase::ResultRetained);
    assert_eq!(f.lanes.suspension_count(dispatch.lane()), Ok(0));
    let terminal = frame.transfer_result_no_effects(key, |continuation| {
        f.lanes.retain_nested_restored_terminal_owned(
            key, next_reply, None, 1, continuation, (),
        ).map_err(|(_, continuation, ())| continuation)
    }).unwrap();
    assert_eq!(frame.phase(), NestedRestorePhase::Consumed);
    assert_eq!(terminal.key(), SuspensionKey::nested_restore(scope.identity().sequence()));
    assert!(matches!(f.lanes.frame(dispatch.lane(), terminal.key()).unwrap().unwrap().phase,
        SuspensionPhase::NestedTerminal));
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = f.lanes.begin_terminal_stage(terminal, next_reply, stage).unwrap();
        f.lanes.record_terminal_stage(&mut attempt, next_reply,
            TerminalStageOutcome::Acknowledged).unwrap();
    }
    let retired = f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, next_reply, Ok(())).unwrap().unwrap();
    assert_eq!((retired.continuation, retired.payload), (123, ()));
    assert_eq!(f.lanes.binding(dispatch.lane()).unwrap().reply_object, next_reply);
    assert_eq!(f.lanes.suspension_count(dispatch.lane()), Ok(0));
}

#[test]
fn nested_callback_terminal_preserves_its_existing_external_token_through_ack() {
    use crate::{NestedRestoreKey, TerminalStage, TerminalStageOutcome};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let lane = dispatch.lane();
    let reply = f.lanes.binding(lane).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let callback = 77;
    f.lanes.suspend_running(lane, reply, callback).unwrap();
    f.lanes.resume_external(lane, reply, callback).unwrap();
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    assert!(matches!(f.lanes.retain_nested_restored_terminal_owned(key, reply, None, 1, 123, ()),
        Err((_, 123, ()))));
    assert!(matches!(f.lanes.retain_nested_restored_terminal_owned(key, reply, Some(callback + 1),
        1, 123, ()), Err((_, 123, ()))));
    let terminal = f.lanes.retain_nested_restored_terminal_owned(
        key, reply, Some(callback), 1, 123, (),
    ).unwrap();
    assert_eq!(terminal.external_token(), Some(callback));
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = f.lanes.begin_terminal_stage(terminal, reply, stage).unwrap();
        f.lanes.record_terminal_stage(&mut attempt, reply, TerminalStageOutcome::Acknowledged)
            .unwrap();
    }
    let retired = f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, reply, Ok(())).unwrap().unwrap();
    assert_eq!(retired.continuation, 123);
    assert_eq!(f.lanes.phase(lane), Ok(LanePhase::Running));
    assert_eq!(f.lanes.external_top(lane), Ok(Some(callback)));
    f.lanes.repark_external(lane, reply, callback).unwrap();
    assert_eq!(f.lanes.phase(lane), Ok(LanePhase::Suspended));
}

#[test]
fn restored_nested_callback_transfers_exact_external_token_to_real_wait() {
    use crate::{NestedRestoreKey, SuspensionKey};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let lane = dispatch.lane();
    let reply = f.lanes.binding(lane).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let callback = 77;
    f.lanes.suspend_running(lane, reply, callback).unwrap();
    f.lanes.resume_external(lane, reply, callback).unwrap();
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let nested = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    assert_eq!(nested.owner(), owner);
    let wait = SuspensionKey::provider_wait(91);
    assert!(matches!(f.lanes.transfer_external_to_suspension_running_owned(
        lane, reply, callback + 1, wait, 1, owner, 123,
    ), Err((_, 123))));
    assert_eq!(f.lanes.external_top(lane), Ok(Some(callback)));
    assert_eq!(f.lanes.suspension_count(lane), Ok(0));
    f.lanes.transfer_external_to_suspension_running_owned(
        lane, reply, callback, wait, 1, owner, 123,
    ).unwrap();
    assert_eq!(f.lanes.external_top(lane), Ok(None));
    assert_eq!(f.lanes.frame(lane, wait).unwrap().unwrap().continuation, 123);
}

#[test]
fn resumed_nested_callback_terminal_must_retain_new_token_after_ack() {
    use crate::{NestedRestoreKey, TerminalStage, TerminalStageOutcome};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let lane = dispatch.lane();
    let reply = f.lanes.binding(lane).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    f.lanes.suspend_running(lane, reply, 77).unwrap();
    f.lanes.resume_external(lane, reply, 77).unwrap();
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    let terminal = f.lanes.retain_nested_restored_callback_terminal_owned(
        key, reply, Some(77), 88, 1, 123, (),
    ).unwrap();
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = f.lanes.begin_terminal_stage(terminal, reply, stage).unwrap();
        f.lanes.record_terminal_stage(&mut attempt, reply, TerminalStageOutcome::Acknowledged)
            .unwrap();
    }
    f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, reply, Ok(()),
    ).unwrap().unwrap();
    // A genuine newly published callback token must be above the still-running outer token.
    assert_eq!(f.lanes.external_depth(lane), Ok(2));
    assert_eq!(f.lanes.external_top(lane), Ok(Some(88)));
}

/// A lane whose user callback has returned: `tokens` were published in order, the last one is the
/// returned callback's. Its call was then lent to a nested provider and restored (#1295).
fn returned_callback(f: &mut Fixture, tokens: &[u64]) -> (
    crate::peer_registry::PeerRoute, crate::LaneDispatchIdentity, crate::NestedRestoreKey, u64,
) {
    let (route, dispatch) = f.parent(1);
    let lane = dispatch.lane();
    let reply = f.lanes.binding(lane).unwrap().reply_object;
    for token in tokens {
        f.lanes.suspend_running(lane, reply, *token).unwrap();
        f.lanes.resume_external(lane, reply, *token).unwrap();
    }
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let key = crate::NestedRestoreKey::new(scope.identity(), reply, 501, receive_owner(dispatch))
        .unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    (route, dispatch, key, reply)
}

fn acknowledge_terminal(f: &mut Fixture, terminal: crate::TerminalIdentity, reply: u64) {
    use crate::{TerminalStage, TerminalStageOutcome};
    for stage in [TerminalStage::Output, TerminalStage::Context,
        TerminalStage::Publication, TerminalStage::Reply] {
        let mut attempt = f.lanes.begin_terminal_stage(terminal, reply, stage).unwrap();
        f.lanes.record_terminal_stage(&mut attempt, reply, TerminalStageOutcome::Acknowledged)
            .unwrap();
    }
}

#[test]
fn a_returned_callback_gives_up_its_token_with_the_terminal() {
    let mut f = Fixture::new();
    let (route, dispatch, key, reply) = returned_callback(&mut f, &[77]);
    let lane = dispatch.lane();
    // A foreign token takes nothing.
    assert!(matches!(f.lanes.retain_nested_restored_callback_return_owned(
        key, reply, 78, None, 1, 123, ()), Err((_, 123, ()))));
    assert_eq!(f.lanes.external_top(lane), Ok(Some(77)));
    // Nor does a terminal the lane refuses after the token matched.
    assert!(matches!(f.lanes.retain_nested_restored_callback_return_owned(
        key, reply + 1, 77, None, 1, 123, ()), Err((_, 123, ()))));
    assert!(matches!(f.lanes.retain_nested_restored_callback_return_owned(
        key, reply, 77, None, 0, 123, ()), Err((_, 123, ()))));
    assert_eq!(f.lanes.external_top(lane), Ok(Some(77)));
    assert_eq!(f.lanes.phase(lane), Ok(LanePhase::Running));

    let terminal = f.lanes.retain_nested_restored_callback_return_owned(
        key, reply, 77, None, 1, 123, ()).unwrap();
    assert_eq!(terminal.external_token(), None);
    assert_eq!(f.lanes.external_depth(lane), Ok(0));
    acknowledge_terminal(&mut f, terminal, reply);
    f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, reply, Ok(())).unwrap().unwrap();
    assert_eq!(f.lanes.external_depth(lane), Ok(0));
}

#[test]
fn a_returned_callback_leaves_its_enclosing_callback_live() {
    let mut f = Fixture::new();
    let (route, dispatch, key, reply) = returned_callback(&mut f, &[70, 77]);
    let lane = dispatch.lane();
    let terminal = f.lanes.retain_nested_restored_callback_return_owned(
        key, reply, 77, None, 1, 123, ()).unwrap();
    assert_eq!(terminal.external_token(), Some(70));
    acknowledge_terminal(&mut f, terminal, reply);
    f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, reply, Ok(())).unwrap().unwrap();
    assert_eq!(f.lanes.external_top(lane), Ok(Some(70)));
    assert_eq!(f.lanes.external_depth(lane), Ok(1));
}

#[test]
fn a_returned_callback_is_replaced_by_the_next_callback_of_its_call() {
    let mut f = Fixture::new();
    let (route, dispatch, key, reply) = returned_callback(&mut f, &[70, 77]);
    let lane = dispatch.lane();
    // The returned callback cannot be published again as the new one.
    assert!(matches!(f.lanes.retain_nested_restored_callback_return_owned(
        key, reply, 77, Some(77), 1, 123, ()), Err((_, 123, ()))));
    assert_eq!(f.lanes.external_top(lane), Ok(Some(77)));
    let terminal = f.lanes.retain_nested_restored_callback_return_owned(
        key, reply, 77, Some(88), 1, 123, ()).unwrap();
    acknowledge_terminal(&mut f, terminal, reply);
    f.lanes.finish_shared_nested_restore_terminal(
        route, dispatch, terminal, reply, Ok(())).unwrap().unwrap();
    assert_eq!(f.lanes.external_tokens(lane), Ok(&[70, 88][..]));
}

#[test]
fn restored_nested_continuation_moves_to_a_real_wait_only_after_admission() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase, SuspensionKey};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    let mut frame = NestedRestoreFrame::prepare(key, 123_u64);
    frame.retain(key).unwrap();
    frame.begin_retry(key).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    frame.acknowledge_restored(key).unwrap();
    frame.begin_receive(key).unwrap();
    assert_eq!(frame.record_receive_result(key, 123), Ok(123));
    let wait = SuspensionKey::provider_wait(77);
    assert_eq!(frame.transfer_result_no_effects(key, |continuation| {
        f.lanes.admit_running_owned(dispatch.lane(), reply + 1, wait, 1, owner, continuation)
            .map_err(|(_, continuation)| continuation)
    }), Err(Error::RefusedNoEffects));
    assert_eq!(frame.phase(), Phase::ResultRetained);
    assert_eq!(f.lanes.suspension_count(dispatch.lane()), Ok(0));
    frame.transfer_result_no_effects(key, |continuation| {
        f.lanes.admit_running_owned(dispatch.lane(), reply, wait, 1, owner, continuation)
            .map_err(|(_, continuation)| continuation)
    }).unwrap();
    assert_eq!(frame.phase(), Phase::Consumed);
    assert_eq!(f.lanes.frame(dispatch.lane(), wait).unwrap().unwrap().continuation, 123);
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Err(Error::InvalidPhase));
}

#[test]
fn uncertain_nested_wait_admission_retains_original_result_without_retry() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase, NestedRestoreTransferRefusal as Refusal};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let key = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    let mut frame = NestedRestoreFrame::prepare(key, 123_u64);
    frame.retain(key).unwrap();
    frame.begin_retry(key).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    frame.acknowledge_restored(key).unwrap();
    frame.begin_receive(key).unwrap();
    assert_eq!(frame.record_receive_result(key, 456), Ok(123));
    let mut attempts = 0;
    assert_eq!(frame.transfer_result_with(key, |result| {
        attempts += 1;
        assert_eq!(*result, 456);
        Err::<(), _>(Refusal::NoEffects)
    }), Err(Error::RefusedNoEffects));
    assert_eq!(frame.phase(), Phase::ResultRetained);
    assert_eq!(*frame.continuation_ref(key).unwrap(), 456);
    assert_eq!(frame.transfer_result_with(key, |result| {
        attempts += 1;
        assert_eq!(*result, 456);
        Err::<(), _>(Refusal::Indeterminate)
    }), Err(Error::Indeterminate));
    assert_eq!(attempts, 2);
    assert_eq!(frame.phase(), Phase::Quarantined);
    assert_eq!(*frame.continuation_ref(key).unwrap(), 456);
    assert_eq!(frame.transfer_result_with(key, |_| {
        attempts += 1;
        Ok(())
    }), Err(Error::InvalidPhase));
    assert_eq!(attempts, 2);
}

#[test]
fn nested_result_transfers_to_exact_root_maintenance_owner() {
    use crate::{LanePhase, NestedRestoreFrame, NestedRestoreFrameError as Error,
        NestedRestoreKey, NestedRestorePhase as Phase, SuspensionKey, SuspensionPhase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let lane = dispatch.lane();
    let reply = f.lanes.binding(lane).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let nested = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    let maintenance = SuspensionKey::root_maintenance(dispatch.epoch());
    let mut frame = NestedRestoreFrame::prepare(nested, 123_u64);
    frame.retain(nested).unwrap();
    frame.begin_retry(nested).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    frame.acknowledge_restored(nested).unwrap();
    frame.begin_receive(nested).unwrap();
    assert_eq!(frame.record_receive_result(nested, 456), Ok(123));

    let wrong_root = NestedRestoreKey::new(scope.identity(), reply, 502, owner).unwrap();
    assert_eq!(frame.transfer_result_no_effects(wrong_root, Ok::<_, u64>),
        Err(Error::InvalidIdentity));
    assert_eq!(frame.continuation_ref(nested), Ok(&456));

    // The lane rejects a different physical Reply without taking the returned result.
    assert_eq!(frame.transfer_result_no_effects(nested, |result| {
        f.lanes.admit_root_maintenance_owned(
            lane, reply + 1, dispatch, maintenance, 1, owner, 8, result,
        ).map_err(|(_, result)| result)
    }), Err(Error::RefusedNoEffects));
    assert_eq!(frame.phase(), Phase::ResultRetained);
    assert_eq!(frame.continuation_ref(nested), Ok(&456));
    assert_eq!(f.lanes.phase(lane), Ok(LanePhase::Running));
    assert_eq!(f.lanes.suspension_count(lane), Ok(0));

    frame.transfer_result_no_effects(nested, |result| {
        f.lanes.admit_root_maintenance_owned(
            lane, reply, dispatch, maintenance, 1, owner, 8, result,
        ).map_err(|(_, result)| result)
    }).unwrap();
    assert_eq!(frame.phase(), Phase::Consumed);
    assert_eq!(frame.continuation_ref(nested), Err(Error::InvalidPhase));
    assert_eq!(f.lanes.phase(lane), Ok(LanePhase::Suspended));
    let parked = f.lanes.frame(lane, maintenance).unwrap().unwrap();
    assert_eq!(parked.continuation, 456);
    assert_eq!(parked.phase, SuspensionPhase::MaintenanceWaiting { captured_pass: 8 });
}

#[test]
fn uncertain_nested_to_maintenance_transfer_keeps_result_quarantined() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase, NestedRestoreTransferRefusal as Refusal};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let mut scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let nested = NestedRestoreKey::new(scope.identity(), reply, 501,
        receive_owner(dispatch)).unwrap();
    let mut frame = NestedRestoreFrame::prepare(nested, 123_u64);
    frame.retain(nested).unwrap();
    frame.begin_retry(nested).unwrap();
    f.receiver.resume_nested_execution(&mut scope, &mut f.lanes, &f.peers, bound).unwrap();
    frame.acknowledge_restored(nested).unwrap();
    frame.begin_receive(nested).unwrap();
    assert_eq!(frame.record_receive_result(nested, 456), Ok(123));

    assert_eq!(frame.transfer_result_with(nested, |result| {
        assert_eq!(*result, 456);
        Err::<(), _>(Refusal::Indeterminate)
    }), Err(Error::Indeterminate));
    assert_eq!(frame.phase(), Phase::Quarantined);
    assert_eq!(frame.continuation_ref(nested), Ok(&456));
    assert_eq!(frame.transfer_result_no_effects(nested, Ok::<_, u64>),
        Err(Error::InvalidPhase));
}

/// #1243: a resumed frame receives its own result, so its key names no root Reply. It never
/// equals a root row's key, and its frame runs the same one-shot restore and receive.
#[test]
fn a_key_without_a_root_reply_names_none() {
    use crate::{NestedRestoreFrame, NestedRestoreFrameError as Error, NestedRestoreKey,
        NestedRestorePhase as Phase};
    let mut f = Fixture::new();
    let (route, dispatch) = f.parent(1);
    let scope = f.receiver.suspend_for_nested_execution(
        route, dispatch, &mut f.lanes, &f.peers, bound,
    ).unwrap();
    let reply = f.lanes.binding(dispatch.lane()).unwrap().reply_object;
    let owner = receive_owner(dispatch);
    assert_eq!(NestedRestoreKey::without_root_reply(scope.identity(), 0, owner), None);
    assert_eq!(NestedRestoreKey::new(scope.identity(), reply, 0, owner), None);
    let key = NestedRestoreKey::without_root_reply(scope.identity(), reply, owner).unwrap();
    assert_eq!((key.root_reply(), key.parked_root_reply()), (0, None));
    let root = NestedRestoreKey::new(scope.identity(), reply, 501, owner).unwrap();
    assert_eq!(root.parked_root_reply(), Some(501));
    let mut frame = NestedRestoreFrame::prepare(key, 0xBEEF_u64);
    frame.retain(key).unwrap();
    assert_eq!(frame.begin_retry(root), Err(Error::InvalidIdentity));
    frame.begin_retry(key).unwrap();
    frame.refuse_retry_no_effects(key).unwrap();
    frame.begin_retry(key).unwrap();
    frame.acknowledge_restored(key).unwrap();
    frame.begin_receive(key).unwrap();
    assert_eq!(frame.begin_receive(key), Err(Error::InvalidPhase));
    assert_eq!(frame.record_receive_result(key, 0xCAFE), Ok(0xBEEF));
    assert_eq!(frame.transfer_result_no_effects(key, Ok::<_, u64>), Ok(0xCAFE));
    assert_eq!(frame.phase(), Phase::Consumed);
}
