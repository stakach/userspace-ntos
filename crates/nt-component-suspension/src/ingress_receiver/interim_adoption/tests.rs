use super::*;
use crate::{
    IngressReplyObservation, LaneBinding, LaneError, LanePhase, SuspensionCaller, SuspensionKey,
    SuspensionOwner,
};

type Lanes = ComponentSuspensionLanes<u64, u32, ()>;

fn bound(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    Ok(ReplyBindingObservation::BoundToTarget)
}

fn proof(tcb: u64, reply: u64) -> Result<ReplyBindingObservation, u8> {
    assert_eq!(tcb, 10);
    Ok(match reply {
        40 => ReplyBindingObservation::Free,
        41 => ReplyBindingObservation::BoundToTarget,
        _ => panic!("unexpected pair"),
    })
}

fn no_query(_: u64, _: u64) -> Result<ReplyBindingObservation, u8> {
    panic!("preflight must reject before querying")
}

fn setup(
    ack: bool,
) -> (
    Lanes,
    PeerRegistry,
    PeerRoute,
    crate::LaneDispatchIdentity,
    IngressReceiver<u64>,
) {
    let mut lanes = Lanes::new(2, 4);
    let mut peers = PeerRegistry::new(20, 2);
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
    let mut receiver = IngressReceiver::new(20, 40, 3).unwrap();
    receiver.begin_receive(&lanes).unwrap();
    receiver.capture(100).ok().unwrap();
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
    let mut pool = crate::IngressReplyPool::new(20, 1).unwrap();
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
    if ack {
        receiver
            .reply_stored(route, dispatch, &lanes, bound, |_| {
                IngressReplyObservation::Acknowledged
            })
            .unwrap();
    }
    receiver
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .unwrap();
    receiver.capture(200).ok().unwrap();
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
    (lanes, peers, route, dispatch, receiver)
}

fn unchanged(
    lanes: &Lanes,
    peers: &PeerRegistry,
    route: PeerRoute,
    dispatch: crate::LaneDispatchIdentity,
    receiver: &IngressReceiver<u64>,
) {
    assert_eq!(lanes.phase(route.identity().lane), Ok(LanePhase::Running));
    assert_eq!(lanes.running(), Some(route.identity().lane));
    assert_eq!(
        lanes.active_dispatch_identity(route.identity().lane),
        Ok(Some(dispatch))
    );
    assert_eq!(
        lanes.binding(route.identity().lane).unwrap().reply_object,
        40
    );
    assert_eq!(
        receiver.store.stored_reply(route, 40).unwrap().admitted,
        Some(dispatch)
    );
    assert_eq!(
        receiver.store.stored_reply(route, 41).unwrap().admitted,
        None
    );
    assert_eq!(peers.state(route).unwrap().1, 2);
    assert_eq!(receiver.available(), 1);
}

#[test]
fn adoption_keeps_epoch_and_publishes_displaced_reply_before_pool_query() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let mut pending = None;
    let mut queries = alloc::vec::Vec::new();
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            |tcb, reply| {
                queries.push((tcb, reply));
                proof(tcb, reply)
            }
        ),
        Ok(100)
    );
    assert_eq!(queries, [(10, 40), (10, 41)]);
    assert_eq!(
        lanes.active_dispatch_identity(route.identity().lane),
        Ok(Some(dispatch))
    );
    assert_eq!(
        lanes.binding(route.identity().lane).unwrap().reply_object,
        41
    );
    assert_eq!(lanes.phase(route.identity().lane), Ok(LanePhase::Running));
    assert_eq!(lanes.running(), Some(route.identity().lane));
    assert_eq!(
        receiver.store.stored_reply(route, 41).unwrap().admitted,
        Some(dispatch)
    );
    assert_eq!(
        *receiver.store.stored_reply(route, 41).unwrap().message(),
        200
    );
    assert!(receiver.store.stored_reply(route, 40).is_err());
    assert_eq!(peers.state(route).unwrap().1, 1);
    assert_eq!(receiver.available(), 2);
    assert_eq!(pending.as_ref().unwrap().reply(), 40);
    let mut pool = crate::IngressReplyPool::new(20, 1).unwrap();
    assert_eq!(
        pool.insert_pending(&mut pending, &receiver, &lanes, |_| Err(7u8)),
        Err(crate::ReplyPoolError::Query(7))
    );
    assert_eq!(pending.as_ref().unwrap().reply(), 40);
    pool.insert_pending(&mut pending, &receiver, &lanes, |_| {
        Ok::<_, u8>(ReplyBindingObservation::Free)
    })
    .unwrap();
    assert!(pending.is_none());
    receiver
        .reply_stored(
            route,
            dispatch,
            &lanes,
            |tcb, reply| {
                assert_eq!((tcb, reply), (10, 41));
                bound(tcb, reply)
            },
            |_| IngressReplyObservation::Acknowledged,
        )
        .unwrap();
}

#[test]
fn each_query_refusal_preserves_both_calls_and_epoch() {
    for (failed, result, expected) in [
        (40, Err(5), InterimAdoptionError::Query(5)),
        (41, Err(6), InterimAdoptionError::Query(6)),
        (
            40,
            Ok(ReplyBindingObservation::BoundToTarget),
            InterimAdoptionError::OldReplyNotFree,
        ),
        (
            41,
            Ok(ReplyBindingObservation::Free),
            InterimAdoptionError::IncomingNotBound,
        ),
    ] {
        let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
        let mut pending = None;
        assert_eq!(
            receiver.adopt_interim_call(
                route,
                dispatch,
                41,
                &mut lanes,
                &mut peers,
                &mut pending,
                |tcb, reply| if reply == failed {
                    result
                } else {
                    proof(tcb, reply)
                }
            ),
            Err(expected)
        );
        assert!(pending.is_none());
        unchanged(&lanes, &peers, route, dispatch, &receiver);
    }
}

#[test]
fn occupied_pending_unacknowledged_old_and_aliased_incoming_refuse() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(false);
    let mut pending = Some(ComponentIngress::new(20, 90).unwrap());
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::PendingReply)
    );
    assert_eq!(pending.take().unwrap().reply(), 90);
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::NotAcknowledged)
    );
    unchanged(&lanes, &peers, route, dispatch, &receiver);
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            40,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::ReplyInUse)
    );
}

#[test]
fn wrong_epoch_foreign_registry_and_nonrunning_phase_refuse() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let (_, mut foreign, _, foreign_dispatch, _) = setup(true);
    let mut pending = None;
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            foreign_dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::WrongOwner)
    );
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut foreign,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::WrongOwner)
    );
    unchanged(&lanes, &peers, route, dispatch, &receiver);
    lanes
        .suspend_running(route.identity().lane, 40, 77)
        .unwrap();
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::WrongOwner)
    );
    assert_eq!(lanes.external_top(route.identity().lane), Ok(Some(77)));
}

#[test]
fn acknowledged_parked_call_defers_held_next_call_until_exact_dispatch_resumes() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(false);
    let lane = route.identity().lane;
    let mut pending = None;
    lanes.suspend_running(lane, 40, 77).unwrap();
    assert_eq!(
        receiver.reply_parked_stored(route, dispatch, 77, &lanes, &peers, bound, |reply| {
            assert_eq!(reply, 40);
            IngressReplyObservation::Acknowledged
        }),
        Ok(IngressReplyObservation::Acknowledged)
    );

    // A Free old Reply and Bound incoming Reply do not confer execution ownership while the
    // exact lane is suspended. This is the #594 Connect wait/next-Call interleaving.
    assert_eq!(
        receiver.select_interim_call(route, dispatch, 41, &lanes, &peers),
        Ok(InterimCallSelection::Defer)
    );
    assert!(pending.is_none());
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Suspended));
    assert_eq!(lanes.running(), None);
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 40);
    assert_eq!(lanes.external_top(lane), Ok(Some(77)));
    assert_eq!(receiver.store.stored_reply(route, 40).unwrap().admitted, Some(dispatch));
    assert_eq!(receiver.stored_reply_acknowledged(route, dispatch, 40), Ok(true));
    assert!(receiver.store.stored_reply(route, 41).unwrap().is_held());
    assert_eq!(*receiver.store.stored_reply(route, 41).unwrap().message(), 200);
    assert_eq!(peers.state(route).unwrap().1, 2);

    // A different epoch or registry cannot borrow the defer decision as adoption authority.
    let stale = crate::LaneDispatchIdentity { lane, epoch: dispatch.epoch() + 1 };
    assert_eq!(
        receiver.select_interim_call(route, stale, 41, &lanes, &peers),
        Err(InterimAdoptionError::WrongOwner)
    );
    let (_, foreign, _, _, _) = setup(true);
    assert_eq!(
        receiver.select_interim_call(route, dispatch, 41, &lanes, &foreign),
        Err(InterimAdoptionError::WrongOwner)
    );

    lanes.resume_external(lane, 40, 77).unwrap();
    lanes.retire_external_running(lane, 40, 77).unwrap();
    assert_eq!(
        receiver.select_interim_call(route, dispatch, 41, &lanes, &peers),
        Ok(InterimCallSelection::Adopt)
    );
    assert_eq!(
        receiver.adopt_interim_call(
            route, dispatch, 41, &mut lanes, &mut peers, &mut pending, proof
        ),
        Ok(100)
    );
    assert_eq!(pending.as_ref().unwrap().reply(), 40);
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 41);
    assert_eq!(lanes.external_top(lane), Ok(None));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(peers.state(route).unwrap().1, 1);
}

#[test]
fn nested_acknowledged_wait_keeps_both_calls_while_outer_lane_runs() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(false);
    let lane = route.identity().lane;
    let mut pending = None;
    lanes.suspend_running(lane, 40, 77).unwrap();
    assert_eq!(
        receiver.reply_parked_stored(route, dispatch, 77, &lanes, &peers, bound, |_| {
            IngressReplyObservation::Acknowledged
        }),
        Ok(IngressReplyObservation::Acknowledged)
    );

    // A nested receive can run for another lane while the provider's next Call is held.
    // Neither that execution token nor a Free old Reply belongs to the suspended dispatch.
    let outer = lanes.allocate(LaneBinding {
        executor_id: 11,
        receive_endpoint: 60,
        reply_object: 70,
    }).unwrap();
    lanes.begin_dispatch(outer, 70).unwrap();
    assert_eq!(lanes.running(), Some(outer));
    assert_eq!(
        receiver.select_interim_call(route, dispatch, 41, &lanes, &peers),
        Ok(InterimCallSelection::Defer)
    );
    assert_eq!(lanes.resume_external(lane, 40, 77), Err(LaneError::Busy));
    assert_eq!(
        receiver.adopt_interim_call(
            route, dispatch, 41, &mut lanes, &mut peers, &mut pending, no_query
        ),
        Err(InterimAdoptionError::WrongOwner)
    );
    assert_eq!(lanes.running(), Some(outer));
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Suspended));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 40);
    assert_eq!(lanes.external_top(lane), Ok(Some(77)));
    assert!(receiver.stored_reply_acknowledged(route, dispatch, 40).unwrap());
    assert!(receiver.store.stored_reply(route, 41).unwrap().is_held());
    assert_eq!(peers.state(route).unwrap().1, 2);
    assert!(pending.is_none());

    // Once the enclosing lane parks, only the exact saved token permits the receive half.
    lanes.suspend_running(outer, 70, 99).unwrap();
    assert_eq!(lanes.resume_external(lane, 40, 78), Err(LaneError::InvalidPhase));
    assert_eq!(lanes.running(), None);
    assert_eq!(
        receiver.select_interim_call(route, dispatch, 41, &lanes, &peers),
        Ok(InterimCallSelection::Defer)
    );
    lanes.resume_external(lane, 40, 77).unwrap();
    lanes.retire_external_running(lane, 40, 77).unwrap();
    assert_eq!(
        receiver.select_interim_call(route, dispatch, 41, &lanes, &peers),
        Ok(InterimCallSelection::Adopt)
    );
    assert_eq!(
        receiver.adopt_interim_call(
            route, dispatch, 41, &mut lanes, &mut peers, &mut pending, proof
        ),
        Ok(100)
    );
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 41);
    assert_eq!(pending.as_ref().unwrap().reply(), 40);
    assert_eq!(lanes.phase(outer), Ok(LanePhase::Suspended));
    assert_eq!(lanes.external_top(outer), Ok(Some(99)));
}

#[test]
fn resumed_external_callback_keeps_exact_token_through_handoff() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let lane = route.identity().lane;
    lanes.suspend_running(lane, 40, 77).unwrap();
    lanes.resume_external(lane, 40, 77).unwrap();
    let mut pending = None;
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            proof
        ),
        Ok(100)
    );
    assert_eq!(lanes.external_top(lane), Ok(Some(77)));
    assert_eq!(lanes.external_depth(lane), Ok(1));
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    lanes.repark_external(lane, 41, 77).unwrap();
    assert_eq!(lanes.phase(lane), Ok(LanePhase::Suspended));
}

#[test]
fn resuming_suspension_preserves_frame_continuation_and_completion() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let lane = route.identity().lane;
    let key = SuspensionKey::provider_wait(99);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane },
        dispatch_id: dispatch.epoch(),
    };
    lanes.admit_running(lane, 40, key, 9, owner, 1234).unwrap();
    lanes.select(key, 55).unwrap();
    lanes.begin_resume(lane, 40, key).unwrap();
    let before = lanes.frame(lane, key).unwrap().unwrap().clone();
    let resume_epoch = lanes.lane(lane).unwrap().resume_epoch;
    let mut pending = None;
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            proof
        ),
        Ok(100)
    );
    assert_eq!(lanes.frame(lane, key).unwrap().unwrap(), &before);
    assert_eq!(lanes.lane(lane).unwrap().resume_epoch, resume_epoch);
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.suspension_count(lane), Ok(1));
    let next = SuspensionKey::provider_wait(100);
    assert_eq!(
        lanes.rearm_running(lane, 40, key, next, 10, owner, 5678),
        Err(LaneError::WrongBinding)
    );
    assert_eq!(
        lanes.rearm_running(lane, lanes.binding(lane).unwrap().reply_object, key, next, 10, owner, 5678),
        Ok(())
    );
    assert_eq!(lanes.frame(lane, next).unwrap().unwrap().continuation, 5678);
}

#[test]
fn entered_terminal_preserves_exact_reply_authority() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let lane = route.identity().lane;
    let key = SuspensionKey::provider_wait(99);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        caller: SuspensionCaller::Kernel { lane },
        dispatch_id: dispatch.epoch(),
    };
    lanes.admit_running(lane, 40, key, 9, owner, 1234).unwrap();
    lanes.select(key, 55).unwrap();
    lanes.begin_resume(lane, 40, key).unwrap();
    let terminal = lanes
        .retain_terminal_running(lane, 40, key, owner, ())
        .unwrap();
    let mut pending = None;
    assert!(receiver
        .adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        )
        .is_err());
    assert!(pending.is_none());
    assert_eq!(lanes.binding(lane).unwrap().reply_object, 40);
    assert_eq!(
        receiver.store.stored_reply(route, 40).unwrap().admitted,
        Some(dispatch)
    );
    assert_eq!(
        receiver.store.stored_reply(route, 41).unwrap().admitted,
        None
    );
    assert_eq!(peers.state(route).unwrap().1, 2);
    lanes
        .begin_terminal_stage(terminal, 40, crate::TerminalStage::Output)
        .unwrap();
}

#[test]
fn nonheld_incoming_is_not_adopted() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    receiver
        .store
        .stored_reply_mut(route, 41)
        .unwrap()
        .reply_owned(|_| IngressReplyObservation::Indeterminate)
        .unwrap();
    let mut pending = None;
    assert_eq!(
        receiver.adopt_interim_call(
            route,
            dispatch,
            41,
            &mut lanes,
            &mut peers,
            &mut pending,
            no_query
        ),
        Err(InterimAdoptionError::NotHeld)
    );
    assert!(pending.is_none());
    unchanged(&lanes, &peers, route, dispatch, &receiver);
}

#[test]
fn root_maintenance_return_uses_the_acknowledged_interim_reply() {
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let lane = route.identity().lane;
    let original = 40;
    let incoming = 41;
    let key = SuspensionKey::root_maintenance(77);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        dispatch_id: dispatch.epoch(),
        caller: SuspensionCaller::Kernel { lane },
    };
    lanes.admit_root_maintenance_owned(lane, original, dispatch, key, 1, owner, 8, 0x111).unwrap();
    lanes.mark_root_maintenance_pass(lane, original, dispatch, key, owner, 9).unwrap();
    lanes.begin_root_maintenance_resume(lane, original, dispatch, key, owner).unwrap();

    let mut pending = None;
    assert_eq!(receiver.adopt_interim_call(route, dispatch, incoming, &mut lanes, &mut peers,
        &mut pending, proof), Ok(100));
    assert_eq!(pending.as_ref().map(|call| call.reply()), Some(original));
    assert!(lanes.validate_root_maintenance_return_reply(route, dispatch, key, owner, original).is_err());
    assert!(lanes.validate_root_maintenance_return_reply(route,
        crate::LaneDispatchIdentity { epoch: dispatch.epoch() + 1, ..dispatch }, key, owner,
        incoming).is_err());
    assert_eq!(lanes.validate_root_maintenance_return_reply(route, dispatch, key, owner, incoming),
        Ok(()));
    assert!(lanes.retain_shared_root_maintenance_terminal_running(route, dispatch, lane,
        original, key, owner, ()).is_err());
    assert!(lanes.retain_shared_root_maintenance_terminal_running(route, dispatch, lane,
        incoming, key, owner, ()).is_ok());
}

#[test]
fn root_maintenance_interim_reply_can_be_parked_behind_a_service_tail() {
    // KVM 46766430634: the receive half entered with Reply 79514; an
    // intercepted service tail adopted 79606 and parked the same lane before
    // the root maintenance owner tried to store the typed returned pump.
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let lane = route.identity().lane;
    let original = 40;
    let adopted = 41;
    let key = SuspensionKey::root_maintenance(77);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        dispatch_id: dispatch.epoch(),
        caller: SuspensionCaller::Kernel { lane },
    };
    lanes.admit_root_maintenance_owned(lane, original, dispatch, key, 1, owner, 8, 0x111).unwrap();
    lanes.mark_root_maintenance_pass(lane, original, dispatch, key, owner, 9).unwrap();
    lanes.begin_root_maintenance_resume(lane, original, dispatch, key, owner).unwrap();
    let mut pending = None;
    receiver.adopt_interim_call(route, dispatch, adopted, &mut lanes, &mut peers,
                                &mut pending, proof).unwrap();
    let scope = receiver.suspend_for_nested_execution(
        route, dispatch, &mut lanes, &peers, proof,
    ).unwrap();

    assert_eq!(pending.as_ref().map(|call| call.reply()), Some(original));
    assert_eq!(lanes.binding(lane).unwrap().reply_object, adopted);
    assert_eq!(lanes.active_dispatch_identity(lane), Ok(Some(dispatch)));
    assert_eq!(lanes.phase(lane), Ok(LanePhase::NestedExecution(scope.identity().sequence())));
    assert_eq!(lanes.external_top(lane), Ok(None));
    assert_eq!(lanes.suspension_count(lane), Ok(1));
    let frame = lanes.frame(lane, key).unwrap().unwrap();
    assert_eq!(frame.owner, owner);
    assert!(matches!(frame.phase, crate::SuspensionPhase::MaintenanceResuming { .. }));
    assert_eq!(lanes.validate_root_maintenance_return_reply(
        route, dispatch, key, owner, adopted), Err(LaneError::InvalidPhase));
    assert!(lanes.validate_root_maintenance_return_reply(
        route, dispatch, key, owner, original).is_err());
}

#[test]
fn root_maintenance_nested_service_return_keeps_its_receive_and_replies_until_parent_settles() {
    use crate::{drive_tail_one, ServiceContinuations, TailCompletion};

    // The old receive has already run. Its service tail intercepts the adopted Reply while
    // the root still owns both the original provider Reply and the syscall Reply. Re-entering
    // that receive or releasing either Reply would duplicate an effect.
    let (mut lanes, mut peers, route, dispatch, mut receiver) = setup(true);
    let lane = route.identity().lane;
    let original_reply = 40;
    let adopted_reply = 41;
    let root_reply = 43;
    // The intercepted service parks the actual parent through NestedExecutionScope. It does
    // not create an external suspension token.
    let returned_pump = 0xA11_u64;
    let key = SuspensionKey::root_maintenance(77);
    let owner = SuspensionOwner {
        provider_domain: 1,
        provider_generation: 2,
        dispatch_id: dispatch.epoch(),
        caller: SuspensionCaller::Kernel { lane },
    };
    lanes.admit_root_maintenance_owned(
        lane, original_reply, dispatch, key, 1, owner, 8, 0x111,
    ).unwrap();
    lanes.mark_root_maintenance_pass(lane, original_reply, dispatch, key, owner, 9).unwrap();
    lanes.begin_root_maintenance_resume(lane, original_reply, dispatch, key, owner).unwrap();
    let mut pending = None;
    receiver.adopt_interim_call(
        route, dispatch, adopted_reply, &mut lanes, &mut peers, &mut pending, proof,
    ).unwrap();
    let scope = receiver.suspend_for_nested_execution(
        route, dispatch, &mut lanes, &peers, proof,
    ).unwrap();
    let service_key = (route, dispatch, scope.identity().sequence());
    assert_eq!(lanes.phase(lane), Ok(LanePhase::NestedExecution(service_key.2)));
    assert_eq!(lanes.external_top(lane), Ok(None));

    type Services = ServiceContinuations<
        (PeerRoute, crate::LaneDispatchIdentity, u64), u64, u64, u64, u64, u64,
    >;
    let mut services = Services::new();
    let reservation = services.reserve().unwrap();
    services.register_tail_reserved(reservation, service_key, 91, 7).unwrap();
    assert!(!services.intercepted(service_key));
    assert_eq!(lanes.capture_root_maintenance_nested_result_owned(
        route, dispatch, key, owner, original_reply, root_reply, adopted_reply,
        scope.identity(), service_key, &services, returned_pump,
    ).err(), Some(returned_pump));
    assert_eq!(services.intercept(|key| key == service_key, adopted_reply), Ok(service_key));
    assert!(services.intercepted(service_key));
    assert!(services.awaiting(service_key));
    assert_eq!(services.take_reply(service_key), None);
    assert_eq!(pending.as_ref().map(|call| call.reply()), Some(original_reply));

    // A wrong dispatch or a different intercepted parent must hand the effectful result back
    // intact. The accepted owner must hold all three Replies and the already returned pump.
    let stale_dispatch = crate::LaneDispatchIdentity { epoch: dispatch.epoch() + 1, ..dispatch };
    assert_eq!(lanes.capture_root_maintenance_nested_result_owned(
        route, stale_dispatch, key, owner, original_reply, root_reply, adopted_reply,
        scope.identity(), service_key, &services, returned_pump,
    ).err(), Some(returned_pump));
    assert_eq!(lanes.capture_root_maintenance_nested_result_owned(
        route, dispatch, key, owner, original_reply, root_reply, adopted_reply,
        scope.identity(), (route, dispatch, service_key.2 + 1), &services, returned_pump,
    ).err(), Some(returned_pump));
    let retained = lanes.capture_root_maintenance_nested_result_owned(
        route, dispatch, key, owner, original_reply, root_reply, adopted_reply,
        scope.identity(), service_key, &services, returned_pump,
    ).expect("the exact intercepted tail owns this returned pump");
    assert_eq!(retained.original_reply(), original_reply);
    assert_eq!(retained.active_reply(), adopted_reply);
    assert_eq!(retained.root_reply(), root_reply);
    assert_eq!(*retained.result(), returned_pump);
    assert_eq!(retained.into_durable_result(), returned_pump);
    assert!(services.awaiting(service_key));
    assert!(!services.settled(service_key));
    assert_eq!(lanes.phase(lane), Ok(LanePhase::NestedExecution(service_key.2)));

    // The service's parent is handed back only once its true result exists; its intercepted
    // Reply envelope remains held until that parent has been restored by the native owner.
    let settled = drive_tail_one(&mut services, |services| services, service_key,
        |_step| TailCompletion::Reply(0xABC_u64)).unwrap();
    assert_eq!(settled.key, service_key);
    assert_eq!(settled.parent, 91);
    assert!(services.settled(service_key));
    assert!(!services.awaiting(service_key));
    assert_eq!(services.take_reply(service_key), Some((adopted_reply, 0xABC)));
    assert_eq!(services.take_reply(service_key), None);
}
