use super::*;
use crate::{IngressError, IngressExecutionOwner, LaneError, RetainedDispatchError};
use crate::{IngressReplyObservation, LaneBinding};

type Lanes = ComponentSuspensionLanes<(), (), ()>;

#[test]
fn stored_completion_releases_only_old_call_and_preserves_new_continuation() {
    let (mut lanes, mut peers, route, mut owner, checkout) = canonical_completion_with_capacity(2);
    let dispatch = lanes
        .active_dispatch_identity(route.identity().lane)
        .unwrap()
        .unwrap();
    assert!(owner.restore(checkout).is_ok());
    owner
        .reply_stored(
            route,
            dispatch,
            &lanes,
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
            |_| IngressReplyObservation::Acknowledged,
        )
        .unwrap();
    owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .unwrap();
    owner.capture(456).unwrap();
    owner.resolve(IngressReceiveDisposition::Call).unwrap();
    owner
        .retain(
            &lanes,
            ComponentIngress::new(20, 42).unwrap(),
            &mut peers,
            route.badge(),
            |_, reply| {
                assert_eq!(reply, 41);
                Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)
            },
        )
        .ok()
        .unwrap();
    assert_eq!(peers.state(route).unwrap().1, 2);
    assert_eq!(
        owner.complete_stored(route, dispatch, &mut lanes, &mut peers, |tcb, reply| {
            assert_eq!((tcb, reply), (10, 40));
            Ok::<_, u8>(ReplyBindingObservation::Free)
        }),
        Ok(123)
    );
    assert_eq!(lanes.running(), None);
    assert_eq!(lanes.binding(dispatch.lane).unwrap().reply_object, 40);
    assert_eq!(owner.available(), 1);
    assert_eq!(peers.state(route).unwrap().1, 1);
    let continuation = owner.checkout(route).unwrap();
    assert_eq!(*continuation.call().message(), 456);
    assert_eq!(continuation.call().reply(), 41);
    assert!(owner.excludes_reply(41));
}

#[test]
fn publication_successor_requires_the_exact_acknowledged_predecessor_epoch() {
    let (mut lanes, mut peers, route, mut owner, checkout) = canonical_completion_with_capacity(2);
    let origin = lanes.active_dispatch_identity(route.identity().lane).unwrap().unwrap();
    assert!(owner.restore(checkout).is_ok());
    assert_eq!(owner.stored_reply_admitted_held(route, origin, 40), Ok(true));
    assert_eq!(owner.reply_stored(
        route, origin, &lanes,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        |_| IngressReplyObservation::NoEffects,
    ), Ok(IngressReplyObservation::NoEffects));
    assert_eq!(owner.stored_reply_acknowledged(route, origin, 40), Ok(false));
    assert_eq!(owner.stored_reply_admitted_held(route, origin, 40), Ok(true));
    assert_eq!(owner.complete_stored(
        route, origin, &mut lanes, &mut peers,
        |_, _| -> Result<ReplyBindingObservation, u8> { panic!("no predecessor ACK") },
    ), Err(StoredCompletionError::NotAcknowledged));
    assert_eq!(lanes.active_dispatch_identity(origin.lane), Ok(Some(origin)));

    owner.reply_stored(
        route, origin, &lanes,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        |_| IngressReplyObservation::Acknowledged,
    ).unwrap();
    assert_eq!(owner.stored_reply_acknowledged(route, origin, 40), Ok(true));
    assert_eq!(owner.stored_reply_admitted_held(route, origin, 40), Ok(false));
    owner.begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(origin)).unwrap();
    owner.capture(456).unwrap();
    owner.resolve(IngressReceiveDisposition::Call).unwrap();
    owner.retain(
        &lanes, ComponentIngress::new(20, 42).unwrap(), &mut peers, route.badge(),
        |_, reply| {
            assert_eq!(reply, 41);
            Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)
        },
    ).ok().unwrap();
    // This is the canonical primitive used by finish_autonomous: only the old
    // exact Reply can retire, while the new Call remains for the same source.
    assert_eq!(owner.complete_stored(
        route, origin, &mut lanes, &mut peers,
        |_, reply| {
            assert_eq!(reply, 40);
            Ok::<_, u8>(ReplyBindingObservation::Free)
        },
    ), Ok(123));
    let mut successor = owner.checkout(route).unwrap();
    assert_eq!(*successor.call().message(), 456);
    let receipt = successor.begin_dispatch(&mut lanes, &peers, 1, 2, |_, reply| {
        Ok::<_, u8>(if reply == 40 {
            ReplyBindingObservation::Free
        } else {
            ReplyBindingObservation::BoundToTarget
        })
    }).unwrap();
    let current = lanes.active_dispatch_identity(route.identity().lane).unwrap().unwrap();
    assert_eq!(receipt.dispatch, current);
    assert_eq!(receipt.displaced_reply, 40);
    assert_eq!(origin.lane, current.lane);
    assert_ne!(origin.epoch(), current.epoch());
    assert_eq!(successor.call().reply(), 41);
    assert!(owner.restore(successor).is_ok());
    assert_eq!(owner.stored_reply_acknowledged(route, current, 41), Ok(false));
    assert_eq!(owner.stored_reply_admitted_held(route, current, 41), Ok(true));
    assert!(owner.stored_reply_admitted_held(route, origin, 41).is_err());
    assert!(owner.stored_reply_acknowledged(route, origin, 41).is_err());
}

#[test]
fn uncertain_predecessor_cannot_authorize_a_new_publication_epoch() {
    let (mut lanes, mut peers, route, mut owner, checkout) = canonical_completion();
    let origin = lanes.active_dispatch_identity(route.identity().lane).unwrap().unwrap();
    assert!(owner.restore(checkout).is_ok());
    assert_eq!(owner.reply_stored(
        route, origin, &lanes,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        |_| IngressReplyObservation::Indeterminate,
    ), Ok(IngressReplyObservation::Indeterminate));
    assert_eq!(owner.stored_reply_acknowledged(route, origin, 40), Ok(false));
    assert_eq!(owner.stored_reply_admitted_held(route, origin, 40), Ok(false));
    assert_eq!(owner.complete_stored(
        route, origin, &mut lanes, &mut peers,
        |_, _| -> Result<ReplyBindingObservation, u8> { panic!("uncertain predecessor") },
    ), Err(StoredCompletionError::NotAcknowledged));
    assert_eq!(owner.reply_stored(
        route, origin, &lanes,
        |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        |_| panic!("uncertain predecessor must not be replayed"),
    ), Err(StoredReplyError::Ingress(IngressError::NotReady)));
    assert_eq!(lanes.active_dispatch_identity(origin.lane), Ok(Some(origin)));
}

#[test]
fn stored_completion_failures_preserve_dispatch_payload_and_peer() {
    let (mut lanes, mut peers, route, mut owner, checkout) = canonical_completion();
    let dispatch = lanes
        .active_dispatch_identity(route.identity().lane)
        .unwrap()
        .unwrap();
    assert!(owner.restore(checkout).is_ok());
    assert_eq!(
        owner.complete_stored(
            route,
            dispatch,
            &mut lanes,
            &mut peers,
            |_, _| -> Result<ReplyBindingObservation, u8> { panic!("missing ACK") }
        ),
        Err(StoredCompletionError::NotAcknowledged)
    );
    owner
        .reply_stored(
            route,
            dispatch,
            &lanes,
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
            |_| IngressReplyObservation::Acknowledged,
        )
        .unwrap();
    for result in [Err(7u8), Ok(ReplyBindingObservation::BoundToTarget)] {
        assert_eq!(
            owner.complete_stored(route, dispatch, &mut lanes, &mut peers, |_, _| result),
            Err(if result.is_err() {
                StoredCompletionError::Query(7)
            } else {
                StoredCompletionError::NotFree
            })
        );
        assert_eq!(
            lanes.active_dispatch_identity(dispatch.lane),
            Ok(Some(dispatch))
        );
        assert_eq!(owner.available(), 0);
        assert_eq!(peers.state(route).unwrap().1, 1);
    }
    let mut foreign = PeerRegistry::new(20, 1);
    assert_eq!(
        owner.complete_stored(
            route,
            dispatch,
            &mut lanes,
            &mut foreign,
            |_, _| -> Result<ReplyBindingObservation, u8> { panic!("foreign registry") }
        ),
        Err(StoredCompletionError::WrongOwner)
    );
    peers.begin_retirement(route).unwrap();
    assert_eq!(
        owner.complete_stored(route, dispatch, &mut lanes, &mut peers, |_, _| Ok::<_, u8>(
            ReplyBindingObservation::Free
        )),
        Ok(123)
    );
    assert_eq!(peers.state(route).unwrap().1, 0);
}

#[test]
fn stored_reply_ack_keeps_execution_and_storage_until_completion() {
    let (mut lanes, mut peers, route, mut owner, checkout) = canonical_completion();
    let dispatch = lanes
        .active_dispatch_identity(route.identity().lane)
        .unwrap()
        .unwrap();
    assert!(owner.restore(checkout).is_ok());
    assert_eq!(
        owner.reply_stored(
            route,
            dispatch,
            &lanes,
            |tcb, reply| {
                assert_eq!((tcb, reply), (10, 40));
                Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)
            },
            |reply| {
                assert_eq!(reply, 40);
                IngressReplyObservation::Acknowledged
            }
        ),
        Ok(IngressReplyObservation::Acknowledged)
    );
    assert_eq!(
        lanes.active_dispatch_identity(dispatch.lane),
        Ok(Some(dispatch))
    );
    assert_eq!(owner.available(), 0);
    assert_eq!(peers.state(route).unwrap().1, 1);
    let mut checkout = owner.checkout(route).unwrap();
    assert_eq!(*checkout.call().message(), 123);
    checkout.finish_dispatch(&mut lanes).unwrap();
    assert_eq!(
        owner
            .finish_canonical_checkout(checkout, &mut peers, &lanes, |_, _| Ok::<_, u8>(
                ReplyBindingObservation::Free
            ))
            .ok(),
        Some(123)
    );
}

#[test]
fn stored_reply_uncertainty_locks_replay_without_losing_payload() {
    let (lanes, peers, route, mut owner, checkout) = canonical_completion();
    let dispatch = lanes
        .active_dispatch_identity(route.identity().lane)
        .unwrap()
        .unwrap();
    assert!(owner.restore(checkout).is_ok());
    assert_eq!(
        owner.reply_stored(
            route,
            dispatch,
            &lanes,
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
            |_| IngressReplyObservation::Indeterminate
        ),
        Ok(IngressReplyObservation::Indeterminate)
    );
    assert_eq!(
        owner.reply_stored(
            route,
            dispatch,
            &lanes,
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
            |_| panic!("uncertain effect cannot replay")
        ),
        Err(StoredReplyError::Ingress(IngressError::NotReady))
    );
    let checkout = owner.checkout(route).unwrap();
    assert_eq!(*checkout.call().message(), 123);
    assert_eq!(owner.available(), 0);
    assert_eq!(peers.state(route).unwrap().1, 1);
}

#[test]
fn stored_reply_query_refusal_and_proven_no_effect_allow_safe_retry() {
    let (lanes, _, route, mut owner, checkout) = canonical_completion();
    let dispatch = lanes
        .active_dispatch_identity(route.identity().lane)
        .unwrap()
        .unwrap();
    assert!(owner.restore(checkout).is_ok());
    assert_eq!(
        owner.reply_stored(
            route,
            dispatch,
            &lanes,
            |_, _| Err(7u8),
            |_| panic!("query failed")
        ),
        Err(StoredReplyError::Query(7))
    );
    assert_eq!(
        owner.reply_stored(
            route,
            dispatch,
            &lanes,
            |_, _| Ok::<_, u8>(ReplyBindingObservation::Free),
            |_| panic!("wrong binding")
        ),
        Err(StoredReplyError::BindingMismatch)
    );
    for observation in [
        IngressReplyObservation::NoEffects,
        IngressReplyObservation::Acknowledged,
    ] {
        assert_eq!(
            owner.reply_stored(
                route,
                dispatch,
                &lanes,
                |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
                |_| observation
            ),
            Ok(observation)
        );
    }
}

fn canonical_completion() -> (
    Lanes,
    PeerRegistry,
    PeerRoute,
    IngressReceiver<u64>,
    RetainedWorkCheckout<u64>,
) {
    canonical_completion_with_capacity(1)
}

fn canonical_completion_with_capacity(
    capacity: usize,
) -> (
    Lanes,
    PeerRegistry,
    PeerRoute,
    IngressReceiver<u64>,
    RetainedWorkCheckout<u64>,
) {
    let mut lanes = Lanes::new(2, 2);
    let mut peers = PeerRegistry::new(20, 2);
    let (lane, mut ticket) = lanes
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
    let route = peers.publish_lane(&mut ticket, 1, 2, &lanes).unwrap();
    lanes
        .begin_startup(lane, 30, |_, _| Ok::<_, u8>(ReplyBindingObservation::Free))
        .unwrap();
    lanes
        .complete_startup(lane, 30, |_, _| {
            Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)
        })
        .unwrap();
    let mut owner = IngressReceiver::new(20, 40, capacity).unwrap();
    capture_call(&mut owner, &lanes, 123);
    owner
        .retain(
            &lanes,
            ComponentIngress::new(20, 41).unwrap(),
            &mut peers,
            route.badge(),
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        )
        .ok()
        .unwrap();
    let mut checkout = owner.checkout(route).unwrap();
    let receipt = checkout
        .begin_dispatch(&mut lanes, &peers, 1, 2, |_, reply| {
            Ok::<_, u8>(if reply == 30 {
                ReplyBindingObservation::Free
            } else {
                ReplyBindingObservation::BoundToTarget
            })
        })
        .unwrap();
    assert_eq!(receipt.displaced_reply, 30);
    (lanes, peers, route, owner, checkout)
}

#[test]
fn canonical_completion_consumes_ready_owner_but_preserves_lane_reply() {
    let (mut lanes, mut peers, route, mut owner, mut checkout) = canonical_completion();
    let mut attempt = checkout.begin_reply().unwrap();
    checkout
        .observe_reply(&mut attempt, IngressReplyObservation::Acknowledged)
        .unwrap();
    let (error, mut checkout) = owner
        .finish_canonical_checkout(
            checkout,
            &mut peers,
            &lanes,
            |_, _| -> Result<ReplyBindingObservation, u8> { panic!("running lane") },
        )
        .err()
        .unwrap();
    assert_eq!(error, CanonicalCompletionError::NotIdle);
    checkout.finish_dispatch(&mut lanes).unwrap();
    peers.begin_retirement(route).unwrap();
    assert_eq!(
        owner
            .finish_canonical_checkout(checkout, &mut peers, &lanes, |tcb, reply| {
                assert_eq!((tcb, reply), (10, 40));
                Ok::<_, u8>(ReplyBindingObservation::Free)
            })
            .ok(),
        Some(123)
    );
    assert_eq!(owner.available(), 1);
    assert!(!owner.excludes_reply(40));
    assert_eq!(
        lanes.binding(route.identity().lane).unwrap().reply_object,
        40
    );
    assert_eq!(peers.state(route).unwrap().1, 0);
    let mut alias = ComponentIngress::<u64>::new(20, 40).unwrap();
    assert_eq!(
        lanes.begin_ingress_receive(&mut alias).unwrap_err(),
        IngressError::ReplyInUse
    );
}

#[test]
fn canonical_completion_refusals_keep_checkout_payload_and_retention() {
    let (mut lanes, mut peers, route, mut owner, mut checkout) = canonical_completion();
    checkout.finish_dispatch(&mut lanes).unwrap();
    let (error, mut checkout) = owner
        .finish_canonical_checkout(checkout, &mut peers, &lanes, |_, _| {
            Ok::<_, u8>(ReplyBindingObservation::Free)
        })
        .err()
        .unwrap();
    assert!(matches!(error, CanonicalCompletionError::Finish(_)));
    let mut attempt = checkout.begin_reply().unwrap();
    checkout
        .observe_reply(&mut attempt, IngressReplyObservation::Acknowledged)
        .unwrap();
    for result in [Err(7u8), Ok(ReplyBindingObservation::BoundToTarget)] {
        let (error, retained) = owner
            .finish_canonical_checkout(checkout, &mut peers, &lanes, |_, _| result)
            .err()
            .unwrap();
        assert_eq!(
            error,
            if result.is_err() {
                CanonicalCompletionError::Query(7)
            } else {
                CanonicalCompletionError::NotFree
            }
        );
        checkout = retained;
        assert_eq!(*checkout.call().message(), 123);
        assert_eq!(owner.available(), 0);
        assert_eq!(peers.state(route).unwrap().1, 1);
    }
    let mut foreign = Lanes::new(2, 2);
    let lane = foreign
        .allocate(LaneBinding {
            executor_id: 10,
            receive_endpoint: 20,
            reply_object: 40,
        })
        .unwrap();
    assert_eq!(lane, route.identity().lane);
    let (error, checkout) = owner
        .finish_canonical_checkout(
            checkout,
            &mut peers,
            &foreign,
            |_, _| -> Result<ReplyBindingObservation, u8> { panic!("foreign table") },
        )
        .err()
        .unwrap();
    assert_eq!(error, CanonicalCompletionError::WrongOwner);
    assert_eq!(
        owner
            .finish_canonical_checkout(checkout, &mut peers, &lanes, |_, _| Ok::<_, u8>(
                ReplyBindingObservation::Free
            ))
            .ok(),
        Some(123)
    );
}

fn setup() -> (Lanes, PeerRegistry, PeerRoute, IngressReceiver<u64>) {
    let mut lanes = Lanes::new(2, 2);
    let lane = lanes
        .allocate(LaneBinding {
            executor_id: 10,
            receive_endpoint: 20,
            reply_object: 30,
        })
        .unwrap();
    let mut peers = PeerRegistry::new(20, 1);
    let mut ticket = peers.stage_lane(1, 2, &lanes, lane).unwrap();
    let route = peers.publish_lane(&mut ticket, 1, 2, &lanes).unwrap();
    (
        lanes,
        peers,
        route,
        IngressReceiver::new(20, 40, 1).unwrap(),
    )
}

fn capture_call(owner: &mut IngressReceiver<u64>, lanes: &Lanes, payload: u64) {
    owner.begin_receive(lanes).unwrap();
    owner.capture(payload).unwrap();
    assert_eq!(
        owner.resolve(IngressReceiveDisposition::Call).unwrap(),
        None
    );
}

#[test]
fn sealed_owner_preserves_unresolved_receive_and_returns_noncall_snapshot() {
    let (lanes, _, _, mut owner) = setup();
    assert!(owner.excludes_reply(40));
    assert_eq!(owner.capture(9).err().unwrap().1, 9);
    owner.begin_receive(&lanes).unwrap();
    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Receiving));
    assert_eq!(owner.available(), 0);
    owner.capture(123).unwrap();
    assert!(owner.begin_receive(&lanes).is_err());
    assert_eq!(owner.capture(456).err().unwrap().1, 456);
    assert_eq!(owner.message(), Some(&123));
    assert_eq!(
        owner.resolve(IngressReceiveDisposition::NoCall).unwrap(),
        Some(123)
    );
    assert_eq!(owner.phase(), None);
    assert_eq!(owner.available(), 1);
    assert!(owner.excludes_reply(40));
    assert!(owner.message().is_none());
    owner.begin_receive(&lanes).unwrap();
}

#[test]
fn failed_authentication_preserves_owner_until_successful_handoff() {
    let (lanes, mut peers, route, mut owner) = setup();
    capture_call(&mut owner, &lanes, 123);
    let (_, replacement) = owner
        .retain(
            &lanes,
            ComponentIngress::new(20, 41).unwrap(),
            &mut peers,
            route.badge(),
            |_, _| Err(9u8),
        )
        .err()
        .unwrap();
    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Held));
    assert_eq!(owner.message(), Some(&123));
    assert_eq!(owner.available(), 0);
    assert!(owner.begin_receive(&lanes).is_err());
    assert!(owner.resolve(IngressReceiveDisposition::NoCall).is_err());
    owner
        .retain(&lanes, replacement, &mut peers, route.badge(), |_, _| {
            Ok::<_, u8>(ReplyBindingObservation::BoundToTarget)
        })
        .ok()
        .unwrap();
    assert_eq!(owner.phase(), None);
    assert_eq!(owner.reply(), 41);
    assert!(owner.excludes_reply(40));
    assert!(owner.excludes_reply(41));
    assert_eq!(owner.message(), None);
    assert_eq!(*owner.checkout(route).unwrap().call().message(), 123);
}

#[test]
fn checked_out_work_blocks_receive_until_ack_and_registry_release() {
    let (lanes, mut peers, route, mut owner) = setup();
    capture_call(&mut owner, &lanes, 123);
    owner
        .retain(
            &lanes,
            ComponentIngress::new(20, 41).unwrap(),
            &mut peers,
            route.badge(),
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        )
        .ok()
        .unwrap();
    let checkout = owner.checkout(route).unwrap();
    assert!(owner.begin_receive(&lanes).is_err());
    assert_eq!(owner.phase(), None);
    let (_, checkout) = owner.finish_checkout(checkout, &mut peers).err().unwrap();
    owner.restore(checkout).ok().unwrap();
    let mut checkout = owner.checkout(route).unwrap();
    let mut reply = checkout.begin_reply().unwrap();
    checkout
        .observe_reply(&mut reply, IngressReplyObservation::Acknowledged)
        .unwrap();
    let (free, payload) = owner.finish_checkout(checkout, &mut peers).ok().unwrap();
    assert_eq!((free.reply(), payload), (40, 123));
    assert!(!owner.excludes_reply(40));
    assert!(owner.excludes_reply(41));
    assert_eq!(owner.available(), 1);
    owner.begin_receive(&lanes).unwrap();
}

#[test]
fn invalid_construction_and_canonical_conflict_do_not_claim_receive() {
    assert!(IngressReceiver::<u64>::new(0, 40, 1).is_err());
    assert!(IngressReceiver::<u64>::new(20, 20, 1).is_err());
    assert!(IngressReceiver::<u64>::new(20, 40, 0).is_err());
    let (lanes, _, _, _) = setup();
    let mut owner = IngressReceiver::<u64>::new(20, 30, 1).unwrap();
    assert!(owner.begin_receive(&lanes).is_err());
    assert_eq!(owner.available(), 1);
    assert_eq!(owner.phase(), None);
    assert!(owner.excludes_reply(30));
}

fn start(lanes: &mut Lanes, route: PeerRoute) -> crate::LaneDispatchIdentity {
    let lane = route.identity().lane;
    lanes.begin_dispatch(lane, 30).unwrap();
    lanes.active_dispatch_identity(lane).unwrap().unwrap()
}

#[test]
fn active_receive_retains_calls_without_granting_execution() {
    let (mut lanes, mut peers, route, mut owner) = setup();
    let active = lanes
        .allocate(LaneBinding {
            executor_id: 11,
            receive_endpoint: 21,
            reply_object: 31,
        })
        .unwrap();
    lanes.begin_dispatch(active, 31).unwrap();
    let dispatch = lanes.active_dispatch_identity(active).unwrap().unwrap();
    assert!(owner.begin_receive(&lanes).is_err());
    owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .unwrap();
    owner.capture(123).unwrap();
    owner.resolve(IngressReceiveDisposition::Call).unwrap();
    owner
        .retain(
            &lanes,
            ComponentIngress::new(20, 41).unwrap(),
            &mut peers,
            route.badge(),
            |_, _| Ok::<_, u8>(ReplyBindingObservation::BoundToTarget),
        )
        .ok()
        .unwrap();
    assert_eq!(lanes.running(), Some(dispatch.lane()));
    assert_eq!(
        lanes.active_dispatch_identity(dispatch.lane()),
        Ok(Some(dispatch))
    );
    assert!(lanes.execution_busy());
    let mut checkout = owner.checkout(route).unwrap();
    assert_eq!(
        checkout.begin_dispatch(
            &mut lanes,
            &peers,
            1,
            2,
            |_, _| -> Result<ReplyBindingObservation, u8> {
                panic!("busy execution must not query")
            }
        ),
        Err(RetainedDispatchError::Lane(LaneError::Busy))
    );
    owner.restore(checkout).ok().unwrap();
}

#[test]
fn restarted_dispatch_cannot_retain_receive_reserved_by_old_epoch() {
    let (mut lanes, mut peers, route, mut owner) = setup();
    let old = start(&mut lanes, route);
    owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(old))
        .unwrap();
    owner.capture(123).unwrap();
    owner.resolve(IngressReceiveDisposition::Call).unwrap();
    lanes.finish_dispatch(old.lane(), 30).unwrap();
    let current = start(&mut lanes, route);
    assert_ne!(old, current);
    let (_, replacement) = owner
        .retain(
            &lanes,
            ComponentIngress::new(20, 41).unwrap(),
            &mut peers,
            route.badge(),
            |_, _| -> Result<ReplyBindingObservation, u8> { panic!("stale epoch must not query") },
        )
        .err()
        .unwrap();
    assert_eq!(replacement.reply(), 41);
    assert_eq!(owner.message(), Some(&123));
    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Held));
    assert_eq!(owner.available(), 0);
    assert_eq!(peers.state(route).unwrap().1, 0);
    assert_eq!(
        lanes.active_dispatch_identity(current.lane()),
        Ok(Some(current))
    );
}

#[test]
fn active_owner_rejects_canonical_reply_and_foreign_epoch() {
    let (mut lanes, _, route, _) = setup();
    let dispatch = start(&mut lanes, route);
    let mut aliased = IngressReceiver::<u64>::new(20, 30, 1).unwrap();
    assert_eq!(
        aliased.begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch)),
        Err(ReservedReceiveError::Ingress(IngressError::ReplyInUse))
    );
    assert_eq!(aliased.available(), 1);
    let (mut foreign, _, foreign_route, mut owner) = setup();
    let other = start(&mut foreign, foreign_route);
    assert_eq!(dispatch.lane(), other.lane());
    assert_eq!(
        owner.begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(other)),
        Err(ReservedReceiveError::Ingress(
            IngressError::ExecutionOwnerMismatch
        ))
    );
    assert_eq!(owner.phase(), None);
    assert_eq!(owner.available(), 1);
}

#[test]
fn captured_receive_recovery_requires_its_exact_live_dispatch_owner() {
    let (mut lanes, _, route, mut owner) = setup();
    let dispatch = start(&mut lanes, route);
    owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .unwrap();
    owner.capture(123).unwrap();

    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Captured));
    assert_eq!(owner.reply(), 40);
    assert_eq!(owner.message(), Some(&123));
    assert!(owner
        .recovery_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .is_ok());
    assert!(owner
        .recovery_for_owner(&lanes, IngressExecutionOwner::Idle)
        .is_err());
    assert_eq!(owner.message(), Some(&123));
    assert!(owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .is_err());
}

#[test]
fn refused_query_reclassifies_the_same_captured_call_without_a_second_receive() {
    use core::cell::Cell;
    let (mut lanes, _, route, mut owner) = setup();
    let dispatch = start(&mut lanes, route);
    owner.begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch)).unwrap();
    owner.capture(789).unwrap();
    let queries = Cell::new(0);
    let first = crate::classify_received_call(
        1u64,
        |_| {
            queries.set(queries.get() + 1);
            Err::<ReplyBindingObservation, u8>(7)
        },
        || panic!("a failed first query cannot resolve a caller"),
    );
    assert_eq!(first, Err(crate::ReceiveProbeError::Query(7)));
    assert_eq!(queries.get(), 1);
    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Captured));
    assert_eq!(owner.message(), Some(&789));
    assert_eq!(owner.reply(), 40);
    assert!(owner.recovery_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch)).is_ok());

    let second = crate::classify_received_call(
        1u64,
        |tcb| {
            queries.set(queries.get() + 1);
            Ok::<_, u8>(if tcb == route.identity().executor {
                ReplyBindingObservation::BoundToTarget
            } else {
                ReplyBindingObservation::BoundElsewhere
            })
        },
        || Some(route.identity().executor),
    );
    assert_eq!(second, Ok(true));
    assert_eq!(queries.get(), 3);
    assert_eq!(owner.resolve(IngressReceiveDisposition::Call), Ok(None));
    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Held));
    assert_eq!(owner.message(), Some(&789));
    assert_eq!(owner.reply(), 40);
    assert!(owner.begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch)).is_err());
}

#[test]
fn captured_receive_recovery_rejects_reused_reply_after_dispatch_epoch_change() {
    let (mut lanes, _, route, mut owner) = setup();
    let old = start(&mut lanes, route);
    owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(old))
        .unwrap();
    owner.capture(456).unwrap();

    lanes.finish_dispatch(old.lane(), 30).unwrap();
    let current = start(&mut lanes, route);
    assert_ne!(old, current);
    assert_eq!(owner.reply(), 40);
    assert!(owner
        .recovery_for_owner(&lanes, IngressExecutionOwner::Dispatch(current))
        .is_err());
    assert!(owner
        .recovery_for_owner(&lanes, IngressExecutionOwner::Dispatch(old))
        .is_err());
    assert_eq!(owner.phase(), Some(ReservedReceivePhase::Captured));
    assert_eq!(owner.message(), Some(&456));
}

#[test]
fn expired_owner_can_still_return_noncall_snapshot_without_execution() {
    let (mut lanes, _, route, mut owner) = setup();
    let dispatch = start(&mut lanes, route);
    owner
        .begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch))
        .unwrap();
    owner.capture(123).unwrap();
    lanes.finish_dispatch(dispatch.lane(), 30).unwrap();
    assert_eq!(
        owner.resolve(IngressReceiveDisposition::NoCall).unwrap(),
        Some(123)
    );
    assert_eq!(owner.available(), 1);
    assert!(!lanes.execution_busy());
    assert_eq!(
        owner.begin_receive_for_owner(&lanes, IngressExecutionOwner::Dispatch(dispatch)),
        Err(ReservedReceiveError::Ingress(
            IngressError::ExecutionOwnerMismatch
        ))
    );
    owner.begin_receive(&lanes).unwrap();
}
