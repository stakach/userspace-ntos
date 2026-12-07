//! The shared win32k ARG slots must stay owned while a provider can still read them.

use super::{
    ArgSlotPool, DispatchContext, DispatchReturn, SharedPageClientIdentity,
    SharedPageLeaseIdentity, SharedPageProvisionalIdentity,
};

fn owner(dispatch_id: u64, generation: u64) -> SharedPageProvisionalIdentity {
    SharedPageProvisionalIdentity {
        dispatch_id,
        client: SharedPageClientIdentity {
            pi: 8,
            pid: 96,
            generation,
            tid: 100,
            badge: 30,
            tcb: 0x400,
        },
        request_ssn: 0x10b4,
        request_kind: 1,
    }
}

fn entered(owner: SharedPageProvisionalIdentity, lane_generation: u64) -> SharedPageLeaseIdentity {
    SharedPageLeaseIdentity {
        dispatch: DispatchContext {
            lane: nt_component_suspension::LaneHandle {
                index: 3,
                generation: lane_generation,
            },
            dispatch_id: owner.dispatch_id,
            ssn: owner.request_ssn,
            ..DispatchContext::EMPTY
        },
        client: owner.client,
    }
}

#[test]
fn nested_reservations_cannot_wrap_and_overwrite_a_parked_class_graph() {
    let mut slots = ArgSlotPool::<4>::new();
    let outer = owner(91, 1);
    let graph = [
        slots.reserve(outer).unwrap(),
        slots.reserve(outer).unwrap(),
        slots.reserve(outer).unwrap(),
    ];
    assert_ne!(graph[0].slot(), graph[1].slot());
    assert_ne!(graph[1].slot(), graph[2].slot());
    assert_ne!(graph[0].slot(), graph[2].slot());
    slots.enter(outer, entered(outer, 1)).unwrap();

    let nested = owner(92, 1);
    let nested_slot = slots.reserve(nested).unwrap();
    for dispatch_id in 93..109 {
        assert!(slots.reserve(owner(dispatch_id, 1)).is_err());
    }
    for lease in graph {
        assert!(slots.owns(lease, outer));
    }
    assert!(slots.owns(nested_slot, nested));
}

#[test]
fn pre_entry_cancel_releases_only_the_exact_slot_generation_and_owner() {
    let mut slots = ArgSlotPool::<1>::new();
    let first = owner(91, 1);
    let lease = slots.reserve(first).unwrap();
    assert!(slots.cancel(lease, owner(91, 2)).is_err());
    assert!(slots.owns(lease, first));
    slots.cancel(lease, first).unwrap();

    let replacement = owner(92, 1);
    let new_lease = slots.reserve(replacement).unwrap();
    assert_eq!(new_lease.slot(), lease.slot());
    assert_ne!(new_lease.generation(), lease.generation());
    assert!(slots.cancel(lease, first).is_err());
    assert!(slots.owns(new_lease, replacement));
}

#[test]
fn only_exact_settled_handler_return_releases_an_entered_slot() {
    let mut slots = ArgSlotPool::<1>::new();
    let outer = owner(91, 1);
    let lease = slots.reserve(outer).unwrap();
    let live = entered(outer, 7);
    slots.enter(outer, live).unwrap();

    // The native adapter obtained this typed value by authenticating the physical receipt.
    let returned = DispatchReturn::HandlerReturned(0);
    assert!(slots
        .complete(entered(outer, 8), returned, 0, true)
        .is_err());
    let mut wrong_client = live;
    wrong_client.client.generation += 1;
    assert!(slots.complete(wrong_client, returned, 0, true).is_err());
    assert!(slots
        .complete(live, DispatchReturn::Refused(0), 0, true)
        .is_err());
    assert!(slots
        .complete(live, DispatchReturn::HandlerReturned(1), 0, true)
        .is_err());
    assert!(slots.complete(live, returned, 0, false).is_err());
    assert!(
        slots.cancel(lease, outer).is_err(),
        "entered effects cannot be cancelled"
    );
    assert!(
        slots.reserve(owner(93, 1)).is_err(),
        "uncertain effect retains the slot"
    );

    slots.complete(live, returned, 0, true).unwrap();
    assert!(!slots.owns(lease, outer));
    assert!(slots.reserve(owner(93, 1)).is_ok());
    assert!(
        slots.complete(live, returned, 0, true).is_err(),
        "terminal release is one-shot"
    );
}

#[test]
fn missing_physical_return_can_be_distinguished_from_a_dispatch_without_slots() {
    let mut slots = ArgSlotPool::<1>::new();
    assert!(!slots.has_dispatch(91));
    let outer = owner(91, 1);
    let lease = slots.reserve(outer).unwrap();
    assert!(slots.has_dispatch(91));
    slots.enter(outer, entered(outer, 7)).unwrap();
    assert!(slots.has_dispatch(91));
    assert!(!slots.has_dispatch(92));
    slots.complete(
        entered(outer, 7),
        DispatchReturn::HandlerReturned(1),
        1,
        true,
    )
    .unwrap();
    assert!(!slots.has_dispatch(91));
    assert!(!slots.owns(lease, outer));
}

#[test]
fn exact_terminal_preflight_keeps_entered_slot_until_output_is_disposed() {
    let mut slots = ArgSlotPool::<1>::new();
    let outer = owner(91, 1);
    let lease = slots.reserve(outer).unwrap();
    let live = entered(outer, 7);
    slots.enter(outer, live).unwrap();
    let returned = DispatchReturn::HandlerReturned(17);

    assert!(slots.can_complete(entered(outer, 8), returned, 17, true).is_err());
    assert!(slots.can_complete(live, DispatchReturn::Refused(17), 17, true).is_err());
    assert!(slots.can_complete(live, returned, 17, false).is_err());
    assert!(slots.can_complete(live, returned, 17, true).is_ok());
    assert!(slots.owns(lease, outer), "preflight must not retire an entered lease");

    slots.complete(live, returned, 17, true).unwrap();
    assert!(!slots.owns(lease, outer));
}

/// #670: a provider that refused the dispatch before its handler never read the slot.
#[test]
fn a_dispatch_the_provider_never_entered_releases_its_slot() {
    let mut slots = ArgSlotPool::<1>::new();
    let outer = owner(95, 1);
    slots.reserve(outer).unwrap();
    let live = entered(outer, 7);
    slots.enter(outer, live).unwrap();
    assert!(slots.complete(live, DispatchReturn::NotEntered(0xC000_000D), 0xC000_000C, true).is_err());
    slots.complete(live, DispatchReturn::NotEntered(0xC000_000D), 0xC000_000D, true).unwrap();
    slots.reserve(owner(96, 1)).expect("the never-entered dispatch released its slot");
}
