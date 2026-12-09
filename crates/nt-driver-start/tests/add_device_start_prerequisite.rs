//! A certain, no-entry File refusal can name one retained START whose child must run
//! before the parked AddDevice can retry (#589). The AddDevice turn remains owned.

use nt_component_suspension::{
    peer_registry::{PeerIdentity, PeerRegistry, PeerRoute},
    LaneHandle,
};
use nt_driver_start::{
    select_add_device_start_prerequisite, select_exact_running_start_parent,
    select_running_lane_start_parent, select_running_start_after_cross_lane_defer,
    AddDeviceStartPrerequisite, RefusalOffer, RefusedFileChild, RetainedRefusal,
    RetainedStartPrerequisite, StartChildCandidate,
};

/// KVM 47306290642: an unrelated CONNECT deferred while a different lane ran.
/// Without an AddDevice turn, only one already-authenticated physical START
/// candidate may be selected for that lane; ambiguity or a child wait keeps it parked.
#[test]
fn unreserved_running_lane_selects_only_one_retryable_physical_start() {
    let running = route(7);
    let foreign = route(8);
    let owned = StartChildCandidate {
        ticket: 18,
        route: running,
        child_ready: false,
        parent_retryable: true,
        refused_at_epoch: None,
    };
    let selected = AddDeviceStartPrerequisite::DriveExactStartParent {
        ticket: 18,
        route: running,
    };
    assert_eq!(
        select_exact_running_start_parent(running, &[owned]),
        selected
    );
    assert_eq!(
        select_exact_running_start_parent(
            running,
            &[
                StartChildCandidate {
                    route: foreign,
                    ..owned
                },
                owned
            ]
        ),
        selected
    );
    for candidates in [
        vec![],
        vec![StartChildCandidate {
            route: foreign,
            ..owned
        }],
        vec![StartChildCandidate {
            parent_retryable: false,
            ..owned
        }],
        vec![StartChildCandidate {
            child_ready: true,
            ..owned
        }],
        vec![owned, owned],
    ] {
        assert_eq!(
            select_exact_running_start_parent(running, &candidates),
            AddDeviceStartPrerequisite::AwaitLaneIdle
        );
    }
}

/// KVM 47416232429 kept START ticket 18 on running lane 39 after its AddDevice
/// turn had ended. The root's settled CONNECT path must drive that exact parent
/// before an idle receive, even when another START remains kept on another route.
#[test]
fn unreserved_root_gate_drives_exact_running_start_before_idle_receive() {
    let running = route(39);
    let owned = StartChildCandidate {
        ticket: 18,
        route: running,
        child_ready: false,
        parent_retryable: true,
        refused_at_epoch: None,
    };
    let unrelated = StartChildCandidate {
        ticket: 17,
        route: route(17),
        ..owned
    };
    assert_eq!(
        select_exact_running_start_parent(running, &[unrelated, owned]),
        AddDeviceStartPrerequisite::DriveExactStartParent {
            ticket: 18,
            route: running
        },
    );
    assert_eq!(
        select_exact_running_start_parent(running, &[unrelated, owned, owned]),
        AddDeviceStartPrerequisite::AwaitLaneIdle,
        "ambiguous physical owners must never be selected",
    );

    let backend = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");
    let physical = backend
        .split("fn running_start_physical_matches(")
        .nth(1)
        .expect("native exact START candidate guard")
        .split("\n}")
        .next()
        .expect("guard body");
    for check in [
        "physical.dispatch == dispatch",
        "physical.reply_cap == reply",
        "physical.tcb == source.tcb",
        "physical.pml4 == source.pml4",
    ] {
        assert!(
            physical.contains(check),
            "changed physical identity must refuse: {check}"
        );
    }

    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let gate = service
        .split("unsafe fn running_lane_gate(")
        .nth(1)
        .expect("native running-lane gate")
        .split("\nfn trace_running_lane_gate(")
        .next()
        .expect("gate body");
    let settled_unreserved = gate
        .split("// A retained START parent may still own this lane")
        .nth(1)
        .expect("settled CONNECT branch")
        .split("if let Some(turn) = add_device {")
        .next()
        .expect("unreserved branch");
    assert!(settled_unreserved.contains("running_start_parent_candidates(")
        && settled_unreserved.contains("select_exact_running_start_parent(")
        && settled_unreserved.contains("run_one_exact_running_start_parent_step("),
        "RED: settled, unreserved root must drive the unique exact running START before idle receive");
    assert!(settled_unreserved.contains(
        "if !exact_resumed && crate::driver_launch::pending_start_parent_retryable()"),
        "RED: a retained or returned exact START must get its own gate pass before generic redrive can retry it or cross a newly published younger owner");
}

#[test]
fn cross_lane_connect_defer_is_required_before_unreserved_start_selection() {
    let running = route(7);
    let owned = StartChildCandidate {
        ticket: 18,
        route: running,
        child_ready: false,
        parent_retryable: true,
        refused_at_epoch: None,
    };
    let selected = AddDeviceStartPrerequisite::DriveExactStartParent {
        ticket: 18,
        route: running,
    };
    assert_eq!(
        select_running_start_after_cross_lane_defer(true, true, running, &[owned]),
        selected
    );
    for (unreserved, same_dispatch) in [(false, true), (true, false), (false, false)] {
        assert_eq!(
            select_running_start_after_cross_lane_defer(
                unreserved,
                same_dispatch,
                running,
                &[owned]
            ),
            AddDeviceStartPrerequisite::AwaitLaneIdle
        );
    }
    assert_eq!(
        select_running_start_after_cross_lane_defer(true, true, running, &[owned, owned]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
}

#[test]
fn running_lane_selects_only_its_retryable_start_while_add_device_is_parked() {
    let turn: u64 = 42;
    let running = route(7);
    let foreign = route(8);
    let owned = StartChildCandidate {
        ticket: 16,
        route: running,
        child_ready: false,
        parent_retryable: true,
        refused_at_epoch: None,
    };
    let waiting = StartChildCandidate {
        parent_retryable: false,
        ..owned
    };
    let ready_child = StartChildCandidate {
        child_ready: true,
        parent_retryable: false,
        ..owned
    };
    let foreign_owner = StartChildCandidate {
        route: foreign,
        ..owned
    };
    let selected = AddDeviceStartPrerequisite::DriveExactStartParent {
        ticket: 16,
        route: running,
    };
    assert_eq!(
        select_running_lane_start_parent(turn, 42, true, running, &[foreign_owner, owned]),
        selected
    );
    assert_eq!(
        select_running_lane_start_parent(turn, 42, false, running, &[owned]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select_running_lane_start_parent(turn, 43, true, running, &[owned]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select_running_lane_start_parent(turn, 42, true, running, &[foreign_owner]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select_running_lane_start_parent(turn, 42, true, running, &[waiting]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select_running_lane_start_parent(turn, 42, true, running, &[ready_child]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select_running_lane_start_parent(turn, 42, true, running, &[owned, owned]),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select_running_lane_start_parent(
            turn,
            42,
            true,
            running,
            &[
                StartChildCandidate {
                    ticket: 17,
                    ..owned
                },
                owned
            ]
        ),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
}

fn route(domain_generation: u64) -> PeerRoute {
    let mut peers = PeerRegistry::new(20, 1);
    let mut staged = peers
        .stage(PeerIdentity {
            domain: 9,
            domain_generation,
            executor: 100 + domain_generation,
            lane: LaneHandle {
                index: 1,
                generation: 1,
            },
        })
        .unwrap();
    peers.publish(&mut staged).unwrap()
}

fn candidate(ticket: u64, route: PeerRoute) -> StartChildCandidate {
    StartChildCandidate {
        ticket,
        route,
        child_ready: true,
        parent_retryable: false,
        refused_at_epoch: None,
    }
}

#[test]
fn exact_no_entry_refusal_can_redrive_a_retryable_parent_without_child_work() {
    let turn: u64 = 42;
    let target = route(7);
    let unrelated = route(8);
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    let waiting = StartChildCandidate {
        ticket: 12,
        route: target,
        child_ready: false,
        parent_retryable: true,
        refused_at_epoch: None,
    };
    assert_eq!(
        select(
            turn,
            42,
            true,
            5,
            &[refusal],
            &[candidate(13, unrelated), waiting]
        ),
        AddDeviceStartPrerequisite::DriveExactStartParent {
            ticket: 12,
            route: target
        },
    );
    assert_eq!(
        select(turn, 42, false, 5, &[refusal], &[waiting]),
        AddDeviceStartPrerequisite::AwaitLaneIdle,
    );
    let retained = RetainedStartPrerequisite::after_progress(
        turn,
        42,
        true,
        5,
        refusal,
        AddDeviceStartPrerequisite::DriveExactStartParent {
            ticket: 12,
            route: target,
        },
    )
    .expect("one exact parent retry remains owned under AddDevice");
    assert_eq!(
        retained.select_next_child(turn, 42, true, 5, &[waiting]),
        AddDeviceStartPrerequisite::DriveExactStartParent {
            ticket: 12,
            route: target
        },
    );
}

fn select(
    turn: u64,
    observed_owner: u64,
    exact_parked: bool,
    epoch: u64,
    refusals: &[RefusedFileChild],
    starts: &[StartChildCandidate],
) -> AddDeviceStartPrerequisite {
    select_add_device_start_prerequisite(
        turn,
        observed_owner,
        exact_parked,
        epoch,
        refusals,
        starts,
    )
}

#[test]
fn no_entry_refusal_selects_only_the_ready_start_on_its_exact_route() {
    let turn: u64 = 42;
    let target = route(7);
    let unrelated = route(8);
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    assert_eq!(
        select(
            turn,
            42,
            true,
            5,
            &[refusal],
            &[candidate(11, unrelated), candidate(12, target)],
        ),
        AddDeviceStartPrerequisite::DriveExactStart {
            ticket: 12,
            route: target
        },
    );
    assert_eq!(turn, 42, "selection must retain the AddDevice owner");
}

#[test]
fn foreign_or_stale_add_device_owner_cannot_release_a_start() {
    let turn: u64 = 42;
    let target = route(7);
    let refusal = [RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    }];
    let starts = [candidate(12, target)];
    assert_eq!(
        select(turn, 43, true, 5, &refusal, &starts),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select(turn, 42, false, 5, &refusal, &starts),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
}

#[test]
fn route_generation_and_ready_state_are_exact() {
    let turn: u64 = 42;
    let target = route(7);
    let replacement = route(8);
    let refusal = [RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    }];
    assert_eq!(
        select(turn, 42, true, 5, &refusal, &[candidate(12, replacement)]),
        AddDeviceStartPrerequisite::AwaitLaneIdle,
    );
    assert_eq!(
        select(
            turn,
            42,
            true,
            5,
            &refusal,
            &[StartChildCandidate {
                child_ready: false,
                ..candidate(12, target)
            }]
        ),
        AddDeviceStartPrerequisite::AwaitLaneIdle,
    );
    assert_eq!(
        select(
            turn,
            42,
            true,
            5,
            &refusal,
            &[StartChildCandidate {
                refused_at_epoch: Some(5),
                ..candidate(12, target)
            }]
        ),
        AddDeviceStartPrerequisite::AwaitLaneIdle,
    );
    assert_eq!(
        select(turn, 42, true, 6, &refusal, &[candidate(12, target)]),
        AddDeviceStartPrerequisite::AwaitLaneIdle,
    );
}

#[test]
fn uncertain_or_ambiguous_refusal_never_authorizes_a_prerequisite() {
    let turn: u64 = 42;
    let target = route(7);
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    let starts = [candidate(12, target)];
    assert_eq!(
        select(turn, 42, true, 5, &[], &starts),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select(
            turn,
            42,
            true,
            5,
            &[RefusedFileChild::Indeterminate],
            &starts
        ),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select(turn, 42, true, 5, &[refusal, refusal], &starts),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
    assert_eq!(
        select(
            turn,
            42,
            true,
            5,
            &[refusal],
            &[candidate(12, target), candidate(13, target)]
        ),
        AddDeviceStartPrerequisite::AwaitLaneIdle
    );
}

#[test]
fn transferred_start_that_yields_another_child_remains_the_exact_prerequisite() {
    let turn: u64 = 42;
    let target = route(7);
    let unrelated = route(8);
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    let selected = select(turn, 42, true, 5, &[refusal], &[candidate(12, target)]);
    let retained = RetainedStartPrerequisite::after_transfer(turn, 42, true, 5, refusal, selected)
        .expect("the exact START child observation was transferred");

    // A NoReady observation restored the provider, which immediately yielded a new
    // nested child. The AddDevice turn is still parked; the ordinary START selector
    // is therefore closed, but this same START must remain eligible.
    assert_eq!(
        retained.select_next_child(
            turn,
            42,
            true,
            5,
            &[candidate(13, unrelated), candidate(12, target)],
        ),
        AddDeviceStartPrerequisite::DriveExactStart {
            ticket: 12,
            route: target
        },
    );
    assert_eq!(turn, 42, "the prerequisite never releases AddDevice");
}

#[test]
fn retained_prerequisite_cannot_select_a_foreign_stale_or_refused_start() {
    let turn: u64 = 42;
    let target = route(7);
    let replacement = route(8);
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    let selected = AddDeviceStartPrerequisite::DriveExactStart {
        ticket: 12,
        route: target,
    };
    let retained =
        RetainedStartPrerequisite::after_transfer(turn, 42, true, 5, refusal, selected).unwrap();
    let await_lane = AddDeviceStartPrerequisite::AwaitLaneIdle;
    assert!(RetainedStartPrerequisite::after_transfer(
        turn,
        42,
        true,
        5,
        RefusedFileChild::Indeterminate,
        selected,
    )
    .is_none());
    assert!(
        RetainedStartPrerequisite::after_transfer(turn, 42, true, 6, refusal, selected,).is_none()
    );

    for (owner, exact, epoch, starts) in [
        (43, true, 5, vec![candidate(12, target)]),
        (42, false, 5, vec![candidate(12, target)]),
        (42, true, 5, vec![candidate(13, target)]),
        (42, true, 5, vec![candidate(12, replacement)]),
        (
            42,
            true,
            5,
            vec![StartChildCandidate {
                child_ready: false,
                ..candidate(12, target)
            }],
        ),
        (
            42,
            true,
            5,
            vec![StartChildCandidate {
                refused_at_epoch: Some(5),
                ..candidate(12, target)
            }],
        ),
        (
            42,
            true,
            5,
            vec![candidate(12, target), candidate(12, target)],
        ),
    ] {
        assert_eq!(
            retained.select_next_child(turn, owner, exact, epoch, &starts),
            await_lane
        );
    }
    assert_eq!(
        retained.select_next_child(turn, 42, true, 6, &[candidate(12, target)]),
        AddDeviceStartPrerequisite::DriveExactStart {
            ticket: 12,
            route: target
        },
        "a new admission epoch may wake the same retained physical START",
    );
}

/// KVM 48222355198 (#758): Disk's AddDevice child was refused on the SCSI lane while
/// that lane's START was neither retryable nor child-ready. The START became retryable
/// in the same lane-idle epoch. The batch keeps its refusal and the root selects from
/// the candidates as they are on each drive, so that START is still found.
#[test]
fn retained_refusal_selects_a_start_that_becomes_retryable_in_the_same_epoch() {
    let turn: u64 = 42;
    let target = route(7);
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    let mut start = StartChildCandidate {
        ticket: 17,
        route: target,
        child_ready: false,
        parent_retryable: false,
        refused_at_epoch: None,
    };
    let Ok(retained) = RetainedRefusal::new("step", refusal) else {
        panic!("a certain no-entry refusal is retained");
    };
    // Nothing selectable yet: the batch keeps the refusal, on every drive.
    let mut retained = retained;
    for _ in 0..2 {
        retained = match retained.offer(turn, 42, true, 5, &[start]) {
            RefusalOffer::Retain(retained) => retained,
            RefusalOffer::Selected { .. } => panic!("no START is selectable yet"),
            RefusalOffer::Stale(_) => panic!("an empty selection consumed the refusal"),
        };
    }
    start.parent_retryable = true;
    match retained.offer(turn, 42, true, 5, &[start]) {
        RefusalOffer::Selected {
            step,
            refusal: spent,
            selected,
        } => {
            assert_eq!(step, "step");
            assert_eq!(spent, refusal);
            assert_eq!(
                selected,
                AddDeviceStartPrerequisite::DriveExactStartParent {
                    ticket: 17,
                    route: target
                }
            );
        }
        _ => panic!("the START that became retryable was not selected"),
    }
}

/// The epoch moving reruns the refused child, so the old refusal certifies nothing.
/// An uncertain or IRP-less refusal is never retained.
#[test]
fn retained_refusal_is_stale_once_the_epoch_moves_and_only_no_entry_is_kept() {
    let target = route(7);
    let start = StartChildCandidate {
        ticket: 17,
        route: target,
        child_ready: false,
        parent_retryable: true,
        refused_at_epoch: None,
    };
    let refusal = RefusedFileChild::NoEntry {
        irp_id: 101,
        route: target,
        epoch: 5,
    };
    let Ok(retained) = RetainedRefusal::new(1u8, refusal) else {
        panic!("a certain no-entry refusal is retained");
    };
    assert_eq!(retained.route(), target);
    assert_eq!(retained.epoch(), 5);
    assert!(matches!(
        retained.offer(42u64, 42, true, 6, &[start]),
        RefusalOffer::Stale(1)
    ));
    assert!(matches!(
        RetainedRefusal::new(2u8, RefusedFileChild::Indeterminate),
        Err(2)
    ));
    let no_irp = RefusedFileChild::NoEntry {
        irp_id: 0,
        route: target,
        epoch: 5,
    };
    assert!(matches!(RetainedRefusal::new(3u8, no_irp), Err(3)));
}
