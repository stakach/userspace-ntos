//! A retained SCSI source must not advertise nested readiness repeatedly after its own
//! File dispatch was certainly refused before provider entry (#589).
//!
//! The wait is local to one physical source use and provider route. A global Busy count or
//! another File row's refusal cannot authorize it; only an exact, successfully discarded
//! no-entry File IRP can defer this source until the provider lane-idle epoch changes.

use nt_component_suspension::{
    peer_registry::{PeerIdentity, PeerRegistry, PeerRoute},
    LaneHandle, NoEntryAdmissionOutcome, NoEntryAdmissionSource, NoEntryAdmissionWait,
};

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

fn source(route: PeerRoute) -> NoEntryAdmissionSource {
    NoEntryAdmissionSource {
        source_irp: 0x1000,
        source_use_epoch: 7,
        route,
    }
}

fn discarded(
    source: NoEntryAdmissionSource,
    route: PeerRoute,
    epoch: u64,
) -> NoEntryAdmissionOutcome {
    NoEntryAdmissionOutcome::DiscardedNoEntry {
        source,
        file_irp: 0x2000,
        route,
        epoch,
    }
}

#[test]
fn exact_discarded_file_refusal_sleeps_only_its_source_until_lane_idle_changes() {
    let target = route(7);
    let exact = source(target);
    let mut wait = NoEntryAdmissionWait::new(exact);
    let other = NoEntryAdmissionWait::new(NoEntryAdmissionSource {
        source_irp: 0x1001,
        ..exact
    });

    assert!(wait.ready_for_nested_step(5));
    assert!(wait.observe(&[discarded(exact, target, 5)], 5));
    for _ in 0..3 {
        assert!(!wait.ready_for_nested_step(5));
        assert!(
            other.ready_for_nested_step(5),
            "independent child work must stay ready"
        );
    }
    assert!(
        wait.ready_for_nested_step(6),
        "a lane-idle change must rearm the exact source"
    );
}

#[test]
fn mismatched_source_use_route_or_epoch_never_suppresses_readiness() {
    let target = route(7);
    let replacement = route(8);
    let exact = source(target);
    let mut wait = NoEntryAdmissionWait::new(exact);

    for result in [
        discarded(
            NoEntryAdmissionSource {
                source_irp: 0x1001,
                ..exact
            },
            target,
            5,
        ),
        discarded(
            NoEntryAdmissionSource {
                source_use_epoch: 8,
                ..exact
            },
            target,
            5,
        ),
        discarded(exact, replacement, 5),
        discarded(exact, target, 4),
        NoEntryAdmissionOutcome::DiscardedNoEntry {
            source: exact,
            file_irp: 0,
            route: target,
            epoch: 5,
        },
    ] {
        assert!(!wait.observe(&[result], 5));
        assert!(wait.ready_for_nested_step(5));
    }
}

#[test]
fn absent_ambiguous_and_uncertain_outcomes_keep_source_ready() {
    let target = route(7);
    let exact = source(target);
    let mut wait = NoEntryAdmissionWait::new(exact);
    let refusal = discarded(exact, target, 5);

    for outcomes in [
        &[][..],
        &[refusal, refusal][..],
        &[NoEntryAdmissionOutcome::Indeterminate][..],
        &[refusal, NoEntryAdmissionOutcome::Indeterminate][..],
    ] {
        assert!(!wait.observe(outcomes, 5));
        assert!(wait.ready_for_nested_step(5));
    }
}

#[test]
fn a_new_exact_refusal_after_rearm_waits_for_the_next_idle_epoch() {
    let target = route(7);
    let exact = source(target);
    let mut wait = NoEntryAdmissionWait::new(exact);
    assert!(wait.observe(&[discarded(exact, target, 5)], 5));
    assert!(!wait.ready_for_nested_step(5));
    assert!(wait.ready_for_nested_step(6));
    assert!(wait.observe(&[discarded(exact, target, 6)], 6));
    assert!(!wait.ready_for_nested_step(6));
    assert!(wait.ready_for_nested_step(7));
}

#[test]
fn a_later_non_exact_observation_clears_the_old_wait() {
    let target = route(7);
    let exact = source(target);
    let mut wait = NoEntryAdmissionWait::new(exact);
    assert!(wait.observe(&[discarded(exact, target, 5)], 5));
    assert!(!wait.ready_for_nested_step(5));

    assert!(!wait.observe(&[NoEntryAdmissionOutcome::Indeterminate], 5));
    assert!(
        wait.ready_for_nested_step(5),
        "old proof must not hide a later turn"
    );
    assert!(wait.observe(&[discarded(exact, target, 5)], 5));
    assert!(!wait.observe(&[discarded(exact, route(8), 5)], 5));
    assert!(wait.ready_for_nested_step(5));
}
