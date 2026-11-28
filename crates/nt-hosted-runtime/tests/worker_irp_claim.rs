//! A dispatch-worker lane's claim on the ordinary IRP it entered (#427).
//!
//! Boot 44957371959: condrv's primary was parked in cmd's first console request, and
//! cmd's second request ran on the worker lane and returned STATUS_INVALID_PARAMETER
//! synchronously. That terminal was retired with no ACK control, the worker's claim on it was
//! never released, and every later console request and `Connection` create was refused with
//! STATUS_DEVICE_BUSY. The claim exists so that an IRP's own later controls (copy, ACK) reach
//! the lane whose bank holds it. It must end when the IRP's File owner retires.

use nt_hosted_runtime::{
    select_worker_lane, WorkerDomain, WorkerIrpClaim, WorkerLaneDecision, WorkerLanePhase,
    WorkerLaneRequest, WorkerLaneSnapshot,
};

const DOMAIN: WorkerDomain = WorkerDomain { id: 6, cookie: 24, pml4: 0x1000 };

fn worker(ordinal: u64, domain: WorkerDomain, phase: WorkerLanePhase,
    claim: WorkerIrpClaim) -> WorkerLaneSnapshot {
    WorkerLaneSnapshot { domain, ordinal, phase,
        route_ready: phase == WorkerLanePhase::Ready, claim }
}

/// Boot 46178326822: two 0x5000d4 client requests were pending while the primary and sole
/// worker were occupied, and two conhost 0x500170 responders queued. The trace did not yet
/// identify the worker's exact IRP; this models the observed two occupied physical lanes.
/// A third worker must be available to admit an independent responder.
#[test]
fn two_parked_clients_can_admit_their_server_on_another_worker() {
    let mut ping = WorkerIrpClaim::idle();
    assert!(ping.enter(0xb));
    let occupied = [worker(1, DOMAIN, WorkerLanePhase::Entered, ping)];
    assert_eq!(select_worker_lane(DOMAIN, occupied, WorkerLaneRequest::NewIrp),
        WorkerLaneDecision::Construct);

    let responder = worker(2, DOMAIN, WorkerLanePhase::Ready, WorkerIrpClaim::idle());
    assert_eq!(select_worker_lane(DOMAIN, [occupied[0], responder], WorkerLaneRequest::NewIrp),
        WorkerLaneDecision::Existing(2));
}

#[test]
fn bank_resident_controls_stay_with_the_exact_worker() {
    let mut bank_owner = WorkerIrpClaim::idle();
    assert!(bank_owner.enter(0xb));
    let owner = worker(1, DOMAIN, WorkerLanePhase::Ready, bank_owner);
    let idle = worker(2, DOMAIN, WorkerLanePhase::Ready, WorkerIrpClaim::idle());
    assert_eq!(select_worker_lane(DOMAIN, [owner, idle], WorkerLaneRequest::Control(0xb)),
        WorkerLaneDecision::Existing(1));
    assert_eq!(select_worker_lane(DOMAIN, [owner, idle], WorkerLaneRequest::Control(0xc)),
        WorkerLaneDecision::Busy);
    assert_eq!(select_worker_lane(DOMAIN, [owner, idle], WorkerLaneRequest::ForeignControl),
        WorkerLaneDecision::Existing(2));
}

#[test]
fn stale_and_uncertain_workers_are_never_admitted() {
    let stale = worker(1, WorkerDomain { cookie: DOMAIN.cookie + 1, ..DOMAIN },
        WorkerLanePhase::Ready, WorkerIrpClaim::idle());
    let uncertain = worker(2, DOMAIN, WorkerLanePhase::Uncertain, WorkerIrpClaim::idle());
    let ready = worker(3, DOMAIN, WorkerLanePhase::Ready, WorkerIrpClaim::idle());
    assert_eq!(select_worker_lane(DOMAIN, [stale, uncertain, ready], WorkerLaneRequest::NewIrp),
        WorkerLaneDecision::Existing(3));
    assert_eq!(select_worker_lane(DOMAIN, [stale, uncertain], WorkerLaneRequest::NewIrp),
        WorkerLaneDecision::Busy);
    assert_eq!(select_worker_lane(DOMAIN, [stale], WorkerLaneRequest::Control(0xb)),
        WorkerLaneDecision::Busy);
}

#[test]
fn a_synchronously_returned_irp_frees_the_worker_when_its_owner_retires() {
    let mut claim = WorkerIrpClaim::idle();
    assert!(claim.enter(0x51));
    assert!(!claim.admits_new(), "the entered IRP's controls still target this lane");
    assert!(claim.release(0x51), "retiring its File owner ends the claim");
    assert!(claim.admits_new(), "the next console request is admitted");
    assert!(claim.enter(0x52));
}

#[test]
fn a_pending_irp_keeps_its_lane_for_its_own_controls_until_released() {
    let mut claim = WorkerIrpClaim::idle();
    assert!(claim.enter(0x61));
    assert!(claim.owns(0x61));
    assert!(!claim.enter(0x62), "one IRP at a time per worker bank");
    assert!(!claim.release(0x62), "another IRP's retirement is not this lane's");
    assert!(claim.owns(0x61));
    assert!(claim.release(0x61));
    assert!(!claim.owns(0x61));
    assert!(!claim.release(0x61), "a second release is not a second effect");
}

/// Boot 44963863150: cmd's console requests reached condrv's worker lane while the primary was
/// parked, but the worker's dispatch accepted only the i8042 HOOK and class CREATE majors and
/// answered IRP_MJ_DEVICE_CONTROL with a fabricated STATUS_INVALID_PARAMETER before condrv ran.
#[test]
fn the_worker_lane_dispatches_every_major_the_primary_does() {
    use nt_hosted_runtime::worker_lane_dispatches_major as dispatches;
    for major in 0..0x1cu64 {
        assert!(dispatches(major), "major {major:#x}");
    }
    assert!(!dispatches(0x1c), "not a major function");
    assert!(!dispatches(u64::MAX - 0x7bd), "lane controls are not IRP majors");
}

mod control_routing {
    use nt_hosted_runtime::{select_control_lane, worker_claim_after_return, ClaimAfterReturn, ControlLane};

    /// conhost's GET_NEXT_REQUEST pends on condrv's primary; cmd's request then runs on the
    /// primary, completes it and waits there. The server IRP's copy and ACK must not need the
    /// parked primary, or conhost never sees the request.
    #[test]
    fn a_primary_irps_controls_run_on_an_idle_worker_while_the_primary_is_parked() {
        assert_eq!(select_control_lane(false, false, true), ControlLane::Worker);
        assert_eq!(select_control_lane(false, true, true), ControlLane::Primary);
        assert_eq!(select_control_lane(false, false, false), ControlLane::Busy);
    }

    #[test]
    fn a_claimed_irps_controls_stay_on_its_worker() {
        assert_eq!(select_control_lane(true, true, false), ControlLane::Worker);
        assert_eq!(select_control_lane(true, false, false), ControlLane::Worker);
    }

    /// Boot 44963863150: a worker claim outlived pi=28's `Connection` CREATE, and every later
    /// condrv IRP was refused busy. Only state resident in the lane's bank (METHOD_NEITHER
    /// mutable input) keeps a claim past the dispatch's return; a CREATE, a synchronous terminal
    /// or a buffered PENDING IRP, whose completion lives in the instance's pending list, does not.
    #[test]
    fn only_bank_resident_state_keeps_a_claim_past_the_return() {
        assert_eq!(worker_claim_after_return(true), ClaimAfterReturn::Keep);
        assert_eq!(worker_claim_after_return(false), ClaimAfterReturn::Release);
    }
}
