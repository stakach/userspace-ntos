//! #477: a busy DMA record gate cannot unwind a void PutSG callback and lose
//! its SG graph or an IRQ service's physical route, Reply, and arena token.
//!
//! The gate waiter is only a wake hint. The retained operation authenticates
//! its service key before retrying the local, pre-effect record reservation.

use nt_dma_manager::allocation_gate::{
    AllocationGate, AllocationGateError, AllocationGuard, AllocationOwnerStamp,
    AllocationWaitAdmission,
};
use nt_dma_manager::put_sg_wait::{
    PutSgClearProgress, PutSgGateProgress, PutSgRetirementOutcome, PutSgWaitError,
    RetainedPutSgGateWait,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IrqServiceKey {
    route: u64,
    reply: u64,
    token: u64,
}

#[derive(Debug, Eq, PartialEq)]
struct SgOwner {
    adapter: u64,
    list: u64,
    map: u64,
}

fn stamp(line: u32) -> AllocationOwnerStamp {
    AllocationOwnerStamp {
        stack_page: 0x1001_1000,
        source_line: line,
    }
}

fn key() -> IrqServiceKey {
    IrqServiceKey {
        route: 0x101,
        reply: 0x202,
        token: 0x303,
    }
}

fn sg() -> SgOwner {
    SgOwner {
        adapter: 7,
        list: 0x7000,
        map: 0x9000,
    }
}

fn busy_owner<'a>(gate: &'a AllocationGate) -> RetainedPutSgGateWait<'a, SgOwner, IrqServiceKey> {
    let AllocationWaitAdmission::Busy { waiter, .. } = gate.try_acquire_or_register(stamp(200))
    else {
        panic!("the suspended worker must own the gate");
    };
    RetainedPutSgGateWait::new(sg(), key(), waiter)
}

#[test]
fn exact_service_receives_a_live_gate_witness_only_for_local_transitions() {
    fn witness(_: &AllocationGuard<'_>) {}

    let gate = AllocationGate::new();
    let holder = gate.try_acquire(stamp(100)).unwrap();
    let pending = busy_owner(&gate);
    let mut reservations = 0;
    let pending = match pending.retry_local_reservation(&key(), stamp(201), |_, _| {
        reservations += 1;
        Some(71_u64)
    }) {
        PutSgGateProgress::Waiting(pending) => pending,
        _ => panic!("Busy must not pass a guard witness to reservation"),
    };
    assert_eq!(reservations, 0);
    drop(holder);

    let foreign = IrqServiceKey {
        reply: 0x999,
        ..key()
    };
    let pending =
        match pending.retry_local_reservation(&foreign, stamp(201), |_, _| -> Option<u64> {
            panic!("foreign Reply must not receive the gate witness")
        }) {
            PutSgGateProgress::Waiting(pending) => pending,
            _ => panic!("foreign Reply consumed the retained SG owner"),
        };
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |guard, owner| {
        witness(guard);
        assert_eq!(owner, &sg());
        assert!(matches!(
            gate.try_acquire(stamp(202)),
            Err(AllocationGateError::Busy { .. })
        ));
        reservations += 1;
        Some(71_u64)
    }) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        _ => panic!("exact service did not reserve under the acquired gate"),
    };
    assert_eq!(reservations, 1);
    assert!(
        gate.try_acquire(stamp(203)).is_ok(),
        "reservation released the gate"
    );

    let mut root = reserved.begin_root_retirement(&key()).unwrap();
    root.complete_root_retirement(&key(), PutSgRetirementOutcome::Verified)
        .unwrap();
    let clear_holder = gate.try_acquire(stamp(300)).unwrap();
    let clear_waiter = match gate.try_acquire_or_register(stamp(301)) {
        AllocationWaitAdmission::Busy { waiter, .. } => waiter,
        _ => panic!("clear must retain its exact gate waiter"),
    };
    let pending = root
        .wait_for_local_clear(&key(), clear_waiter)
        .ok()
        .unwrap();
    let mut clears = 0;
    let pending = match pending.retry_local_clear(&key(), stamp(302), |_, _, _| {
        clears += 1;
        true
    }) {
        PutSgClearProgress::Waiting(pending) => pending,
        _ => panic!("Busy must not pass a guard witness to clear"),
    };
    assert_eq!(clears, 0);
    drop(clear_holder);
    let pending = match pending.retry_local_clear(&foreign, stamp(302), |_, _, _| {
        panic!("foreign Reply must not receive the clear witness")
    }) {
        PutSgClearProgress::Waiting(pending) => pending,
        _ => panic!("foreign Reply consumed the verified SG owner"),
    };
    let cleared = match pending.retry_local_clear(&key(), stamp(302), |guard, owner, claim| {
        witness(guard);
        assert_eq!(owner, &sg());
        assert_eq!(*claim, 71);
        assert!(matches!(
            gate.try_acquire(stamp(303)),
            Err(AllocationGateError::Busy { .. })
        ));
        clears += 1;
        true
    }) {
        PutSgClearProgress::Cleared(cleared) => cleared,
        _ => panic!("verified clear did not run under the acquired gate"),
    };
    assert_eq!(clears, 1);
    assert_eq!(cleared.service_key(), &key());
    assert!(
        gate.try_acquire(stamp(304)).is_ok(),
        "clear released the gate"
    );
}

#[test]
fn busy_irq_put_sg_retains_exact_owner_until_release_and_reserves_once() {
    let gate = AllocationGate::new();
    let worker = gate.try_acquire(stamp(100)).unwrap();
    let pending = busy_owner(&gate);
    assert_eq!(gate.registered_waiters(), 1);
    assert!(!pending.release_observed());

    let mut reservations = 0;
    let pending = match pending.retry_local_reservation(&key(), stamp(201), |_, _| {
        reservations += 1;
        Some(71_u64)
    }) {
        PutSgGateProgress::Waiting(pending) => pending,
        PutSgGateProgress::Reserved(_) => panic!("Busy cannot reserve a DMA record"),
        PutSgGateProgress::InvalidOwner(_) => panic!("test stamp must be valid"),
        PutSgGateProgress::NoLocalRecord(_) => panic!("no reservation was attempted"),
    };
    assert_eq!(reservations, 0);

    drop(worker);
    assert!(pending.release_observed());
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |_, owner| {
        assert_eq!(owner, &sg());
        reservations += 1;
        Some(71_u64)
    }) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        PutSgGateProgress::Waiting(_) => panic!("released gate lost the retained SG owner"),
        PutSgGateProgress::InvalidOwner(_) => panic!("test stamp must be valid"),
        PutSgGateProgress::NoLocalRecord(_) => panic!("local reservation unexpectedly failed"),
    };
    assert_eq!(reservations, 1);
    assert_eq!(gate.registered_waiters(), 0);
    assert_eq!(reserved.service_key(), &key());
    assert_eq!(reserved.sg_owner(), &sg());
    assert_eq!(*reserved.local_claim(), 71);
}

#[test]
fn foreign_route_reply_or_token_cannot_consume_wait_or_reserve_records() {
    let gate = AllocationGate::new();
    let worker = gate.try_acquire(stamp(100)).unwrap();
    let mut pending = busy_owner(&gate);
    drop(worker);

    for foreign in [
        IrqServiceKey {
            route: 0x999,
            ..key()
        },
        IrqServiceKey {
            reply: 0x999,
            ..key()
        },
        IrqServiceKey {
            token: 0x999,
            ..key()
        },
    ] {
        pending =
            match pending.retry_local_reservation(&foreign, stamp(201), |_, _| -> Option<u64> {
                panic!("a foreign IRQ service cannot touch the SG record")
            }) {
                PutSgGateProgress::Waiting(pending) => pending,
                PutSgGateProgress::Reserved(_) => panic!("foreign service acquired the SG record"),
                PutSgGateProgress::InvalidOwner(_) => panic!("test stamp must be valid"),
                PutSgGateProgress::NoLocalRecord(_) => panic!("foreign service ran a reservation"),
            };
    }
    assert_eq!(gate.registered_waiters(), 1);
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |_, _| Some(71_u64)) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        PutSgGateProgress::Waiting(_) => panic!("exact retained service failed to resume"),
        PutSgGateProgress::InvalidOwner(_) => panic!("test stamp must be valid"),
        PutSgGateProgress::NoLocalRecord(_) => panic!("local reservation unexpectedly failed"),
    };
    assert_eq!(reserved.sg_owner(), &sg());
}

#[test]
fn failed_local_reservation_or_invalid_stamp_retains_the_void_callback_owner() {
    let gate = AllocationGate::new();
    let worker = gate.try_acquire(stamp(100)).unwrap();
    let pending = busy_owner(&gate);
    drop(worker);

    let pending = match pending.retry_local_reservation(&key(), stamp(0), |_, _| -> Option<u64> {
        panic!("an invalid owner cannot enter the local record gate")
    }) {
        PutSgGateProgress::InvalidOwner(pending) => pending,
        PutSgGateProgress::Waiting(_)
        | PutSgGateProgress::Reserved(_)
        | PutSgGateProgress::NoLocalRecord(_) => {
            panic!("invalid gate stamp lost its explicit refusal")
        }
    };
    assert_eq!(pending.sg_owner(), &sg());
    assert_eq!(gate.registered_waiters(), 1);

    let pending = match pending.retry_local_reservation(&key(), stamp(201), |_, _| None::<u64>) {
        PutSgGateProgress::NoLocalRecord(pending) => pending,
        PutSgGateProgress::Reserved(_) | PutSgGateProgress::InvalidOwner(_) => {
            panic!("failed local reservation lost its SG owner")
        }
        PutSgGateProgress::Waiting(_) => panic!("a local record failure is not a gate wait"),
    };
    assert_eq!(pending.sg_owner(), &sg());
    assert_eq!(gate.registered_waiters(), 1);
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |_, _| Some(71_u64)) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        PutSgGateProgress::Waiting(_)
        | PutSgGateProgress::InvalidOwner(_)
        | PutSgGateProgress::NoLocalRecord(_) => {
            panic!("valid local reservation did not claim after retry")
        }
    };
    assert_eq!(reserved.sg_owner(), &sg());
    assert_eq!(gate.registered_waiters(), 0);
}

#[test]
fn uncertain_root_retirement_keeps_claim_and_rejects_replay() {
    let gate = AllocationGate::new();
    let worker = gate.try_acquire(stamp(100)).unwrap();
    let pending = busy_owner(&gate);
    drop(worker);
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |_, _| Some(71_u64)) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        PutSgGateProgress::Waiting(_) => panic!("release was not observed"),
        PutSgGateProgress::InvalidOwner(_) => panic!("test stamp must be valid"),
        PutSgGateProgress::NoLocalRecord(_) => panic!("local reservation unexpectedly failed"),
    };
    let mut root = reserved.begin_root_retirement(&key()).unwrap();
    assert_eq!(
        root.begin_root_retirement(&key()),
        Err(PutSgWaitError::AlreadyEntered)
    );
    assert_eq!(
        root.complete_root_retirement(
            &IrqServiceKey {
                token: 0x999,
                ..key()
            },
            PutSgRetirementOutcome::Verified
        ),
        Err(PutSgWaitError::WrongService),
    );
    root.complete_root_retirement(&key(), PutSgRetirementOutcome::Uncertain)
        .unwrap();
    assert_eq!(
        root.begin_root_retirement(&key()),
        Err(PutSgWaitError::UncertainEffect)
    );
    assert_eq!(*root.local_claim(), 71);
    assert_eq!(root.sg_owner(), &sg());
}

#[test]
fn verified_root_never_reenters_while_its_local_sg_clear_waits_on_the_gate() {
    let gate = AllocationGate::new();
    let worker = gate.try_acquire(stamp(100)).unwrap();
    let pending = busy_owner(&gate);
    drop(worker);
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |_, _| Some(71_u64)) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        PutSgGateProgress::Waiting(_)
        | PutSgGateProgress::InvalidOwner(_)
        | PutSgGateProgress::NoLocalRecord(_) => {
            panic!("initial local reservation did not complete")
        }
    };
    let mut root = reserved.begin_root_retirement(&key()).unwrap();
    root.complete_root_retirement(&key(), PutSgRetirementOutcome::Verified)
        .unwrap();

    let clear_holder = gate.try_acquire(stamp(300)).unwrap();
    let clear_waiter = match gate.try_acquire_or_register(stamp(301)) {
        AllocationWaitAdmission::Busy { waiter, .. } => waiter,
        _ => panic!("the verified local clear must wait on the holder"),
    };
    let pending = match root.wait_for_local_clear(&key(), clear_waiter) {
        Ok(pending) => pending,
        Err(_) => panic!("verified root must transfer its exact SG owner to local clear"),
    };
    assert_eq!(gate.registered_waiters(), 1);

    let pending = match pending.retry_local_clear(&key(), stamp(302), |_, _, _| {
        panic!("a busy clear gate cannot touch the SG record")
    }) {
        PutSgClearProgress::Waiting(pending) => pending,
        PutSgClearProgress::Cleared(_)
        | PutSgClearProgress::InvalidOwner(_)
        | PutSgClearProgress::NotCleared(_) => {
            panic!("Busy must retain the verified SG owner")
        }
    };
    let foreign = IrqServiceKey {
        reply: 0x999,
        ..key()
    };
    drop(clear_holder);
    let pending = match pending.retry_local_clear(&foreign, stamp(302), |_, _, _| {
        panic!("a foreign Reply cannot clear the SG record")
    }) {
        PutSgClearProgress::Waiting(pending) => pending,
        PutSgClearProgress::Cleared(_)
        | PutSgClearProgress::InvalidOwner(_)
        | PutSgClearProgress::NotCleared(_) => {
            panic!("foreign service consumed the verified SG owner")
        }
    };
    assert_eq!(gate.registered_waiters(), 1);

    let pending = match pending.retry_local_clear(&key(), stamp(302), |_, _, _| false) {
        PutSgClearProgress::NotCleared(pending) => pending,
        PutSgClearProgress::Waiting(_)
        | PutSgClearProgress::Cleared(_)
        | PutSgClearProgress::InvalidOwner(_) => {
            panic!("an attempted but failed local clear is not a gate wait")
        }
    };
    assert_eq!(pending.sg_owner(), &sg());
    assert_eq!(gate.registered_waiters(), 1);

    let mut clears = 0;
    let cleared = match pending.retry_local_clear(&key(), stamp(302), |_, owner, claim| {
        assert_eq!(owner, &sg());
        assert_eq!(*claim, 71);
        clears += 1;
        true
    }) {
        PutSgClearProgress::Cleared(cleared) => cleared,
        PutSgClearProgress::Waiting(_)
        | PutSgClearProgress::InvalidOwner(_)
        | PutSgClearProgress::NotCleared(_) => {
            panic!("released clear gate lost the verified SG owner")
        }
    };
    assert_eq!(clears, 1);
    assert_eq!(gate.registered_waiters(), 0);
    assert_eq!(cleared.service_key(), &key());
    assert_eq!(cleared.sg_owner(), &sg());
    assert_eq!(*cleared.local_claim(), 71);
}

#[test]
fn uncertain_root_cannot_enter_local_clear_and_retains_both_owners() {
    let gate = AllocationGate::new();
    let worker = gate.try_acquire(stamp(100)).unwrap();
    let pending = busy_owner(&gate);
    drop(worker);
    let reserved = match pending.retry_local_reservation(&key(), stamp(201), |_, _| Some(71_u64)) {
        PutSgGateProgress::Reserved(reserved) => reserved,
        PutSgGateProgress::Waiting(_)
        | PutSgGateProgress::InvalidOwner(_)
        | PutSgGateProgress::NoLocalRecord(_) => {
            panic!("initial local reservation did not complete")
        }
    };
    let mut root = reserved.begin_root_retirement(&key()).unwrap();
    root.complete_root_retirement(&key(), PutSgRetirementOutcome::Uncertain)
        .unwrap();

    let clear_holder = gate.try_acquire(stamp(300)).unwrap();
    let clear_waiter = match gate.try_acquire_or_register(stamp(301)) {
        AllocationWaitAdmission::Busy { waiter, .. } => waiter,
        _ => panic!("the local clear contender must register"),
    };
    match root.wait_for_local_clear(&key(), clear_waiter) {
        Err((PutSgWaitError::UncertainEffect, root, waiter)) => {
            assert_eq!(root.sg_owner(), &sg());
            assert_eq!(*root.local_claim(), 71);
            assert_eq!(gate.registered_waiters(), 1);
            drop(waiter);
            assert_eq!(gate.registered_waiters(), 0);
        }
        _ => panic!("uncertain root may not start a local clear"),
    }
    drop(clear_holder);
}
