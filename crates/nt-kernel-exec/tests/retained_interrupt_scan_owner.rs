//! A shared IRQ line may park inside its first ISR while another root job releases a DMA gate.
//! The line delivery, connection leases, and scan position must move together until that exact
//! service resumes. The root validates physical route and Reply before supplying `ServiceKey`.

use core::borrow::Borrow;
use std::cell::Cell;
use nt_kernel_exec::{
    InterruptConnection, InterruptConnectionIdentity, InterruptConnectionLease,
    InterruptConnectionRundown,
    InterruptLineIdentity, InterruptLineRundown, InterruptLineScanCompletion, InterruptMode,
    InterruptScan, InterruptScanProgress, RetainedInterruptScanOwner,
};

#[test]
fn a_bounded_retry_pass_visits_each_original_parked_line_once() {
    let mut rows = vec![1, 2, 3];
    let budget = rows.len();
    let mut visited = Vec::new();
    for _ in 0..budget {
        let row = nt_kernel_exec::take_next_retained_interrupt_row(&mut rows).unwrap();
        visited.push(row);
        rows.push(row);
    }
    assert_eq!(visited, vec![1, 2, 3]);
    assert_eq!(rows, vec![1, 2, 3]);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ServiceKey {
    lane_generation: u64,
    transaction: u64,
    parent_sequence: u64,
    service_sequence: u64,
    reply: u64,
}

struct LeasedRoute {
    lease: InterruptConnectionLease,
    route: u64,
}

impl Borrow<InterruptConnectionLease> for LeasedRoute {
    fn borrow(&self) -> &InterruptConnectionLease { &self.lease }
}

fn connection(interrupt: u64) -> InterruptConnection {
    InterruptConnection {
        interrupt,
        service_routine: interrupt + 0x1000,
        service_context: interrupt + 0x2000,
        spin_lock: interrupt + 0x3000,
        vector: 0x31,
        irql: 5,
        synchronize_irql: 5,
        mode: InterruptMode::LevelSensitive,
        share_vector: true,
        affinity: 1,
    }
}

struct DropTrackedLease<'a> {
    lease: InterruptConnectionLease,
    drops: &'a Cell<u32>,
}

impl Borrow<InterruptConnectionLease> for DropTrackedLease<'_> {
    fn borrow(&self) -> &InterruptConnectionLease {
        &self.lease
    }
}

impl Drop for DropTrackedLease<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

#[test]
fn rejected_scan_keeps_its_move_only_lease_alive_for_the_caller() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut physical = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap(),
    );
    let lease = physical.acquire_delivery().unwrap();
    let drops = Cell::new(0);
    let tracked = DropTrackedLease { lease, drops: &drops };
    let stale_route = InterruptScan::try_from_connections(vec![connection(0x200)]).unwrap();
    let refused = RetainedInterruptScanOwner::<ServiceKey, DropTrackedLease>::new(
        delivery, vec![tracked], stale_route,
    );
    assert!(refused.is_err());
    assert_eq!(drops.get(), 0, "a rejected owner cannot drop the exact lease");
    assert!(physical.has_delivery_lease());
    drop(refused);
    assert_eq!(drops.get(), 1, "the caller decides when to release the returned lease");
    physical.complete_delivery(lease).unwrap();
}

#[test]
fn rejected_native_scan_returns_the_exact_delivery_leases_and_scan() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut physical = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap(),
    );
    let lease = physical.acquire_delivery().unwrap();
    // The route was recycled after the lease snapshot. Rejecting the scan must not drop the
    // live delivery or its exact rundown lease.
    let scan = InterruptScan::try_from_connections(vec![connection(0x200)]).unwrap();
    let Err((error, returned_delivery, returned_leases, mut returned_scan)) =
        RetainedInterruptScanOwner::<ServiceKey>::new(delivery, vec![lease], scan)
    else {
        panic!("mismatched route must refuse the scan owner");
    };
    assert_eq!(error, nt_kernel_exec::RetainedInterruptScanError::InvalidOwner);
    assert_eq!(returned_delivery, delivery);
    assert_eq!(returned_leases, vec![lease]);
    assert_eq!(returned_scan.next_isr().unwrap().interrupt, 0x200);
    assert!(physical.has_delivery_lease());
    physical.complete_delivery(returned_leases[0]).unwrap();
    assert!(!physical.has_delivery_lease());
}

#[test]
fn parked_first_isr_retains_line_and_leases_until_exact_resume_then_retires_once() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut first_connection =
        InterruptConnectionRundown::new(InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap());
    let mut second_connection =
        InterruptConnectionRundown::new(InterruptConnectionIdentity::new(7, 11, 0x200, 3).unwrap());
    let first_lease = first_connection.acquire_delivery().unwrap();
    let second_lease = second_connection.acquire_delivery().unwrap();
    let scan =
        InterruptScan::try_from_connections(vec![connection(0x100), connection(0x200)]).unwrap();
    let mut owner: RetainedInterruptScanOwner<ServiceKey> =
        RetainedInterruptScanOwner::new(delivery, vec![first_lease, second_lease], scan)
            .ok().expect("valid line scan owner");

    assert_eq!(owner.next_isr().unwrap().interrupt, 0x100);
    let exact = ServiceKey {
        lane_generation: 4,
        transaction: 8,
        parent_sequence: 12,
        service_sequence: 13,
        reply: 0xabcdef,
    };
    owner.park_current(exact).unwrap();

    // Model returning the whole owner to root. The next handler cannot run, and an incomplete
    // scan cannot yield the line delivery or either connection lease for ACK/rundown.
    let mut pending = Some(owner);
    let mut owner = pending.take().unwrap();
    assert!(owner.next_isr().is_none());
    let mut owner = owner.finish().err().expect("parked scan cannot retire");
    assert!(first_connection.has_delivery_lease());
    assert!(second_connection.has_delivery_lease());

    let wrong_lane = ServiceKey {
        lane_generation: exact.lane_generation + 1,
        ..exact
    };
    let wrong_reply = ServiceKey {
        reply: exact.reply + 1,
        ..exact
    };
    assert!(owner.resume_current(wrong_lane, false).is_err());
    assert!(owner.resume_current(wrong_reply, false).is_err());
    assert!(owner.next_isr().is_none());
    assert!(first_connection.has_delivery_lease());
    assert!(second_connection.has_delivery_lease());

    assert_eq!(
        owner.resume_current(exact, false).unwrap(),
        InterruptScanProgress::Continue
    );
    assert!(
        owner.resume_current(exact, false).is_err(),
        "service cannot resume twice"
    );
    assert_eq!(owner.next_isr().unwrap().interrupt, 0x200);
    assert!(matches!(
        owner.complete_current(true).unwrap(),
        InterruptScanProgress::Complete { claimed: true, .. }
    ));

    let (retired_delivery, retired_leases) = owner.finish().ok().expect("scan complete");
    assert_eq!(retired_delivery, delivery);
    assert_eq!(retired_leases, vec![first_lease, second_lease]);
    assert_eq!(
        line.complete_scan(retired_delivery).unwrap(),
        InterruptLineScanCompletion::Acknowledge(delivery)
    );
    line.confirm_acknowledgement(retired_delivery).unwrap();
    assert!(
        line.confirm_acknowledgement(retired_delivery).is_err(),
        "line cannot acknowledge twice"
    );
    first_connection
        .complete_delivery(retired_leases[0])
        .unwrap();
    second_connection
        .complete_delivery(retired_leases[1])
        .unwrap();
    assert!(first_connection
        .complete_delivery(retired_leases[0])
        .is_err());
    assert!(second_connection
        .complete_delivery(retired_leases[1])
        .is_err());
}

#[test]
fn parked_scan_returns_the_same_route_metadata_with_its_lease() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut physical = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap(),
    );
    let lease = physical.acquire_delivery().unwrap();
    let scan = InterruptScan::try_from_connections(vec![connection(0x100)]).unwrap();
    let mut owner = RetainedInterruptScanOwner::<ServiceKey, LeasedRoute>::new(
        delivery, vec![LeasedRoute { lease, route: 0x42 }], scan,
    ).ok().expect("valid line scan owner");
    assert_eq!(owner.next_isr().unwrap().interrupt, 0x100);
    let key = ServiceKey {
        lane_generation: 4, transaction: 8, parent_sequence: 12,
        service_sequence: 13, reply: 0xabcdef,
    };
    owner.park_current(key).unwrap();
    assert!(matches!(owner.resume_current(key, true).unwrap(),
        InterruptScanProgress::Complete { claimed: true, .. }));
    let (same_delivery, routes) = owner.finish().ok().unwrap();
    assert_eq!(same_delivery, delivery);
    assert_eq!(routes[0].route, 0x42);
    assert_eq!(routes[0].lease, lease);
    physical.complete_delivery(routes[0].lease).unwrap();
}

#[test]
fn a_partially_scanned_line_can_adopt_the_entered_isr_without_losing_earlier_results() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut first_connection = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap(),
    );
    let mut second_connection = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x200, 3).unwrap(),
    );
    let first_lease = first_connection.acquire_delivery().unwrap();
    let second_lease = second_connection.acquire_delivery().unwrap();
    let mut scan = InterruptScan::try_from_connections(vec![
        connection(0x100), connection(0x200),
    ]).unwrap();
    assert_eq!(scan.next_isr().unwrap().interrupt, 0x100);
    assert_eq!(scan.complete_isr(false), InterruptScanProgress::Continue);
    assert_eq!(scan.next_isr().unwrap().interrupt, 0x200);

    let mut owner = RetainedInterruptScanOwner::<ServiceKey>::new(
        delivery, vec![first_lease, second_lease], scan,
    ).ok().expect("the entered second ISR retains the partial scan");
    let exact = ServiceKey {
        lane_generation: 4, transaction: 8, parent_sequence: 12,
        service_sequence: 13, reply: 0xabcdef,
    };
    owner.park_current(exact).unwrap();
    assert!(owner.next_isr().is_none());
    // Recover the exact owner to prove the earlier ISR result stays recorded.
    let mut owner = owner.finish().err().expect("unfinished owner stays intact");
    assert!(matches!(owner.resume_current(exact, true).unwrap(),
        InterruptScanProgress::Complete { claimed: true, .. }));
    let (same_delivery, leases) = owner.finish().ok().unwrap();
    assert_eq!(same_delivery, delivery);
    assert_eq!(leases, vec![first_lease, second_lease]);
    assert!(matches!(line.complete_scan(same_delivery).unwrap(),
        InterruptLineScanCompletion::Acknowledge(_)));
    first_connection.complete_delivery(leases[0]).unwrap();
    second_connection.complete_delivery(leases[1]).unwrap();
}

#[test]
fn a_recontended_wake_rekeys_only_the_parked_service_without_completing_the_isr() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut physical = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap(),
    );
    let lease = physical.acquire_delivery().unwrap();
    let scan = InterruptScan::try_from_connections(vec![connection(0x100)]).unwrap();
    let mut owner = RetainedInterruptScanOwner::<ServiceKey>::new(
        delivery, vec![lease], scan,
    ).ok().unwrap();
    owner.next_isr().unwrap();
    let first = ServiceKey {
        lane_generation: 4, transaction: 8, parent_sequence: 12,
        service_sequence: 13, reply: 0xabcdef,
    };
    let second = ServiceKey { service_sequence: 14, reply: 0xabcdf0, ..first };
    owner.park_current(first).unwrap();
    assert!(owner.rekey_parked(ServiceKey { reply: first.reply + 1, ..first }, second).is_err());
    owner.rekey_parked(first, second).unwrap();
    assert!(owner.resume_current(first, true).is_err());
    assert!(owner.next_isr().is_none());
    assert!(physical.has_delivery_lease());
    assert!(matches!(owner.resume_current(second, true).unwrap(),
        InterruptScanProgress::Complete { claimed: true, .. }));
    let (same_delivery, leases) = owner.finish().ok().unwrap();
    assert_eq!((same_delivery, leases), (delivery, vec![lease]));
    physical.complete_delivery(lease).unwrap();
}

#[test]
fn resumed_unclaimed_isr_returns_a_ready_scan_without_releasing_its_line() {
    let mut line = InterruptLineRundown::new(InterruptLineIdentity::new(0, 1, 9).unwrap());
    let delivery = line.begin_delivery().unwrap();
    let mut first_connection = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x100, 3).unwrap(),
    );
    let mut second_connection = InterruptConnectionRundown::new(
        InterruptConnectionIdentity::new(7, 11, 0x200, 3).unwrap(),
    );
    let first_lease = first_connection.acquire_delivery().unwrap();
    let second_lease = second_connection.acquire_delivery().unwrap();
    let scan = InterruptScan::try_from_connections(vec![
        connection(0x100), connection(0x200),
    ]).unwrap();
    let mut owner = RetainedInterruptScanOwner::<ServiceKey>::new(
        delivery, vec![first_lease, second_lease], scan,
    ).ok().unwrap();
    owner.next_isr().unwrap();
    let key = ServiceKey {
        lane_generation: 4, transaction: 8, parent_sequence: 12,
        service_sequence: 13, reply: 0xabcdef,
    };
    owner.park_current(key).unwrap();
    let mut owner = owner.into_ready_parts().err().expect("parked ISR cannot free the scan");
    assert_eq!(owner.resume_current(key, false).unwrap(), InterruptScanProgress::Continue);
    let (same_delivery, leases, mut scan) = owner.into_ready_parts().ok().unwrap();
    assert_eq!(same_delivery, delivery);
    assert_eq!(leases, vec![first_lease, second_lease]);
    assert_eq!(scan.next_isr().unwrap().interrupt, 0x200);
    assert!(first_connection.has_delivery_lease());
    assert!(second_connection.has_delivery_lease());
    first_connection.complete_delivery(first_lease).unwrap();
    second_connection.complete_delivery(second_lease).unwrap();
}
