//! A shared IRQ line may park inside its first ISR while another root job releases a DMA gate.
//! The line delivery, connection leases, and scan position must move together until that exact
//! service resumes. The root validates physical route and Reply before supplying `ServiceKey`.

use core::borrow::Borrow;
use nt_kernel_exec::{
    InterruptConnection, InterruptConnectionIdentity, InterruptConnectionLease,
    InterruptConnectionRundown,
    InterruptLineIdentity, InterruptLineRundown, InterruptLineScanCompletion, InterruptMode,
    InterruptScan, InterruptScanProgress, RetainedInterruptScanOwner,
};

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
        RetainedInterruptScanOwner::new(delivery, vec![first_lease, second_lease], scan).unwrap();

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
    ).unwrap();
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
