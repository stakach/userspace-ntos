//! Console CREATE must reach ordinary worker preparation when a parked primary has no worker.

use nt_hosted_runtime::{
    nested_create_uses_ready_worker, select_ordinary_irp_lane, OrdinaryIrpLane,
    OrdinaryPrimaryDisposition,
};

#[test]
fn parked_primary_create_without_a_worker_allows_ordinary_lane_preparation() {
    // dispatch_irp_for_instance_exact_inner excludes CREATE from parked_primary_worker only
    // when this predicate selects an existing worker. A false result reaches prepare().
    assert!(
        !nested_create_uses_ready_worker(true, false),
        "a missing class worker cannot preempt ordinary parked-primary preparation"
    );
    assert_eq!(
        select_ordinary_irp_lane(OrdinaryPrimaryDisposition::ParkedServiceWait, true),
        OrdinaryIrpLane::Worker
    );
}

#[test]
fn already_ready_worker_still_serves_a_nested_create() {
    assert!(nested_create_uses_ready_worker(true, true));
    assert!(!nested_create_uses_ready_worker(false, true));
}

#[test]
fn retained_child_work_primary_diverts_to_an_independent_ready_worker() {
    assert_eq!(
        select_ordinary_irp_lane(OrdinaryPrimaryDisposition::RetainedChildWork, false),
        OrdinaryIrpLane::Busy,
    );
    assert_eq!(
        select_ordinary_irp_lane(OrdinaryPrimaryDisposition::RetainedChildWork, true),
        OrdinaryIrpLane::Worker,
        "a typed retained child-work primary must admit a distinct IRP on a ready worker",
    );
}
