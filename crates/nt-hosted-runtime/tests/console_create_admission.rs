//! Console CREATE must reach ordinary worker preparation when a parked primary has no worker.

use nt_hosted_runtime::{
    nested_create_uses_ready_worker, select_ordinary_irp_lane, OrdinaryIrpLane,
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
        select_ordinary_irp_lane(false, true, true),
        OrdinaryIrpLane::Worker
    );
}

#[test]
fn already_ready_worker_still_serves_a_nested_create() {
    assert!(nested_create_uses_ready_worker(true, true));
    assert!(!nested_create_uses_ready_worker(false, true));
}
