use super::*;
use crate::ps_bootstrap::{PsBootstrapParts, PsBootstrapState};

fn fixture() -> (PsBootstrapParts, NativeHandleCaller, ThreadProjection) {
    let mut parts = PsBootstrapState::try_new(0x1000, 0).unwrap().into_parts();
    let pid = parts.pm.create_process("projection", None, None);
    let tid = parts.pm.create_thread(pid, 0x2000, 0, false).unwrap();
    assert!(parts.pm.publish_process_kernel_object(pid, 0x3000));
    assert!(parts.pm.publish_thread_kernel_object(tid, 0x4000));
    let caller = parts.pm.capture_native_handle_caller(parts.pm.thread_lifetime(tid).unwrap(),
        nt_types::AccessMode::KernelMode).unwrap();
    (parts, caller, ThreadProjection { executor: 1, address_space: 2,
        component_kpcr: 0x5000, executive_kpcr: 0x6000, thread_body: 0x4000 })
}

fn acknowledge_hold(owners: &mut ProjectionOwners<u64, u64>, route: u64, dispatch: u64) {
    let reservation = owners.prepare_hold(route, dispatch).unwrap().unwrap();
    owners.acknowledge_hold(reservation).unwrap();
}

#[test]
fn bind_refusal_diagnostic_distinguishes_projection_dispatch_and_owner_phase() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();

    let changed = ThreadProjection { thread_body: projection.thread_body + 1, ..projection };
    assert!(owners.bind(&parts.pm, 1, 10, caller, changed).is_err());
    let mismatch = owners.diagnose_bind(&parts.pm, 1, 10, caller, changed);
    assert_eq!(mismatch.reason, ProjectionEntryReason::DifferentProjection);
    assert_eq!(mismatch.phase, ProjectionEntryPhase::Running);
    assert_eq!(mismatch.owner_dispatch, Some(10));
    assert!(mismatch.caller_equal);
    assert!(!mismatch.projection_equal);
    assert_eq!(mismatch.route_rows, 1);

    acknowledge_hold(&mut owners, 1, 10);
    assert!(owners.bind(&parts.pm, 1, 10, caller, projection).is_err());
    let held = owners.diagnose_bind(&parts.pm, 1, 10, caller, projection);
    assert_eq!(held.reason, ProjectionEntryReason::OwnerNotRunning);
    assert_eq!(held.phase, ProjectionEntryPhase::Held);
    assert!(held.caller_equal && held.projection_equal);

    assert!(owners.bind(&parts.pm, 1, 11, caller, projection).is_err());
    let different = owners.diagnose_bind(&parts.pm, 1, 11, caller, projection);
    assert_eq!(different.reason, ProjectionEntryReason::DifferentDispatch);
    assert_eq!(different.phase, ProjectionEntryPhase::Held);
    assert_eq!(different.owner_dispatch, Some(10));
}

#[test]
fn exact_projection_blocks_receive_until_its_hold_is_restored() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    assert!(!owners.exact_projection_blocked(1, 10));
    assert!(!owners.exact_projection_blocked(1, 11));

    let reservation = owners.prepare_hold(1, 10).unwrap().unwrap();
    assert!(owners.exact_projection_blocked(1, 10));
    assert!(!owners.exact_projection_blocked(1, 11));
    owners.acknowledge_hold(reservation).unwrap();
    assert!(owners.exact_projection_blocked(1, 10));
    assert_eq!(owners.begin_restore(&parts.pm, 1, 10), Ok(Some(projection)));
    assert!(owners.exact_projection_blocked(1, 10));
    owners.restored(1, 10).unwrap();
    assert!(!owners.exact_projection_blocked(1, 10));
}

#[test]
fn capture_refusal_diagnostic_identifies_colliding_retained_row() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();

    assert!(owners.capture(&mut parts.pm, 1, Some(11), caller, projection).is_err());
    let occupied = owners.diagnose_capture(&parts.pm, 1, Some(11), caller, projection);
    assert_eq!(occupied.reason, ProjectionEntryReason::RouteOccupied);
    assert_eq!(occupied.phase, ProjectionEntryPhase::Running);
    assert_eq!(occupied.owner_dispatch, Some(10));
    assert!(occupied.caller_equal && occupied.projection_equal);
    assert_eq!(occupied.route_rows, 1);

    acknowledge_hold(&mut owners, 1, 10);
    let changed = ThreadProjection { executor: projection.executor + 1, ..projection };
    assert!(owners.capture(&mut parts.pm, 1, Some(11), caller, changed).is_err());
    let held = owners.diagnose_capture(&parts.pm, 1, Some(11), caller, changed);
    assert_eq!(held.reason, ProjectionEntryReason::RouteOccupied);
    assert_eq!(held.phase, ProjectionEntryPhase::Held);
    assert!(held.caller_equal);
    assert!(!held.projection_equal);
}

#[test]
fn bootstrap_binds_once_and_only_exact_completion_releases() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, None, caller, projection).unwrap();
    assert!(owners.completing(1, 10u64).is_err());
    owners.bind(&parts.pm, 1, 10, caller, projection).unwrap();
    assert!(owners.bind(&parts.pm, 1, 11, caller, projection).is_err());
    assert!(owners.retire(&mut parts.pm, 1, 11).is_err());
    assert_eq!(owners.completing(1, 10), Ok(Some(projection)));
    owners.retire(&mut parts.pm, 1, 10).unwrap();
    assert!(!owners.contains(1));
    let blockers = parts.pm.process_object_delete_blockers(caller.original_thread().process_id()).unwrap();
    assert_eq!(blockers.thread_kernel_pointer_references, 0);
    assert_eq!(blockers.process_kernel_pointer_references, 0);
}

#[test]
fn uncertain_release_retains_identity_and_excludes_replay() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    acknowledge_hold(&mut owners, 1, 10);
    assert!(owners.completing(1, 10).is_err());
    assert!(owners.begin_restore(&parts.pm, 1, 11).is_err());
    assert_eq!(owners.begin_restore(&parts.pm, 1, 10), Ok(Some(projection)));
    assert!(owners.begin_restore(&parts.pm, 1, 10).is_err());
    assert!(owners.capture(&mut parts.pm, 2, Some(11), caller, projection).is_err());
    assert!(owners.retire(&mut parts.pm, 1, 10).is_err());
    owners.restored(1, 10).unwrap();
    owners.retire(&mut parts.pm, 1, 10).unwrap();
}

#[test]
fn held_parent_allows_exact_nested_projection_on_same_executor() {
    let (mut parts, caller, projection) = fixture();
    let second_tid = parts.pm.create_thread(caller.original_thread().process_id(),
        0x7000, 0, false).unwrap();
    assert!(parts.pm.publish_thread_kernel_object(second_tid, 0x8000));
    let second_caller = parts.pm.capture_native_handle_caller(
        parts.pm.thread_lifetime(second_tid).unwrap(),
        nt_types::AccessMode::KernelMode,
    ).unwrap();
    let second_projection = ThreadProjection { thread_body: 0x8000, ..projection };
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    acknowledge_hold(&mut owners, 1, 10);
    owners.capture(&mut parts.pm, 1, Some(11), second_caller, second_projection).unwrap();
    assert_eq!(owners.completing(1, 11), Ok(Some(second_projection)));
    owners.retire(&mut parts.pm, 1, 11).unwrap();
    assert_eq!(owners.begin_restore(&parts.pm, 1, 10), Ok(Some(projection)));
    owners.restored(1, 10).unwrap();
    owners.retire(&mut parts.pm, 1, 10).unwrap();
}

#[test]
fn different_executors_cannot_share_a_kpcr_in_one_address_space() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    let mut second = projection;
    second.executor = 3;
    second.executive_kpcr = 0x7000;
    assert!(owners.capture(&mut parts.pm, 2, Some(11), caller, second).is_err());
    second.component_kpcr = 0x8000;
    owners.capture(&mut parts.pm, 2, Some(11), caller, second).unwrap();
    acknowledge_hold(&mut owners, 1, 10);
    assert_eq!(owners.completing(2, 11), Ok(Some(second)));
    owners.retire(&mut parts.pm, 2, 11).unwrap();
    assert!(owners.contains(1));
}

#[test]
fn foreign_manager_and_forged_thread_body_cannot_project() {
    let (mut parts, caller, projection) = fixture();
    let (foreign, _, _) = fixture();
    let mut owners = ProjectionOwners::new();
    let mut forged = projection;
    forged.thread_body += 0x1000;
    assert!(owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, forged).is_err());
    owners.capture(&mut parts.pm, 1, Some(10), caller, projection).unwrap();
    acknowledge_hold(&mut owners, 1, 10);
    assert!(owners.begin_restore(&foreign.pm, 1, 10).is_err());
    assert_eq!(owners.begin_restore(&parts.pm, 1, 10), Ok(Some(projection)));
}

#[test]
fn confirmed_stop_can_retire_uncertain_projection_but_not_another_executor() {
    let (mut parts, caller, projection) = fixture();
    let (mut foreign, _, _) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    acknowledge_hold(&mut owners, 1, 10);
    owners.begin_restore(&parts.pm, 1, 10).unwrap();
    assert!(owners.retire_stopped(&mut parts.pm, 1, 2, projection.address_space).is_err());
    assert!(owners.retire_stopped(&mut foreign.pm, 1, projection.executor, projection.address_space).is_err());
    assert!(owners.contains(1));
    owners.retire_stopped(&mut parts.pm, 1, projection.executor, projection.address_space).unwrap();
    assert!(!owners.contains(1));
}

#[test]
fn projection_reservation_is_not_an_acknowledged_physical_hold() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    assert!(owners.prepare_hold(1, 11).is_err());
    assert_eq!(owners.prepare_hold(2, 10).unwrap().is_some(), false);
    let reservation = owners.prepare_hold(1, 10).unwrap().unwrap();

    // No native hold has been entered yet. In particular a restoration or a nested capture
    // cannot treat this merely reserved row as a physically stopped parent.
    assert!(owners.begin_restore(&parts.pm, 1, 10).is_err(),
        "a pre-effect reservation must not impersonate an acknowledged physical hold");
    assert!(owners.completing(1, 10).is_err());
    assert!(owners.prepare_hold(1, 10).is_err());

    owners.cancel_hold_no_effects(reservation).unwrap();
    assert_eq!(owners.completing(1, 10), Ok(Some(projection)));
    let reservation = owners.prepare_hold(1, 10).unwrap().unwrap();
    owners.acknowledge_hold(reservation).unwrap();
    assert_eq!(owners.begin_restore(&parts.pm, 1, 10), Ok(Some(projection)));
}

#[test]
fn retired_reservation_cannot_settle_a_later_same_route_hold() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    let stale = owners.prepare_hold(1, 10).unwrap().unwrap();
    owners.retire_stopped(&mut parts.pm, 1, projection.executor,
        projection.address_space).unwrap();
    owners.capture(&mut parts.pm, 1, Some(10), caller, projection).unwrap();
    let live = owners.prepare_hold(1, 10).unwrap().unwrap();

    let (_, stale) = owners.acknowledge_hold(stale).unwrap_err();
    assert!(owners.begin_restore(&parts.pm, 1, 10).is_err());
    assert!(owners.cancel_hold_no_effects(stale).is_err());
    owners.cancel_hold_no_effects(live).unwrap();
    assert_eq!(owners.completing(1, 10), Ok(Some(projection)));
}

/// AFD's `listen` ran on a worker whose KPCR still named the worker's own thread, so the I/O
/// manager refused the request it built and the program got STATUS_INSUFFICIENT_RESOURCES.
#[test]
fn a_worker_presents_its_caller_and_keeps_its_own_thread_only_while_starting() {
    let (mut parts, caller, projection) = fixture();
    let mut owners = ProjectionOwners::new();
    for primary in [true, false] {
        assert_eq!(owners.entry(1u64, 10u64, primary, true), ProjectionEntry::Capture);
    }
    assert_eq!(owners.entry(1, 10, false, false), ProjectionEntry::KeepOwn);
    assert_eq!(owners.entry(1, 10, true, false), ProjectionEntry::Refuse);

    owners.capture(&mut parts.pm, 1, Some(10), caller, projection).unwrap();
    for (primary, admitted_call) in [(true, true), (true, false), (false, true), (false, false)] {
        assert_eq!(owners.entry(1, 10, primary, admitted_call), ProjectionEntry::Bind);
    }
    assert_eq!(owners.entry(2, 10, false, true), ProjectionEntry::Capture,
        "another lane's row is not this lane's");
}

#[test]
fn a_primary_and_its_worker_hold_different_callers_at_once() {
    let (mut parts, caller, projection) = fixture();
    let pid = parts.pm.create_process("second", None, None);
    let tid = parts.pm.create_thread(pid, 0x2000, 0, false).unwrap();
    assert!(parts.pm.publish_process_kernel_object(pid, 0x7000));
    assert!(parts.pm.publish_thread_kernel_object(tid, 0x8000));
    let second = parts.pm.capture_native_handle_caller(parts.pm.thread_lifetime(tid).unwrap(),
        nt_types::AccessMode::KernelMode).unwrap();
    let worker = ThreadProjection { executor: 9, component_kpcr: 0x9000,
        executive_kpcr: 0xa000, thread_body: 0x8000, ..projection };
    let mut owners = ProjectionOwners::new();
    owners.capture(&mut parts.pm, 1u64, Some(10u64), caller, projection).unwrap();
    owners.capture(&mut parts.pm, 2, Some(20), second, worker).unwrap();
    assert_eq!(owners.completing(1, 10), Ok(Some(projection)));
    assert_eq!(owners.completing(2, 20), Ok(Some(worker)));
    owners.retire_stopped(&mut parts.pm, 2, 9, 2).unwrap();
    assert!(!owners.contains(2) && owners.contains(1));
}
