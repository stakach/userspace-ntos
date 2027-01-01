//! Native SYSTEM fold retains CM preparation through capacity and header admission.

#[path = "native_source_system_fold_fixture.rs.txt"]
mod fixture;

#[test]
fn native_fold_keeps_prepared_cm_owner_until_a_timer_can_retry() {
    fixture::run("native", 2, CASES);
}

const CASES: &str = r#"
#[test]
fn capacity_success_passes_exact_preparation_to_existing_header_retainer() {
    reset();
    assert_eq!(unsafe { fold_system_wal_native(b"required-checkpoint") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    let Some(Work::AdmissionPending { prepared: Some(checkpoint), mount: MOUNT, trigger, .. }) =
        (unsafe { &*core::ptr::addr_of!(WORK) }) else {
        panic!("existing header refusal must retain checkpoint");
    };
    assert_eq!(*trigger, b"required-checkpoint");
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image.as_slice(), CHECKPOINT_IMAGE);
}
#[test]
fn capacity_refusal_keeps_prepared_checkpoint_without_entering_header_io() {
    reset();
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0,
        "a local checkpoint drop cannot settle CM's retained exact token");
    assert_retained_pre_capacity(MOUNT, manifest(), false);
}
#[test]
fn repeated_capacity_refusal_redrives_one_prepared_checkpoint_into_header_admission() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    // An ordinary service pass prior to the paced retry must not enter either boundary.
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);

    NOW_100NS.store(200_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1,
        "retry must continue the exact checkpoint instead of reissuing BEGIN");
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2,
        "the due owner must actually retry capacity");
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert!(!CAPACITY_FENCED.load(Ordering::Acquire));
    assert_retained_pre_capacity(MOUNT, manifest(), false);

    // The capacity owner settles. This exact checkpoint can enter header admission, but
    // its header owner is still busy. The next retry must reuse the already-held fence.
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 3);
    assert!(CAPACITY_FENCED.load(Ordering::Acquire));
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    let Some(Work::AdmissionPending { prepared: Some(checkpoint), mount: MOUNT, .. }) =
        (unsafe { &*core::ptr::addr_of!(WORK) }) else {
        panic!("header refusal must retain the original checkpoint");
    };
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image.as_slice(), CHECKPOINT_IMAGE);
    assert_no_pre_capacity_owner();

    NOW_100NS.store(400_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 3,
        "header retry must reuse its exact existing capacity fence");
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 2);
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    let Some(Work::AdmissionPending { prepared: Some(checkpoint), mount: MOUNT, .. }) =
        (unsafe { &*core::ptr::addr_of!(WORK) }) else {
        panic!("the header retry must keep its checkpoint");
    };
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image.as_slice(), CHECKPOINT_IMAGE);
}
fn retain_capacity_refusal() {
    reset();
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 1,
        "an unentered lease must not block an independently retained capacity owner");
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(200_000_000, Ordering::Release);
}

#[test]
fn capacity_retry_refuses_changed_mount_before_capacity_or_header_entry() {
    retain_capacity_refusal();
    CURRENT_MOUNT.store(MOUNT + 1, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_retained_pre_capacity(MOUNT, manifest(), true);
}

#[test]
fn capacity_retry_refuses_nonmonotonic_or_foreign_wal_before_any_effect() {
    for changed in [
        Manifest { incarnation: 2, ..manifest() },
        Manifest { base_serial: 4, ..manifest() },
        Manifest { high_water_serial: 6, ..manifest() },
        Manifest { high_water_end_lba: 19, ..manifest() },
        Manifest { high_water_end_lba: 21, ..manifest() },
    ] {
        retain_capacity_refusal();
        *OBSERVED_MANIFEST.lock().unwrap() = changed;
        assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(nt_fs::STATUS_DATA_ERROR));
        assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
        assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
        assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
        assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
        assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
        assert_retained_pre_capacity(MOUNT, manifest(), true);
    }
}

#[test]
fn capacity_retry_admits_same_mount_monotonic_suffix_with_original_checkpoint() {
    retain_capacity_refusal();
    let extended = Manifest { high_water_serial: 8, high_water_end_lba: 21, ..manifest() };
    *OBSERVED_MANIFEST.lock().unwrap() = extended;
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    let Some(Work::AdmissionPending { prepared: Some(checkpoint), manifest: observed, mount: MOUNT, .. }) =
        (unsafe { &*core::ptr::addr_of!(WORK) }) else {
        panic!("header refusal must retain updated manifest and original checkpoint");
    };
    assert_eq!(*observed, extended);
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image, CHECKPOINT_IMAGE);
}

#[test]
fn a_contradictory_capacity_refusal_cannot_lose_the_prepared_checkpoint() {
    reset();
    CAPACITY_STATUS.store(nt_fs::STATUS_DATA_ERROR, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_retained_pre_capacity(MOUNT, manifest(), true);
}
#[test]
fn capacity_refusal_uses_completion_clock_for_the_retained_retry() {
    reset();
    let start = NOW_100NS.load(Ordering::Acquire);
    CAPACITY_ELAPSED_100NS.store(20_000_000, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_retained_pre_capacity(MOUNT, manifest(), false);
    let completion = NOW_100NS.load(Ordering::Acquire);
    assert_eq!(completion, start + 20_000_000);
    assert_eq!(pre_capacity_fold_retry_deadline(), Some(completion + CAPACITY_RETRY_100NS));
    // A wake at the old pre-attempt deadline must not reacquire the lease.
    NOW_100NS.store(start + CAPACITY_RETRY_100NS, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(LEASE_ACQUIRES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
}

#[test]
fn capacity_retry_leaves_exact_owner_and_deadline_while_cm_is_busy() {
    retain_capacity_refusal();
    let deadline = pre_capacity_fold_retry_deadline().unwrap();
    CM_IDLE.store(false, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_retained_pre_capacity(MOUNT, manifest(), false);
    assert_eq!(pre_capacity_fold_retry_deadline(), Some(deadline));
    assert_eq!(LEASE_ACQUIRES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    CM_IDLE.store(true, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_no_pre_capacity_owner();
}

#[test]
fn retained_batch_refusal_defers_capacity_without_losing_checkpoint() {
    retain_capacity_refusal();
    BATCH_DRAIN_STATUS.store(nt_fs::STATUS_INSUFFICIENT_RESOURCES, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(nt_fs::STATUS_INSUFFICIENT_RESOURCES));
    assert_retained_pre_capacity(MOUNT, manifest(), false);
    let owner = unsafe { (&*core::ptr::addr_of!(PRE_CAPACITY_FOLD)).as_ref().unwrap() };
    assert!(matches!(&owner.phase, PreCapacityPhase::Waiting {
        last_status: Some(nt_fs::STATUS_INSUFFICIENT_RESOURCES), .. }));
    assert!(!WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire));
    assert_eq!(LEASE_ACQUIRES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    BATCH_DRAIN_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_no_pre_capacity_owner();
}

#[test]
fn capacity_retry_refuses_changed_cm_mount_generation_before_any_effect() {
    retain_capacity_refusal();
    LIVE_CONFIG_MANAGER_SYSTEM_GENERATION.store(CM_GENERATION + 1, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_retained_pre_capacity(MOUNT, manifest(), true);
}

#[test]
fn clean_non_system_suffix_retries_capacity_without_inventing_a_checkpoint_token() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CM_CLEAN.store(true, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_no_pre_capacity_owner();
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), 0);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(200_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 2);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    assert!(matches!(unsafe { &*core::ptr::addr_of!(WORK) },
        Some(Work::AdmissionPending { prepared: None, mount: MOUNT, .. })));
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 2);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 2);
    assert_no_pre_capacity_owner();
}

#[test]
fn a_fold_that_got_no_memory_prepares_nothing_until_its_time() {
    reset();
    let now = NOW_100NS.load(Ordering::Acquire);
    NO_MEMORY_UNTIL_100NS.store(now + 1, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(nt_fs::STATUS_INSUFFICIENT_RESOURCES));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 0);
    NO_MEMORY_UNTIL_100NS.store(now, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
}

#[test]
fn clean_empty_wal_does_not_claim_capacity_or_enter_header() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CM_CLEAN.store(true, Ordering::Release);
    *OBSERVED_MANIFEST.lock().unwrap() = Manifest { high_water_serial: 3, ..manifest() };
    assert_eq!(unsafe { fold_system_wal_native(b"fixture") }, Ok(false));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_no_pre_capacity_owner();
}

#[test]
fn preentry_refusal_retains_cm_preparation_and_releases_only_the_unentered_lease() {
    reset();
    let status = unsafe { begin_recheck_with_prepared(Lease(MOUNT), Some(prepared()), manifest(), MOUNT, None, b"fixture") };
    assert_eq!(status, snapshot_storage::BUSY);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 1);
    assert!(matches!(unsafe { &*core::ptr::addr_of!(WORK) },
        Some(Work::AdmissionPending { prepared: Some(_), mount: MOUNT, .. })));
}
#[test]
fn proven_no_effect_recheck_abort_keeps_preparation_for_timer_retry() {
    reset();
    unsafe { WORK = Some(Work::Rechecking { id: 7, prepared: Some(prepared()),
        manifest: manifest(), mount: MOUNT, started_ticks: 1,
        start_after_print: true, trace: false, trigger: b"fixture" }); }
    assert_eq!(failed_recheck(0xc000_00a3), Err(snapshot_storage::BUSY));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert!(matches!(unsafe { &*core::ptr::addr_of!(WORK) },
        Some(Work::AdmissionPending { prepared: Some(_), mount: MOUNT, .. })));
}
#[test]
fn failed_timer_reacquire_retains_preparation_without_claiming_a_lease() {
    reset();
    unsafe { WORK = Some(Work::Rechecking { id: 7, prepared: Some(prepared()),
        manifest: manifest(), mount: MOUNT, started_ticks: 1,
        start_after_print: true, trace: false, trigger: b"fixture" }); }
    assert_eq!(failed_recheck(nt_fs::STATUS_DEVICE_NOT_READY), Err(snapshot_storage::BUSY));
    NOW_100NS.store(200_000_000, Ordering::Release);
    ACQUIRE_STATUS.store(nt_fs::STATUS_DEVICE_NOT_READY, Ordering::Release);
    assert_eq!(unsafe { retry_pending_admission() }, Err(nt_fs::STATUS_DEVICE_NOT_READY));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(FAILURE_STATUS.load(Ordering::Acquire), nt_fs::STATUS_DEVICE_NOT_READY);
    assert!(!FAILURE_LEASE.load(Ordering::Acquire));
    let work = unsafe { &*core::ptr::addr_of!(WORK) };
    let Some(Work::Stalled(StalledState::Admission { _lease: None,
        _prepared: Some(_), _mount: MOUNT, _source_recheck_id: Some(7),
        receipt, .. })) = work else { panic!("retry must retain admission failure"); };
    assert_eq!(receipt.stage, b"retry-acquire");
    assert_eq!(receipt.status, nt_fs::STATUS_DEVICE_NOT_READY);
}
#[test]
fn failed_cached_fence_retains_exact_lease_and_preparation() {
    reset();
    unsafe { WORK = Some(Work::Rechecking { id: 7, prepared: Some(prepared()),
        manifest: manifest(), mount: MOUNT, started_ticks: 1,
        start_after_print: true, trace: false, trigger: b"fixture" }); }
    assert_eq!(failed_recheck(nt_fs::STATUS_DEVICE_NOT_READY), Err(snapshot_storage::BUSY));
    NOW_100NS.store(200_000_000, Ordering::Release);
    CACHED_STATUS.store(nt_fs::STATUS_DEVICE_NOT_READY, Ordering::Release);
    assert_eq!(unsafe { retry_pending_admission() }, Err(nt_fs::STATUS_DEVICE_NOT_READY));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(FAILURE_STATUS.load(Ordering::Acquire), nt_fs::STATUS_DEVICE_NOT_READY);
    assert!(FAILURE_LEASE.load(Ordering::Acquire));
    let work = unsafe { &*core::ptr::addr_of!(WORK) };
    let Some(Work::Stalled(StalledState::Admission { _lease: Some(_),
        _prepared: Some(_), _mount: MOUNT, _source_recheck_id: Some(7),
        receipt, .. })) = work else { panic!("cached fence must retain lease and preparation"); };
    assert_eq!(receipt.stage, b"retry-cached-manifest");
    assert_eq!(receipt.status, nt_fs::STATUS_DEVICE_NOT_READY);
}
#[test]
fn contradictory_preentry_refusal_stalls_with_both_owners_retained() {
    reset();
    BEGIN_STATUS.store(nt_fs::STATUS_DATA_ERROR, Ordering::Release);
    let status = unsafe { begin_recheck_with_prepared(Lease(MOUNT), Some(prepared()), manifest(), MOUNT, None, b"fixture") };
    assert_eq!(status, nt_fs::STATUS_DATA_ERROR);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 0);
    assert!(matches!(unsafe { &*core::ptr::addr_of!(WORK) },
        Some(Work::Stalled(StalledState::Admission { _prepared: Some(_),
            _lease: Some(_), _mount: MOUNT, .. }))));
}
#[test]
fn uncertain_recheck_error_cannot_release_the_cm_preparation() {
    reset();
    NO_EFFECT_ABORT.store(false, Ordering::Release);
    unsafe { WORK = Some(Work::Rechecking { id: 7, prepared: Some(prepared()),
        manifest: manifest(), mount: MOUNT, started_ticks: 1,
        start_after_print: true, trace: false, trigger: b"fixture" }); }
    assert_eq!(failed_recheck(nt_fs::STATUS_DATA_ERROR), Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert!(matches!(unsafe { &*core::ptr::addr_of!(WORK) },
        Some(Work::Rechecking { prepared: Some(_), mount: MOUNT, .. })));
}
#[test]
fn same_wal_serial_cannot_change_its_exact_end_lba() {
    let original = manifest();
    assert!(!manifest_contradiction(original, original));
    let mut changed = original;
    changed.high_water_end_lba += 1;
    assert!(manifest_contradiction(changed, original));
    changed.high_water_serial += 1;
    assert!(!manifest_contradiction(changed, original),
        "a verified later serial may extend the WAL while CM excludes new SYSTEM writes");
}
"#;

#[test]
fn service_timer_preserves_the_retained_fold_owner_and_its_deadline() {
    fixture::run("service-timer", 2, SERVICE_CASES);
}

const SERVICE_CASES: &str = r#"
fn retain_from_explicit_fold_without_dirty_cadence() -> u64 {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"required-checkpoint") }, Err(snapshot_storage::BUSY));
    assert_eq!(SYSTEM_WAL_FIRST_DIRTY_100NS.load(Ordering::Acquire), 0);
    let deadline = pre_capacity_fold_retry_deadline().unwrap();
    assert_eq!(system_wal_fold_next_deadline(), Some(deadline));
    assert!(system_wal_fold_retry_pending());
    assert!(SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire));
    assert!(!SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire));
    assert_eq!(TIMER_REARMS.load(Ordering::Acquire), 1);
    deadline
}

fn assert_no_attempt_after_explicit_refusal(deadline: u64) {
    assert_retained_pre_capacity(MOUNT, manifest(), false);
    assert_eq!(system_wal_fold_next_deadline(), Some(deadline));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(LEASE_ACQUIRES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(TIMER_REARMS.load(Ordering::Acquire), 1);
}

#[test]
fn ordinary_finalization_before_owner_deadline_does_not_enter_or_rearm() {
    let deadline = retain_from_explicit_fold_without_dirty_cadence();
    NOW_100NS.store(deadline - 1, Ordering::Release);
    assert_eq!(record_due_system_wal_fold(deadline - 1), 0);
    assert_eq!(maybe_fold_system_wal(), Ok(()));
    assert_no_attempt_after_explicit_refusal(deadline);
}

#[test]
fn due_finalization_with_busy_cm_preserves_owner_deadline_and_does_no_work() {
    let deadline = retain_from_explicit_fold_without_dirty_cadence();
    NOW_100NS.store(deadline, Ordering::Release);
    CM_IDLE.store(false, Ordering::Release);
    assert_eq!(maybe_fold_system_wal(), Ok(()));
    assert_no_attempt_after_explicit_refusal(deadline);
}

#[test]
fn due_finalization_with_owned_volume_preserves_owner_deadline_and_does_no_work() {
    let deadline = retain_from_explicit_fold_without_dirty_cadence();
    NOW_100NS.store(deadline, Ordering::Release);
    VOLUME_OWNED.store(true, Ordering::Release);
    assert_eq!(maybe_fold_system_wal(), Ok(()));
    assert_no_attempt_after_explicit_refusal(deadline);
}

#[test]
fn due_timer_redrives_exact_preparation_even_without_dirty_cadence() {
    let deadline = retain_from_explicit_fold_without_dirty_cadence();
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(deadline, Ordering::Release);
    assert_eq!(record_due_system_wal_fold(deadline), 1);
    assert!(system_wal_fold_work_pending());
    assert_eq!(service_due_system_wal_fold(), Ok(false));
    assert!(!SYSTEM_WAL_FOLD_RUNNING.load(Ordering::Acquire));
    assert!(!SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire));
    assert_no_pre_capacity_owner();
    assert!(system_wal_fold_retry_pending(), "admitted header retries still veto quiescence");
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    let Some(Work::AdmissionPending { prepared: Some(checkpoint), mount: MOUNT,
        manifest: admitted, trigger, .. }) = (unsafe { &*core::ptr::addr_of!(WORK) }) else {
        panic!("the actual due timer must enter native header admission");
    };
    assert_eq!(*admitted, manifest());
    assert_eq!(*trigger, b"required-checkpoint", "a timer retry must not relabel the original owner");
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image.as_slice(), CHECKPOINT_IMAGE);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(TIMER_REARMS.load(Ordering::Acquire), 2);
}

#[test]
fn timer_refusal_keeps_completion_clock_deadline_and_rearms_once() {
    let due = retain_from_explicit_fold_without_dirty_cadence();
    NOW_100NS.store(due, Ordering::Release);
    CAPACITY_ELAPSED_100NS.store(20_000_000, Ordering::Release);
    assert_eq!(record_due_system_wal_fold(due), 1);
    assert_eq!(service_due_system_wal_fold(), Ok(false));
    let completion = due + 20_000_000;
    let retry = completion + CAPACITY_RETRY_100NS;
    assert_eq!(NOW_100NS.load(Ordering::Acquire), completion);
    assert_eq!(pre_capacity_fold_retry_deadline(), Some(retry));
    assert_eq!(system_wal_fold_next_deadline(), Some(retry));
    assert_retained_pre_capacity(MOUNT, manifest(), false);
    assert_eq!(TIMER_REARMS.load(Ordering::Acquire), 2,
        "only the exact retained owner publishes and rearms its new deadline");
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 0);
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert!(!SYSTEM_WAL_FOLD_RUNNING.load(Ordering::Acquire));
    assert!(!SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire));
    NOW_100NS.store(due + SYSTEM_WAL_FOLD_RETRY_INTERVAL_100NS, Ordering::Release);
    assert_eq!(record_due_system_wal_fold(NOW_100NS.load(Ordering::Acquire)), 0);
    assert_eq!(maybe_fold_system_wal(), Ok(()));
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(TIMER_REARMS.load(Ordering::Acquire), 2);
}

#[test]
fn ordinary_no_dirty_epoch_retires_stale_timer_demand_without_a_fold_ack() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    let due = NOW_100NS.load(Ordering::Acquire);
    note_system_wal_fold_retry(due);
    assert_eq!(system_wal_fold_next_deadline(), Some(due));
    assert_eq!(record_due_system_wal_fold(due), 1);
    assert_eq!(service_due_system_wal_fold(), Ok(true));
    assert_no_pre_capacity_owner();
    assert!(!system_wal_fold_retry_pending());
    assert_eq!(system_wal_fold_next_deadline(), None);
    assert!(!SYSTEM_WAL_FOLD_DUE.load(Ordering::Acquire));
    assert!(!SYSTEM_WAL_FOLD_READY.load(Ordering::Acquire));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_ACQUIRES.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(TIMER_REARMS.load(Ordering::Acquire), 1);
}
"#;
