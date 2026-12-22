//! A restored SYSTEM WAL suffix can need a fold after CM mounts the replayed hive clean (#8).

#[path = "native_source_system_fold_fixture.rs.txt"]
mod fixture;

#[test]
fn restored_system_wal_can_fold_a_clean_composed_cm_generation() {
    fixture::run("restored-boot", 0, CASES);
    fixture::run("restored-native", 2, CASES);
}

const CASES: &str = r#"
fn reset_case(system_suffix: bool, fence_valid: bool, cm_dirty: bool) {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(system_suffix, Ordering::Release);
    CACHED_STATUS.store(if fence_valid { 0 } else { nt_fs::STATUS_DATA_ERROR }, Ordering::Release);
    CM_CLEAN.store(!cm_dirty, Ordering::Release);
}
fn admit() -> Result<bool, u32> {
    unsafe { fold_system_wal_if_dirty(b"fixture") }
}
fn assert_admitted_image(prepared: bool) {
    assert!(CAPACITY_FENCED.load(Ordering::Acquire));
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire),
        if prepared { CHECKPOINT_IMAGE.len() } else { 0 });
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), if prepared { CHECKPOINT_TOKEN } else { 0 });
    assert_no_pre_capacity_owner();
    if DEFAULT_ROUTE == 0 {
        assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
        let work = unsafe { (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().unwrap() };
        assert_eq!(work.prepared.is_some(), prepared);
    } else {
        assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
        let Some(Work::AdmissionPending { prepared: image, mount: MOUNT, .. }) =
            (unsafe { &*core::ptr::addr_of!(WORK) }) else {
            panic!("native admitted header owner must retain preparation");
        };
        assert_eq!(image.is_some(), prepared);
    }
}
#[test]
fn valid_replayed_system_suffix_with_clean_cm_can_enter_fold() {
    reset_case(true, true, false);
    assert_eq!(admit(), Err(snapshot_storage::BUSY),
        "admitted physical fold/header owner remains retained on the mock pending effect");
    assert_admitted_image(true);
    assert!(!WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire));
}
#[test]
fn bad_cached_fence_is_a_distinct_data_error() {
    reset_case(true, false, false);
    assert_eq!(admit(), Err(nt_fs::STATUS_DATA_ERROR));
    assert!(!CAPACITY_FENCED.load(Ordering::Acquire));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 0);
    assert!(WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire));
}
#[test]
fn non_system_wal_with_clean_cm_does_not_require_a_system_checkpoint() {
    reset_case(false, true, false);
    assert_eq!(admit(), Err(snapshot_storage::BUSY));
    assert_admitted_image(false);
}
#[test]
fn newly_dirty_cm_already_supplies_a_prepared_image() {
    reset_case(true, true, true);
    assert_eq!(admit(), Err(snapshot_storage::BUSY));
    assert_admitted_image(true);
}
"#;
