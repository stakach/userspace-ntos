//! Boot SYSTEM fold retains CM preparation before admitting effects and across cutover.

#[path = "native_source_system_fold_fixture.rs.txt"]
mod fixture;

#[test]
fn boot_fold_capacity_refusal_preserves_exact_checkpoint_until_retry() {
    fixture::run("boot", 0, CASES);
}

const CASES: &str = r#"
#[test]
fn successful_capacity_transfers_the_original_boot_checkpoint_to_effect_owner() {
    reset();
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    let work = unsafe { (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().unwrap() };
    assert_eq!(work.phase, Phase::Acknowledging);
}

#[test]
fn capacity_refusal_keeps_one_preparation_for_the_boot_fold_retry() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);

    NOW_100NS.store(200_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);

    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 3);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);

    // Retry the exact ACK instead of preparing or committing the image again.
    NOW_100NS.store(400_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 3);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
}

fn retain_boot_capacity_refusal() {
    reset();
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(LEASE_DROPS.load(Ordering::Acquire), 1);
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(200_000_000, Ordering::Release);
}

fn assert_boot_no_effect_checkpoint_retained() {
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
}

#[test]
fn boot_capacity_retry_refuses_changed_mount_and_wal_before_any_effect() {
    retain_boot_capacity_refusal();
    CURRENT_MOUNT.store(MOUNT + 1, Ordering::Release);
    assert!(unsafe { fold_system_wal_if_dirty(b"fixture") }.is_err());
    assert_boot_no_effect_checkpoint_retained();
    assert_retained_pre_capacity(MOUNT, manifest(), true);

    for changed in [
        Manifest { incarnation: 2, ..manifest() },
        Manifest { base_serial: 4, ..manifest() },
        Manifest { high_water_serial: 6, ..manifest() },
        Manifest { high_water_end_lba: 19, ..manifest() },
        Manifest { high_water_end_lba: 21, ..manifest() },
    ] {
        retain_boot_capacity_refusal();
        *OBSERVED_MANIFEST.lock().unwrap() = changed;
        assert!(unsafe { fold_system_wal_if_dirty(b"fixture") }.is_err());
        assert_boot_no_effect_checkpoint_retained();
        assert_retained_pre_capacity(MOUNT, manifest(), true);
    }
}

#[test]
fn boot_capacity_owner_transfers_exact_checkpoint_after_mount_route_cutover() {
    retain_boot_capacity_refusal();
    assert_retained_pre_capacity(MOUNT, manifest(), false);
    CURRENT_ROUTE.store(1, Ordering::Release);
    assert!(unsafe { fold_system_wal_if_dirty(b"fixture") }.is_err());
    assert_boot_no_effect_checkpoint_retained();
    assert_retained_pre_capacity(MOUNT, manifest(), false);

    CURRENT_ROUTE.store(2, Ordering::Release);
    NOW_100NS.store(300_000_000, Ordering::Release);
    let extended = Manifest { high_water_serial: 8, high_water_end_lba: 21, ..manifest() };
    *OBSERVED_MANIFEST.lock().unwrap() = extended;
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), CHECKPOINT_IMAGE.len());
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 1);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_no_pre_capacity_owner();
    assert!(unsafe { (&*core::ptr::addr_of!(FOLD_WORK)).is_none() });
    let Some(Work::AdmissionPending { prepared: Some(checkpoint), manifest: observed, mount: MOUNT, .. }) =
        (unsafe { &*core::ptr::addr_of!(WORK) }) else {
        panic!("actual native header admission must own the boot checkpoint");
    };
    assert_eq!(*observed, extended);
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image.as_slice(), CHECKPOINT_IMAGE);

    NOW_100NS.store(400_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(HEADER_BEGINS.load(Ordering::Acquire), 2);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
}

#[test]
fn boot_capacity_owner_preserves_checkpoint_if_taken_manifest_contradicts_read() {
    reset();
    *TAKEN_MANIFEST.lock().unwrap() = Some(Manifest { incarnation: 2, ..manifest() });
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert!(WRITABLE_FS_SNAPSHOT_MOUNT_BLOCKED.load(Ordering::Acquire));
    assert_no_pre_capacity_owner();
    let work = unsafe { (&*core::ptr::addr_of!(FOLD_WORK)).as_ref().unwrap() };
    assert_eq!(work.phase, Phase::Failed);
    assert!(work.old_continuation.is_some() && work.old_pair.is_some());
    let checkpoint = work.prepared.as_ref().unwrap();
    assert_eq!(checkpoint.transfer_token, CHECKPOINT_TOKEN);
    assert_eq!(checkpoint.image.as_slice(), CHECKPOINT_IMAGE);
}

#[test]
fn clean_non_system_boot_suffix_retries_capacity_without_checkpoint_or_ack() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CM_CLEAN.store(true, Ordering::Release);
    CAPACITY_STATUS.store(snapshot_storage::BUSY, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_no_pre_capacity_owner();
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_eq!(CAPACITY_IMAGE_LEN.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    CAPACITY_STATUS.store(0, Ordering::Release);
    NOW_100NS.store(200_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 2);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 1);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(INSTALL_ATTEMPTS.load(Ordering::Acquire), 1);
    assert_no_pre_capacity_owner();
    NOW_100NS.store(300_000_000, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(snapshot_storage::BUSY));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 2);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 2);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 1);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(INSTALL_ATTEMPTS.load(Ordering::Acquire), 2);
}

#[test]
fn clean_empty_boot_wal_does_not_begin_capacity_or_disk_effect() {
    reset();
    SYSTEM_WAL_FOLD_REQUIRED.store(false, Ordering::Release);
    CM_CLEAN.store(true, Ordering::Release);
    *OBSERVED_MANIFEST.lock().unwrap() = Manifest { high_water_serial: 3, ..manifest() };
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Ok(false));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), 0);
    assert_eq!(CAPACITY_ATTEMPTS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_no_pre_capacity_owner();
}

#[test]
fn contradictory_capacity_refusal_does_not_discard_the_boot_checkpoint() {
    reset();
    CAPACITY_STATUS.store(nt_fs::STATUS_DATA_ERROR, Ordering::Release);
    assert_eq!(unsafe { fold_system_wal_if_dirty(b"fixture") }, Err(nt_fs::STATUS_DATA_ERROR));
    assert_eq!(CM_PREPARES.load(Ordering::Acquire), 1);
    assert_eq!(CM_TOKEN.load(Ordering::Acquire), CHECKPOINT_TOKEN);
    assert_eq!(PREPARED_DROPS.load(Ordering::Acquire), 0);
    assert_eq!(WAL_TAKES.load(Ordering::Acquire), 0);
    assert_eq!(PHYSICAL_FOLDS.load(Ordering::Acquire), 0);
    assert_eq!(ACK_ATTEMPTS.load(Ordering::Acquire), 0);
}
"#;
