use crate::snapshot_test_device::CachedDisk;
use crate::{
    publish_anchored_hive_child, publish_anchored_hive_delete_key, publish_anchored_hive_last_write_time,
    publish_anchored_hive_rename_key, publish_anchored_hive_restore_key,
    publish_anchored_hive_delete_value, publish_anchored_hive_security,
    publish_anchored_hive_value, AnchoredWalPublication, AsyncSnapshotHeaderRecheck,
    AsyncSnapshotIoKind, AsyncWalSnapshotAnchorUpdate, HiveLogWalPayload, OwnedBoundedBlockRange,
    RegistryWal, SnapshotBlockDevice, SnapshotBlockStore, WalSnapshotAnchorUpdate,
    WalSnapshotManifest, HiveWalPublicationError,
};
use nt_hive_core::{Hive, HiveKind, MutableHiveSet, RegistryValueType};

const LOG: &str = r"\Registry\User\Retained.LOG";
const SECURITY_LOG: &str = r"\Registry\Machine\Security.LOG";

fn anchored_payload(payload: alloc::vec::Vec<u8>) -> (CachedDisk, AnchoredWalPublication) {
    let store = SnapshotBlockStore::new(0, 16);
    let mut disk = CachedDisk::with_sectors(32);
    let manifest = WalSnapshotManifest { incarnation: 77, base_serial: 0,
        high_water_serial: 0, high_water_end_lba: 0 };
    store.commit_next_with_wal_manifest(&mut disk, b"old", manifest).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, b"new", manifest).unwrap();
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    let mut recheck = AsyncSnapshotHeaderRecheck::new(store, pair, 512, 32).ok().unwrap();
    while let Some(request) = recheck.enter_next().unwrap() {
        let mut sector = [0; 512];
        disk.read_sector(request.lba, &mut sector).unwrap();
        recheck.complete_read(request, &sector).unwrap();
    }
    let range = OwnedBoundedBlockRange::new(disk, 16, 16).ok().unwrap();
    let mut wal = RegistryWal::recover(range, 77).unwrap();
    wal.begin(payload).unwrap();
    wal.prepare().unwrap();
    wal.commit().unwrap();
    let verified = wal.into_verified_device().unwrap().into_full_device();
    let mut update = AsyncWalSnapshotAnchorUpdate::admit_verified_wal_pair(
        store, verified, unsafe { recheck.finish_proven() }.ok().unwrap()).ok().unwrap();
    while let Some(request) = update.enter_next().unwrap() {
        match request.kind {
            AsyncSnapshotIoKind::Write => {
                let bytes = update.write_bytes(request).unwrap().to_vec();
                update.device_for_test().write_sector(request.lba, &bytes).unwrap();
            }
            AsyncSnapshotIoKind::Flush => update.device_for_test().flush().unwrap(),
            AsyncSnapshotIoKind::Read => unreachable!(),
        }
        unsafe { update.complete(request, true) }.unwrap();
    }
    update.into_anchored_publication().ok().unwrap()
}

#[test]
fn boot_anchor_mints_new_hive_record_only_after_both_durable_headers() {
    let store = SnapshotBlockStore::new(0, 16);
    let mut disk = CachedDisk::with_sectors(32);
    let manifest = WalSnapshotManifest { incarnation: 77, base_serial: 0,
        high_water_serial: 0, high_water_end_lba: 0 };
    store.commit_next_with_wal_manifest(&mut disk, b"old", manifest).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, b"new", manifest).unwrap();
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 16, 16).ok().unwrap();
    let mut wal = RegistryWal::recover(range, 77).unwrap();
    let payload = alloc::vec![0x5a; 600];
    wal.begin(payload.clone()).unwrap();
    wal.prepare().unwrap();
    wal.commit().unwrap();
    let verified = wal.into_verified_device().unwrap().into_full_device();
    let mut update = WalSnapshotAnchorUpdate::admit_verified_wal_pair(store, verified, pair)
        .ok().unwrap();
    update.advance().unwrap();
    let (mut disk, receipt) = update.into_anchored_publication().ok().unwrap();
    assert_eq!(receipt.payload(), payload);
    let (continuation, pair, _) = receipt.into_parts();
    assert_eq!(continuation.anchor(), pair.anchor());
    disk.power_cut();
    assert_eq!(store.read_latest_wal(&mut disk).unwrap().unwrap().anchor, pair.anchor());
}

#[test]
fn failed_second_header_flush_cannot_mint_hive_publication() {
    let store = SnapshotBlockStore::new(0, 16);
    let mut disk = CachedDisk::with_sectors(32);
    let manifest = WalSnapshotManifest { incarnation: 77, base_serial: 0,
        high_water_serial: 0, high_water_end_lba: 0 };
    store.commit_next_with_wal_manifest(&mut disk, b"old", manifest).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, b"new", manifest).unwrap();
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 16, 16).ok().unwrap();
    let mut wal = RegistryWal::recover(range, 77).unwrap();
    wal.begin(alloc::vec![0x5a; 600]).unwrap();
    wal.prepare().unwrap();
    wal.commit().unwrap();
    let verified = wal.into_verified_device().unwrap().into_full_device();
    let mut update = WalSnapshotAnchorUpdate::admit_verified_wal_pair(store, verified, pair)
        .ok().unwrap();
    // The two barriers are write, flush, write, flush. A failed final flush may
    // have persisted the second header, so neither owner nor receipt can escape.
    let second_flush = update.device_for_test().events.len() + 3;
    update.device_for_test().fail_event = Some(second_flush);
    assert_eq!(update.advance(), Err(crate::SnapshotBlockStoreError::Io));
    let mut update = update.into_anchored_publication().err().unwrap();
    assert_eq!(update.device_for_test().events.last(), Some(&crate::snapshot_test_device::Event::Flush));
    core::mem::forget(update);
}

#[test]
fn exact_anchored_hive_record_publishes_reserved_value_once() {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Software);
    let key = hive.create_key("Target");
    hive.finish_clean_import();
    set.mount(r"\Registry\User\Retained", 7, hive).unwrap();
    let prepared = set.prepare_owned_set_value(
        7, key, "Target", "Value", RegistryValueType::Binary, alloc::vec![2]).unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (_disk, receipt) = anchored_payload(payload);
    assert_eq!(set.hive(7).unwrap().query_value(key, "Value"), None);
    let (_value, continuation, pair) = publish_anchored_hive_value(
        &mut set, prepared, receipt, 9, 0, LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    assert_eq!(set.hive(7).unwrap().query_value(key, "Value"),
        Some((RegistryValueType::Binary, &[2][..])));
}

#[test]
fn foreign_log_identity_retains_owner_and_cannot_publish() {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Software);
    let key = hive.create_key("Target");
    hive.finish_clean_import();
    set.mount(r"\Registry\User\Retained", 7, hive).unwrap();
    let prepared = set.prepare_owned_set_value(
        7, key, "Target", "Value", RegistryValueType::Binary, alloc::vec![2]).unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 10, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (_, prepared, receipt) = publish_anchored_hive_value(
        &mut set, prepared, receipt, 9, 0, LOG).err().unwrap();
    assert_eq!(set.hive(7).unwrap().query_value(key, "Value"), None);
    assert!(set.release_unentered_owned_set_value(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

#[test]
fn exact_anchored_security_child_replays_only_after_publication() {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Security);
    let root = hive.root();
    hive.finish_clean_import();
    set.mount(r"\Registry\Machine\Security", 7, hive).unwrap();
    let prepared = set.prepare_owned_create_child(
        7, root, "", "Policy", None, alloc::vec![1, 2, 3]).unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: SECURITY_LOG, record: prepared.record(),
    }).unwrap();
    let (_disk, receipt) = anchored_payload(payload);
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Policy"), None);
    let (child, continuation, pair) = publish_anchored_hive_child(
        &mut set, prepared, receipt, 9, 0, SECURITY_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Policy"), Some(child));
}

#[test]
fn foreign_anchored_child_record_keeps_original_hive_owner_pinned() {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Security);
    let root = hive.root();
    hive.finish_clean_import();
    set.mount(r"\Registry\Machine\Security", 7, hive).unwrap();
    let prepared = set.prepare_owned_create_child(
        7, root, "", "Policy", None, alloc::vec![1, 2, 3]).unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 10, expected_log_len: 0, path: SECURITY_LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (_, prepared, receipt) = publish_anchored_hive_child(
        &mut set, prepared, receipt, 9, 0, SECURITY_LOG).err().unwrap();
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Policy"), None);
    assert!(set.release_unentered_owned_create_child(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

#[test]
fn exact_anchored_security_repair_publishes_after_durable_record() {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Security);
    let policy = hive.create_key("Policy");
    hive.finish_clean_import();
    set.mount(r"\Registry\Machine\Security", 7, hive).unwrap();
    let prepared = set.prepare_owned_set_key_security(
        7, policy, "Policy", alloc::vec![1, 2, 3]).unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: SECURITY_LOG, record: prepared.record(),
    }).unwrap();
    let (_disk, receipt) = anchored_payload(payload);
    assert_eq!(set.hive(7).unwrap().key_security_descriptor(policy), None);
    let (continuation, pair) = publish_anchored_hive_security(
        &mut set, prepared, receipt, 9, 0, SECURITY_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    assert_eq!(set.hive(7).unwrap().key_security_descriptor(policy), Some(&[1, 2, 3][..]));
}

#[test]
fn foreign_anchored_security_record_keeps_descriptor_unpublished() {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Security);
    let policy = hive.create_key("Policy");
    hive.finish_clean_import();
    set.mount(r"\Registry\Machine\Security", 7, hive).unwrap();
    let prepared = set.prepare_owned_set_key_security(
        7, policy, "Policy", alloc::vec![1, 2, 3]).unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 10, expected_log_len: 0, path: SECURITY_LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (_, prepared, receipt) = publish_anchored_hive_security(
        &mut set, prepared, receipt, 9, 0, SECURITY_LOG).err().unwrap();
    assert_eq!(set.hive(7).unwrap().key_security_descriptor(policy), None);
    assert!(set.release_unentered_owned_set_key_security(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

fn mounted_leaf_for_deletion() -> (MutableHiveSet, nt_hive_core::CellId, nt_hive_core::CellId) {
    let mut set = MutableHiveSet::new();
    let mut hive = Hive::new(HiveKind::Software);
    let root = hive.root();
    let leaf = hive.create_key("Leaf");
    assert!(hive.set_value(leaf, "Obsolete", RegistryValueType::Binary, alloc::vec![4]));
    hive.finish_clean_import();
    set.mount(r"\Registry\User\Retained", 7, hive).unwrap();
    (set, root, leaf)
}

#[test]
fn exact_anchor_publishes_delete_value_only_after_paired_headers() {
    let (mut set, _, leaf) = mounted_leaf_for_deletion();
    let prepared = set.prepare_owned_delete_value(7, leaf, "Leaf", "Obsolete").unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (_disk, receipt) = anchored_payload(payload);
    assert!(set.hive(7).unwrap().query_value(leaf, "Obsolete").is_some());
    let (continuation, pair) = publish_anchored_hive_delete_value(
        &mut set, prepared, receipt, 9, 0, LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    assert_eq!(set.hive(7).unwrap().query_value(leaf, "Obsolete"), None);
}

#[test]
fn wrong_delete_value_payload_retains_both_move_only_owners() {
    let (mut set, _, leaf) = mounted_leaf_for_deletion();
    let prepared = set.prepare_owned_delete_value(7, leaf, "Leaf", "Obsolete").unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 10, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (error, prepared, receipt) = publish_anchored_hive_delete_value(
        &mut set, prepared, receipt, 9, 0, LOG).err().unwrap();
    assert_eq!(error, HiveWalPublicationError::WrongPayload);
    assert!(set.hive(7).unwrap().query_value(leaf, "Obsolete").is_some());
    assert!(set.release_unentered_owned_delete_value(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

#[test]
fn wrong_delete_value_hive_retains_both_move_only_owners() {
    let (mut set, _, leaf) = mounted_leaf_for_deletion();
    let mut other = MutableHiveSet::new();
    let prepared = set.prepare_owned_delete_value(7, leaf, "Leaf", "Obsolete").unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (error, prepared, receipt) = publish_anchored_hive_delete_value(
        &mut other, prepared, receipt, 9, 0, LOG).err().unwrap();
    assert_eq!(error, HiveWalPublicationError::WrongHiveOwner);
    assert!(set.hive(7).unwrap().query_value(leaf, "Obsolete").is_some());
    assert!(set.release_unentered_owned_delete_value(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

#[test]
fn exact_anchor_publishes_delete_key_and_its_values_only_after_paired_headers() {
    let (mut set, root, leaf) = mounted_leaf_for_deletion();
    let prepared = set.prepare_owned_delete_key(7, leaf, "Leaf").unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (_disk, receipt) = anchored_payload(payload);
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Leaf"), Some(leaf));
    let (continuation, pair) = publish_anchored_hive_delete_key(
        &mut set, prepared, receipt, 9, 0, LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Leaf"), None);
    assert_eq!(set.hive(7).unwrap().query_value(leaf, "Obsolete"), None);
}

#[test]
fn wrong_delete_key_payload_retains_both_move_only_owners() {
    let (mut set, root, leaf) = mounted_leaf_for_deletion();
    let prepared = set.prepare_owned_delete_key(7, leaf, "Leaf").unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 10, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (error, prepared, receipt) = publish_anchored_hive_delete_key(
        &mut set, prepared, receipt, 9, 0, LOG).err().unwrap();
    assert_eq!(error, HiveWalPublicationError::WrongPayload);
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Leaf"), Some(leaf));
    assert!(set.release_unentered_owned_delete_key(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

#[test]
fn wrong_delete_key_hive_retains_both_move_only_owners() {
    let (mut set, root, leaf) = mounted_leaf_for_deletion();
    let mut other = MutableHiveSet::new();
    let prepared = set.prepare_owned_delete_key(7, leaf, "Leaf").unwrap();
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id: 9, expected_log_len: 0, path: LOG, record: prepared.record(),
    }).unwrap();
    let (disk, receipt) = anchored_payload(payload);
    let (error, prepared, receipt) = publish_anchored_hive_delete_key(
        &mut other, prepared, receipt, 9, 0, LOG).err().unwrap();
    assert_eq!(error, HiveWalPublicationError::WrongHiveOwner);
    assert_eq!(set.hive(7).unwrap().open_subkey(root, "Leaf"), Some(leaf));
    assert!(set.release_unentered_owned_delete_key(prepared).is_err());
    assert!(set.hive_mut(7).is_none());
    core::mem::forget(receipt);
    core::mem::forget(disk);
}

// #422: Explorer deletes each RunOnce value, and iernonce each RunOnceEx section, before running
// it. A deletion anchored in the WAL must still be absent after the volume is reloaded and the
// hive log is replayed over the installed hive.
const SOFTWARE_LOG: &str = r"\??\C:\Windows\System32\Config\SOFTWARE.LOG";
const RUN_ONCE: &str = r"Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_ONCE_EX: &str = r"Microsoft\Windows\CurrentVersion\RunOnceEx";
const FINALIZE: &str = r"Microsoft\Windows\CurrentVersion\RunOnceEx\Finalize";

fn installed_software() -> Hive {
    let mut hive = Hive::new(HiveKind::Software);
    let run_once = hive.create_key(RUN_ONCE);
    assert!(hive.set_value(run_once, "GuiRunOnce", RegistryValueType::Sz, alloc::vec![b'x', 0]));
    let finalize = hive.create_key(FINALIZE);
    assert!(hive.set_value(finalize, "1", RegistryValueType::Sz, alloc::vec![b'y', 0]));
    hive.finish_clean_import();
    hive
}

/// Anchor one prepared record, then fold it into the volume's hive log as boot recovery would.
fn anchor_into_volume(volume: &mut crate::FileSystem, log_len: &mut u64, record: &[u8])
    -> (CachedDisk, AnchoredWalPublication, u64, u64)
{
    let file_id = volume.existing_file_id(SOFTWARE_LOG).unwrap();
    let payload = HiveLogWalPayload { file_id, expected_log_len: *log_len, path: SOFTWARE_LOG, record };
    let (disk, receipt) = anchored_payload(crate::encode_hive_log_wal_payload(payload).unwrap());
    assert_eq!(volume.replay_hive_log_wal_payload(payload), Ok(crate::HiveLogWalReplay::Appended));
    let expected = *log_len;
    *log_len += record.len() as u64;
    (disk, receipt, file_id, expected)
}

#[test]
fn anchored_run_once_deletions_stay_deleted_after_volume_reload() {
    let mut set = MutableHiveSet::new();
    set.mount(r"\Registry\Machine\SOFTWARE", 2, installed_software()).unwrap();
    let mut volume = crate::FileSystem::new(crate::MemFs::new());
    assert!(volume.provision_file(SOFTWARE_LOG, b""));
    let mut log_len = 0;
    let (run_once, finalize) = {
        let hive = set.hive(2).unwrap();
        (hive.open_key(RUN_ONCE).unwrap(), hive.open_key(FINALIZE).unwrap())
    };

    let prepared = set.prepare_owned_delete_value(2, run_once, RUN_ONCE, "GuiRunOnce").unwrap();
    let (_disk, receipt, file_id, expected) =
        anchor_into_volume(&mut volume, &mut log_len, prepared.record());
    let (continuation, pair) =
        publish_anchored_hive_delete_value(&mut set, prepared, receipt, file_id, expected, SOFTWARE_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    let prepared = set.prepare_owned_delete_value(2, finalize, FINALIZE, "1").unwrap();
    let (_disk, receipt, file_id, expected) =
        anchor_into_volume(&mut volume, &mut log_len, prepared.record());
    let (continuation, pair) =
        publish_anchored_hive_delete_value(&mut set, prepared, receipt, file_id, expected, SOFTWARE_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    let prepared = set.prepare_owned_delete_key(2, finalize, FINALIZE).unwrap();
    let (_disk, receipt, file_id, expected) =
        anchor_into_volume(&mut volume, &mut log_len, prepared.record());
    let (continuation, pair) =
        publish_anchored_hive_delete_key(&mut set, prepared, receipt, file_id, expected, SOFTWARE_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());
    let live = set.hive(2).unwrap();
    assert_eq!(live.query_value(run_once, "GuiRunOnce"), None);
    assert_eq!(live.open_key(FINALIZE), None);

    // The next boot: restore the published volume and replay its log over the installed hive.
    let snapshot = volume.export_volume_snapshot().unwrap();
    let restored = crate::FileSystem::from_volume_snapshot(&snapshot).unwrap();
    let log = restored.file_bytes_owned(SOFTWARE_LOG).unwrap();
    let mut rebooted = installed_software();
    let base = rebooted.sequence;
    assert_eq!(nt_hive_core::try_replay_log(&mut rebooted, &log, base), Ok(base + 3));
    let run_once = rebooted.open_key(RUN_ONCE).expect("RunOnce key stays");
    assert_eq!(rebooted.query_value(run_once, "GuiRunOnce"), None);
    assert_eq!(rebooted.open_key(FINALIZE), None);
    assert!(rebooted.open_key(RUN_ONCE_EX).is_some());
}

fn anchor_named_log_record(
    store: SnapshotBlockStore,
    disk: CachedDisk,
    file_id: u64,
    expected_len: u64,
    record: &[u8],
) -> CachedDisk {
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id, expected_log_len: expected_len, path: SOFTWARE_LOG, record,
    }).unwrap();
    let mut disk = disk;
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let mut wal = RegistryWal::recover(range, 77).unwrap();
    wal.begin(payload).unwrap();
    wal.prepare().unwrap();
    wal.commit().unwrap();
    let verified = wal.into_verified_device().unwrap().into_full_device();
    let mut update = WalSnapshotAnchorUpdate::admit_verified_wal_pair(store, verified, pair)
        .ok().unwrap();
    update.advance().unwrap();
    let (disk, receipt) = update.into_anchored_publication().ok().unwrap();
    let _ = receipt.into_parts();
    disk
}

fn try_anchor_named_log_record_with_capacity(
    store: SnapshotBlockStore,
    mut disk: CachedDisk,
    file_id: u64,
    expected_len: u64,
    record: &[u8],
) -> (CachedDisk, Result<(), u32>) {
    let pair = store.verify_paired_volume_snapshot(&mut disk).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let wal = RegistryWal::recover(range, 77).unwrap();
    let (range, continuation) = wal.into_continuation().ok().unwrap();
    let disk = range.into_device();
    if let Err(status) = pair.check_named_hive_replay_capacity(&disk, &continuation, record.len()) {
        return (disk, Err(status));
    }
    let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
        file_id, expected_log_len: expected_len, path: SOFTWARE_LOG, record,
    }).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let mut wal = unsafe { RegistryWal::resume_from_continuation(range, continuation, pair.anchor()) }
        .ok().unwrap();
    wal.begin(payload).unwrap();
    wal.prepare().unwrap();
    wal.commit().unwrap();
    let verified = wal.into_verified_device().unwrap().into_full_device();
    let mut update = WalSnapshotAnchorUpdate::admit_verified_wal_pair(store, verified, pair)
        .ok().unwrap();
    update.advance().unwrap();
    let (disk, receipt) = update.into_anchored_publication().ok().unwrap();
    let _ = receipt.into_parts();
    (disk, Ok(()))
}

#[test]
fn named_hive_log_fold_and_next_wal_record_recover_from_durable_pair() {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(64);
    let mut volume = crate::FileSystem::new(crate::MemFs::new());
    assert!(volume.provision_file(SOFTWARE_LOG, b""));
    let file_id = volume.existing_file_id(SOFTWARE_LOG).unwrap();
    let snapshot_a = volume.export_volume_snapshot().unwrap();
    let manifest_a = WalSnapshotManifest { incarnation: 77, base_serial: 0,
        high_water_serial: 0, high_water_end_lba: 0 };
    store.commit_next_with_wal_manifest(&mut disk, &snapshot_a, manifest_a).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, &snapshot_a, manifest_a).unwrap();

    let first = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: r"\Registry\Machine\SOFTWARE\FoldFirst",
    }, 1);
    disk = anchor_named_log_record(store, disk, file_id, 0, &first);
    assert_eq!(volume.replay_hive_log_wal_payload(HiveLogWalPayload {
        file_id, expected_log_len: 0, path: SOFTWARE_LOG, record: &first,
    }), Ok(crate::HiveLogWalReplay::Appended));
    let snapshot_b = volume.export_volume_snapshot().unwrap();
    let old = store.current_wal_checkpoint_manifest(&mut disk).unwrap();
    assert_eq!((old.base_serial, old.high_water_serial), (0, 1));
    let folded = WalSnapshotManifest { base_serial: 1, ..old };

    // A failed first fold header leaves A and record N as the recoverable pair.
    disk.events.clear();
    disk.fail_event = Some(3);
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &snapshot_b, folded),
        Err(crate::SnapshotBlockStoreError::Io));
    disk.power_cut();
    let selected = store.read_latest_wal(&mut disk).unwrap().unwrap();
    assert_eq!(selected.snapshot.payload, snapshot_a);
    assert_eq!(selected.selected_base_serial, 0);
    assert_eq!(selected.anchor.serial, 1);

    // Cut after the first fold header: recovery accepts B only with its retired WAL
    // marker. A second header and CM acknowledgement have not yet licensed live reuse.
    store.commit_next_with_wal_manifest(&mut disk, &snapshot_b, folded).unwrap();
    disk.power_cut();
    let selected = store.read_latest_wal(&mut disk).unwrap().unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let wal = RegistryWal::recover(range, 77).unwrap();
    assert_eq!(selected.verify_recovered_wal(&wal), Ok(()));
    assert_eq!(selected.anchor.serial, 1);
    let mut disk = wal.into_device().unwrap().into_device();
    store.commit_next_with_wal_manifest(&mut disk, &snapshot_b, folded).unwrap();
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    assert_eq!(pair.anchor().serial, 1);

    let publication = crate::SnapshotPublicationState::new();
    let mut capture = publication.begin_fold_capture().unwrap();
    capture.captured(volume.change_mark());
    capture.publish().unwrap();
    let log = crate::AcknowledgedHiveLog {
        path: SOFTWARE_LOG, file_id, length: first.len() as u64,
    };
    let baseline = crate::HiveLogBaselineAuthority::AnchoredSuffix
        .after_durable_fold(&volume, log, publication.published_image());
    // The live volume moves on, and the record still follows the folded image.
    assert!(volume.provision_file(r"\??\C:\Windows\unrelated.txt", b"later"));
    publication.mark_dirty();
    assert_eq!(baseline.continues(&volume, log), Ok(true));
    let second = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: r"\Registry\Machine\SOFTWARE\FoldSecond",
    }, 2);
    disk = anchor_named_log_record(store, disk, file_id, first.len() as u64, &second);
    disk.power_cut();
    let selected = store.read_latest_wal(&mut disk).unwrap().unwrap();
    assert_eq!(selected.selected_base_serial, 1);
    assert_eq!(selected.anchor.serial, 2);
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let wal = RegistryWal::recover(range, 77).unwrap();
    assert_eq!(selected.verify_recovered_wal(&wal), Ok(()));
    let mut restored = crate::FileSystem::from_volume_snapshot(&selected.snapshot.payload).unwrap();
    for entry in &wal.records()[selected.selected_base_serial as usize..] {
        let crate::VolumeWalPayload::HiveLog(payload) =
            crate::decode_volume_wal_payload(&entry.payload).unwrap() else { panic!("named log") };
        assert_eq!(restored.replay_hive_log_wal_payload(payload),
            Ok(crate::HiveLogWalReplay::Appended));
    }
    assert_eq!(restored.file_bytes_owned(SOFTWARE_LOG).unwrap(),
        [first.as_slice(), second.as_slice()].concat());
}

#[test]
fn clean_folded_volume_recovers_later_anchored_suffix_from_either_snapshot() {
    const ORDINARY_FILE: &str = r"\??\C:\Windows\ordinary-checkpoint.bin";
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(64);
    let mut volume = crate::FileSystem::new(crate::MemFs::new());
    assert!(volume.provision_file(SOFTWARE_LOG, b""));
    let file_id = volume.existing_file_id(SOFTWARE_LOG).unwrap();
    let empty_manifest = WalSnapshotManifest {
        incarnation: 77, base_serial: 0, high_water_serial: 0, high_water_end_lba: 0,
    };
    let initial_image = volume.export_volume_snapshot().unwrap();
    store.commit_next_with_wal_manifest(&mut disk, &initial_image, empty_manifest).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, &initial_image, empty_manifest).unwrap();

    let first = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: "EarlierEdit",
    }, 1);
    disk = anchor_named_log_record(store, disk, file_id, 0, &first);
    assert_eq!(volume.replay_hive_log_wal_payload(HiveLogWalPayload {
        file_id, expected_log_len: 0, path: SOFTWARE_LOG, record: &first,
    }), Ok(crate::HiveLogWalReplay::Appended));
    assert!(volume.provision_file(ORDINARY_FILE, b"durable ordinary bytes"));
    let publication = crate::SnapshotPublicationState::new();
    publication.mark_dirty();
    let capture = publication.begin_fold_capture().unwrap();
    let folded_image = volume.export_volume_snapshot().unwrap();
    let manifest = store.current_wal_checkpoint_manifest(&mut disk).unwrap();
    assert_eq!((manifest.base_serial, manifest.high_water_serial), (0, 1));
    let folded = WalSnapshotManifest { base_serial: manifest.high_water_serial, ..manifest };
    let first_generation = store.commit_next_with_wal_manifest(&mut disk, &folded_image, folded).unwrap();
    let second_generation = store.commit_next_with_wal_manifest(&mut disk, &folded_image, folded).unwrap();
    assert_eq!(store.verify_paired_wal_snapshot(&mut disk).unwrap().anchor().serial, 1);
    capture.publish().unwrap();
    assert!(!publication.is_dirty());

    // A later acknowledged WAL edit does not owe a new ordinary volume image.
    let second = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: "LaterEdit",
    }, 2);
    disk = anchor_named_log_record(store, disk, file_id, first.len() as u64, &second);
    assert!(!publication.is_dirty());
    let manifest = store.current_wal_checkpoint_manifest(&mut disk).unwrap();
    assert_eq!((manifest.base_serial, manifest.high_water_serial), (1, 2));
    assert!(!manifest.ordinary_checkpoint_ready());
    let anchor = store.verify_paired_wal_snapshot(&mut disk).unwrap().anchor();
    assert_eq!(anchor.serial, 2);
    disk.power_cut();

    // Keep both durable header anchors intact, but make each slot's payload unusable in turn.
    // Each surviving image must contain the ordinary bytes and replay the very same WAL suffix.
    for (corrupt_payload, expected_generation) in [(None, second_generation),
        (Some(1), second_generation), (Some(17), first_generation)] {
        let mut reboot = CachedDisk::with_sectors(64);
        reboot.stable.copy_from_slice(&disk.stable);
        reboot.power_cut();
        if let Some(lba) = corrupt_payload {
            reboot.corrupt(lba);
        }
        let selected = store.read_latest_wal(&mut reboot).unwrap().unwrap();
        assert_eq!(selected.snapshot.generation, expected_generation);
        assert_eq!(selected.snapshot.payload, folded_image);
        assert_eq!(selected.selected_base_serial, 1);
        assert_eq!(selected.anchor, anchor);
        let range = OwnedBoundedBlockRange::new(reboot, 32, 32).ok().unwrap();
        let wal = RegistryWal::recover(range, 77).unwrap();
        assert_eq!(selected.verify_recovered_wal(&wal), Ok(()));
        let mut restored = crate::FileSystem::from_volume_snapshot(&selected.snapshot.payload).unwrap();
        assert_eq!(restored.file_bytes_owned(ORDINARY_FILE).as_deref(), Some(&b"durable ordinary bytes"[..]));
        let suffix = &wal.records()[selected.selected_base_serial as usize..];
        assert_eq!(suffix.len(), 1);
        let crate::VolumeWalPayload::HiveLog(payload) =
            crate::decode_volume_wal_payload(&suffix[0].payload).unwrap() else { panic!("named log") };
        assert_eq!(restored.replay_hive_log_wal_payload(payload), Ok(crate::HiveLogWalReplay::Appended));
        let log = restored.file_bytes_owned(SOFTWARE_LOG).unwrap();
        assert_eq!(log, [first.as_slice(), second.as_slice()].concat());
        let mut hive = Hive::new(HiveKind::Software);
        assert_eq!(nt_hive_core::try_replay_log_complete(&mut hive, &log, 0), Ok(2));
        assert!(hive.open_key("EarlierEdit").is_some());
        assert!(hive.open_key("LaterEdit").is_some());
    }
}

#[test]
fn anchored_hive_suffix_recovery_remains_within_durable_capacity_after_unpublished_shrink() {
    const ORDINARY_FILE: &str = r"\??\C:\Windows\ordinary-checkpoint.bin";
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(64);
    let capacity = store.payload_capacity(&disk).unwrap();
    let mut volume = crate::FileSystem::new(crate::MemFs::new());
    assert!(volume.provision_file(SOFTWARE_LOG, b""));
    assert!(volume.provision_file(ORDINARY_FILE, b"x"));
    let file_id = volume.existing_file_id(SOFTWARE_LOG).unwrap();
    let first = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: "FirstEdit",
    }, 1);
    let second = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: "SecondEdit",
    }, 2);
    let first_payload = HiveLogWalPayload {
        file_id, expected_log_len: 0, path: SOFTWARE_LOG, record: &first,
    };
    let second_payload = HiveLogWalPayload {
        file_id, expected_log_len: first.len() as u64, path: SOFTWARE_LOG, record: &second,
    };

    // Measure the exact first-record growth using the real snapshot serializer rather
    // than assuming a format overhead. Leave room for precisely that first append.
    let small = volume.export_volume_snapshot().unwrap();
    let mut sized = crate::FileSystem::from_volume_snapshot(&small).unwrap();
    assert_eq!(sized.replay_hive_log_wal_payload(first_payload),
        Ok(crate::HiveLogWalReplay::Appended));
    let after_first = sized.export_volume_snapshot().unwrap().len();
    let extra = capacity.checked_sub(after_first).unwrap();
    assert!(volume.provision_file(ORDINARY_FILE, &alloc::vec![b'x'; 1 + extra]));
    let snapshot = volume.export_volume_snapshot().unwrap();
    assert_eq!(snapshot.len() + after_first - small.len(), capacity);
    volume.set_snapshot_payload_capacity(capacity).unwrap();
    let manifest = WalSnapshotManifest {
        incarnation: 77, base_serial: 0, high_water_serial: 0, high_water_end_lba: 0,
    };
    store.commit_next_with_wal_manifest(&mut disk, &snapshot, manifest).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, &snapshot, manifest).unwrap();

    let first_reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, first.len()).unwrap();
    volume.protect_wal_log(SOFTWARE_LOG, file_id).unwrap();
    let (next_disk, first_admission) = try_anchor_named_log_record_with_capacity(
        store, disk, file_id, 0, &first,
    );
    disk = next_disk;
    assert_eq!(first_admission, Ok(()));
    assert_eq!(volume.replay_hive_log_wal_payload_reserved(first_reservation, first_payload).unwrap(),
        crate::HiveLogWalReplay::Appended);
    assert_eq!(volume.snapshot_payload_encoded_len().unwrap(), capacity);
    assert_eq!(volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).err(),
        Some(crate::STATUS_DISK_FULL));

    // An unrelated, unjournaled EOF change frees capacity in the live volume.
    // The durable pair still contains the previous file and exactly one WAL append fits it.
    let opened = volume.zw_create_file(ORDINARY_FILE, crate::FILE_WRITE_DATA,
        0, 0, crate::FILE_OPEN, crate::FILE_NON_DIRECTORY_FILE);
    assert_eq!(opened.status, crate::STATUS_SUCCESS);
    assert_eq!(volume.zw_set_information_file(opened.handle, crate::FILE_END_OF_FILE_INFORMATION,
        &0u64.to_le_bytes()), crate::STATUS_SUCCESS);
    assert_eq!(volume.zw_close(opened.handle), crate::STATUS_SUCCESS);
    assert_eq!(volume.file_len(ORDINARY_FILE), Some(0));

    // The exact anchored log is still a valid baseline. Live capacity alone no
    // longer authorizes another physical append against that baseline.
    let log = crate::AcknowledgedHiveLog {
        path: SOFTWARE_LOG, file_id, length: first.len() as u64,
    };
    assert_eq!(crate::HiveLogBaselineAuthority::AnchoredSuffix.continues(&volume, log), Ok(true));
    let reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).unwrap();
    let (next_disk, admission) = try_anchor_named_log_record_with_capacity(
        store, disk, file_id, first.len() as u64, &second,
    );
    disk = next_disk;
    assert_eq!(admission, Err(crate::STATUS_DISK_FULL));
    volume.cancel_snapshot_reservation(reservation).unwrap();
    let expected_serial = 1;

    let mut refreshed_disk = CachedDisk::with_sectors(64);
    refreshed_disk.stable.copy_from_slice(&disk.stable);
    refreshed_disk.power_cut();
    disk.power_cut();
    let selected = store.read_latest_wal(&mut disk).unwrap().unwrap();
    assert_eq!(selected.snapshot.payload, snapshot);
    assert_eq!(selected.selected_base_serial, 0);
    assert_eq!(selected.anchor.serial, expected_serial);
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let wal = RegistryWal::recover(range, 77).unwrap();
    assert_eq!(selected.verify_recovered_wal(&wal), Ok(()));
    let mut restored = crate::FileSystem::from_volume_snapshot(&selected.snapshot.payload).unwrap();
    restored.set_snapshot_payload_capacity(capacity).unwrap();
    let mut pre_read = crate::BootSystemPreRead::new(
        &restored, r"\??\C:\Windows\System32\Config\SYSTEM",
        r"\??\C:\Windows\System32\Config\SYSTEM.LOG",
    );
    for entry in &wal.records()[..expected_serial as usize] {
        let crate::VolumeWalPayload::HiveLog(payload) =
            crate::decode_volume_wal_payload(&entry.payload).unwrap() else { panic!("named log") };
        assert_eq!(pre_read.replay_hive_log(&mut restored, payload),
            Ok(crate::HiveLogWalReplay::Appended),
            "a physically acknowledged named-hive append must fit the durable recovery image");
        restored.protect_wal_log(payload.path, payload.file_id).unwrap();
    }
    assert!(restored.reconcile_unpublished_replay_snapshot().unwrap() <= capacity);
    let restored_log = restored.file_bytes_owned(SOFTWARE_LOG).unwrap();
    let mut hive = Hive::new(HiveKind::Software);
    assert_eq!(nt_hive_core::try_replay_log_complete(&mut hive, &restored_log, 0), Ok(expected_serial));
    assert!(hive.open_key("FirstEdit").is_some());
    assert_eq!(hive.open_key("SecondEdit").is_some(), expected_serial == 2);

    // Publishing only the newer, smaller image must not borrow headroom from its
    // still-recoverable larger companion with an older replay base.
    let folded_image = volume.export_volume_snapshot().unwrap();
    let manifest = store.current_wal_checkpoint_manifest(&mut refreshed_disk).unwrap();
    let folded = WalSnapshotManifest { base_serial: manifest.high_water_serial, ..manifest };
    let first_generation = store.commit_next_with_wal_manifest(&mut refreshed_disk, &folded_image, folded).unwrap();
    let (next_disk, admission) = try_anchor_named_log_record_with_capacity(
        store, refreshed_disk, file_id, first.len() as u64, &second,
    );
    refreshed_disk = next_disk;
    assert_eq!(admission, Err(crate::STATUS_DISK_FULL));
    assert_eq!(store.current_wal_checkpoint_manifest(&mut refreshed_disk).unwrap().high_water_serial, 1);

    // Once both durable images cover the shrink, use their genuine headroom.
    let second_generation = store.commit_next_with_wal_manifest(&mut refreshed_disk, &folded_image, folded).unwrap();
    let reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).unwrap();
    let (next_disk, admission) = try_anchor_named_log_record_with_capacity(
        store, refreshed_disk, file_id, first.len() as u64, &second,
    );
    refreshed_disk = next_disk;
    assert_eq!(admission, Ok(()));
    assert_eq!(volume.replay_hive_log_wal_payload_reserved(reservation, second_payload).unwrap(),
        crate::HiveLogWalReplay::Appended);
    refreshed_disk.power_cut();
    for (corrupt_payload, expected_generation) in [(1, second_generation), (17, first_generation)] {
        let mut reboot = CachedDisk::with_sectors(64);
        reboot.stable.copy_from_slice(&refreshed_disk.stable);
        reboot.power_cut();
        reboot.corrupt(corrupt_payload);
        let selected = store.read_latest_wal(&mut reboot).unwrap().unwrap();
        assert_eq!(selected.snapshot.generation, expected_generation);
        assert_eq!(selected.selected_base_serial, 1);
        assert_eq!(selected.anchor.serial, 2);
        let range = OwnedBoundedBlockRange::new(reboot, 32, 32).ok().unwrap();
        let wal = RegistryWal::recover(range, 77).unwrap();
        assert_eq!(selected.verify_recovered_wal(&wal), Ok(()));
        let mut restored = crate::FileSystem::from_volume_snapshot(&selected.snapshot.payload).unwrap();
        restored.set_snapshot_payload_capacity(capacity).unwrap();
        assert_eq!(restored.replay_hive_log_wal_payload(second_payload), Ok(crate::HiveLogWalReplay::Appended));
        assert_eq!(restored.file_len(ORDINARY_FILE), Some(0));
        assert_eq!(restored.file_bytes_owned(SOFTWARE_LOG).unwrap(), [first.as_slice(), second.as_slice()].concat());
        assert!(restored.reconcile_unpublished_replay_snapshot().unwrap() <= capacity);
    }
}

// The opposite of the unpublished-shrink replay problem: an ordinary live file
// consumes quota that is still free in the paired durable payloads.
const BOOT_LIVE_GROWTH_FILE: &str = r"\??\C:\Windows\boot-live-growth.bin";

struct BootLiveGrowthFixture {
    store: SnapshotBlockStore,
    disk: CachedDisk,
    volume: crate::FileSystem,
    capacity: usize,
    ordinary_len: usize,
    file_id: u64,
    first: alloc::vec::Vec<u8>,
    second: alloc::vec::Vec<u8>,
}

fn boot_live_growth_fixture() -> BootLiveGrowthFixture {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(64);
    let capacity = store.payload_capacity(&disk).unwrap();
    let mut volume = crate::FileSystem::new(crate::MemFs::new());
    assert!(volume.provision_file(SOFTWARE_LOG, b""));
    assert!(volume.provision_file(BOOT_LIVE_GROWTH_FILE, b"x"));
    let file_id = volume.existing_file_id(SOFTWARE_LOG).unwrap();
    let first = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: "FirstBootEdit",
    }, 1);
    let second = nt_hive_core::encode_log_record(&nt_hive_core::HiveLogOp::CreateKey {
        path: "SecondBootEdit",
    }, 2);
    let first_payload = HiveLogWalPayload {
        file_id, expected_log_len: 0, path: SOFTWARE_LOG, record: &first,
    };
    let second_payload = HiveLogWalPayload {
        file_id, expected_log_len: first.len() as u64, path: SOFTWARE_LOG, record: &second,
    };
    let small = volume.export_volume_snapshot().unwrap();
    let mut sized = crate::FileSystem::from_volume_snapshot(&small).unwrap();
    assert_eq!(sized.replay_hive_log_wal_payload(first_payload), Ok(crate::HiveLogWalReplay::Appended));
    assert_eq!(sized.replay_hive_log_wal_payload(second_payload), Ok(crate::HiveLogWalReplay::Appended));
    let both_size = sized.snapshot_payload_encoded_len().unwrap();
    let extra = capacity.checked_sub(both_size).unwrap();
    let ordinary_len = 1 + extra;
    assert!(volume.provision_file(BOOT_LIVE_GROWTH_FILE, &alloc::vec![b'x'; ordinary_len]));
    let snapshot = volume.export_volume_snapshot().unwrap();
    assert_eq!(snapshot.len() + both_size - small.len(), capacity);
    volume.set_snapshot_payload_capacity(capacity).unwrap();
    let manifest = WalSnapshotManifest {
        incarnation: 77, base_serial: 0, high_water_serial: 0, high_water_end_lba: 0,
    };
    store.commit_next_with_wal_manifest(&mut disk, &snapshot, manifest).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, &snapshot, manifest).unwrap();
    let reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, first.len()).unwrap();
    volume.protect_wal_log(SOFTWARE_LOG, file_id).unwrap();
    let (disk, admission) = try_anchor_named_log_record_with_capacity(store, disk, file_id, 0, &first);
    assert_eq!(admission, Ok(()));
    assert_eq!(volume.replay_hive_log_wal_payload_reserved(reservation, first_payload).unwrap(),
        crate::HiveLogWalReplay::Appended);
    assert_eq!(capacity - volume.snapshot_payload_encoded_len().unwrap(),
        second.len() + crate::fs::SNAP_EXTENT_HEADER_LEN);
    BootLiveGrowthFixture { store, disk, volume, capacity, ordinary_len, file_id, first, second }
}

fn replace_boot_live_growth_file(volume: &mut crate::FileSystem, new_len: usize) -> u32 {
    let opened = volume.zw_create_file(BOOT_LIVE_GROWTH_FILE, crate::FILE_WRITE_DATA,
        0, 0, crate::FILE_OPEN, crate::FILE_NON_DIRECTORY_FILE);
    assert_eq!(opened.status, crate::STATUS_SUCCESS);
    let status = volume.replace_file_data_owned(opened.handle, alloc::vec![b'x'; new_len]);
    assert_eq!(volume.zw_close(opened.handle), crate::STATUS_SUCCESS);
    status
}

fn verify_boot_live_growth_recovery(store: SnapshotBlockStore, mut disk: CachedDisk,
    capacity: usize, ordinary_len: usize, expected_serial: u64,
    first: &[u8], second: &[u8])
{
    disk.power_cut();
    let selected = store.read_latest_wal(&mut disk).unwrap().unwrap();
    assert_eq!(selected.selected_base_serial, 0);
    assert_eq!(selected.anchor.serial, expected_serial);
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let wal = RegistryWal::recover(range, 77).unwrap();
    assert_eq!(selected.verify_recovered_wal(&wal), Ok(()));
    let mut restored = crate::FileSystem::from_volume_snapshot(&selected.snapshot.payload).unwrap();
    restored.set_snapshot_payload_capacity(capacity).unwrap();
    let mut pre_read = crate::BootSystemPreRead::new(&restored,
        r"\??\C:\Windows\System32\Config\SYSTEM",
        r"\??\C:\Windows\System32\Config\SYSTEM.LOG");
    for entry in wal.records() {
        let crate::VolumeWalPayload::HiveLog(payload) =
            crate::decode_volume_wal_payload(&entry.payload).unwrap() else { panic!("named log") };
        assert_eq!(pre_read.replay_hive_log(&mut restored, payload), Ok(crate::HiveLogWalReplay::Appended));
        restored.protect_wal_log(payload.path, payload.file_id).unwrap();
    }
    assert!(restored.reconcile_unpublished_replay_snapshot().unwrap() <= capacity);
    assert_eq!(restored.file_len(BOOT_LIVE_GROWTH_FILE), Some(ordinary_len as u64));
    let expected = if expected_serial == 2 { [first, second].concat() } else { first.to_vec() };
    let log = restored.file_bytes_owned(SOFTWARE_LOG).unwrap();
    assert_eq!(log, expected);
    let mut hive = Hive::new(HiveKind::Software);
    assert_eq!(nt_hive_core::try_replay_log_complete(&mut hive, &log, 0), Ok(expected_serial));
    assert!(hive.open_key("FirstBootEdit").is_some());
    assert_eq!(hive.open_key("SecondBootEdit").is_some(), expected_serial == 2);
}

#[test]
fn boot_named_hive_append_retains_live_capacity_after_unpublished_growth() {
    let BootLiveGrowthFixture { store, mut disk, mut volume, capacity, ordinary_len, file_id, first, second } =
        boot_live_growth_fixture();
    let headroom = capacity - volume.snapshot_payload_encoded_len().unwrap();
    assert_eq!(replace_boot_live_growth_file(&mut volume, ordinary_len + headroom), crate::STATUS_SUCCESS);
    assert_eq!(volume.snapshot_payload_encoded_len().unwrap(), capacity);
    assert_eq!(volume.file_len(BOOT_LIVE_GROWTH_FILE), Some((ordinary_len + headroom) as u64));
    let log = crate::AcknowledgedHiveLog {
        path: SOFTWARE_LOG, file_id, length: first.len() as u64,
    };
    assert_eq!(crate::HiveLogBaselineAuthority::AnchoredSuffix.continues(&volume, log), Ok(true));
    let events_before = disk.events.len();
    let pair = store.verify_paired_volume_snapshot(&mut disk).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let wal = RegistryWal::recover(range, 77).unwrap();
    let (range, continuation) = wal.into_continuation().ok().unwrap();
    let disk = range.into_device();
    assert_eq!(pair.check_named_hive_replay_capacity(&disk, &continuation, second.len()),
        Ok(()), "the old durable pair genuinely has room for both edits");

    // Boot must obtain the live reservation before it can enter any physical WAL effect.
    assert_eq!(volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).err(),
        Some(crate::STATUS_DISK_FULL), "the exact live append charge cannot fit");
    assert_eq!(volume.existing_file_id(SOFTWARE_LOG), Some(file_id));
    assert_eq!(volume.file_bytes_owned(SOFTWARE_LOG).unwrap(), first);
    assert_eq!(disk.events.len(), events_before, "admission refusal writes no marker or anchor");
    verify_boot_live_growth_recovery(store, disk, capacity, ordinary_len, 1, &first, &second);
}

#[test]
fn boot_named_hive_append_uses_genuine_live_and_durable_headroom() {
    let BootLiveGrowthFixture { store, disk, mut volume, capacity, ordinary_len, file_id, first, second } =
        boot_live_growth_fixture();
    let reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).unwrap();
    let (disk, admission) = try_anchor_named_log_record_with_capacity(store, disk,
        file_id, first.len() as u64, &second);
    assert_eq!(admission, Ok(()));
    assert_eq!(volume.replay_hive_log_wal_payload_reserved(reservation, HiveLogWalPayload {
        file_id, expected_log_len: first.len() as u64, path: SOFTWARE_LOG, record: &second,
    }).unwrap(), crate::HiveLogWalReplay::Appended);
    assert_eq!(volume.snapshot_payload_encoded_len().unwrap(), capacity);
    verify_boot_live_growth_recovery(store, disk, capacity, ordinary_len, 2, &first, &second);
}

#[test]
fn reserved_named_hive_append_excludes_unpublished_ordinary_growth() {
    let BootLiveGrowthFixture { store, disk, mut volume, capacity, ordinary_len, file_id, first, second } =
        boot_live_growth_fixture();
    let headroom = capacity - volume.snapshot_payload_encoded_len().unwrap();
    let reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).unwrap();
    assert_eq!(replace_boot_live_growth_file(&mut volume, ordinary_len + headroom), crate::STATUS_DISK_FULL);
    assert_eq!(volume.file_len(BOOT_LIVE_GROWTH_FILE), Some(ordinary_len as u64));
    volume.cancel_snapshot_reservation(reservation).unwrap();
    assert!(replace_boot_live_growth_file(&mut volume, ordinary_len + headroom) == crate::STATUS_SUCCESS);
    assert_eq!(replace_boot_live_growth_file(&mut volume, ordinary_len), crate::STATUS_SUCCESS);
    let reservation = volume.reserve_snapshot_append_by_path(SOFTWARE_LOG, second.len()).unwrap();
    assert_eq!(replace_boot_live_growth_file(&mut volume, ordinary_len + headroom), crate::STATUS_DISK_FULL);
    let (disk, admission) = try_anchor_named_log_record_with_capacity(store, disk,
        file_id, first.len() as u64, &second);
    assert_eq!(admission, Ok(()));
    assert_eq!(volume.replay_hive_log_wal_payload_reserved(reservation, HiveLogWalPayload {
        file_id, expected_log_len: first.len() as u64, path: SOFTWARE_LOG, record: &second,
    }).unwrap(), crate::HiveLogWalReplay::Appended);
    assert_eq!(volume.snapshot_payload_encoded_len().unwrap(), capacity);
    verify_boot_live_growth_recovery(store, disk, capacity, ordinary_len, 2, &first, &second);
}

// #424: a kernel driver's `ZwSetValueKey` and win32k's writes reach the same hive log as a
// hosted caller's, and a delete made on the Boot route of a WAL volume is anchored as an exact
// record too. Both must survive the volume reload and hive log replay of the next boot.
#[test]
fn driver_written_value_and_boot_route_delete_survive_volume_reload() {
    let mut set = MutableHiveSet::new();
    set.mount(r"\Registry\Machine\SOFTWARE", 2, installed_software()).unwrap();
    let mut volume = crate::FileSystem::new(crate::MemFs::new());
    assert!(volume.provision_file(SOFTWARE_LOG, b""));
    let mut log_len = 0;
    let run_once = set.hive(2).unwrap().open_key(RUN_ONCE).unwrap();

    // The Boot-route delete: anchored first, before the volume moves to the native stack.
    let prepared = set.prepare_owned_delete_value(2, run_once, RUN_ONCE, "GuiRunOnce").unwrap();
    let (_disk, receipt, file_id, expected) =
        anchor_into_volume(&mut volume, &mut log_len, prepared.record());
    let (continuation, pair) =
        publish_anchored_hive_delete_value(&mut set, prepared, receipt, file_id, expected, SOFTWARE_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());

    // The driver's value, anchored later on the native stack.
    let data = alloc::vec![1, 0, 0, 0];
    let prepared = set.prepare_owned_set_value(
        2, run_once, RUN_ONCE, "DriverWritten", RegistryValueType::Dword, data.clone(),
    ).unwrap();
    let (_disk, receipt, file_id, expected) =
        anchor_into_volume(&mut volume, &mut log_len, prepared.record());
    let (_, continuation, pair) =
        publish_anchored_hive_value(&mut set, prepared, receipt, file_id, expected, SOFTWARE_LOG).ok().unwrap();
    assert_eq!(continuation.anchor(), pair.anchor());

    let snapshot = volume.export_volume_snapshot().unwrap();
    let restored = crate::FileSystem::from_volume_snapshot(&snapshot).unwrap();
    let log = restored.file_bytes_owned(SOFTWARE_LOG).unwrap();
    let mut rebooted = installed_software();
    let base = rebooted.sequence;
    assert_eq!(nt_hive_core::try_replay_log(&mut rebooted, &log, base), Ok(base + 2));
    let run_once = rebooted.open_key(RUN_ONCE).expect("RunOnce key stays");
    assert_eq!(rebooted.query_value(run_once, "GuiRunOnce"), None);
    assert_eq!(rebooted.query_value(run_once, "DriverWritten"),
        Some((RegistryValueType::Dword, &data[..])));
}

#[test]
fn only_the_exact_anchor_publishes_a_rename() {
    for file_id in [9, 10] {
        let (mut set, root, leaf) = mounted_leaf_for_deletion();
        let prepared = set.prepare_owned_rename_key(7, leaf, "Leaf", "Renamed").unwrap();
        let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
            file_id, expected_log_len: 0, path: LOG, record: prepared.record(),
        }).unwrap();
        let (disk, receipt) = anchored_payload(payload);
        let published = publish_anchored_hive_rename_key(&mut set, prepared, receipt, 9, 0, LOG);
        let name = if file_id == 9 { "Renamed" } else { "Leaf" };
        assert_eq!(set.hive(7).unwrap().open_subkey(root, name), Some(leaf));
        if let Err((error, prepared, receipt)) = published {
            assert_eq!((file_id, error), (10, HiveWalPublicationError::WrongPayload));
            assert!(set.release_unentered_owned_rename_key(prepared).is_err());
            core::mem::forget((receipt, disk));
        }
    }
}

#[test]
fn only_the_exact_anchor_publishes_a_restored_key() {
    let mut source = Hive::new(HiveKind::Software);
    source.create_key("Restored");
    let image = nt_hive_core::encode_image(&source);
    for file_id in [9, 10] {
        let (mut set, _, leaf) = mounted_leaf_for_deletion();
        let prepared = set.prepare_owned_restore_key(7, leaf, "Leaf", &image).unwrap();
        let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
            file_id, expected_log_len: 0, path: LOG, record: prepared.record(),
        }).unwrap();
        let (disk, receipt) = anchored_payload(payload);
        let published = publish_anchored_hive_restore_key(&mut set, prepared, receipt, 9, 0, LOG);
        assert_eq!(set.hive(7).unwrap().open_key(r"Leaf\Restored").is_some(), file_id == 9);
        if let Err((error, prepared, receipt)) = published {
            assert_eq!((file_id, error), (10, HiveWalPublicationError::WrongPayload));
            assert!(set.release_unentered_owned_restore_key(prepared).is_err());
            core::mem::forget((receipt, disk));
        }
    }
}

#[test]
fn only_the_exact_anchor_publishes_an_explicit_key_time() {
    for file_id in [9, 10] {
        let (mut set, _, leaf) = mounted_leaf_for_deletion();
        let before = set.hive(7).unwrap().last_write_time(leaf);
        let prepared = set.prepare_owned_last_write_time(7, leaf, "Leaf", 42).unwrap();
        let payload = crate::encode_hive_log_wal_payload(HiveLogWalPayload {
            file_id, expected_log_len: 0, path: LOG, record: prepared.record(),
        }).unwrap();
        let (disk, receipt) = anchored_payload(payload);
        let published = publish_anchored_hive_last_write_time(&mut set, prepared, receipt, 9, 0, LOG);
        let expected = if file_id == 9 { Some(42) } else { before };
        assert_eq!(set.hive(7).unwrap().last_write_time(leaf), expected);
        if let Err((error, prepared, receipt)) = published {
            assert_eq!((file_id, error), (10, HiveWalPublicationError::WrongPayload));
            assert!(set.release_unentered_owned_last_write_time(prepared).is_err());
            core::mem::forget((receipt, disk));
        }
    }
}
