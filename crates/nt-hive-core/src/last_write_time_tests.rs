use crate::codec::key_record_len;
use crate::{
    decode_image, encode_image, encode_log_record, image_len_if_valid,
    image_root_subkey_count_if_valid, image_value_len_if_valid, replay_log,
    try_replay_log_complete, CellId, Hive, HiveKind, HiveLogOp, MutableHiveSet,
    RegistryValueType, WriteStamp,
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_config_store::codec::crc32c;

const SOFTWARE: &str = "\\Registry\\Machine\\Software";
const VALUE: RegistryValueType = RegistryValueType::Dword;

fn time(hive: &Hive, path: &str) -> u64 {
    hive.last_write_time(hive.open_key(path).unwrap()).unwrap()
}

/// `App` written at 100 with the value `Size`, below a root written at 100.
fn hive() -> (Hive, CellId) {
    let mut hive = Hive::new(HiveKind::Software);
    hive.set_write_time(100);
    let app = hive.create_key("App");
    assert!(hive.set_value(app, "Size", VALUE, alloc::vec![1, 0, 0, 0]));
    (hive, app)
}

#[test]
fn a_write_stamps_the_key_it_changes_and_the_parent_of_a_changed_subkey() {
    let (mut hive, app) = hive();
    assert_eq!((time(&hive, ""), time(&hive, "App")), (100, 100));

    hive.set_write_time(200);
    assert!(hive.set_value(app, "Size", VALUE, alloc::vec![2, 0, 0, 0]));
    assert_eq!((time(&hive, ""), time(&hive, "App")), (100, 200), "a replaced value");

    hive.set_write_time(300);
    let child = hive.create_key("App\\Child");
    assert_eq!((time(&hive, ""), time(&hive, "App")), (100, 300), "a new subkey");

    hive.set_write_time(400);
    hive.delete_key(child).unwrap();
    assert_eq!(time(&hive, "App"), 400, "a deleted subkey");

    hive.set_write_time(500);
    assert!(hive.delete_value(app, "Size"));
    assert_eq!(time(&hive, "App"), 500, "a deleted value");
}

#[test]
fn a_volatile_key_and_the_parent_of_one_are_stamped_too() {
    let (mut hive, app) = hive();
    hive.set_write_time(200);
    let mut tx = hive.begin_transaction();
    let child = tx
        .try_create_child_with_options(app, "Session".into(), None, alloc::vec![1], true)
        .unwrap();
    tx.commit();
    assert_eq!((time(&hive, "App"), time(&hive, "App\\Session")), (200, 200));
    hive.set_write_time(300);
    assert!(hive.set_value(child, "Id", VALUE, alloc::vec![0; 4]));
    assert_eq!((time(&hive, "App"), time(&hive, "App\\Session")), (200, 300));
}

#[test]
fn a_dropped_transaction_restores_the_time() {
    let (mut hive, app) = hive();
    hive.set_write_time(200);
    let mut tx = hive.begin_transaction();
    assert!(tx.set_value(app, "Size", VALUE, alloc::vec![9, 0, 0, 0]));
    assert_eq!(time(tx.hive(), "App"), 200);
    drop(tx);
    assert_eq!(time(&hive, "App"), 100);
}

#[test]
fn a_retained_edit_publishes_the_time_in_its_record() {
    let (mut hive, app) = hive();
    hive.finish_clean_import();
    let mut replayed = hive.clone();
    static NOW: AtomicU64 = AtomicU64::new(200);
    let mut set = MutableHiveSet::with_clock(|| NOW.load(Ordering::Relaxed));
    set.mount(SOFTWARE, 1, hive).unwrap();
    let mut edit = set
        .prepare_owned_set_value(1, app, "App", "Size", VALUE, alloc::vec![7, 0, 0, 0])
        .unwrap();
    // Time passes before the edit is durable.
    NOW.store(999, Ordering::Relaxed);
    let (record, sequence) = (edit.record().to_vec(), edit.sequence());
    // SAFETY: this test is the edit's log.
    unsafe {
        edit.mark_entered();
        assert!(set.publish_owned_set_value_unchecked(edit, sequence).is_ok());
    }
    assert_eq!(time(set.hive(1).unwrap(), "App"), 200);
    try_replay_log_complete(&mut replayed, &record, 0).unwrap();
    assert_eq!(time(&replayed, "App"), 200);
    let hive = set.hive_mut(1).unwrap();
    assert!(hive.set_value(app, "Size", VALUE, alloc::vec![8, 0, 0, 0]));
    assert_eq!(time(hive, "App"), 999);
}

#[test]
fn a_transaction_owns_its_time() {
    let (mut hive, app) = hive();
    let mut tx = hive.begin_transaction();
    tx.set_write_time(200);
    assert!(tx.set_value(app, "Size", VALUE, alloc::vec![9, 0, 0, 0]));
    assert!(tx.set_last_write_time(tx.hive().root(), 7));
    tx.commit();
    assert_eq!((time(&hive, ""), time(&hive, "App")), (7, 200));
    assert!(hive.set_value(app, "Size", VALUE, alloc::vec![1, 0, 0, 0]));
    assert_eq!(time(&hive, "App"), 100);

    let mut tx = hive.begin_transaction();
    assert!(tx.set_last_write_time(app, 7));
    drop(tx);
    assert_eq!(time(&hive, "App"), 100);
}

#[test]
fn times_survive_an_image() {
    let (mut hive, app) = hive();
    assert!(hive.set_last_write_time(app, 42));
    let restored = decode_image(&encode_image(&hive)).unwrap();
    assert_eq!((time(&restored, ""), time(&restored, "App")), (100, 42));
}

#[test]
fn an_explicit_time_is_replayed_whenever_it_was_set() {
    let (mut hive, _) = hive();
    hive.finish_clean_import();
    let op = HiveLogOp::SetLastWriteTime { path: "App", time: 42 };
    let record = encode_log_record(&op, WriteStamp { sequence: 1, time: 700 });
    assert_eq!(try_replay_log_complete(&mut hive, &record, 0), Ok(1));
    assert_eq!((time(&hive, ""), time(&hive, "App")), (100, 42));
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// `hive`'s image as schema 3 wrote it: key records without their time.
fn untimed_image(hive: &Hive) -> Vec<u8> {
    const HEADER: usize = 68;
    let image = encode_image(hive);
    let mut old = image[..HEADER].to_vec();
    let mut at = HEADER;
    for key in hive.key_cells() {
        let len = key_record_len(key).unwrap();
        old.extend_from_slice(&image[at..at + len - 8]);
        at += len;
    }
    old.extend_from_slice(&image[at..]);
    let payload_len = (old.len() - HEADER) as u64;
    let payload_crc = crc32c(&old[HEADER..]);
    put(&mut old, 10, &3u16.to_le_bytes());
    put(&mut old, 52, &payload_len.to_le_bytes());
    put(&mut old, 60, &payload_crc.to_le_bytes());
    let header_crc = crc32c(&old[..HEADER - 4]);
    put(&mut old, 64, &header_crc.to_le_bytes());
    old
}

#[test]
fn an_image_without_times_still_loads() {
    let (hive, _) = hive();
    let old = untimed_image(&hive);
    let restored = decode_image(&old).unwrap();
    assert_eq!(time(&restored, "App"), 0);
    let app = restored.open_key("App").unwrap();
    assert_eq!(restored.query_value(app, "Size"), Some((VALUE, &[1, 0, 0, 0][..])));
    assert_eq!(image_len_if_valid(&old), Ok(old.len()));
    assert_eq!(image_root_subkey_count_if_valid(&old), Ok(1));
    assert_eq!(image_value_len_if_valid(&old, "App", "Size"), Ok(4));
}

/// `record` as it was written before records carried their time.
fn untimed_record(record: &[u8]) -> Vec<u8> {
    let mut old = [&record[..24], &record[32..]].concat();
    put(&mut old, 4, &28u16.to_le_bytes());
    let crc = crc32c(&old[..24]);
    put(&mut old, 24, &crc.to_le_bytes());
    old
}

#[test]
fn a_record_without_a_time_applies_and_leaves_the_key_time() {
    let (mut hive, app) = hive();
    hive.finish_clean_import();
    let set = |data: &'static [u8]| HiveLogOp::SetValue {
        path: "App", name: "Size", value_type: VALUE, data,
    };
    let mut log = untimed_record(&encode_log_record(&set(&[5, 0, 0, 0]), 1));
    let mut lenient = hive.clone();
    assert_eq!(replay_log(&mut lenient, &log, 0), 1);
    assert_eq!(time(&lenient, "App"), 100);

    log.extend(encode_log_record(&set(&[6, 0, 0, 0]), WriteStamp { sequence: 2, time: 300 }));
    assert_eq!(try_replay_log_complete(&mut hive, &log, 0), Ok(2));
    assert_eq!(hive.query_value(app, "Size"), Some((VALUE, &[6, 0, 0, 0][..])));
    assert_eq!(time(&hive, "App"), 300);
}

#[test]
fn a_header_torn_anywhere_ends_the_log() {
    let (mut hive, _) = hive();
    hive.finish_clean_import();
    let record = encode_log_record(&HiveLogOp::CreateKey { path: "New" }, 1);
    for len in 0..record.len() {
        assert_eq!(crate::try_replay_log(&mut hive, &record[..len], 0), Ok(0), "{len}");
    }
}

#[test]
fn an_overlay_key_is_stamped_by_its_clock() {
    static NOW: AtomicU64 = AtomicU64::new(100);
    let mut overlay = crate::RegistryOverlay::new().stamped_by(|| NOW.load(Ordering::Relaxed));
    let (parent, _) = overlay.create("\\machine\\volatile");
    NOW.store(200, Ordering::Relaxed);
    let child = overlay
        .create_secured_owned("\\machine\\volatile\\child".into(), true, None, alloc::vec![1])
        .unwrap();
    let times = |overlay: &crate::RegistryOverlay| {
        [parent, child].map(|index| overlay.last_write_time(index).unwrap())
    };
    assert_eq!(times(&overlay), [200, 200], "a new subkey changes its parent");
    NOW.store(300, Ordering::Relaxed);
    assert!(overlay.set_value(child, "Id", 4, &[0; 4]));
    assert_eq!(times(&overlay), [200, 300]);
    NOW.store(400, Ordering::Relaxed);
    assert_eq!(overlay.rename_subtree("\\machine\\volatile", "\\machine\\moved"), Ok(2));
    assert_eq!(times(&overlay), [400, 300], "a renamed key, but not the keys below it");
    assert!(overlay.set_last_write_time(child, 7));
    assert_eq!(times(&overlay), [400, 7]);
    overlay.detach_subtree("\\machine\\moved\\child");
    assert_eq!(overlay.last_write_time(child), None);
}

#[test]
fn a_retained_time_is_published_only_from_its_durable_record() {
    let (mut hive, app) = hive();
    hive.set_write_time(200);
    let mut set = MutableHiveSet::new();
    set.mount(SOFTWARE, 3, hive).unwrap();
    let before = encode_image(set.hive(3).unwrap());

    let prepared = set.prepare_owned_last_write_time(3, app, "App", 42).unwrap();
    assert_eq!(time(set.hive(3).unwrap(), "App"), 100, "nothing is visible yet");
    assert!(set.prepare_owned_last_write_time(3, app, "App", 43).is_err(), "one retained edit");
    set.release_unentered_owned_last_write_time(prepared).unwrap();

    let mut prepared = set.prepare_owned_last_write_time(3, app, "App", 42).unwrap();
    let (record, sequence) = (prepared.record().to_vec(), prepared.sequence());
    unsafe { prepared.mark_entered(); }
    unsafe { set.publish_owned_last_write_time_unchecked(prepared, sequence) }.unwrap();
    let hive = set.hive(3).unwrap();
    assert_eq!((time(hive, "App"), time(hive, ""), hive.sequence), (42, 100, sequence));

    let mut replayed = decode_image(&before).unwrap();
    let base = replayed.sequence;
    assert_eq!(replay_log(&mut replayed, &record, base), sequence);
    assert_eq!(time(&replayed, "App"), 42, "the log restores the chosen time");
}
