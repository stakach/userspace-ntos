//! The retained restore of a key in a mounted hive.

use crate::*;
use crate::RegistryValueType::Dword;
use alloc::{vec, vec::Vec};

fn source() -> Vec<u8> {
    let mut hive = Hive::new(HiveKind::Software);
    let key = hive.create_key("Restored");
    hive.set_value(key, "V", Dword, vec![7, 0, 0, 0]);
    encode_image(&hive)
}

fn mounted() -> (MutableHiveSet, CellId) {
    let mut hive = Hive::new(HiveKind::Software);
    let key = hive.create_key("Software");
    hive.create_key(r"Software\Old");
    let mut set = MutableHiveSet::new();
    set.mount(r"\Registry\User\Restore", 7, hive).unwrap();
    (set, key)
}

#[test]
fn a_restore_shows_nothing_until_its_record_is_durable() {
    let (mut set, key) = mounted();
    let mut replayed = decode_image(&encode_image(set.hive(7).unwrap())).unwrap();
    let base = replayed.sequence;
    let mut prepared = set.prepare_owned_restore_key(7, key, "Software", &source()).unwrap();
    assert!(set.hive(7).unwrap().open_key(r"Software\Old").is_some());
    assert!(matches!(set.prepare_owned_restore_key(7, key, "Software", &source()),
        Err(SubtreeEditError::RetainedPublication)));

    let record = prepared.record().to_vec();
    let sequence = prepared.sequence();
    unsafe { prepared.mark_entered(); }
    let Err((_, prepared)) = set.release_unentered_owned_restore_key(prepared) else { panic!() };
    let Err((_, prepared)) = (unsafe { set.publish_owned_restore_key_unchecked(prepared, sequence + 1) })
    else { panic!() };
    unsafe { set.publish_owned_restore_key_unchecked(prepared, sequence) }.map_err(|e| e.0).unwrap();

    let hive = set.hive(7).unwrap();
    assert_eq!(hive.sequence, sequence);
    assert_eq!(hive.open_key("Software"), Some(key));
    assert!(hive.open_key(r"Software\Old").is_none());
    assert!(hive.open_key(r"Software\Restored").is_some());
    assert!(!set.has_retained_publication(7));
    try_replay_log_complete(&mut replayed, &record, base).unwrap();
    assert!(replayed.open_key(r"Software\Restored").is_some());
    assert!(replayed.open_key(r"Software\Old").is_none());
}

#[test]
fn a_refused_or_released_restore_leaves_the_hive_free() {
    let (mut set, key) = mounted();
    let mut damaged = source();
    *damaged.last_mut().unwrap() ^= 1;
    for (path, image, error) in [
        ("Software", &damaged, SubtreeEditError::Corrupt),
        ("Elsewhere", &source(), SubtreeEditError::NotFound),
    ] {
        assert_eq!(set.prepare_owned_restore_key(7, key, path, image).err(), Some(error));
    }
    let prepared = set.prepare_owned_restore_key(7, key, "Software", &source()).unwrap();
    set.release_unentered_owned_restore_key(prepared).map_err(|e| e.0).unwrap();
    assert!(!set.has_retained_publication(7));
    assert!(set.hive(7).unwrap().open_key(r"Software\Old").is_some());
}
