//! Copying and deleting a key with everything below it: the arena, its transaction and its log.

use crate::*;
use crate::RegistryValueType::Dword;
use alloc::{vec, vec::Vec};

fn sample() -> Hive {
    let mut hive = Hive::new(HiveKind::System);
    let set = hive.create_key("ControlSet001");
    hive.set_key_security_descriptor(set, b"descriptor");
    let service = hive.create_key(r"ControlSet001\Services\Disk");
    hive.set_key_class(service, Some("Class"));
    hive.set_value(service, "Start", Dword, 0u32.to_le_bytes().to_vec());
    let link = hive.create_key(r"ControlSet001\Hardware Profiles\Current");
    hive.set_key_kind(link, KeyKind::SymbolicLink);
    hive.create_key("Select");
    hive.create_key("ControlSet002");
    hive
}

fn create_volatile(transaction: &mut HiveTransaction<'_>, parent: CellId, name: &str) -> CellId {
    transaction.try_create_child_with_options(parent, name.into(), None, vec![1], true).unwrap()
}

fn start(hive: &Hive, path: &str) -> Option<Vec<u8>> {
    let key = hive.open_key(path)?;
    hive.query_value(key, "Start").map(|(_, data)| data.to_vec())
}

#[test]
fn a_copy_holds_everything_durable_and_is_independent() {
    let mut hive = sample();
    let services = hive.open_key(r"ControlSet001\Services").unwrap();
    let mut transaction = hive.begin_transaction();
    create_volatile(&mut transaction, services, "Session");
    transaction.commit();
    let source = hive.open_key("ControlSet001").unwrap();
    let before = hive.sequence;
    hive.write_time = 77;

    let copy = hive.copy_key(source, "ControlSet003").unwrap();

    assert_eq!(hive.sequence, before + 1);
    assert_eq!(hive.open_key("ControlSet003"), Some(copy));
    assert_eq!(hive.last_write_time(copy), Some(77));
    assert_eq!(hive.key_security_descriptor(copy), Some(&b"descriptor"[..]));
    let service = hive.open_key(r"ControlSet003\Services\Disk").unwrap();
    assert_eq!(hive.key_class(service), Some("Class"));
    let link = hive.open_key(r"ControlSet003\Hardware Profiles\Current").unwrap();
    assert_eq!(hive.key_kind(link), Some(KeyKind::SymbolicLink));
    assert!(hive.open_key(r"ControlSet001\Services\Session").is_some());
    assert!(hive.open_key(r"ControlSet003\Services\Session").is_none());

    hive.set_value(service, "Start", Dword, 4u32.to_le_bytes().to_vec());
    assert_eq!(start(&hive, r"ControlSet001\Services\Disk"), Some(vec![0; 4]));
    assert_eq!(start(&hive, r"ControlSet003\Services\Disk"), Some(vec![4, 0, 0, 0]));
}

#[test]
fn a_deleted_subtree_leaves_nothing_behind() {
    let mut hive = sample();
    let cells = hive.cell_count();
    let source = hive.open_key("ControlSet001").unwrap();
    let copy = hive.copy_key(source, "ControlSet003").unwrap();
    let before = hive.sequence;
    hive.delete_subtree(copy).unwrap();
    assert_eq!(hive.sequence, before + 1);
    assert_eq!(hive.open_key("ControlSet003"), None);
    assert_eq!(hive.cell_count(), cells);
    assert_eq!(start(&hive, r"ControlSet001\Services\Disk"), Some(vec![0; 4]));
}

#[test]
fn refusals_change_nothing() {
    let mut hive = sample();
    let image = encode_image(&hive);
    let source = hive.open_key("ControlSet001").unwrap();
    let root = hive.root();
    for (key, name, error) in [
        (root, "Copy", SubtreeEditError::Root),
        (source, "controlset002", SubtreeEditError::NameTaken),
        (source, r"A\B", SubtreeEditError::InvalidName),
        (source, "", SubtreeEditError::InvalidName),
        (CellId(9999), "Copy", SubtreeEditError::NotFound),
    ] {
        assert_eq!(hive.copy_key(key, name), Err(error), "{name}");
    }
    assert_eq!(hive.delete_subtree(root), Err(SubtreeEditError::Root));
    assert_eq!(hive.delete_subtree(CellId(9999)), Err(SubtreeEditError::NotFound));
    assert_eq!(encode_image(&hive), image);
    let mut transaction = hive.begin_transaction();
    let volatile = create_volatile(&mut transaction, source, "Session");
    assert_eq!(transaction.copy_key(volatile, "Copy"), Err(SubtreeEditError::MustBeDurable));
    assert_eq!(transaction.delete_subtree(volatile), Err(SubtreeEditError::MustBeDurable));
}

#[test]
fn a_transaction_rolls_both_back_and_projects_the_image_length() {
    let mut hive = sample();
    let image = encode_image(&hive);
    for commit in [false, true] {
        let projected = {
            let mut transaction = hive.begin_transaction();
            let source = transaction.open_key("ControlSet001").unwrap();
            transaction.copy_key(source, "ControlSet003").unwrap();
            let retired = transaction.open_key("ControlSet002").unwrap();
            transaction.delete_subtree(retired).unwrap();
            let copied = transaction.open_key(r"ControlSet003\Services").unwrap();
            transaction.delete_subtree(copied).unwrap();
            let services = transaction.open_key(r"ControlSet001\Services").unwrap();
            transaction.delete_subtree(services).unwrap();
            let projected = transaction.projected_encoded_image_len(image.len()).unwrap();
            if commit { transaction.commit(); }
            projected
        };
        if commit {
            assert_eq!(encoded_image_len(&hive).unwrap(), projected);
        } else {
            assert_eq!(encode_image(&hive), image);
        }
    }
}

#[test]
fn replay_repeats_both_and_stops_at_one_that_cannot_apply() {
    let mut hive = sample();
    let base = hive.sequence;
    let mut log = encode_log_record(
        &HiveLogOp::CopyKey { path: "ControlSet001", name: "ControlSet003" }, base + 1);
    log.extend(encode_log_record(&HiveLogOp::DeleteSubtree { path: "ControlSet002" }, base + 2));
    crate::try_replay_log_complete(&mut hive, &log, base).unwrap();
    assert_eq!(hive.sequence, base + 2);
    assert_eq!(start(&hive, r"ControlSet003\Services\Disk"), Some(vec![0; 4]));
    assert!(hive.open_key("ControlSet002").is_none());

    for op in [
        HiveLogOp::CopyKey { path: "ControlSet002", name: "ControlSet004" },
        HiveLogOp::CopyKey { path: "ControlSet001", name: "ControlSet003" },
        HiveLogOp::DeleteSubtree { path: "ControlSet002" },
    ] {
        let log = encode_log_record(&op, base + 3);
        assert!(crate::try_replay_log_complete(&mut hive, &log, base + 2).is_err());
    }
}

fn saved() -> Hive {
    let mut hive = Hive::new(HiveKind::Software);
    hive.set_write_time(33);
    let root = hive.root();
    hive.set_key_class(root, Some("Restored"));
    hive.set_key_security_descriptor(root, b"restored descriptor");
    hive.set_value(root, "Greeting", Dword, vec![1, 2, 3, 4]);
    let disk = hive.create_key(r"Services\Disk");
    hive.set_value(disk, "Start", Dword, vec![9, 0, 0, 0]);
    hive.set_value(disk, "Same", Dword, vec![9, 0, 0, 0]);
    hive.create_key("Empty");
    hive
}

fn assert_restored(hive: &Hive) {
    let target = hive.open_key("ControlSet001").unwrap();
    assert_eq!(hive.key_class(target), Some("Restored"));
    assert_eq!(hive.key_security_descriptor(target), Some(&b"restored descriptor"[..]));
    assert_eq!(hive.query_value(target, "Greeting").unwrap().1, [1, 2, 3, 4]);
    assert_eq!(hive.subkey_count(target), 2);
    assert_eq!(start(hive, r"ControlSet001\Services\Disk"), Some(vec![9, 0, 0, 0]));
    assert!(hive.open_key(r"ControlSet001\Hardware Profiles").is_none());
    assert!(hive.open_key("Select").is_some());
}

#[test]
fn a_restored_key_keeps_its_identity_and_nothing_of_its_old_content() {
    let mut hive = sample();
    let target = hive.open_key("ControlSet001").unwrap();
    hive.set_value(target, "Old", Dword, vec![0; 4]);
    let gone = hive.open_key(r"ControlSet001\Services\Disk").unwrap();
    let mut transaction = hive.begin_transaction();
    create_volatile(&mut transaction, target, "Session");
    transaction.commit();
    let before = hive.sequence;
    hive.write_time = 77;

    hive.replace_subtree(target, &saved()).unwrap();

    assert_eq!(hive.sequence, before + 1);
    assert_eq!(hive.open_key("ControlSet001"), Some(target));
    assert!(hive.query_value(target, "Old").is_none());
    assert!(hive.open_key(r"ControlSet001\Session").is_none());
    assert!(hive.key(gone).is_none(), "an id is never given to another key");
    assert_eq!(hive.last_write_time(target), Some(77));
    let disk = hive.open_key(r"ControlSet001\Services\Disk").unwrap();
    assert_eq!(hive.last_write_time(disk), Some(33), "a restored key has the time it was saved with");
    assert_restored(&hive);
    assert_restored(&decode_image(&encode_image(&hive)).unwrap());

    // A whole hive can be restored too.
    let root = hive.root();
    hive.replace_subtree(root, &saved()).unwrap();
    assert_eq!(start(&hive, r"Services\Disk"), Some(vec![9, 0, 0, 0]));
    assert!(hive.open_key("Select").is_none());
}

#[test]
fn a_restore_rolls_back_and_projects_the_image_length() {
    let mut hive = sample();
    let image = encode_image(&hive);
    for commit in [false, true] {
        let projected = {
            let mut transaction = hive.begin_transaction();
            let service = transaction.open_key(r"ControlSet001\Services\Disk").unwrap();
            transaction.delete_subtree(service).unwrap();
            let target = transaction.open_key("ControlSet001").unwrap();
            transaction.replace_subtree(target, &saved()).unwrap();
            let projected = transaction.projected_encoded_image_len(image.len()).unwrap();
            if commit { transaction.commit(); }
            projected
        };
        if commit {
            assert_eq!(encoded_image_len(&hive).unwrap(), projected);
        } else {
            assert_eq!(encode_image(&hive), image);
        }
    }
}

#[test]
fn a_refused_restore_changes_nothing() {
    let mut hive = sample();
    let image = encode_image(&hive);
    assert_eq!(hive.replace_subtree(CellId(9999), &saved()), Err(SubtreeEditError::NotFound));
    // A crafted file can name one cell as a value and as the key above that value's key.
    let mut looped = saved();
    let services = looped.open_key("Services").unwrap();
    let disk = looped.open_key(r"Services\Disk").unwrap();
    let Some(crate::hive::Cell::Key(key)) = &mut looped.cells[disk.0 as usize] else { panic!() };
    key.values.push(services);
    let target = hive.open_key("ControlSet001").unwrap();
    assert_eq!(hive.replace_subtree(target, &looped), Err(SubtreeEditError::Corrupt));
    assert_eq!(encode_image(&hive), image);
    let mut transaction = hive.begin_transaction();
    let volatile = create_volatile(&mut transaction, target, "Session");
    assert_eq!(transaction.replace_subtree(volatile, &saved()), Err(SubtreeEditError::MustBeDurable));
}

#[test]
fn a_restore_is_one_record_that_applies_whole_or_not_at_all() {
    let source = encode_image(&saved());
    let op = HiveLogOp::RestoreSubtree { path: "ControlSet001", image: &source };
    let mut hive = sample();
    let base = hive.sequence;
    let log = encode_log_record(&op, base + 1);
    // Power can fail at any byte of the record.
    for cut in [1, 35, 36, 60, log.len() / 2, log.len() - 1] {
        let mut hive = sample();
        assert_eq!(replay_log(&mut hive, &log[..cut], base), base);
        assert_eq!(encode_image(&hive), encode_image(&sample()), "cut at {cut}");
    }
    crate::try_replay_log_complete(&mut hive, &log, base).unwrap();
    assert_eq!(hive.sequence, base + 1);
    assert_restored(&hive);

    let mut damaged = source.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for (path, image) in [("ControlSet009", &source), ("ControlSet001", &damaged)] {
        let log = encode_log_record(&HiveLogOp::RestoreSubtree { path, image }, base + 2);
        assert!(crate::try_replay_log_complete(&mut hive, &log, base + 1).is_err(), "{path}");
    }
    assert_restored(&hive);
}
