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
