//! NtRenameKey over the hive arena, its retained durable edit, its log record and the overlay.
//! Contract: `references/wine/server/registry.c` `rename_key`.

use crate::*;
use alloc::{string::String, vec, vec::Vec};

const MOUNT: &str = r"\Registry\User\Rename";

fn hive() -> Hive {
    let mut hive = Hive::new(HiveKind::Software);
    let leaf = hive.create_key(r"Old\Child");
    assert!(hive.set_value(leaf, "Name", RegistryValueType::Binary, vec![7]));
    hive.create_key("Other");
    hive.finish_clean_import();
    hive
}

fn mounted() -> MutableHiveSet {
    let mut set = MutableHiveSet::new();
    set.mount(MOUNT, 7, hive()).unwrap();
    set
}

#[test]
fn a_rename_keeps_the_cell_its_subtree_and_its_values() {
    let mut hive = hive();
    let (old, child) = (hive.open_key("Old").unwrap(), hive.open_key(r"Old\Child").unwrap());
    let sequence = hive.sequence;
    hive.rename_key(old, "New").unwrap();

    assert_eq!(hive.sequence, sequence + 1);
    assert_eq!(hive.open_key("Old"), None);
    assert_eq!(hive.open_key("new"), Some(old));
    assert_eq!(hive.open_key(r"New\Child"), Some(child));
    assert_eq!(hive.key_path(child).as_deref(), Some(r"\New\Child"));
    assert_eq!(hive.query_value(child, "Name").unwrap().1, [7]);
}

#[test]
fn names_that_are_not_one_new_component_are_refused_without_effect() {
    let mut hive = hive();
    let (root, old) = (hive.root(), hive.open_key("Old").unwrap());
    let before = encode_image(&hive);
    let long: String = core::iter::repeat_n('n', MAX_KEY_NAME_UNITS + 1).collect();
    for name in ["", r"A\B", r"\A", "A\0", long.as_str()] {
        assert_eq!(hive.rename_key(old, name), Err(RenameKeyError::InvalidName));
    }
    // An existing sibling, the key's own name included, and the root, which has no parent.
    for name in ["Other", "oTHER", "Old", "OLD"] {
        assert_eq!(hive.rename_key(old, name), Err(RenameKeyError::CannotRename));
    }
    assert_eq!(hive.rename_key(root, "New"), Err(RenameKeyError::CannotRename));
    assert_eq!(encode_image(&hive), before);
    hive.rename_key(old, &long[1..]).unwrap();
}

#[test]
fn an_uncommitted_transaction_restores_the_old_name() {
    let mut hive = hive();
    let old = hive.open_key("Old").unwrap();
    let before = encode_image(&hive);
    let mut transaction = hive.begin_transaction();
    transaction.rename_key(old, "New").unwrap();
    assert_eq!(transaction.open_key("New"), Some(old));
    drop(transaction);
    assert_eq!(hive.open_key("Old"), Some(old));
    assert_eq!(encode_image(&hive), before);
}

#[test]
fn a_retained_rename_publishes_only_after_its_exact_anchor() {
    let mut set = mounted();
    let old = set.hive(7).unwrap().open_key("Old").unwrap();
    let before = encode_image(set.hive(7).unwrap());
    assert_eq!(set.prepare_owned_rename_key(7, old, "Other", "New").unwrap_err(),
        RenameKeyError::NotFound);
    assert_eq!(set.prepare_owned_rename_key(7, old, "Old", "Other").unwrap_err(),
        RenameKeyError::CannotRename);

    let mut prepared = set.prepare_owned_rename_key(7, old, "Old", "New").unwrap();
    let sequence = prepared.sequence();
    assert_eq!(prepared.record(), encode_log_record(&HiveLogOp::RenameKey {
        path: "Old", name: "New",
    }, sequence));
    assert_eq!(encode_image(set.hive(7).unwrap()), before);
    assert!(set.hive_mut(7).is_none());

    let (_, returned) = unsafe { set.publish_owned_rename_key_unchecked(prepared, sequence) }
        .unwrap_err();
    prepared = returned;
    unsafe { prepared.mark_entered(); }
    let (_, prepared) = set.release_unentered_owned_rename_key(prepared).unwrap_err();
    let (_, prepared) = unsafe { set.publish_owned_rename_key_unchecked(prepared, sequence + 1) }
        .unwrap_err();
    assert_eq!(encode_image(set.hive(7).unwrap()), before);
    unsafe { set.publish_owned_rename_key_unchecked(prepared, sequence) }.unwrap();
    assert_eq!(set.hive(7).unwrap().open_key("New"), Some(old));
    assert_eq!(set.hive(7).unwrap().sequence, sequence);
    assert!(!set.has_retained_publication(7));
}

#[test]
fn an_unentered_rename_releases_the_hive_unchanged() {
    let mut set = mounted();
    let old = set.hive(7).unwrap().open_key("Old").unwrap();
    let prepared = set.prepare_owned_rename_key(7, old, "Old", "New").unwrap();
    set.release_unentered_owned_rename_key(prepared).unwrap();
    assert_eq!(set.hive_mut(7).unwrap().open_key("Old"), Some(old));
}

#[test]
fn replay_renames_before_later_records_use_the_new_path() {
    let (mut live, mut replayed) = (hive(), hive());
    let base = live.sequence;
    let old = live.open_key("Old").unwrap();
    live.rename_key(old, "New").unwrap();
    let mut log = encode_log_record(&HiveLogOp::RenameKey { path: "Old", name: "New" }, base + 1);
    let child = live.open_key(r"New\Child").unwrap();
    assert!(live.set_value(child, "Name", RegistryValueType::Binary, vec![9]));
    log.extend(encode_log_record(&HiveLogOp::SetValue {
        path: r"New\Child", name: "Name", value_type: RegistryValueType::Binary, data: &[9],
    }, base + 2));

    assert_eq!(try_replay_log_complete(&mut replayed, &log, base), Ok(base + 2));
    assert_eq!(encode_image(&replayed), encode_image(&live));
}

#[test]
fn replay_refuses_a_rename_it_cannot_apply() {
    for (path, name) in [("Missing", "New"), ("Old", "Other"), ("Old", ""), ("Old", r"A\B")] {
        let mut replayed = hive();
        let base = replayed.sequence;
        let before = encode_image(&replayed);
        let log = encode_log_record(&HiveLogOp::RenameKey { path, name }, base + 1);
        assert!(try_replay_log_complete(&mut replayed, &log, base).is_err(), "{path} {name}");
        assert_eq!(encode_image(&replayed), before);
    }
}

#[test]
fn the_overlay_moves_a_renamed_subtree_and_keeps_its_slots() {
    let mut overlay = RegistryOverlay::new();
    let paths = [r"\m\old", r"\m\old\child", r"\m\older"];
    let slots: Vec<usize> = paths.iter().map(|path| overlay.create(path).0).collect();
    overlay.set_value(slots[1], "V", 4, &[1, 0, 0, 0]);

    assert_eq!(overlay.rename_subtree(r"\m\old", r"\m\new"), Ok(2));
    assert_eq!(overlay.find(r"\m\old\child"), None);
    assert_eq!(overlay.find(r"\m\new"), Some(slots[0]));
    assert_eq!(overlay.find(r"\m\new\child"), Some(slots[1]));
    assert_eq!(overlay.value(slots[1], "V"), Some((4, &[1u8, 0, 0, 0][..])));
    assert_eq!(overlay.find(r"\m\older"), Some(slots[2]));
}

#[test]
fn a_detached_overlay_slot_is_not_moved_onto_the_new_name() {
    let mut overlay = RegistryOverlay::new();
    let (gone, _) = overlay.create(r"\m\old\gone");
    overlay.detach_subtree(r"\m\old\gone");
    overlay.create(r"\m\old");
    assert_eq!(overlay.rename_subtree(r"\m\old", r"\m\new"), Ok(1));
    let (fresh, created) = overlay.create(r"\m\new\gone");
    assert!(created && fresh != gone);
}

#[test]
fn a_canonical_name_at_or_below_the_key_follows_it() {
    let renamed = |path| renamed_path(path, r"\m\old", r"\m\new");
    assert_eq!(renamed(r"\m\old").unwrap().as_deref(), Some(r"\m\new"));
    assert_eq!(renamed(r"\m\old\leaf").unwrap().as_deref(), Some(r"\m\new\leaf"));
    assert_eq!(renamed(r"\m\older").unwrap(), None);
    assert_eq!(renamed(r"\m").unwrap(), None);
}
