//! A saved control set: the hive, its journal and the registry mirror move together.

use super::rename_tests::{commit, hive_key, server_with};
use super::*;

const SYSTEM: &str = r"\Registry\Machine\System";

fn copy(path: &str, name: &str) -> HiveMutation {
    HiveMutation::CopyKey { path: alloc::format!("{SYSTEM}\\{path}"), name: String::from(name) }
}

fn delete(path: &str) -> HiveMutation {
    HiveMutation::DeleteSubtree { path: alloc::format!("{SYSTEM}\\{path}") }
}

#[test]
fn a_control_set_is_saved_and_the_old_one_removed_in_one_entry() {
    let mut server = server_with(&[
        r"ControlSet001\Services\Disk\Parameters", r"ControlSet002\Services\Old",
    ]);
    let mirror = server.cm.registry().snapshot_keys();
    let hive = &server.system_hive.as_ref().unwrap().hive;
    let mut replayed = nt_hive_core::decode_image(&nt_hive_core::encode_image(hive)).unwrap();
    let base = replayed.sequence;

    let journal = commit(&mut server, &[
        copy("CurrentControlSet", "ControlSet003"),
        HiveMutation::SetValue {
            path: alloc::format!(r"{SYSTEM}\Select"), name: "LastKnownGood".into(),
            value_type: 4, data: 3u32.to_le_bytes().to_vec(),
        },
        delete("ControlSet002"),
    ]).unwrap();

    assert!(hive_key(&server, r"ControlSet003\Services\Disk\Parameters").is_some());
    assert!(hive_key(&server, "ControlSet002").is_none());
    // Only the selected control set is mirrored.
    assert_eq!(server.cm.registry().snapshot_keys(), mirror);
    nt_hive_core::try_replay_log_complete(&mut replayed, &journal, base).unwrap();
    assert!(replayed.open_key(r"ControlSet003\Services\Disk\Parameters").is_some());
    assert!(replayed.open_key("ControlSet002").is_none());
    let select = replayed.open_key("Select").unwrap();
    assert_eq!(replayed.query_dword(select, "LastKnownGood"), Some(3));
}

#[test]
fn edits_inside_the_mirror_leave_it_equal_to_a_fresh_import() {
    for mutation in [
        copy(r"ControlSet001\Services\Disk", "Disk2"),
        copy(r"ControlSet001\Spare", "Enum"),
        copy(r"ControlSet001\Services", "Services2"),
        delete(r"ControlSet001\Services"),
        delete(r"ControlSet001\Services\Disk"),
        delete(r"ControlSet001\Control"),
    ] {
        let mut server = server_with(&[
            r"ControlSet001\Services\Disk\Parameters", r"ControlSet001\Spare\Root",
            r"ControlSet001\Control\Class\{one}",
        ]);
        commit(&mut server, core::slice::from_ref(&mutation)).unwrap();
        let mounted = server.system_hive.as_ref().unwrap();
        let fresh = config_manager_from_system_hive(&mounted.hive, &mounted.current_control_set);
        assert_eq!(server.cm.registry().snapshot_keys(), fresh.registry().snapshot_keys());
    }
}

#[test]
fn refused_edits_change_nothing() {
    let mut server = server_with(&[r"ControlSet001\Services\Disk", "ControlSet002"]);
    let before = nt_hive_core::encode_image(&server.system_hive.as_ref().unwrap().hive);
    for (mutation, status) in [
        (copy("ControlSet001", "ControlSet002"), 0xC000_0035u32 as i32),
        (copy("ControlSet001", r"A\B"), STATUS_INVALID_PARAMETER),
        (copy("ControlSet009", "ControlSet003"), STATUS_OBJECT_NAME_NOT_FOUND),
        (delete("ControlSet009"), STATUS_OBJECT_NAME_NOT_FOUND),
        // The selected control set cannot be taken away from Select\Current.
        (delete("ControlSet001"), STATUS_REGISTRY_CORRUPT),
    ] {
        assert_eq!(commit(&mut server, &[mutation]).unwrap_err(), status);
    }
    assert_eq!(nt_hive_core::encode_image(&server.system_hive.as_ref().unwrap().hive), before);
}
