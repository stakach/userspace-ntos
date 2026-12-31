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

fn restore(path: &str, source: &nt_hive_core::Hive, force: bool) -> HiveMutation {
    HiveMutation::RestoreSubtree {
        path: alloc::format!("{SYSTEM}\\{path}"), image: nt_hive_core::encode_image(source), force,
    }
}

fn saved(keys: &[&str]) -> nt_hive_core::Hive {
    let mut hive = nt_hive_core::Hive::new(nt_hive_core::HiveKind::Software);
    for key in keys { hive.create_key(key); }
    hive
}

#[test]
fn a_restored_key_moves_the_hive_its_journal_and_the_mirror_together() {
    for path in [r"ControlSet001\Services", r"ControlSet001\Services\Disk", "ControlSet001"] {
        let mut server = server_with(&[
            r"ControlSet001\Services\Disk\Parameters", r"ControlSet001\Control\Class\{one}",
        ]);
        let hive = &server.system_hive.as_ref().unwrap().hive;
        let mut replayed = nt_hive_core::decode_image(&nt_hive_core::encode_image(hive)).unwrap();
        let base = replayed.sequence;

        let source = saved(&[r"New\Inner"]);
        let journal = commit(&mut server, &[restore(path, &source, false)]).unwrap();

        assert!(hive_key(&server, &alloc::format!(r"{path}\New\Inner")).is_some());
        assert!(hive_key(&server, r"ControlSet001\Services\Disk\Parameters").is_none());
        nt_hive_core::try_replay_log_complete(&mut replayed, &journal, base).unwrap();
        assert!(replayed.open_key(&alloc::format!(r"{path}\New\Inner")).is_some());
        assert!(replayed.open_key(r"ControlSet001\Services\Disk\Parameters").is_none());
        let mounted = server.system_hive.as_ref().unwrap();
        let fresh = config_manager_from_system_hive(&mounted.hive, &mounted.current_control_set);
        assert_eq!(server.cm.registry().snapshot_keys(), fresh.registry().snapshot_keys());
    }
}

#[test]
fn a_restore_waits_for_no_open_subkey_unless_it_is_forced() {
    let mut server = server_with(&[r"ControlSet001\Services\Disk\Parameters", "Spare"]);
    let before = nt_hive_core::encode_image(&server.system_hive.as_ref().unwrap().hive);
    let target = hive_key(&server, r"ControlSet001\Services").unwrap();
    let below = hive_key(&server, r"ControlSet001\Services\Disk\Parameters").unwrap();
    let beside = hive_key(&server, "Spare").unwrap();
    server.system_key_leases.open(target).unwrap();
    server.system_key_leases.open(beside).unwrap();
    let open = server.system_key_leases.open(below).unwrap();
    let source = saved(&["New"]);
    let services = r"ControlSet001\Services";
    assert_eq!(commit(&mut server, &[restore(services, &source, false)]).unwrap_err(),
        STATUS_ACCESS_DENIED);
    assert_eq!(nt_hive_core::encode_image(&server.system_hive.as_ref().unwrap().hive), before);
    commit(&mut server, &[restore(services, &source, true)]).unwrap();
    let key = server.system_key_leases.get(open).unwrap().key;
    assert!(server.system_hive.as_ref().unwrap().physical_key_path(key).is_none());
    assert_eq!(hive_key(&server, services), Some(target));

    let mut damaged = restore(services, &source, true);
    let HiveMutation::RestoreSubtree { image, .. } = &mut damaged else { unreachable!() };
    *image.last_mut().unwrap() ^= 1;
    assert_eq!(commit(&mut server, &[damaged]).unwrap_err(), STATUS_REGISTRY_CORRUPT);
    assert_eq!(commit(&mut server, &[restore(r"ControlSet001\Gone", &source, false)]).unwrap_err(),
        STATUS_OBJECT_NAME_NOT_FOUND);
}

/// The registry also holds what no hive brings back: the HARDWARE tree and device interfaces.
#[test]
fn a_fresh_import_keeps_what_the_hive_does_not_own() {
    const CPU: &str = r"\Registry\Machine\Hardware\Description\System\CentralProcessor\0";
    let source = saved(&[r"New\Inner"]);
    for mutation in [
        restore("Spare", &source, false),
        restore(r"ControlSet001\Services", &source, false),
        restore("ControlSet001", &saved(&[r"Services\Disk", r"Enum\Root\Dev\0"]), false),
        copy(r"ControlSet001\Services\Disk", "Disk2"),
        delete(r"ControlSet001\Control"),
    ] {
        let mut server = server_with(&[
            "Spare", r"ControlSet001\Services\Disk", r"ControlSet001\Control\Class\{one}",
            r"ControlSet001\Enum\Root\Dev\0",
        ]);
        let registry = server.cm.registry_mut();
        let cpu = registry.create_key(CPU);
        registry.set_volatile(cpu, true);
        registry.set_string(cpu, "Identifier", "one");
        let device = registry
            .open_key(r"\Registry\Machine\System\CurrentControlSet\Enum\Root\Dev\0").unwrap();
        let generation = registry.generation(device);

        commit(&mut server, core::slice::from_ref(&mutation)).unwrap();

        let registry = server.cm.registry();
        assert_eq!(registry.open_key(CPU), Some(cpu));
        assert_eq!(registry.query_string(cpu, "Identifier").as_deref(), Some("one"));
        assert!(registry.is_volatile(cpu));
        assert_eq!(registry.open_key(
            r"\Registry\Machine\System\CurrentControlSet\Enum\Root\Dev\0"), Some(device));
        assert_eq!(registry.generation(device), generation);
    }
}
