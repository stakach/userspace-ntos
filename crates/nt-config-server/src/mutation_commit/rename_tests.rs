//! NtRenameKey of a SYSTEM key: the hive, its journal and the registry mirror move together.

use super::test_support::*;
use super::*;

const SYSTEM: &str = r"\Registry\Machine\System";
const MIRROR: &str = r"\Registry\Machine\System\CurrentControlSet";

fn rename(path: &str, name: &str) -> HiveMutation {
    HiveMutation::RenameKey { path: alloc::format!("{SYSTEM}\\{path}"), name: String::from(name) }
}

/// A server whose hive also holds the given keys, with the mirror imported from it.
pub(super) fn server_with(keys: &[&str]) -> CmServer {
    let mut server = secured_server();
    let mounted = server.system_hive.as_mut().unwrap();
    for key in keys { mounted.hive.create_key(key); }
    secure_fixture_hive(&mut mounted.hive);
    mounted.checkpoint_image_len = nt_hive_core::encoded_image_len(&mounted.hive).unwrap() as u32;
    server.cm = config_manager_from_system_hive(&mounted.hive, &mounted.current_control_set);
    server
}

pub(super) fn hive_key(server: &CmServer, path: &str) -> Option<nt_hive_core::CellId> {
    server.system_hive.as_ref().unwrap().hive.open_key(path)
}

fn mirrored(server: &CmServer, path: &str) -> bool {
    server.cm.registry().open_key(&alloc::format!("{MIRROR}\\{path}")).is_some()
}

pub(super) fn commit(server: &mut CmServer, mutations: &[HiveMutation]) -> Result<Vec<u8>, i32> {
    let prepared = server.prepare_system_hive_mutations(mutations)?;
    let generation = server.system_hive.as_ref().unwrap().generation;
    server.commit_system_hive_mutations(&prepared.mutations, generation + 1)?;
    Ok(prepared.durable_journal)
}

#[test]
fn a_renamed_service_moves_in_the_hive_the_journal_and_the_mirror() {
    let mut server = server_with(&[r"ControlSet001\Services\Old\Parameters"]);
    let old = hive_key(&server, r"ControlSet001\Services\Old").unwrap();
    let hive = &server.system_hive.as_ref().unwrap().hive;
    let mut replayed = nt_hive_core::decode_image(&nt_hive_core::encode_image(hive)).unwrap();
    let base = replayed.sequence;

    let journal = commit(&mut server, &[rename(r"CurrentControlSet\Services\Old", "New")]).unwrap();

    assert_eq!(hive_key(&server, r"ControlSet001\Services\New"), Some(old));
    assert_eq!(hive_key(&server, r"ControlSet001\Services\Old"), None);
    assert!(mirrored(&server, r"Services\New\Parameters") && !mirrored(&server, r"Services\Old"));
    nt_hive_core::try_replay_log_complete(&mut replayed, &journal, base).unwrap();
    assert!(replayed.open_key(r"ControlSet001\Services\New\Parameters").is_some());
    assert!(replayed.open_key(r"ControlSet001\Services\Old").is_none());
}

#[test]
fn refused_renames_change_nothing() {
    let mut server = server_with(&[r"ControlSet001\Services\Old", r"ControlSet001\Services\Other"]);
    let before = nt_hive_core::encode_image(&server.system_hive.as_ref().unwrap().hive);
    for (path, name, status) in [
        (r"ControlSet001\Services\Old", "other", STATUS_CANNOT_DELETE),
        (r"ControlSet001\Services\Old", "Old", STATUS_CANNOT_DELETE),
        (r"ControlSet001\Services\Old", r"A\B", STATUS_INVALID_PARAMETER),
        (r"ControlSet001\Services\Old", "", STATUS_INVALID_PARAMETER),
        (r"ControlSet001\Services\Gone", "New", STATUS_OBJECT_NAME_NOT_FOUND),
        // The selected control set cannot be renamed away from Select\Current.
        ("ControlSet001", "ControlSet009", STATUS_REGISTRY_CORRUPT),
    ] {
        assert_eq!(commit(&mut server, &[rename(path, name)]).unwrap_err(), status, "{path} {name}");
    }
    assert_eq!(nt_hive_core::encode_image(&server.system_hive.as_ref().unwrap().hive), before);
    assert!(mirrored(&server, r"Services\Old"));
}

/// The mirror holds only some SYSTEM subtrees. A rename can move a key out of them or into them.
#[test]
fn a_rename_across_the_mirrors_edge_leaves_the_mirror_equal_to_a_fresh_import() {
    let class = r"ControlSet001\Control\Class\{one}";
    for (path, name, gone, present) in [
        (r"ControlSet001\Services", "Retired", r"Services\Old", None),
        (r"ControlSet001\Control\Class", "Klass", r"Control\Class\{one}", None),
        (r"ControlSet001\Control", "Kontrol", r"Control\Class\{one}", None),
        (r"ControlSet001\Spare", "Enum", "Spare", Some(r"Enum\Root")),
    ] {
        let mut server = server_with(&[
            r"ControlSet001\Services\Old", class, r"ControlSet001\Spare\Root",
        ]);
        commit(&mut server, &[rename(path, name)]).unwrap();
        assert!(!mirrored(&server, gone), "{path} -> {name}");
        if let Some(present) = present { assert!(mirrored(&server, present), "{path} -> {name}"); }
        let mounted = server.system_hive.as_ref().unwrap();
        let fresh = config_manager_from_system_hive(&mounted.hive, &mounted.current_control_set);
        assert_eq!(server.cm.registry().snapshot_keys(), fresh.registry().snapshot_keys(), "{path}");
    }
}

#[test]
fn a_rename_is_one_wire_record() {
    use nt_config_abi::{hive_mutation_kind, CmHiveMutationRecord};
    let encode = |kind: u16, name: &str, data: &[u8]| {
        let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let (path, name) = (wide(SYSTEM), wide(name));
        let header = CmHiveMutationRecord {
            kind,
            path_len_bytes: path.len() as _,
            name_len_bytes: name.len() as _,
            data_len_bytes: data.len() as _,
            ..CmHiveMutationRecord::default()
        };
        [header.as_bytes(), &path, &name, data].concat()
    };
    let decode = crate::mutation::decode_mutation_journal;
    let decoded = decode(&encode(hive_mutation_kind::RENAME_KEY, "New", &[])).unwrap();
    assert!(matches!(&decoded[..], [HiveMutation::RenameKey { path, name }]
        if path == SYSTEM && name == "New"));
    assert!(decode(&encode(hive_mutation_kind::RENAME_KEY, "New", &[1])).is_none());
}

/// Handles opened before the rename keep working and see the new name, at any depth.
#[test]
fn a_lease_follows_its_key_through_a_rename_above_it() {
    let mut server = server_with(&[r"ControlSet001\Services\Old\Parameters"]);
    let leaf = hive_key(&server, r"ControlSet001\Services\Old\Parameters").unwrap();
    let token = server.system_key_leases.open(leaf).unwrap();
    commit(&mut server, &[rename(r"ControlSet001\Services\Old", "New")]).unwrap();
    let key = server.system_key_leases.get(token).unwrap().key;
    assert_eq!(
        server.system_hive.as_ref().unwrap().physical_key_path(key).unwrap(),
        r"\Registry\Machine\System\ControlSet001\Services\New\Parameters",
    );
}
