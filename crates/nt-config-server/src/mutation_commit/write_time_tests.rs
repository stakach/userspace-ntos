//! LastWriteTime of SYSTEM keys: the time travels with the batch that writes them.

use super::rename_tests::{commit, hive_key, server_with};
use super::*;
use alloc::vec;
use nt_config_abi::{hive_mutation_kind, CmHiveMutationRecord};

const SYSTEM: &str = r"\Registry\Machine\System\CurrentControlSet\Services\Disk";
const DISK: &str = r"ControlSet001\Services\Disk";

fn time(server: &CmServer, path: &str) -> u64 {
    let key = hive_key(server, path).unwrap();
    server.system_hive.as_ref().unwrap().hive.last_write_time(key).unwrap()
}

fn set_start() -> HiveMutation {
    HiveMutation::SetValue {
        path: SYSTEM.into(),
        name: "Start".into(),
        value_type: 4,
        data: vec![0; 4],
    }
}

#[test]
fn a_batch_stamps_what_follows_its_time_in_the_hive_and_the_journal() {
    let mut server = server_with(&[DISK]);
    let hive = &server.system_hive.as_ref().unwrap().hive;
    let mut replayed = nt_hive_core::decode_image(&nt_hive_core::encode_image(hive)).unwrap();
    let base = replayed.sequence;
    let mut journal = commit(&mut server, &[HiveMutation::WriteTime { time: 500 }, set_start()]).unwrap();
    assert_eq!(time(&server, DISK), 500);

    // The time belongs to its batch: the next one has none, and leaves the key alone.
    journal.extend(commit(&mut server, &[set_start()]).unwrap());
    assert_eq!(time(&server, DISK), 500);

    let explicit = HiveMutation::SetLastWriteTime { path: SYSTEM.into(), time: 42 };
    journal.extend(commit(&mut server, &[HiveMutation::WriteTime { time: 900 }, explicit]).unwrap());
    assert_eq!(time(&server, DISK), 42);

    nt_hive_core::try_replay_log_complete(&mut replayed, &journal, base).unwrap();
    assert_eq!(replayed.last_write_time(replayed.open_key(DISK).unwrap()), Some(42));
}

#[test]
fn an_explicit_time_needs_its_key() {
    let mut server = server_with(&[]);
    let explicit = HiveMutation::SetLastWriteTime { path: SYSTEM.into(), time: 42 };
    assert_eq!(commit(&mut server, &[explicit]), Err(STATUS_OBJECT_NAME_NOT_FOUND));
}

#[test]
fn time_records_have_one_shape() {
    let encode = |kind: u16, path: &str, data: &[u8]| {
        let path: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let header = CmHiveMutationRecord {
            kind,
            path_len_bytes: path.len() as _,
            data_len_bytes: data.len() as _,
            ..CmHiveMutationRecord::default()
        };
        [header.as_bytes(), &path, data].concat()
    };
    let decode = crate::mutation::decode_mutation_journal;
    let time = 42u64.to_le_bytes();
    assert_eq!(
        decode(&encode(hive_mutation_kind::WRITE_TIME, "", &time)),
        Some(vec![HiveMutation::WriteTime { time: 42 }]),
    );
    assert_eq!(
        decode(&encode(hive_mutation_kind::SET_LAST_WRITE_TIME, SYSTEM, &time)),
        Some(vec![HiveMutation::SetLastWriteTime { path: SYSTEM.into(), time: 42 }]),
    );
    for (kind, path, data) in [
        (hive_mutation_kind::WRITE_TIME, SYSTEM, &time[..]),
        (hive_mutation_kind::WRITE_TIME, "", &[0; 8][..]),
        (hive_mutation_kind::WRITE_TIME, "", &time[..7]),
        (hive_mutation_kind::SET_LAST_WRITE_TIME, SYSTEM, &[][..]),
    ] {
        assert_eq!(decode(&encode(kind, path, data)), None);
    }
}
