//! The File table and a port's packet queue are bounded by memory, not by a fixed count.

use super::*;

const MANY: u64 = 1000;

#[test]
fn every_open_file_gets_its_own_completion_state() {
    let mut files = FileCompletionTable::new();
    for file in 1..=MANY {
        assert_eq!(
            files.reserve_file_handle_publication(file, 7, false),
            Ok(())
        );
        assert_eq!(files.commit_reserved_file_handle(file), Ok(()));
    }
    for file in MANY + 1..=2 * MANY {
        assert_eq!(files.insert_file(file, 7, true), Ok(()));
    }
    for file in 1..=2 * MANY {
        assert_eq!(files.is_synchronous(file), Ok(file > MANY));
    }
}

#[test]
fn a_local_file_is_admitted_beside_many_hosted_files() {
    let mut files = FileCompletionTable::new();
    for file in 1..=MANY {
        files.insert_file(file, 7, false).unwrap();
    }
    let local = FileCompletionId::local_overlay(5);
    assert_eq!(
        files.insert_local_file(local, FileIoMode::Asynchronous),
        Ok(())
    );
    assert_eq!(files.binding(local), None);
}

#[test]
fn a_port_queues_every_packet_in_order() {
    let mut ports = CompletionPortTable::new();
    let port = ports.create(1).unwrap();
    let packet = |key| CompletionPacket {
        key_context: key,
        ..Default::default()
    };
    for key in 1..=MANY {
        assert_eq!(ports.enqueue(port, packet(key)), Ok(()));
    }
    assert_eq!(ports.enqueue_front(port, packet(0)), Ok(()));
    assert_eq!(ports.depth(port), Ok(MANY as u32 + 1));
    for key in 0..=MANY {
        assert_eq!(
            ports.remove(port, RemoveMode::Poll),
            Ok(RemoveResult::Packet(packet(key)))
        );
    }
    assert_eq!(ports.wait_ready(port), Ok(false));
}
