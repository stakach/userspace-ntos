extern crate std;

use super::*;
use nt_types::UserApcContinuation;
use std::vec::Vec;

const PACKET: CompletionPacket = CompletionPacket {
    key_context: 123,
    apc_context: 456,
    status: 789,
    information: 0x1234_5678_0000_0003,
};

fn stored(output: CompletionOutput, index: u32, fail_after: usize) -> (bool, Vec<(u64, Vec<u8>)>) {
    let mut writes = Vec::new();
    let stored = output.store_packet(index, PACKET, &mut |address, bytes| {
        if writes.len() == fail_after {
            return false;
        }
        writes.push((address, bytes.to_vec()));
        true
    });
    (stored, writes)
}

#[test]
fn one_packet_fills_the_three_separate_outputs() {
    let output = CompletionOutput::Single {
        key_context: 0x100,
        apc_context: 0x200,
        io_status_block: 0x300,
    };
    let (ok, writes) = stored(output, 0, usize::MAX);
    assert!(ok);
    assert_eq!(
        writes,
        [
            (0x200, 456u64.to_le_bytes().to_vec()),
            (0x100, 123u64.to_le_bytes().to_vec()),
            (0x300, 789u32.to_le_bytes().to_vec()),
            (0x308, 0x1234_5678_0000_0003u64.to_le_bytes().to_vec()),
        ]
    );
    assert!(output.store_count(1, &mut |_, _| panic!("no count output")));
    assert!(!stored(output, 0, 2).0);
}

/// FILE_IO_COMPLETION_INFORMATION is {KeyContext, ApcContext, IO_STATUS_BLOCK}, 32 bytes.
#[test]
fn array_entries_are_thirty_two_bytes_apart() {
    let output = CompletionOutput::Array {
        entries: 0x1000,
        removed: 0x500,
    };
    let (ok, writes) = stored(output, 2, usize::MAX);
    assert!(ok);
    let addresses: Vec<u64> = writes.iter().map(|(address, _)| *address).collect();
    assert_eq!(addresses, [0x1048, 0x1040, 0x1050, 0x1058]);
    let mut count = Vec::new();
    assert!(output.store_count(3, &mut |address, bytes| {
        count.push((address, bytes.to_vec()));
        true
    }));
    assert_eq!(count, [(0x500, 3u32.to_le_bytes().to_vec())]);
    let wrapping = CompletionOutput::Array {
        entries: u64::MAX - 40,
        removed: 0,
    };
    assert_eq!(stored(wrapping, 1, usize::MAX), (false, Vec::new()));
}

/// Wine `server/completion.c` `remove_completion`, pinned by `ntdll/tests/file.c`: a queued packet
/// goes before a pending APC only for a thread already associated with that same port.
#[test]
fn an_apc_precedes_a_packet_until_the_thread_is_associated_with_the_port() {
    let mut ports = CompletionPortTable::<4>::new();
    let first = ports.create(0).unwrap();
    let second = ports.create(0).unwrap();
    assert!(ports.apc_precedes_remove(first, 7, true));
    ports.associate_thread(first, 7).unwrap();
    assert!(!ports.apc_precedes_remove(first, 7, true));
    assert!(
        ports.apc_precedes_remove(first, 7, false),
        "an empty port never delays an APC"
    );
    assert!(ports.apc_precedes_remove(first, 8, true));

    ports.associate_thread(second, 7).unwrap();
    assert!(
        ports.apc_precedes_remove(first, 7, true),
        "a thread has one port at a time"
    );
    assert!(!ports.apc_precedes_remove(second, 7, true));
    ports.forget_thread(7);
    assert!(ports.apc_precedes_remove(second, 7, true));
    assert_eq!(ports.associate_thread(99, 7), Err(STATUS_INVALID_HANDLE));
}

#[test]
fn a_reused_port_id_inherits_no_thread() {
    let mut ports = CompletionPortTable::<4>::new();
    let id = ports.create(0).unwrap();
    ports.associate_thread(id, 7).unwrap();
    ports.release(id).unwrap();
    assert_eq!(ports.create(0), Ok(id));
    assert!(ports.apc_precedes_remove(id, 7, true));
}

fn waiter(reply_cap: u64, user_apc: Option<UserApcContinuation>) -> CompletionWaiter {
    CompletionWaiter {
        process: Some(nt_types::ProcessIdentity {
            pid: 4,
            generation: nt_types::ProcessGeneration::Hosted(1),
        }),
        reply_cap,
        thread_id: reply_cap + 100,
        user_apc,
        ..CompletionWaiter::default()
    }
}

#[test]
fn only_a_waiting_alertable_remove_can_be_interrupted() {
    let mut waiters = CompletionWaiterTable::new();
    waiters.insert(waiter(1, None)).unwrap();
    waiters
        .insert(waiter(2, Some(UserApcContinuation::NativeCall)))
        .unwrap();
    assert_eq!(waiters.alertable_for_thread(101), None);
    let alertable = waiters.alertable_for_thread(102).unwrap();
    assert_eq!(alertable.user_apc, Some(UserApcContinuation::NativeCall));

    assert!(waiters.begin_reply_exact(alertable));
    assert_eq!(waiters.alertable_for_thread(102), None);
    assert!(waiters.owns_reply_exact(alertable));
    // Thread teardown may take the row while the APC frame is being copied out.
    assert!(waiters.begin_cancel_exact(alertable));
    assert!(!waiters.owns_reply_exact(alertable));
}
