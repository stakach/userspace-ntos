//! ReactOS `ntoskrnl/ex/uuid.c`: one allocator serves ExUuidCreate and NtAllocateUuids.

use nt_kernel_exec::uuid_v1::{UuidAllocator, RPC_NT_UUID_LOCAL_ONLY, STATUS_RETRY};

const NOW: u64 = 134_000_000_000_000_000;

#[test]
fn created_uuids_are_unique_version_one_guids_across_a_receding_clock() {
    assert_eq!(RPC_NT_UUID_LOCAL_ONLY, 0x4002_0056);
    let mut allocator = UuidAllocator::new(NOW - 1, 0x1234);
    let mut created = Vec::new();
    for now in [NOW, NOW + 1, NOW + 50_000, NOW - 1_000_000, NOW - 999_999] {
        let (uuid, status) = allocator.create(now).unwrap();
        assert_eq!(status, RPC_NT_UUID_LOCAL_ONLY, "no hardware node is known");
        assert_eq!(uuid[7] >> 4, 1, "UUID must be version 1");
        assert_eq!(uuid[8] & 0xc0, 0x80, "UUID must use the RFC variant");
        assert_eq!(&uuid[10..], &[0x80, b'n', b'o', b'n', b'i', b'c']);
        assert!(!created.contains(&uuid));
        created.push(uuid);
    }
}

#[test]
fn a_range_covers_elapsed_time_once() {
    let mut allocator = UuidAllocator::new(NOW, 7);
    assert_eq!(allocator.allocate_range(NOW), Err(STATUS_RETRY), "no time has passed");
    let first = allocator.allocate_range(NOW + 300).unwrap();
    assert_eq!((first.time, first.count, first.sequence), (NOW, 300, 7));
    // At most 10,000 values a call; the rest of the elapsed time stays available.
    let second = allocator.allocate_range(NOW + 25_300).unwrap();
    assert_eq!((second.time, second.count), (NOW + 300, 10_000));
    let third = allocator.allocate_range(NOW + 25_300).unwrap();
    assert_eq!((third.time, third.count), (NOW + 10_300, 10_000));
    let fourth = allocator.allocate_range(NOW + 25_300).unwrap();
    assert_eq!((fourth.time, fourth.count), (NOW + 20_300, 5_000));
    assert_eq!(allocator.allocate_range(NOW + 25_300), Err(STATUS_RETRY));
}

#[test]
fn unused_time_older_than_one_second_is_dropped() {
    let mut allocator = UuidAllocator::new(NOW, 7);
    let range = allocator.allocate_range(NOW + 90_000_000).unwrap();
    assert_eq!((range.time, range.count), (NOW + 80_000_000, 10_000));
}

#[test]
fn a_clock_that_goes_back_changes_the_sequence() {
    let mut allocator = UuidAllocator::new(NOW, u32::MAX);
    let range = allocator.allocate_range(NOW - 5).unwrap();
    assert_eq!((range.time, range.count, range.sequence), (NOW - 20_005, 10_000, 0));
}

#[test]
fn ranges_and_created_uuids_never_share_a_timestamp() {
    let mut allocator = UuidAllocator::new(NOW, 7);
    let (first, _) = allocator.create(NOW + 100).unwrap();
    let range = allocator.allocate_range(NOW + 200).unwrap();
    assert_eq!((range.time, range.count), (NOW + 100, 100));
    // The first create still owns the rest of its own range.
    let (second, _) = allocator.create(NOW + 200).unwrap();
    let timestamp = |uuid: [u8; 16]| {
        u64::from_le_bytes(uuid[..8].try_into().unwrap()) & 0x0fff_ffff_ffff_ffff
    };
    assert_eq!(timestamp(second), timestamp(first) + 1);
    assert_eq!(timestamp(first), NOW + 5_748_192_000_000_000);
}

/// The seed's top bit marks a node that is not a network card address.
#[test]
fn a_seed_replaces_the_node_and_decides_whether_uuids_are_global() {
    let mut allocator = UuidAllocator::new(NOW, 7);
    allocator.set_node([0x00, 0x15, 0x5d, 1, 2, 3]);
    assert_eq!(allocator.node(), [0x00, 0x15, 0x5d, 1, 2, 3]);
    let (uuid, status) = allocator.create(NOW + 9).unwrap();
    assert_eq!((&uuid[10..], status), (&[0x00, 0x15, 0x5d, 1, 2, 3][..], 0));
    allocator.set_node([0x80, 1, 2, 3, 4, 5]);
    assert_eq!(allocator.create(NOW + 9).unwrap().1, RPC_NT_UUID_LOCAL_ONLY);
}
