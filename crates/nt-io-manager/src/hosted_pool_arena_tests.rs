extern crate std;

use super::*;
use super::super::hosted_pool_range::walk_hosted_pool_allocation;
use std::vec;
use std::vec::Vec;

const ADDRESS: u64 = 0x5000_0000;
const DATA: u64 = 0x1000;
const BYTES: u64 = 0x40000;

struct Words(Vec<u64>);

impl HostedPoolMemory for Words {
    fn read(&self, offset: u64) -> u64 {
        assert_eq!(offset % 8, 0);
        self.0[offset as usize / 8]
    }
    fn write(&mut self, offset: u64, value: u64) {
        assert_eq!(offset % 8, 0);
        self.0[offset as usize / 8] = value;
    }
    fn used(&self) -> u64 {
        self.read(USED_OFFSET)
    }
    fn publish_used(&mut self, used: u64) {
        assert!(used >= self.used());
        self.write(USED_OFFSET, used);
    }
}

type Pool = HostedPoolArena<Words>;

fn pool(bytes: u64) -> Pool {
    HostedPoolArena::new(Words(vec![0; bytes as usize / 8]), ADDRESS, bytes, DATA)
}

impl Pool {
    fn capacity(&self, address: u64) -> Option<u64> {
        let offset = address - ADDRESS;
        walk_hosted_pool_allocation(self.bytes, self.memory.used(), DATA, offset, 1, |header| {
            Some(self.memory.read(header))
        })
        .filter(|block| block.base == offset)
        .map(|block| block.capacity)
    }
}

#[test]
fn space_divided_by_small_requests_becomes_whole_again() {
    let mut pool = pool(BYTES);
    let large = pool.allocate(0x20000).unwrap();
    let guard = pool.allocate(0x10000).unwrap();
    assert_eq!(pool.allocate(0x20000), Err(HostedPoolAllocateError::NoRoom));
    pool.free(large).unwrap();
    let small: Vec<_> = (0..40).map(|_| pool.allocate(100).unwrap()).collect();
    assert_eq!(pool.allocate(0x20000), Err(HostedPoolAllocateError::NoRoom));
    // Free every second block first, so the joins happen on both sides.
    for block in small.iter().step_by(2).chain(small.iter().skip(1).step_by(2)) {
        pool.free(*block).unwrap();
    }
    assert_eq!(pool.allocate(0x20000), Ok(large));
    assert_eq!(pool.state(guard), Some(HostedPoolBlockState::Live));
}

#[test]
fn a_free_joins_the_previous_block_the_next_block_or_both() {
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut pool = pool(BYTES);
        // An odd size leaves unused bytes before the next header.
        let blocks = [40, 57, 80].map(|size| pool.allocate(size).unwrap());
        let last = pool.allocate(16).unwrap();
        for index in order {
            pool.free(blocks[index]).unwrap();
        }
        let span = last - 16 - blocks[0];
        assert_eq!(pool.usage().unwrap().free_blocks, 1, "{order:?}");
        assert_eq!(pool.capacity(blocks[0]), Some(span));
        assert_eq!(pool.allocate(span), Ok(blocks[0]));
        assert_eq!(pool.usage().unwrap().free, 0);
    }
}

#[test]
fn a_live_block_keeps_its_neighbours_apart() {
    let mut pool = pool(BYTES);
    let blocks = [0; 5].map(|_| pool.allocate(32).unwrap());
    pool.free(blocks[3]).unwrap();
    pool.free(blocks[1]).unwrap();
    assert_eq!(pool.usage().unwrap().free_blocks, 2);
    assert_eq!(pool.capacity(blocks[2]), Some(32));
    assert_eq!(pool.allocate(32), Ok(blocks[1]));
    assert_eq!(pool.allocate(32), Ok(blocks[3]));
}

#[test]
fn a_second_free_is_refused_even_after_the_block_was_joined() {
    let mut pool = pool(BYTES);
    let blocks = [0; 4].map(|_| pool.allocate(32).unwrap());
    pool.free(blocks[0]).unwrap();
    pool.free(blocks[1]).unwrap();
    for block in [blocks[0], blocks[1]] {
        assert_eq!(pool.state(block), Some(HostedPoolBlockState::Free));
        assert_eq!(pool.free(block), Err(HostedPoolFreeError::AlreadyFree));
    }
    // A bigger allocation over the joined space makes the second address part of a live block.
    assert_eq!(pool.allocate(80), Ok(blocks[0]));
    assert_eq!(pool.state(blocks[1]), Some(HostedPoolBlockState::NotABlock));
    assert_eq!(pool.free(blocks[1]), Err(HostedPoolFreeError::NotABlock));
    for stray in [0, ADDRESS, blocks[2] + 16, blocks[2] - 16, blocks[3] + 0x1000, u64::MAX] {
        assert_eq!(pool.state(stray), Some(HostedPoolBlockState::NotABlock), "{stray:#x}");
        assert_eq!(pool.free(stray), Err(HostedPoolFreeError::NotABlock));
    }
}

#[test]
fn a_large_request_takes_complete_pages_from_inside_a_free_block() {
    let mut pool = pool(BYTES);
    let first = pool.allocate(0x100).unwrap();
    let rest = pool.allocate(0x100).unwrap();
    let large = pool.allocate(0x18001).unwrap();
    assert_eq!((large & 0xfff, pool.capacity(large)), (0, Some(0x19000)));
    // Too big for the space skipped before the large block, so it lies after it.
    let end = pool.allocate(0x1000).unwrap();
    for block in [first, large, rest] {
        pool.free(block).unwrap();
    }
    assert_eq!(pool.usage().unwrap().free_blocks, 1);
    let used = pool.usage().unwrap().used;
    // The joined block starts off a page boundary, so the space before the payload stays free.
    let again = pool.allocate(0x10000).unwrap();
    assert_eq!((again & 0xfff, pool.capacity(again)), (0, Some(0x10000)));
    assert_eq!(pool.usage().unwrap().used, used);
    assert_eq!(pool.usage().unwrap().free_blocks, 2);
    assert_eq!(pool.allocate(0x100), Ok(first));
    pool.free(first).unwrap();
    pool.free(again).unwrap();
    assert_eq!(pool.capacity(first), Some(end - 16 - first));
}

#[test]
fn a_block_that_just_holds_the_request_is_taken_whole() {
    let mut pool = pool(BYTES);
    let block = pool.allocate(80).unwrap();
    pool.allocate(16).unwrap();
    pool.free(block).unwrap();
    assert_eq!(pool.allocate(56), Ok(block));
    assert_eq!(pool.capacity(block), Some(80));
}

#[test]
fn every_allocation_has_a_new_generation() {
    let mut pool = pool(BYTES);
    let block = pool.allocate(64).unwrap();
    let old = pool.memory.read(block - ADDRESS - 8);
    pool.free(block).unwrap();
    assert_eq!(pool.allocate(64), Ok(block));
    let new = pool.memory.read(block - ADDRESS - 8);
    assert!(new > old && new == pool.memory.read(GENERATION_OFFSET));
}

#[test]
fn a_damaged_pool_is_refused_without_any_change() {
    let build = || {
        let mut pool = pool(BYTES);
        let blocks = [0; 5].map(|_| pool.allocate(32).unwrap());
        pool.free(blocks[1]).unwrap();
        pool.free(blocks[3]).unwrap();
        (pool, blocks.map(|block| block - ADDRESS))
    };
    let (_, at) = build();
    let live_interior = ADDRESS + at[2] + 16;
    let damage = [
        (FREE_HEAD_OFFSET, ADDRESS + BYTES + 16),
        (FREE_HEAD_OFFSET, 8),
        (FREE_HEAD_OFFSET, live_interior),
        (at[1] - 8, ADDRESS + at[1]),
        (at[3] - 8, ADDRESS + at[1]),
        (at[3] - 8, ADDRESS + at[4] + 16),
        (at[0] - 16, 0),
        (at[0] - 16, u64::MAX),
        (at[0] - 16, 48),
        (USED_OFFSET, BYTES + 16),
        (USED_OFFSET, 8),
    ];
    for (offset, value) in damage {
        let (mut pool, _) = build();
        pool.memory.write(offset, value);
        let before = pool.memory.0.clone();
        assert_eq!(pool.allocate(16), Err(HostedPoolAllocateError::Corrupt), "{offset:#x}");
        assert_eq!(pool.free(ADDRESS + at[2]), Err(HostedPoolFreeError::Corrupt), "{offset:#x}");
        assert_eq!(pool.state(ADDRESS + at[2]), None);
        assert!(pool.memory.0 == before);
    }
}

#[test]
fn requests_beyond_the_pool_are_refused_without_any_change() {
    let mut pool = pool(BYTES);
    let before = pool.memory.0.clone();
    for size in [0, BYTES, u64::MAX, u64::MAX - 0xfff] {
        assert_eq!(pool.allocate(size), Err(HostedPoolAllocateError::NoRoom));
    }
    assert!(pool.memory.0 == before);
}

/// Compare a long run of mixed requests with a plain list of the live blocks.
#[test]
fn mixed_requests_never_overlap_and_leave_one_free_block_at_the_end() {
    let mut pool = pool(BYTES);
    let mut live: Vec<(u64, u64)> = Vec::new();
    let mut seed = 0x9e37_79b9_u64;
    let mut random = |below: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % below
    };
    let mut large_served = 0;
    for step in 0..20_000 {
        if random(100) < 52 {
            let size = if random(20) == 0 { 0x10000 + random(0x8000) } else { 1 + random(700) };
            let Ok(block) = pool.allocate(size) else { continue };
            assert_eq!(block % 16, 0);
            if size >= 0x10000 {
                large_served += 1;
                assert_eq!(block & 0xfff, 0);
            }
            assert!(block + size <= ADDRESS + BYTES);
            assert!(live.iter().all(|(at, len)| block + size <= at - 16 || at + len <= block - 16),
                "step {step}");
            assert!(pool.capacity(block).unwrap() >= size);
            live.push((block, size));
        } else if !live.is_empty() {
            let (block, _) = live.swap_remove(random(live.len() as u64) as usize);
            pool.free(block).unwrap();
        }
    }
    assert!(large_served > 100, "{large_served}");
    for (block, _) in live {
        pool.free(block).unwrap();
    }
    let usage = pool.usage().unwrap();
    assert_eq!((usage.free_blocks, usage.free), (1, usage.used - DATA - 16));
}

#[test]
fn a_driver_frees_only_a_block_the_root_never_looked_at() {
    let mut pool = pool(BYTES);
    let private = pool.allocate(40).unwrap();
    let known = pool.allocate(40).unwrap();
    assert_eq!(pool.look_at(known), Some(HostedPoolBlockState::Live));
    assert_eq!(pool.capacity(known), Some(40), "the mark is not part of the capacity");
    assert_eq!(pool.private_capacity(private), Some(40));
    assert_eq!(pool.private_capacity(known), None);
    assert_eq!(pool.private_capacity(private + 16), None);
    assert!(!pool.free_private(known));
    assert_eq!(pool.state(known), Some(HostedPoolBlockState::Live));
    assert!(pool.free_private(private));
    assert_eq!(pool.state(private), Some(HostedPoolBlockState::Free));
    assert_eq!(pool.private_capacity(private), None);
    // What is not a live block is for the root to report.
    assert!(!pool.free_private(private));
    assert!(!pool.free_private(known + 16));
    pool.free(known).unwrap();
}

#[test]
fn a_new_block_carries_no_mark_from_its_space() {
    let mut pool = pool(BYTES);
    let first = pool.allocate(40).unwrap();
    pool.allocate(16).unwrap();
    pool.look_at(first);
    pool.free(first).unwrap();
    assert_eq!(pool.look_at(first), Some(HostedPoolBlockState::Free));
    assert_eq!(pool.allocate(40), Ok(first));
    assert!(pool.free_private(first));
}

#[test]
fn a_block_the_root_allocates_is_known_to_it() {
    let mut pool = pool(BYTES);
    let block = pool.allocate_known(40).unwrap();
    assert_eq!(pool.capacity(block), Some(40));
    assert!(!pool.free_private(block));
    pool.free(block).unwrap();
}

/// A driver thread can be stopped after any store of its own allocation or free. The root still
/// recognises the blocks it has records of, and no others.
#[test]
fn the_root_recognises_its_blocks_after_every_single_store() {
    /// Takes a copy of the pool after each store.
    struct Watched(Words, Vec<Vec<u64>>);
    impl HostedPoolMemory for Watched {
        fn read(&self, offset: u64) -> u64 {
            self.0.read(offset)
        }
        fn write(&mut self, offset: u64, value: u64) {
            self.0.write(offset, value);
            self.1.push(self.0 .0.clone());
        }
        fn used(&self) -> u64 {
            self.0.used()
        }
        fn publish_used(&mut self, used: u64) {
            self.0.publish_used(used);
            self.1.push(self.0 .0.clone());
        }
    }
    const SMALL: u64 = 0x4000;
    let memory = Watched(Words(vec![0; SMALL as usize / 8]), Vec::new());
    let mut pool = HostedPoolArena::new(memory, ADDRESS, SMALL, DATA);
    let mut known = Vec::new();
    let mut private = Vec::new();
    for size in [40, 200, 16, 500, 72] {
        private.push(pool.allocate(size).unwrap());
        let block = pool.allocate_known(size).unwrap();
        let generation = pool.known_generation(block).expect("a block of the root");
        known.push((block, generation));
    }
    pool.memory.1.clear();
    // Splits, joins and extensions on both sides of every known block.
    for size in [24, 300, 90, 700] {
        for block in private.drain(..) {
            assert!(pool.free_private(block));
        }
        for size in [size, 16, size / 2] {
            private.push(pool.allocate(size).unwrap());
        }
    }
    let copies = core::mem::take(&mut pool.memory.1);
    assert!(copies.len() > 60, "{}", copies.len());
    for copy in copies {
        let stopped = HostedPoolArena::new(Words(copy), ADDRESS, SMALL, DATA);
        for (block, generation) in &known {
            assert_eq!(stopped.known_generation(*block), Some(*generation));
            assert_eq!(stopped.known_generation(*block + 16), None);
        }
    }
    for block in private {
        assert_eq!(pool.known_generation(block), None, "the root has no record of it");
    }
    let (first, generation) = known[0];
    pool.free(first).unwrap();
    assert_eq!(pool.known_generation(first), None);
    let again = pool.allocate_known(40).unwrap();
    assert_ne!(pool.known_generation(again), Some(generation), "another block at that address");
    for address in [0, 8, ADDRESS, ADDRESS + DATA, ADDRESS + SMALL, u64::MAX] {
        assert_eq!(pool.known_generation(address), None);
    }
}

#[test]
fn a_freed_block_stays_retired_whatever_becomes_of_its_space() {
    let mut pool = pool(BYTES);
    let first = pool.allocate_known(40).unwrap();
    let generation = pool.known_generation(first).unwrap();
    let second = pool.allocate_known(40).unwrap();
    let second_generation = pool.known_generation(second).unwrap();
    let guard = pool.allocate(40).unwrap();
    assert_eq!(pool.is_retired(first, generation), Some(false), "still allocated");
    assert_eq!(pool.is_retired(first, 0), Some(false));
    assert_eq!(pool.is_retired(first, generation + 1000), Some(false), "never allocated");
    pool.free(first).unwrap();
    assert_eq!(pool.is_retired(first, generation), Some(true));
    assert_eq!(pool.is_retired(second, second_generation), Some(false));
    // The same address, allocated again.
    assert_eq!(pool.allocate_known(40), Ok(first));
    let again = pool.known_generation(first).unwrap();
    assert_eq!(pool.is_retired(first, generation), Some(true));
    assert_eq!(pool.is_retired(first, again), Some(false));
    // Joined with the previous block, the second address no longer names one.
    pool.free(first).unwrap();
    pool.free(second).unwrap();
    assert_eq!(pool.state(second), Some(HostedPoolBlockState::Free));
    assert_eq!(pool.allocate(90), Ok(first));
    assert_eq!(pool.state(second), Some(HostedPoolBlockState::NotABlock));
    assert_eq!(pool.is_retired(second, second_generation), Some(true));
    assert_eq!(pool.state(guard), Some(HostedPoolBlockState::Live));
    for address in [0, ADDRESS, ADDRESS + DATA, ADDRESS + BYTES, u64::MAX] {
        assert_eq!(pool.is_retired(address, generation), Some(false), "not a pool address");
    }
}
