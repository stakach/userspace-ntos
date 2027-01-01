//! The blocks of RAM that the kernel gave at boot, and what is left of each.
//!
//! The first block is in use before its size is known. The others are used when an object no
//! longer fits in an earlier one.

use crate::untyped_watermark::after_retype;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

struct Block {
    capability: AtomicU64,
    bytes: AtomicU64,
    mark: AtomicU64,
}

impl Block {
    const fn new(capability: u64, bytes: u64) -> Self {
        Self {
            capability: AtomicU64::new(capability),
            bytes: AtomicU64::new(bytes),
            mark: AtomicU64::new(0),
        }
    }

    fn free_bytes(&self) -> u64 {
        let bytes = self.bytes.load(Ordering::Relaxed);
        bytes.saturating_sub(self.mark.load(Ordering::Relaxed))
    }

    fn after(&self, object_bytes: u64, count: u64) -> Option<u64> {
        let mark = self.mark.load(Ordering::Relaxed);
        after_retype(mark, self.bytes.load(Ordering::Relaxed), object_bytes, count)
    }
}

pub struct RamBlocks<const N: usize> {
    blocks: [Block; N],
    len: AtomicUsize,
}

const UNMEASURED: u64 = u64::MAX;

impl<const N: usize> RamBlocks<N> {
    pub const fn new(first: u64) -> Self {
        let mut blocks = [const { Block::new(0, 0) }; N];
        blocks[0] = Block::new(first, UNMEASURED);
        Self { blocks, len: AtomicUsize::new(1) }
    }

    fn blocks(&self) -> &[Block] {
        &self.blocks[..self.len.load(Ordering::Acquire)]
    }

    fn first(&self) -> &Block {
        &self.blocks[0]
    }

    /// Tell the size of the first block.
    pub fn measure_first(&self, bytes: u64) {
        self.first().bytes.store(bytes, Ordering::Relaxed);
    }

    /// Add a block that nothing was made from yet. `false` when there is no room to record it.
    /// Only one thread adds blocks.
    pub fn add(&self, capability: u64, bytes: u64) -> bool {
        let len = self.len.load(Ordering::Relaxed);
        let Some(block) = self.blocks.get(len) else { return false };
        block.capability.store(capability, Ordering::Relaxed);
        block.bytes.store(bytes, Ordering::Relaxed);
        self.len.store(len + 1, Ordering::Release);
        true
    }

    /// The block to make `count` objects from. When they fit nowhere this is the first block,
    /// whose refusal tells the caller.
    pub fn block_for(&self, object_bytes: u64, count: u64) -> u64 {
        self.blocks()
            .iter()
            .find(|block| block.after(object_bytes, count).is_some())
            .unwrap_or(self.first())
            .capability
            .load(Ordering::Relaxed)
    }

    /// The kernel made `count` objects from this block. `false` if it is not one of these.
    pub fn made(&self, capability: u64, object_bytes: u64, count: u64) -> bool {
        let Some(block) = self
            .blocks()
            .iter()
            .find(|block| block.capability.load(Ordering::Relaxed) == capability)
        else {
            return false;
        };
        if let Some(mark) = block.after(object_bytes, count) {
            block.mark.store(mark, Ordering::Relaxed);
        }
        true
    }

    /// Zero until the first block is measured.
    pub fn total_bytes(&self) -> u64 {
        if self.first().bytes.load(Ordering::Relaxed) == UNMEASURED {
            return 0;
        }
        self.blocks().iter().map(|block| block.bytes.load(Ordering::Relaxed)).sum()
    }

    /// Bytes the blocks can still back.
    pub fn free_bytes(&self) -> u64 {
        if self.total_bytes() == 0 {
            return 0;
        }
        self.blocks().iter().map(Block::free_bytes).sum()
    }

    /// The most that one request can still get: it is never divided between two blocks.
    pub fn largest_free_bytes(&self) -> u64 {
        if self.total_bytes() == 0 {
            return 0;
        }
        self.blocks().iter().map(Block::free_bytes).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::RamBlocks;

    const PAGE: u64 = 0x1000;
    const FIRST: u64 = 20;

    fn blocks() -> RamBlocks<3> {
        let blocks = RamBlocks::new(FIRST);
        assert_eq!(blocks.block_for(PAGE, 1), FIRST);
        assert!(blocks.made(FIRST, PAGE, 2), "used before its size is known");
        assert_eq!((blocks.total_bytes(), blocks.free_bytes()), (0, 0));
        blocks.measure_first(4 * PAGE);
        assert!(blocks.add(54, 8 * PAGE));
        assert!(blocks.add(55, 2 * PAGE));
        blocks
    }

    #[test]
    fn a_later_block_is_used_when_earlier_ones_are_full() {
        let blocks = blocks();
        assert_eq!((blocks.total_bytes(), blocks.free_bytes()), (14 * PAGE, 12 * PAGE));
        // Three pages do not fit in the first block, but it still has room for two.
        assert_eq!(blocks.block_for(PAGE, 3), 54);
        assert!(blocks.made(54, PAGE, 3));
        assert_eq!(blocks.block_for(PAGE, 2), FIRST);
        assert!(blocks.made(FIRST, PAGE, 2));
        assert_eq!(blocks.free_bytes(), 7 * PAGE);
        for expected in [54, 54, 54, 54, 54, 55, 55] {
            assert_eq!(blocks.block_for(PAGE, 1), expected);
            assert!(blocks.made(expected, PAGE, 1));
        }
        assert_eq!(blocks.free_bytes(), 0);
        assert_eq!(blocks.block_for(PAGE, 1), FIRST, "its refusal is the answer");
    }

    #[test]
    fn a_request_gets_no_more_than_one_block_has() {
        let blocks = blocks();
        assert_eq!(blocks.largest_free_bytes(), 8 * PAGE);
        assert!(blocks.made(54, PAGE, 7));
        assert_eq!((blocks.largest_free_bytes(), blocks.free_bytes()), (2 * PAGE, 5 * PAGE));
        assert_eq!(RamBlocks::<1>::new(FIRST).largest_free_bytes(), 0);
    }

    #[test]
    fn objects_are_aligned_within_their_block() {
        let blocks = blocks();
        assert!(blocks.made(54, PAGE, 1));
        assert_eq!(blocks.block_for(4 * PAGE, 1), 54);
        assert!(blocks.made(54, 4 * PAGE, 1));
        assert_eq!(blocks.free_bytes(), 4 * PAGE, "the gap before it is spent");
    }

    #[test]
    fn only_these_blocks_are_counted() {
        let blocks = blocks();
        assert!(!blocks.made(53, PAGE, 1));
        assert_eq!(blocks.free_bytes(), 12 * PAGE);
        assert!(!blocks.add(56, PAGE), "no room to record it");
        assert_eq!(blocks.total_bytes(), 14 * PAGE);
    }
}
