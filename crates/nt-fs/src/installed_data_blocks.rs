//! Bounded copies of installed file-data blocks, so that small reads share one disk command.

use alloc::vec::Vec;

/// Sectors in a block, whatever the size of the clusters.
pub const DATA_BLOCK_SECTORS: u32 = 8;

struct Block<K> {
    identity: K,
    first: u32,
    bytes: Vec<u8>,
    used: u64,
}

/// File data of an installed volume, kept under the same rules as
/// [`InstalledMetadataSectorCache`](crate::InstalledMetadataSectorCache): `K` identifies the
/// mount and provider generation, only an exact authenticated read may publish, and the caller
/// invalidates before anything can change the installed layer.
///
/// A block is a run of volume sectors, so it can hold clusters outside the installed layer, such
/// as a paging file's, and those bytes may be old. A caller must look up only a sector that a
/// proven cluster chain of an installed file names.
pub struct InstalledDataBlocks<K> {
    blocks: Vec<Block<K>>,
    capacity: usize,
    clock: u64,
}

impl<K: Copy + Eq> InstalledDataBlocks<K> {
    pub const fn new(capacity: usize) -> Self {
        Self { blocks: Vec::new(), capacity, clock: 0 }
    }

    pub fn invalidate(&mut self) { self.blocks.clear(); }

    pub fn lookup(&mut self, identity: K, sector: u32) -> Option<[u8; 512]> {
        self.clock += 1;
        let clock = self.clock;
        self.blocks.iter_mut().filter(|block| block.identity == identity).find_map(|block| {
            let start = sector.checked_sub(block.first)? as usize * 512;
            let bytes = block.bytes.get(start..start + 512)?.try_into().ok()?;
            block.used = clock;
            Some(bytes)
        })
    }

    /// Keep each block of `bytes`, which starts on a block boundary. Without memory for a copy
    /// the block is simply not kept. Returns how many other blocks were dropped to make room.
    pub fn publish(&mut self, identity: K, first: u32, block_sectors: u32, bytes: &[u8]) -> usize {
        let mut dropped = 0;
        if block_sectors == 0 { return dropped; }
        for (index, chunk) in bytes.chunks_exact(block_sectors as usize * 512).enumerate() {
            let Some(first) = (index as u32).checked_mul(block_sectors)
                .and_then(|skipped| first.checked_add(skipped)) else { return dropped; };
            self.clock += 1;
            if let Some(block) = self.blocks.iter_mut()
                .find(|block| block.identity == identity && block.first == first
                    && block.bytes.len() == chunk.len())
            {
                block.bytes.copy_from_slice(chunk);
                block.used = self.clock;
                continue;
            }
            let mut copy = Vec::new();
            if self.capacity == 0 || self.blocks.try_reserve(1).is_err()
                || copy.try_reserve_exact(chunk.len()).is_err() { return dropped; }
            copy.extend_from_slice(chunk);
            if self.blocks.len() == self.capacity {
                let oldest = self.blocks.iter().enumerate().min_by_key(|(_, block)| block.used)
                    .map(|(index, _)| index).expect("a full cache has a block");
                self.blocks.swap_remove(oldest);
                dropped += 1;
            }
            self.blocks.push(Block { identity, first, bytes: copy, used: self.clock });
        }
        dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_answers_only_for_its_own_sectors_and_mount() {
        let mut blocks = InstalledDataBlocks::<u64>::new(4);
        let mut bytes = [0u8; 2 * 4096];
        for (index, sector) in bytes.chunks_mut(512).enumerate() { sector.fill(index as u8); }
        assert_eq!(blocks.publish(7, 40, 8, &bytes), 0);
        assert_eq!(blocks.lookup(7, 40), Some([0; 512]));
        assert_eq!(blocks.lookup(7, 55), Some([15; 512]));
        assert_eq!(blocks.lookup(7, 39), None);
        assert_eq!(blocks.lookup(7, 56), None);
        assert_eq!(blocks.lookup(8, 40), None);
        blocks.invalidate();
        assert_eq!(blocks.lookup(7, 40), None);
    }

    #[test]
    fn the_least_recently_used_block_makes_room() {
        let mut blocks = InstalledDataBlocks::<u64>::new(2);
        blocks.publish(7, 0, 1, &[1; 512]);
        blocks.publish(7, 1, 1, &[2; 512]);
        assert_eq!(blocks.publish(7, 1, 1, &[3; 512]), 0);
        assert!(blocks.lookup(7, 0).is_some());
        assert_eq!(blocks.publish(7, 2, 1, &[4; 512]), 1);
        assert_eq!(blocks.lookup(7, 1), None);
        assert_eq!(blocks.lookup(7, 0), Some([1; 512]));
        assert_eq!(blocks.lookup(7, 2), Some([4; 512]));
    }
}
