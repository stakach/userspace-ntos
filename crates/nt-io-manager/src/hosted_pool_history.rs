//! Who freed what last in a hosted driver's pool, for the report of a free that fails.
//!
//! The record lies in the pool's own first page, so root and the driver share it. Callers hold
//! the pool lock.

use super::hosted_pool_arena::HostedPoolMemory;

/// Offset of the number of frees recorded so far.
const COUNT_OFFSET: u64 = 0x7f8;
const ROWS_OFFSET: u64 = 0x800;
const ROWS: u64 = 128;
const ROW_BYTES: u64 = 16;
/// The end of the part of the pool's first page that the record uses.
pub const HISTORY_END: u64 = ROWS_OFFSET + ROWS * ROW_BYTES;

/// Record that the code `by` freed the block at `address`.
pub fn record_free(memory: &mut impl HostedPoolMemory, address: u64, by: u64) {
    let count = memory.read(COUNT_OFFSET);
    let row = ROWS_OFFSET + count % ROWS * ROW_BYTES;
    memory.write(row, address);
    memory.write(row + 8, by);
    memory.write(COUNT_OFFSET, count.wrapping_add(1));
}

/// Who freed the block at `address` last, and how many frees ago, if that is still on record.
pub fn last_free(memory: &impl HostedPoolMemory, address: u64) -> Option<(u64, u64)> {
    let count = memory.read(COUNT_OFFSET);
    (1..=count.min(ROWS)).find_map(|age| {
        let row = ROWS_OFFSET + (count - age) % ROWS * ROW_BYTES;
        (memory.read(row) == address).then(|| (memory.read(row + 8), age))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Page([u64; HISTORY_END as usize / 8]);

    impl HostedPoolMemory for Page {
        fn read(&self, offset: u64) -> u64 {
            self.0[offset as usize / 8]
        }
        fn write(&mut self, offset: u64, value: u64) {
            self.0[offset as usize / 8] = value;
        }
        fn used(&self) -> u64 {
            0
        }
        fn publish_used(&mut self, _used: u64) {}
    }

    #[test]
    fn the_newest_free_of_a_block_is_found_until_the_record_wraps() {
        let mut page = Page([0; HISTORY_END as usize / 8]);
        assert_eq!(last_free(&page, 0), None);
        record_free(&mut page, 0x30, 1);
        record_free(&mut page, 0x60, 2);
        record_free(&mut page, 0x30, 3);
        assert_eq!(last_free(&page, 0x30), Some((3, 1)));
        assert_eq!(last_free(&page, 0x60), Some((2, 2)));
        assert_eq!(last_free(&page, 0x90), None);
        for _ in 0..ROWS {
            record_free(&mut page, 0x90, 4);
        }
        assert_eq!(last_free(&page, 0x30), None);
        assert_eq!(last_free(&page, 0x90), Some((4, 1)));
    }
}
